//! Minimal SNMP v1/v2c/v3 client (BER encode/decode) for the Bidara poller.
//!
//! Only what polling needs: GET (batched varbinds), GETNEXT and GETBULK
//! walks. SNMPv3 uses USM (RFC 3414): engine discovery, auth
//! MD5/SHA/SHA224/SHA256/SHA384/SHA512 (RFC 7860), priv DES (RFC 3414)
//! and AES128/192/256-CFB (RFC 3826 + Blumenthal/Reeder key extension).
//! Community strings and v3 passwords are never logged.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicI32, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;

static REQUEST_ID: AtomicI32 = AtomicI32::new(1);

#[derive(Debug, Clone, PartialEq)]
pub enum SnmpValue {
    Integer(i64),
    Counter32(u64),
    Counter64(u64),
    Gauge32(u64),
    TimeTicks(u64),
    OctetString(String),
    /// OID value (tag 0x06), e.g. sysObjectID.0 — dipakai discovery
    /// untuk gate vendor (Juniper/ZTE/MikroTik).
    Oid(Vec<u32>),
    Opaque(f64),
    Null,
    NoSuchObject,
    NoSuchInstance,
    EndOfMibView,
    Other,
}

impl SnmpValue {
    /// Numeric value for metric storage, if the type carries one.
    #[must_use]
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Integer(v) => Some(*v as f64),
            Self::Counter32(v) | Self::Counter64(v) | Self::Gauge32(v) | Self::TimeTicks(v) => {
                Some(*v as f64)
            }
            Self::Opaque(v) => Some(*v),
            Self::OctetString(s) => s.trim().parse::<f64>().ok(),
            _ => None,
        }
    }

    /// Counter width for wrap handling in `bidara_core::rate`.
    #[must_use]
    pub fn wrap_bits(&self) -> u32 {
        match self {
            Self::Counter32(_) => 32,
            _ => 64,
        }
    }
}

pub type Oid = Vec<u32>;
/// (request_id, error_status, varbinds) hasil parse respons.
pub type SnmpResponse = (i32, i64, Vec<(Oid, SnmpValue)>);

pub fn parse_oid(s: &str) -> Option<Oid> {
    let s = s.trim().trim_start_matches('.');
    if s.is_empty() {
        return None;
    }
    s.split('.').map(|p| p.parse::<u32>().ok()).collect()
}

pub fn oid_to_string(oid: &[u32]) -> String {
    let mut out = String::new();
    for part in oid {
        out.push('.');
        out.push_str(&part.to_string());
    }
    out
}

fn encode_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let first = bytes
            .iter()
            .position(|b| *b != 0)
            .unwrap_or(bytes.len() - 1);
        let n = bytes.len() - first;
        out.push(0x80 | n as u8);
        out.extend_from_slice(&bytes[first..]);
    }
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 4);
    out.push(tag);
    encode_len(&mut out, content.len());
    out.extend_from_slice(content);
    out
}

fn encode_integer(v: i64) -> Vec<u8> {
    let mut bytes = v.to_be_bytes().to_vec();
    while bytes.len() > 1
        && ((bytes[0] == 0 && bytes[1] & 0x80 == 0) || (bytes[0] == 0xff && bytes[1] & 0x80 != 0))
    {
        bytes.remove(0);
    }
    tlv(0x02, &bytes)
}

fn encode_oid(oid: &[u32]) -> Vec<u8> {
    let mut content = Vec::new();
    if oid.len() >= 2 {
        content.push((oid[0] * 40 + oid[1]) as u8);
        for &part in &oid[2..] {
            if part == 0 {
                content.push(0);
                continue;
            }
            let mut stack = Vec::new();
            let mut v = part;
            while v > 0 {
                stack.push((v & 0x7f) as u8);
                v >>= 7;
            }
            for (i, b) in stack.iter().rev().enumerate() {
                let mut byte = *b;
                if i + 1 < stack.len() {
                    byte |= 0x80;
                }
                content.push(byte);
            }
        }
    }
    tlv(0x06, &content)
}

/// Build an SNMP message. `version`: 0 = v1, 1 = v2c.
/// `pdu_tag`: 0xA0 GET, 0xA1 GETNEXT, 0xA5 GETBULK.
/// For GETBULK, `field2`/`field3` are non-repeaters/max-repetitions;
/// otherwise error-status/error-index (0).
fn build_message(
    version: i64,
    community: &str,
    pdu_tag: u8,
    request_id: i32,
    field2: i64,
    field3: i64,
    oids: &[Oid],
) -> Vec<u8> {
    let mut varbinds = Vec::new();
    for oid in oids {
        let mut vb = encode_oid(oid);
        vb.extend_from_slice(&tlv(0x05, &[]));
        varbinds.extend_from_slice(&tlv(0x30, &vb));
    }
    let mut pdu = encode_integer(i64::from(request_id));
    pdu.extend_from_slice(&encode_integer(field2));
    pdu.extend_from_slice(&encode_integer(field3));
    pdu.extend_from_slice(&tlv(0x30, &varbinds));
    let mut msg = encode_integer(version);
    msg.extend_from_slice(&tlv(0x04, community.as_bytes()));
    msg.extend_from_slice(&tlv(pdu_tag, &pdu));
    tlv(0x30, &msg)
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn read_tlv(&mut self) -> Option<(u8, &'a [u8])> {
        let tag = *self.buf.get(self.pos)?;
        self.pos += 1;
        let first_len = *self.buf.get(self.pos)?;
        self.pos += 1;
        let len = if first_len & 0x80 == 0 {
            usize::from(first_len)
        } else {
            let n = usize::from(first_len & 0x7f);
            if n == 0 || n > 4 {
                return None;
            }
            let mut v = 0usize;
            for _ in 0..n {
                v = (v << 8) | usize::from(*self.buf.get(self.pos)?);
                self.pos += 1;
            }
            v
        };
        let end = self.pos.checked_add(len)?;
        let content = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some((tag, content))
    }
}

impl Reader<'_> {
    /// Like `read_tlv`, also returns the content byte range in `buf`.
    fn read_tlv_range(&mut self) -> Option<(u8, usize, usize)> {
        let start = self.pos;
        let (tag, content) = self.read_tlv()?;
        let end = self.pos;
        if start < end {
            Some((tag, end - content.len(), end))
        } else {
            None
        }
    }
}

fn decode_integer(content: &[u8]) -> i64 {
    let mut v: i64 = if content.first().is_some_and(|b| b & 0x80 != 0) {
        -1
    } else {
        0
    };
    for b in content {
        v = (v << 8) | i64::from(*b);
    }
    v
}

fn decode_unsigned(content: &[u8]) -> u64 {
    let mut v: u64 = 0;
    for b in content {
        v = (v << 8) | u64::from(*b);
    }
    v
}

fn decode_oid(content: &[u8]) -> Option<Oid> {
    let first = *content.first()?;
    let mut oid = vec![u32::from(first / 40), u32::from(first % 40)];
    let mut acc: u64 = 0;
    let mut in_part = false;
    for b in &content[1..] {
        acc = (acc << 7) | u64::from(b & 0x7f);
        in_part = true;
        if b & 0x80 == 0 {
            oid.push(u32::try_from(acc).ok()?);
            acc = 0;
            in_part = false;
        }
    }
    if in_part {
        return None;
    }
    Some(oid)
}

fn decode_value(tag: u8, content: &[u8]) -> SnmpValue {
    match tag {
        0x02 => SnmpValue::Integer(decode_integer(content)),
        0x04 => SnmpValue::OctetString(String::from_utf8_lossy(content).into_owned()),
        0x06 => match decode_oid(content) {
            Some(oid) => SnmpValue::Oid(oid),
            None => SnmpValue::Other,
        },
        0x05 => SnmpValue::Null,
        0x41 => SnmpValue::Counter32(decode_unsigned(content)),
        0x42 => SnmpValue::Gauge32(decode_unsigned(content)),
        0x43 => SnmpValue::TimeTicks(decode_unsigned(content)),
        0x46 => SnmpValue::Counter64(decode_unsigned(content)),
        0x44 => {
            // Opaque: sometimes wraps an IEEE float/double (tag 0x9f78/79).
            if content.len() >= 6 && content[0] == 0x9f {
                if content[1] == 0x78 && content.len() >= 7 {
                    let bytes: [u8; 4] = content[3..7].try_into().unwrap_or([0; 4]);
                    return SnmpValue::Opaque(f64::from(f32::from_be_bytes(bytes)));
                }
                if content[1] == 0x79 && content.len() >= 11 {
                    let bytes: [u8; 8] = content[3..11].try_into().unwrap_or([0; 8]);
                    return SnmpValue::Opaque(f64::from_be_bytes(bytes));
                }
            }
            SnmpValue::Other
        }
        0x80 => SnmpValue::NoSuchObject,
        0x81 => SnmpValue::NoSuchInstance,
        0x82 => SnmpValue::EndOfMibView,
        _ => SnmpValue::Other,
    }
}

/// Parse PDU content (after the PDU tag) into
/// (request_id, error_status, varbinds).
fn parse_pdu(pdu: &[u8]) -> Option<SnmpResponse> {
    let mut p = Reader { buf: pdu, pos: 0 };
    let (_, rid) = p.read_tlv()?;
    let request_id = i32::try_from(decode_integer(rid)).ok()?;
    let (_, err) = p.read_tlv()?;
    let error_status = decode_integer(err);
    let (_, _err_idx) = p.read_tlv()?;
    let (vb_tag, vb_list) = p.read_tlv()?;
    if vb_tag != 0x30 {
        return None;
    }
    let mut out = Vec::new();
    let mut list = Reader {
        buf: vb_list,
        pos: 0,
    };
    while list.pos < vb_list.len() {
        let (t, vb) = list.read_tlv()?;
        if t != 0x30 {
            return None;
        }
        let mut v = Reader { buf: vb, pos: 0 };
        let (otag, ocontent) = v.read_tlv()?;
        if otag != 0x06 {
            return None;
        }
        let oid = decode_oid(ocontent)?;
        let (vtag, vcontent) = v.read_tlv()?;
        out.push((oid, decode_value(vtag, vcontent)));
    }
    Some((request_id, error_status, out))
}

/// Parse a v1/v2c response message into (request_id, error_status, varbinds).
pub fn parse_response(buf: &[u8]) -> Option<SnmpResponse> {
    let mut top = Reader { buf, pos: 0 };
    let (tag, msg) = top.read_tlv()?;
    if tag != 0x30 {
        return None;
    }
    let mut r = Reader { buf: msg, pos: 0 };
    let (_vtag, _version) = r.read_tlv()?;
    let (_ctag, _community) = r.read_tlv()?;
    let (pdu_tag, pdu) = r.read_tlv()?;
    if pdu_tag != 0xA2 {
        return None;
    }
    parse_pdu(pdu)
}

fn build_pdu(pdu_tag: u8, request_id: i32, field2: i64, field3: i64, oids: &[Oid]) -> Vec<u8> {
    let mut varbinds = Vec::new();
    for oid in oids {
        let mut vb = encode_oid(oid);
        vb.extend_from_slice(&tlv(0x05, &[]));
        varbinds.extend_from_slice(&tlv(0x30, &vb));
    }
    let mut pdu = encode_integer(i64::from(request_id));
    pdu.extend_from_slice(&encode_integer(field2));
    pdu.extend_from_slice(&encode_integer(field3));
    pdu.extend_from_slice(&tlv(0x30, &varbinds));
    tlv(pdu_tag, &pdu)
}

#[derive(Debug, Clone)]
pub struct SnmpTarget {
    pub addr: SocketAddr,
    /// 1, 2 or 3 (Cacti snmp_version).
    pub version: u8,
    pub community: String,
    pub timeout: Duration,
    pub retries: u8,
    /// USM credentials; required when `version == 3`.
    pub v3: Option<V3Config>,
}

impl SnmpTarget {
    fn wire_version(&self) -> i64 {
        if self.version == 1 {
            0
        } else {
            1
        }
    }

    async fn request(
        &self,
        pdu_tag: u8,
        field2: i64,
        field3: i64,
        oids: &[Oid],
    ) -> Result<Vec<(Oid, SnmpValue)>, String> {
        if self.version == 3 {
            return self.request_v3(pdu_tag, field2, field3, oids).await;
        }
        let socket = UdpSocket::bind("0.0.0.0:0")
            .await
            .map_err(|e| format!("udp bind: {e}"))?;
        socket
            .connect(self.addr)
            .await
            .map_err(|e| format!("udp connect: {e}"))?;
        let mut last_err = String::from("timeout");
        for _attempt in 0..=self.retries {
            let request_id = REQUEST_ID.fetch_add(1, Ordering::Relaxed);
            let msg = build_message(
                self.wire_version(),
                &self.community,
                pdu_tag,
                request_id,
                field2,
                field3,
                oids,
            );
            if let Err(e) = socket.send(&msg).await {
                last_err = format!("udp send: {e}");
                continue;
            }
            let deadline = tokio::time::Instant::now() + self.timeout;
            loop {
                let mut buf = vec![0u8; 65535];
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    break;
                }
                match tokio::time::timeout(remaining, socket.recv(&mut buf)).await {
                    Ok(Ok(n)) => match parse_response(&buf[..n]) {
                        Some((rid, err_status, varbinds)) if rid == request_id => {
                            if err_status != 0 {
                                return Err(format!("snmp error-status {err_status}"));
                            }
                            return Ok(varbinds);
                        }
                        _ => continue, // stray/mismatched packet, keep waiting
                    },
                    Ok(Err(e)) => {
                        // ICMP port-unreachable surfaces here on Linux.
                        last_err = format!("udp recv: {e}");
                        break;
                    }
                    Err(_) => break, // timeout, retry
                }
            }
        }
        Err(last_err)
    }

    /// Batched GET. Returns map from requested OID string to value.
    pub async fn get_many(&self, oids: &[Oid]) -> Result<HashMap<String, SnmpValue>, String> {
        let varbinds = self.request(0xA0, 0, 0, oids).await?;
        Ok(varbinds
            .into_iter()
            .map(|(oid, v)| (oid_to_string(&oid), v))
            .collect())
    }

    /// Walk a subtree. v2c uses GETBULK, v1 GETNEXT.
    pub async fn walk(&self, base: &[u32]) -> Result<Vec<(Oid, SnmpValue)>, String> {
        Ok(self.walk_limited(base, 100_000).await?.0)
    }

    /// Walk a subtree, stopping after `max_rows` values.
    /// Returns the rows and whether more values were left unread
    /// (truncated), so interactive queries stay bounded.
    pub async fn walk_limited(
        &self,
        base: &[u32],
        max_rows: usize,
    ) -> Result<(Vec<(Oid, SnmpValue)>, bool), String> {
        let mut out = Vec::new();
        let mut current: Oid = base.to_vec();
        for _ in 0..10_000 {
            let varbinds = if self.version == 1 {
                self.request(0xA1, 0, 0, std::slice::from_ref(&current))
                    .await?
            } else {
                self.request(0xA5, 0, 50, std::slice::from_ref(&current))
                    .await?
            };
            if varbinds.is_empty() {
                break;
            }
            let mut progressed = false;
            for (oid, value) in varbinds {
                if value == SnmpValue::EndOfMibView || !oid.starts_with(base) {
                    return Ok((out, false));
                }
                if oid <= current {
                    continue;
                }
                if out.len() >= max_rows {
                    return Ok((out, true));
                }
                current = oid.clone();
                progressed = true;
                out.push((oid, value));
            }
            if !progressed {
                break;
            }
        }
        Ok((out, false))
    }
}

// ---------- SNMPv3 USM (RFC 3414 / 3826 / 7860) ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthProtocol {
    None,
    Md5,
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

impl AuthProtocol {
    #[must_use]
    pub fn parse(s: &str) -> Self {
        match s
            .trim()
            .to_ascii_uppercase()
            .replace(['-', '_'], "")
            .as_str()
        {
            "MD5" => Self::Md5,
            "SHA" | "SHA1" => Self::Sha1,
            "SHA224" => Self::Sha224,
            "SHA256" => Self::Sha256,
            "SHA384" => Self::Sha384,
            "SHA512" => Self::Sha512,
            _ => Self::None,
        }
    }
    fn block_len(self) -> usize {
        match self {
            Self::Sha384 | Self::Sha512 => 128,
            _ => 64,
        }
    }
    /// Truncated HMAC length in msgAuthenticationParameters.
    fn auth_param_len(self) -> usize {
        match self {
            Self::None => 0,
            Self::Md5 | Self::Sha1 => 12,
            Self::Sha224 => 16,
            Self::Sha256 => 24,
            Self::Sha384 => 32,
            Self::Sha512 => 48,
        }
    }
    fn digest(self, parts: &[&[u8]]) -> Vec<u8> {
        macro_rules! run {
            ($t:ty) => {{
                use sha2::Digest as _;
                let mut h = <$t>::new();
                for part in parts {
                    h.update(part);
                }
                h.finalize().to_vec()
            }};
        }
        match self {
            Self::None => Vec::new(),
            Self::Md5 => {
                use md5::Digest as _;
                let mut h = md5::Md5::new();
                for part in parts {
                    h.update(part);
                }
                h.finalize().to_vec()
            }
            Self::Sha1 => {
                use sha1::Digest as _;
                let mut h = sha1::Sha1::new();
                for part in parts {
                    h.update(part);
                }
                h.finalize().to_vec()
            }
            Self::Sha224 => run!(sha2::Sha224),
            Self::Sha256 => run!(sha2::Sha256),
            Self::Sha384 => run!(sha2::Sha384),
            Self::Sha512 => run!(sha2::Sha512),
        }
    }
    /// RFC 3414 A.2 password-to-key: hash 1 MiB of repeated password.
    fn password_to_key(self, password: &[u8]) -> Vec<u8> {
        if password.is_empty() {
            return Vec::new();
        }
        // Feed the hasher in chunks of whole password repetitions.
        let chunk_reps = (65_536 / password.len()).max(1);
        let mut chunk = Vec::with_capacity(chunk_reps * password.len());
        for _ in 0..chunk_reps {
            chunk.extend_from_slice(password);
        }
        let mut parts: Vec<&[u8]> = Vec::new();
        let mut remaining = 1_048_576usize;
        while remaining >= chunk.len() {
            parts.push(&chunk);
            remaining -= chunk.len();
        }
        let tail = &chunk[..remaining];
        if !tail.is_empty() {
            parts.push(tail);
        }
        self.digest(&parts)
    }
    /// Kul = H(Ku || engineID || Ku) (RFC 3414 §2.6).
    fn localize(self, password: &[u8], engine_id: &[u8]) -> Vec<u8> {
        let ku = self.password_to_key(password);
        self.digest(&[&ku, engine_id, &ku])
    }
    fn hmac(self, key: &[u8], msg: &[u8]) -> Vec<u8> {
        let block = self.block_len();
        let mut k = vec![0u8; block];
        let n = key.len().min(block);
        k[..n].copy_from_slice(&key[..n]);
        let ipad: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
        let opad: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
        let inner = self.digest(&[&ipad, msg]);
        self.digest(&[&opad, &inner])
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivProtocol {
    None,
    Des,
    Aes128,
    Aes192,
    Aes256,
    /// AES192 with Reeder (3DES-style, Cisco) key extension.
    Aes192Reeder,
    /// AES256 with Reeder (3DES-style, Cisco) key extension.
    Aes256Reeder,
}

impl PrivProtocol {
    #[must_use]
    pub fn parse(s: &str) -> Self {
        match s
            .trim()
            .to_ascii_uppercase()
            .replace(['-', '_'], "")
            .as_str()
        {
            "DES" => Self::Des,
            "AES" | "AES128" => Self::Aes128,
            "AES192" => Self::Aes192,
            "AES256" => Self::Aes256,
            "AES192C" => Self::Aes192Reeder,
            "AES256C" => Self::Aes256Reeder,
            _ => Self::None,
        }
    }
    fn key_len(self) -> usize {
        match self {
            Self::None => 0,
            Self::Des | Self::Aes128 => 16,
            Self::Aes192 | Self::Aes192Reeder => 24,
            Self::Aes256 | Self::Aes256Reeder => 32,
        }
    }
    fn reeder(self) -> bool {
        matches!(self, Self::Aes192Reeder | Self::Aes256Reeder)
    }
}

/// Localized privacy key, extended when the auth hash is shorter than
/// the cipher key (Blumenthal draft by default, Reeder on request).
fn priv_key(
    auth: AuthProtocol,
    priv_proto: PrivProtocol,
    password: &[u8],
    engine_id: &[u8],
) -> Vec<u8> {
    let need = priv_proto.key_len();
    let mut key = auth.localize(password, engine_id);
    if priv_proto.reeder() {
        let mut last = key.clone();
        while key.len() < need {
            let ku = auth.password_to_key(&last);
            let next = auth.digest(&[&ku, engine_id, &ku]);
            key.extend_from_slice(&next);
            last = next;
        }
    } else {
        while key.len() < need {
            let more = auth.digest(&[&key]);
            key.extend_from_slice(&more);
        }
    }
    key.truncate(need);
    key
}

static PRIV_SALT: AtomicU32 = AtomicU32::new(0);

fn random_bytes(n: usize) -> Vec<u8> {
    use std::io::Read as _;
    let mut buf = vec![0u8; n];
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .is_err()
    {
        let seed = PRIV_SALT.fetch_add(0x9e37_79b9, Ordering::Relaxed);
        for (i, b) in buf.iter_mut().enumerate() {
            *b = (seed >> ((i % 4) * 8)) as u8 ^ (i as u8).wrapping_mul(31);
        }
    }
    buf
}

/// Encrypt/decrypt scopedPDU. Returns (ciphertext, privParams) for
/// encryption; decryption takes privParams from the message.
fn priv_crypt(
    proto: PrivProtocol,
    key: &[u8],
    boots: i64,
    engine_time: i64,
    priv_params: Option<&[u8]>,
    data: &[u8],
    encrypt: bool,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    match proto {
        PrivProtocol::None => Ok((data.to_vec(), Vec::new())),
        PrivProtocol::Des => {
            if key.len() < 16 {
                return Err("SNMPv3 DES key too short".into());
            }
            let salt: Vec<u8> = match priv_params {
                Some(p) if p.len() == 8 => p.to_vec(),
                Some(_) => return Err("SNMPv3 DES privParams malformed".into()),
                None => {
                    let mut s = (boots as i32).to_be_bytes().to_vec();
                    s.extend_from_slice(&PRIV_SALT.fetch_add(1, Ordering::Relaxed).to_be_bytes());
                    s
                }
            };
            let mut iv = [0u8; 8];
            for i in 0..8 {
                iv[i] = key[8 + i] ^ salt[i];
            }
            use des::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
            let cipher = des::Des::new_from_slice(&key[..8])
                .map_err(|_| "SNMPv3 DES key invalid".to_string())?;
            let mut input = data.to_vec();
            if encrypt {
                let pad = (8 - input.len() % 8) % 8;
                input.extend(std::iter::repeat_n(0u8, pad));
            } else if !input.len().is_multiple_of(8) {
                return Err("SNMPv3 DES ciphertext not block aligned".into());
            }
            let mut out = Vec::with_capacity(input.len());
            let mut prev = iv;
            for block in input.as_chunks::<8>().0 {
                let mut b: [u8; 8] = *block;
                if encrypt {
                    for i in 0..8 {
                        b[i] ^= prev[i];
                    }
                    cipher.encrypt_block((&mut b).into());
                    prev = b;
                } else {
                    let ct = b;
                    cipher.decrypt_block((&mut b).into());
                    for i in 0..8 {
                        b[i] ^= prev[i];
                    }
                    prev = ct;
                }
                out.extend_from_slice(&b);
            }
            Ok((out, salt))
        }
        PrivProtocol::Aes128
        | PrivProtocol::Aes192
        | PrivProtocol::Aes256
        | PrivProtocol::Aes192Reeder
        | PrivProtocol::Aes256Reeder => {
            let salt: Vec<u8> = match priv_params {
                Some(p) if p.len() == 8 => p.to_vec(),
                Some(_) => return Err("SNMPv3 AES privParams malformed".into()),
                None => random_bytes(8),
            };
            let mut iv = [0u8; 16];
            iv[..4].copy_from_slice(&(boots as i32).to_be_bytes());
            iv[4..8].copy_from_slice(&(engine_time as i32).to_be_bytes());
            iv[8..].copy_from_slice(&salt);
            // CFB128: encrypt and decrypt share the keystream step.
            let mut out = Vec::with_capacity(data.len());
            let mut feedback = iv;
            for chunk in data.chunks(16) {
                let keystream = aes_encrypt_block(key, &feedback)?;
                let mut block = [0u8; 16];
                for (i, b) in chunk.iter().enumerate() {
                    block[i] = b ^ keystream[i];
                }
                out.extend_from_slice(&block[..chunk.len()]);
                feedback = if encrypt { block } else { feedback_from(chunk) };
            }
            Ok((out, salt))
        }
    }
}

fn feedback_from(chunk: &[u8]) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..chunk.len()].copy_from_slice(chunk);
    b
}

fn aes_encrypt_block(key: &[u8], block: &[u8; 16]) -> Result<[u8; 16], String> {
    use aes::cipher::{BlockCipherEncrypt, KeyInit};
    let mut b = *block;
    match key.len() {
        16 => aes::Aes128::new_from_slice(key)
            .map_err(|_| "AES key invalid".to_string())?
            .encrypt_block((&mut b).into()),
        24 => aes::Aes192::new_from_slice(key)
            .map_err(|_| "AES key invalid".to_string())?
            .encrypt_block((&mut b).into()),
        32 => aes::Aes256::new_from_slice(key)
            .map_err(|_| "AES key invalid".to_string())?
            .encrypt_block((&mut b).into()),
        _ => return Err("SNMPv3 AES key length invalid".into()),
    }
    Ok(b)
}

#[derive(Debug, Clone)]
struct V3Session {
    engine_id: Vec<u8>,
    boots: i64,
    engine_time: i64,
    discovered_at: std::time::Instant,
    auth_key: Vec<u8>,
    priv_key: Vec<u8>,
}

impl V3Session {
    fn current_engine_time(&self) -> i64 {
        self.engine_time + self.discovered_at.elapsed().as_secs() as i64
    }
}

/// USM credentials for one device. Passwords are plaintext only in
/// memory (decrypted from at-rest storage by the caller).
#[derive(Clone)]
pub struct V3Config {
    pub username: String,
    pub auth_protocol: AuthProtocol,
    pub auth_password: String,
    pub priv_protocol: PrivProtocol,
    pub priv_password: String,
    pub context_name: String,
    session: Arc<tokio::sync::Mutex<Option<V3Session>>>,
}

impl std::fmt::Debug for V3Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("V3Config")
            .field("username", &self.username)
            .field("auth_protocol", &self.auth_protocol)
            .field("priv_protocol", &self.priv_protocol)
            .field("context_name", &self.context_name)
            .finish_non_exhaustive()
    }
}

impl V3Config {
    #[must_use]
    pub fn new(
        username: String,
        auth_protocol: AuthProtocol,
        auth_password: String,
        priv_protocol: PrivProtocol,
        priv_password: String,
        context_name: String,
    ) -> Self {
        Self {
            username,
            auth_protocol,
            auth_password,
            priv_protocol,
            priv_password,
            context_name,
            session: Arc::new(tokio::sync::Mutex::new(None)),
        }
    }
    fn auth_flag(&self) -> bool {
        self.auth_protocol != AuthProtocol::None
    }
    fn priv_flag(&self) -> bool {
        self.priv_protocol != PrivProtocol::None
    }
    fn validate(&self) -> Result<(), String> {
        if self.username.trim().is_empty() {
            return Err("SNMPv3 username is empty".into());
        }
        if self.priv_flag() && !self.auth_flag() {
            return Err("SNMPv3 privacy requires an auth protocol".into());
        }
        if self.auth_flag() && self.auth_password.is_empty() {
            return Err("SNMPv3 auth password is not set".into());
        }
        if self.priv_flag() && self.priv_password.is_empty() {
            return Err("SNMPv3 privacy password is not set".into());
        }
        Ok(())
    }
}

struct V3Message {
    flags: u8,
    engine_id: Vec<u8>,
    boots: i64,
    engine_time: i64,
    auth_params_range: (usize, usize),
    priv_params: Vec<u8>,
    /// ScopedPDU bytes (still encrypted when priv flag set), or the
    /// plaintext SEQUENCE content wrapper handled by caller.
    msg_data_tag: u8,
    msg_data: Vec<u8>,
}

fn parse_v3_message(buf: &[u8]) -> Option<V3Message> {
    let mut top = Reader { buf, pos: 0 };
    let (tag, msg) = top.read_tlv()?;
    if tag != 0x30 {
        return None;
    }
    let msg_off = buf.len() - msg.len();
    let mut r = Reader { buf: msg, pos: 0 };
    let (_, version) = r.read_tlv()?;
    if decode_integer(version) != 3 {
        return None;
    }
    let (gtag, global) = r.read_tlv()?;
    if gtag != 0x30 {
        return None;
    }
    let mut g = Reader {
        buf: global,
        pos: 0,
    };
    let _ = g.read_tlv()?; // msgID
    let _ = g.read_tlv()?; // msgMaxSize
    let (_, flags) = g.read_tlv()?;
    let flags = *flags.first()?;
    let _ = g.read_tlv()?; // msgSecurityModel
                           // msgSecurityParameters: OCTET STRING wrapping a SEQUENCE.
    let (stag, s_start, s_end) = r.read_tlv_range()?;
    if stag != 0x04 {
        return None;
    }
    let sec = &msg[s_start..s_end];
    let mut sr = Reader { buf: sec, pos: 0 };
    let (seq_tag, seq) = sr.read_tlv()?;
    if seq_tag != 0x30 {
        return None;
    }
    let seq_off = msg_off + s_start + (sec.len() - seq.len());
    let mut q = Reader { buf: seq, pos: 0 };
    let (_, engine_id) = q.read_tlv()?;
    let (_, boots) = q.read_tlv()?;
    let (_, engine_time) = q.read_tlv()?;
    let _ = q.read_tlv()?; // userName
    let (atag, a_start, a_end) = q.read_tlv_range()?;
    if atag != 0x04 {
        return None;
    }
    let (_, priv_params) = q.read_tlv()?;
    let (dtag, data) = r.read_tlv()?;
    Some(V3Message {
        flags,
        engine_id: engine_id.to_vec(),
        boots: decode_integer(boots),
        engine_time: decode_integer(engine_time),
        auth_params_range: (seq_off + a_start, seq_off + a_end),
        priv_params: priv_params.to_vec(),
        msg_data_tag: dtag,
        msg_data: data.to_vec(),
    })
}

/// Parse scopedPDU SEQUENCE content: contextEngineID, contextName, PDU.
/// Returns (pdu_tag, pdu_content).
fn parse_scoped_pdu(seq_content: &[u8]) -> Option<(u8, Vec<u8>)> {
    let mut r = Reader {
        buf: seq_content,
        pos: 0,
    };
    let _ = r.read_tlv()?; // contextEngineID
    let _ = r.read_tlv()?; // contextName
    let (pdu_tag, pdu) = r.read_tlv()?;
    Some((pdu_tag, pdu.to_vec()))
}

fn usm_report_error(varbinds: &[(Oid, SnmpValue)]) -> Option<String> {
    // usmStats OIDs: 1.3.6.1.6.3.15.1.1.<n>.0
    for (oid, _) in varbinds {
        if oid.len() == 11 && oid[..9] == [1, 3, 6, 1, 6, 3, 15, 1, 1] {
            return Some(match oid[9] {
                1 => "SNMPv3 unsupported security level".into(),
                2 => "SNMPv3 not in time window (engine clock resync failed)".into(),
                3 => "SNMPv3 unknown username".into(),
                4 => "SNMPv3 unknown engine ID".into(),
                5 => "SNMPv3 authentication failed (wrong auth password/protocol?)".into(),
                6 => "SNMPv3 decryption failed (wrong privacy password/protocol?)".into(),
                _ => format!("SNMPv3 USM report {}", oid[9]),
            });
        }
    }
    None
}

impl SnmpTarget {
    fn build_v3_message(
        &self,
        cfg: &V3Config,
        session: Option<&V3Session>,
        pdu: &[u8],
        discovery: bool,
    ) -> Result<Vec<u8>, String> {
        let (engine_id, boots, engine_time) = match session {
            Some(s) => (s.engine_id.clone(), s.boots, s.current_engine_time()),
            None => (Vec::new(), 0, 0),
        };
        let auth = !discovery && cfg.auth_flag();
        let priv_on = !discovery && cfg.priv_flag();
        let mut flags: u8 = 0x04; // reportable
        if auth {
            flags |= 0x01;
        }
        if priv_on {
            flags |= 0x02;
        }
        // scopedPDU
        let mut scoped = tlv(0x04, &engine_id);
        scoped.extend_from_slice(&tlv(0x04, cfg.context_name.as_bytes()));
        scoped.extend_from_slice(pdu);
        let scoped_seq = tlv(0x30, &scoped);
        let (msg_data, priv_params) = if priv_on {
            let s = session.ok_or("SNMPv3 session missing")?;
            let (ct, params) = priv_crypt(
                cfg.priv_protocol,
                &s.priv_key,
                boots,
                engine_time,
                None,
                &scoped_seq,
                true,
            )?;
            (tlv(0x04, &ct), params)
        } else {
            (scoped_seq, Vec::new())
        };
        let auth_len = if auth {
            cfg.auth_protocol.auth_param_len()
        } else {
            0
        };
        let mut sec = tlv(0x04, &engine_id);
        sec.extend_from_slice(&encode_integer(boots));
        sec.extend_from_slice(&encode_integer(engine_time));
        sec.extend_from_slice(&tlv(
            0x04,
            if discovery {
                b"".as_slice()
            } else {
                cfg.username.as_bytes()
            },
        ));
        sec.extend_from_slice(&tlv(0x04, &vec![0u8; auth_len]));
        sec.extend_from_slice(&tlv(0x04, &priv_params));
        let sec_params = tlv(0x04, &tlv(0x30, &sec));
        let msg_id = REQUEST_ID.fetch_add(1, Ordering::Relaxed);
        let mut global = encode_integer(i64::from(msg_id));
        global.extend_from_slice(&encode_integer(65_507));
        global.extend_from_slice(&tlv(0x04, &[flags]));
        global.extend_from_slice(&encode_integer(3));
        let mut msg = encode_integer(3);
        msg.extend_from_slice(&tlv(0x30, &global));
        msg.extend_from_slice(&sec_params);
        msg.extend_from_slice(&msg_data);
        let mut packet = tlv(0x30, &msg);
        if auth {
            let s = session.ok_or("SNMPv3 session missing")?;
            // Locate the zeroed authParams inside the packet.
            let parsed = parse_v3_message(&packet).ok_or("SNMPv3 internal message build error")?;
            let (start, end) = parsed.auth_params_range;
            let mac = cfg.auth_protocol.hmac(&s.auth_key, &packet);
            packet[start..end].copy_from_slice(&mac[..auth_len]);
        }
        Ok(packet)
    }

    async fn udp_exchange(&self, packet: &[u8]) -> Result<Vec<u8>, String> {
        let socket = UdpSocket::bind("0.0.0.0:0")
            .await
            .map_err(|e| format!("udp bind: {e}"))?;
        socket
            .connect(self.addr)
            .await
            .map_err(|e| format!("udp connect: {e}"))?;
        let mut last_err = String::from("timeout");
        for _attempt in 0..=self.retries {
            if let Err(e) = socket.send(packet).await {
                last_err = format!("udp send: {e}");
                continue;
            }
            let mut buf = vec![0u8; 65535];
            match tokio::time::timeout(self.timeout, socket.recv(&mut buf)).await {
                Ok(Ok(n)) => {
                    buf.truncate(n);
                    return Ok(buf);
                }
                Ok(Err(e)) => {
                    last_err = format!("udp recv: {e}");
                }
                Err(_) => {}
            }
        }
        Err(last_err)
    }

    async fn discover_v3(&self, cfg: &V3Config) -> Result<V3Session, String> {
        // Discovery: noAuthNoPriv, empty engineID, GET with no varbinds.
        let pdu = build_pdu(0xA0, REQUEST_ID.fetch_add(1, Ordering::Relaxed), 0, 0, &[]);
        let packet = self.build_v3_message(cfg, None, &pdu, true)?;
        let resp = self
            .udp_exchange(&packet)
            .await
            .map_err(|e| format!("SNMPv3 engine discovery failed: {e}"))?;
        let msg = parse_v3_message(&resp)
            .ok_or_else(|| "SNMPv3 discovery: malformed response".to_string())?;
        if msg.engine_id.is_empty() {
            return Err("SNMPv3 discovery: agent returned empty engine ID".into());
        }
        Ok(V3Session {
            auth_key: if cfg.auth_flag() {
                cfg.auth_protocol
                    .localize(cfg.auth_password.as_bytes(), &msg.engine_id)
            } else {
                Vec::new()
            },
            priv_key: if cfg.priv_flag() {
                priv_key(
                    cfg.auth_protocol,
                    cfg.priv_protocol,
                    cfg.priv_password.as_bytes(),
                    &msg.engine_id,
                )
            } else {
                Vec::new()
            },
            engine_id: msg.engine_id,
            boots: msg.boots,
            engine_time: msg.engine_time,
            discovered_at: std::time::Instant::now(),
        })
    }

    async fn request_v3(
        &self,
        pdu_tag: u8,
        field2: i64,
        field3: i64,
        oids: &[Oid],
    ) -> Result<Vec<(Oid, SnmpValue)>, String> {
        let cfg = self
            .v3
            .as_ref()
            .ok_or_else(|| "SNMPv3 credentials not configured for this device".to_string())?;
        cfg.validate()?;
        // Up to 2 rounds: second round after time-window/engine resync.
        let mut last_err = String::from("SNMPv3 request failed");
        for round in 0..2 {
            let session = {
                let mut guard = cfg.session.lock().await;
                if guard.is_none() {
                    *guard = Some(self.discover_v3(cfg).await?);
                }
                guard.clone().expect("session just set")
            };
            let request_id = REQUEST_ID.fetch_add(1, Ordering::Relaxed);
            let pdu = build_pdu(pdu_tag, request_id, field2, field3, oids);
            let packet = self.build_v3_message(cfg, Some(&session), &pdu, false)?;
            let resp = match self.udp_exchange(&packet).await {
                Ok(r) => r,
                Err(e) => {
                    // Stale session (agent reboot) can look like silence
                    // for authPriv; drop it so the next call rediscovers.
                    *cfg.session.lock().await = None;
                    return Err(format!("SNMPv3 request failed: {e}"));
                }
            };
            let msg =
                parse_v3_message(&resp).ok_or_else(|| "SNMPv3 malformed response".to_string())?;
            // Verify authentication when we sent auth.
            if cfg.auth_flag() && msg.flags & 0x01 != 0 {
                let (start, end) = msg.auth_params_range;
                let received = resp[start..end].to_vec();
                let mut zeroed = resp.clone();
                zeroed[start..end].fill(0);
                let mac = cfg.auth_protocol.hmac(&session.auth_key, &zeroed);
                if mac[..end - start] != received[..] {
                    return Err(
                        "SNMPv3 response authentication failed (wrong auth password/protocol?)"
                            .into(),
                    );
                }
            }
            // Decrypt / unwrap scopedPDU.
            let scoped_content: Vec<u8> = if msg.flags & 0x02 != 0 {
                if msg.msg_data_tag != 0x04 {
                    return Err("SNMPv3 encrypted response malformed".into());
                }
                let (plain, _) = priv_crypt(
                    cfg.priv_protocol,
                    &session.priv_key,
                    msg.boots,
                    msg.engine_time,
                    Some(&msg.priv_params),
                    &msg.msg_data,
                    false,
                )?;
                // plain is a scopedPDU SEQUENCE; unwrap its content.
                let mut r = Reader {
                    buf: &plain,
                    pos: 0,
                };
                let (tag, content) = r.read_tlv().ok_or_else(|| {
                    "SNMPv3 decryption failed (wrong privacy password/protocol?)".to_string()
                })?;
                if tag != 0x30 {
                    return Err(
                        "SNMPv3 decryption failed (wrong privacy password/protocol?)".into(),
                    );
                }
                content.to_vec()
            } else {
                if msg.msg_data_tag != 0x30 {
                    return Err("SNMPv3 response malformed (expected scopedPDU)".into());
                }
                msg.msg_data.clone()
            };
            let (resp_pdu_tag, pdu_content) = parse_scoped_pdu(&scoped_content)
                .ok_or_else(|| "SNMPv3 response scopedPDU malformed".to_string())?;
            let (rid, err_status, varbinds) = parse_pdu(&pdu_content)
                .ok_or_else(|| "SNMPv3 response PDU malformed".to_string())?;
            if resp_pdu_tag == 0xA8 {
                // Report: resync once on time-window / unknown engine.
                let report =
                    usm_report_error(&varbinds).unwrap_or_else(|| "SNMPv3 USM report".into());
                let resyncable = varbinds.iter().any(|(oid, _)| {
                    oid.len() == 11
                        && oid[..9] == [1, 3, 6, 1, 6, 3, 15, 1, 1]
                        && matches!(oid[9], 2 | 4)
                });
                if resyncable && round == 0 {
                    let mut guard = cfg.session.lock().await;
                    if msg.engine_id.is_empty() {
                        *guard = None;
                    } else if let Some(s) = guard.as_mut() {
                        if s.engine_id != msg.engine_id {
                            *guard = None;
                        } else {
                            s.boots = msg.boots;
                            s.engine_time = msg.engine_time;
                            s.discovered_at = std::time::Instant::now();
                        }
                    }
                    last_err = report;
                    continue;
                }
                return Err(report);
            }
            if resp_pdu_tag != 0xA2 {
                return Err(format!("SNMPv3 unexpected PDU tag {resp_pdu_tag:#04x}"));
            }
            if rid != request_id {
                last_err = "SNMPv3 response request-id mismatch".into();
                continue;
            }
            if err_status != 0 {
                return Err(format!("snmp error-status {err_status}"));
            }
            return Ok(varbinds);
        }
        Err(last_err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oid_parse_and_format() {
        let oid = parse_oid(".1.3.6.1.2.1.31.1.1.1.6.2").unwrap();
        assert_eq!(oid, vec![1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 6, 2]);
        assert_eq!(oid_to_string(&oid), ".1.3.6.1.2.1.31.1.1.1.6.2");
        assert!(parse_oid("").is_none());
        assert!(parse_oid(".1.3.x").is_none());
    }

    #[test]
    fn message_roundtrip_via_response_parser() {
        // Build a GET, then hand-craft a response reusing encoders.
        let oid = parse_oid(".1.3.6.1.2.1.1.3.0").unwrap();
        let get = build_message(1, "public", 0xA0, 42, 0, 0, std::slice::from_ref(&oid));
        assert_eq!(get[0], 0x30);
        // Response: version, community, PDU A2 rid=42 err=0 idx=0,
        // varbind (oid, TimeTicks 123456).
        let mut vb = encode_oid(&oid);
        vb.extend_from_slice(&tlv(0x43, &[0x01, 0xe2, 0x40]));
        let mut pdu = encode_integer(42);
        pdu.extend_from_slice(&encode_integer(0));
        pdu.extend_from_slice(&encode_integer(0));
        pdu.extend_from_slice(&tlv(0x30, &tlv(0x30, &vb)));
        let mut msg = encode_integer(1);
        msg.extend_from_slice(&tlv(0x04, b"public"));
        msg.extend_from_slice(&tlv(0xA2, &pdu));
        let packet = tlv(0x30, &msg);
        let (rid, err, varbinds) = parse_response(&packet).unwrap();
        assert_eq!(rid, 42);
        assert_eq!(err, 0);
        assert_eq!(varbinds.len(), 1);
        assert_eq!(varbinds[0].0, oid);
        assert_eq!(varbinds[0].1, SnmpValue::TimeTicks(123456));
        assert_eq!(varbinds[0].1.as_f64(), Some(123456.0));
    }

    #[test]
    fn counter64_value_and_wrap_bits() {
        let v = decode_value(0x46, &[0x01, 0x00, 0x00, 0x00, 0x00]);
        assert_eq!(v, SnmpValue::Counter64(4_294_967_296));
        assert_eq!(v.wrap_bits(), 64);
        assert_eq!(decode_value(0x41, &[0xff]).wrap_bits(), 32);
        assert_eq!(decode_value(0x04, b"42.5").as_f64(), Some(42.5));
        assert_eq!(decode_value(0x81, &[]).as_f64(), None);
        // OID value (sysObjectID): 1.3.6.1.4.1.2636, bukan numerik.
        let oid = decode_value(0x06, &[43, 6, 1, 4, 1, 0x94, 0x4c]);
        assert_eq!(oid, SnmpValue::Oid(vec![1, 3, 6, 1, 4, 1, 2636]));
        assert_eq!(oid.as_f64(), None);
    }
    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn usm_key_localization_rfc3414_vectors() {
        // RFC 3414 A.3: password "maplesyrup", engineID ...0002.
        let eid = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        assert_eq!(
            hex(&AuthProtocol::Md5.localize(b"maplesyrup", &eid)),
            "526f5eed9fcce26f8964c2930787d82b"
        );
        assert_eq!(
            hex(&AuthProtocol::Sha1.localize(b"maplesyrup", &eid)),
            "6695febc9288e36282235fc7151f128497b38f3f"
        );
        assert_eq!(
            hex(&AuthProtocol::Sha256.localize(b"maplesyrup", &eid)),
            "8982e0e549e866db361a6b625d84cccc11162d453ee8ce3a6445c2d6776f0f8b"
        );
    }

    #[test]
    fn usm_priv_roundtrip_des_and_aes() {
        let eid = [0x80, 0, 0x1f, 0x88, 0x80, 1, 2, 3];
        let plain = b"scopedPDU test payload, not block aligned!!";
        for proto in [
            PrivProtocol::Des,
            PrivProtocol::Aes128,
            PrivProtocol::Aes192,
            PrivProtocol::Aes256,
            PrivProtocol::Aes256Reeder,
        ] {
            let key = priv_key(AuthProtocol::Sha1, proto, b"priv-password-1", &eid);
            assert_eq!(key.len(), proto.key_len());
            let (ct, params) = priv_crypt(proto, &key, 7, 12345, None, plain, true).unwrap();
            assert_ne!(
                &ct[..plain.len().min(ct.len())],
                &plain[..plain.len().min(ct.len())]
            );
            let (back, _) = priv_crypt(proto, &key, 7, 12345, Some(&params), &ct, false).unwrap();
            assert_eq!(&back[..plain.len()], plain, "{proto:?}");
        }
    }

    #[test]
    fn usm_protocol_parse_and_validate() {
        assert_eq!(AuthProtocol::parse("SHA-256"), AuthProtocol::Sha256);
        assert_eq!(AuthProtocol::parse("sha512"), AuthProtocol::Sha512);
        assert_eq!(PrivProtocol::parse("AES"), PrivProtocol::Aes128);
        assert_eq!(PrivProtocol::parse("AES256C"), PrivProtocol::Aes256Reeder);
        let bad = V3Config::new(
            "user".into(),
            AuthProtocol::None,
            String::new(),
            PrivProtocol::Aes128,
            "x".into(),
            String::new(),
        );
        assert!(bad.validate().is_err());
    }
}
