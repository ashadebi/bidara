//! Minimal SNMP v1/v2c client (BER encode/decode) for the Bidara poller.
//!
//! Only what polling needs: GET (batched varbinds), GETNEXT and GETBULK
//! walks. Community strings are never logged.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicI32, Ordering};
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

/// Parse a response message into (request_id, error_status, varbinds).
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

#[derive(Debug, Clone)]
pub struct SnmpTarget {
    pub addr: SocketAddr,
    /// 1 or 2 (Cacti snmp_version). 0/3 unsupported in stage 3.
    pub version: u8,
    pub community: String,
    pub timeout: Duration,
    pub retries: u8,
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
                    return Ok(out);
                }
                if oid <= current {
                    continue;
                }
                current = oid.clone();
                progressed = true;
                out.push((oid, value));
            }
            if !progressed {
                break;
            }
        }
        Ok(out)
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
    }
}
