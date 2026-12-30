//! Poller engine tahap 3: SNMP v1/v2c nyata + padanan native
//! script/script-server Cacti, menulis ke hypertable `metric_samples`.
//!
//! Keamanan: community SNMP dan argumen script mentah (yang di Cacti lama
//! memuat community plaintext) tidak pernah dicetak ke log/dashboard.

use crate::snmp::{
    oid_to_string, parse_oid, AuthProtocol, Oid, PrivProtocol, SnmpTarget, SnmpValue, V3Config,
};
use bidara_core::{rate, DsType, RawSample};
use serde::Serialize;
use sqlx::postgres::PgPool;
use sqlx::Row;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Semaphore;

/// Dekripsi community SNMP format `v1:<base64(nonce||ciphertext)>`
/// (sama dengan server secrets.rs). Gagal = string kosong, item
/// SNMP akan error jujur, nilai tidak pernah dilog.
fn decrypt_community(stored: &str) -> String {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use chacha20poly1305::{
        aead::{Aead, KeyInit},
        ChaCha20Poly1305, Key, Nonce,
    };
    use sha2::{Digest, Sha256};
    let Some(encoded) = stored.strip_prefix("v1:") else {
        return String::new();
    };
    let Ok(raw) = std::env::var("BIDARA_SECRET_KEY") else {
        return String::new();
    };
    if raw.trim().is_empty() {
        return String::new();
    }
    let digest = Sha256::digest(raw.trim().as_bytes());
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&digest));
    let Ok(blob) = STANDARD.decode(encoded) else {
        return String::new();
    };
    if blob.len() <= 12 {
        return String::new();
    }
    cipher
        .decrypt(Nonce::from_slice(&blob[..12]), &blob[12..])
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_default()
}

#[derive(Debug, Clone)]
pub struct EngineConfig {
    pub interval_secs: u64,
    pub concurrency: usize,
    pub per_device: usize,
    pub snmp_timeout_ms: u64,
    pub snmp_retries: u8,
    /// 0 = semua device; >0 = ramp subset N device pertama.
    pub device_limit: i64,
    pub once: bool,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            interval_secs: 60,
            concurrency: 256,
            per_device: 4,
            snmp_timeout_ms: 500,
            snmp_retries: 3,
            device_limit: 0,
            once: false,
        }
    }
}

impl EngineConfig {
    #[must_use]
    pub fn from_env() -> Self {
        let get = |k: &str| std::env::var(k).ok().and_then(|v| v.parse::<i64>().ok());
        let d = Self::default();
        Self {
            interval_secs: get("BIDARA_POLL_INTERVAL_SECS")
                .map(|v| v.max(5) as u64)
                .unwrap_or(d.interval_secs),
            concurrency: get("BIDARA_POLL_CONCURRENCY")
                .map(|v| v.clamp(1, 4096) as usize)
                .unwrap_or(d.concurrency),
            per_device: get("BIDARA_POLL_PER_DEVICE")
                .map(|v| v.clamp(1, 64) as usize)
                .unwrap_or(d.per_device),
            snmp_timeout_ms: get("BIDARA_SNMP_TIMEOUT_MS")
                .map(|v| v.clamp(50, 30_000) as u64)
                .unwrap_or(d.snmp_timeout_ms),
            snmp_retries: get("BIDARA_SNMP_RETRIES")
                .map(|v| v.clamp(0, 10) as u8)
                .unwrap_or(d.snmp_retries),
            device_limit: get("BIDARA_POLL_DEVICE_LIMIT").unwrap_or(0).max(0),
            once: std::env::var("BIDARA_POLL_ONCE").is_ok_and(|v| v == "1" || v == "true"),
        }
    }
}

#[derive(Debug, Clone)]
struct SeriesTarget {
    id: i64,
    name: String,
    ds_type: String,
    min_value: Option<f64>,
    max_value: Option<f64>,
    heartbeat_secs: i64,
}

#[derive(Debug, Clone)]
struct Item {
    id: i64,
    action: i16,
    rrd_name: String,
    arg1: String,
    device_id: Option<i64>,
    hostname: String,
    snmp_version: i16,
    community: String,
    v3: Option<V3Config>,
    snmp_port: i32,
    metrics_url: String,
    metrics_token: String,
    metrics_source: String,
    metrics_oid: String,
    targets: Vec<SeriesTarget>,
}

impl Item {
    fn kind(&self) -> &'static str {
        classify(self.action, &self.arg1)
    }
}

/// Klasifikasi item dari action + argumen (tanpa menampilkan argumennya).
#[must_use]
pub fn classify(action: i16, arg1: &str) -> &'static str {
    match action {
        0 => "snmp",
        3 => "cegatan_dns",
        2 if arg1.contains("ss_host_cpu") => "ss_host_cpu",
        2 if arg1.contains("ss_host_disk") => "ss_host_disk",
        2 if arg1.contains("ss_fping") => "ss_fping",
        1 if arg1.contains("mikrotik_temperature") => "mikrotik_temperature",
        1 if arg1.contains("snmpwalk") => "snmpwalk_count",
        1 if arg1.contains("linux_memory") => "linux_memory",
        1 if arg1.contains("loadavg") => "loadavg",
        1 if arg1.contains("query_unix_partitions") => "unix_partitions",
        1 if arg1.contains("unix_processes") => "unix_processes",
        1 if arg1.contains("unix_users") => "unix_users",
        1 => "other_script",
        2 => "other_server_script",
        _ => "unknown",
    }
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct KindStats {
    pub ok: i64,
    pub failed: i64,
    pub unsupported: i64,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct CycleStats {
    pub duration_ms: i64,
    pub items_total: i64,
    pub items_ok: i64,
    pub items_failed: i64,
    pub items_unsupported: i64,
    pub samples_written: i64,
    pub by_action: HashMap<String, KindStats>,
    pub by_kind: HashMap<String, KindStats>,
}

struct SampleOut {
    series_id: i64,
    raw: f64,
    wrap_bits: u32,
    ds_type: String,
    min_value: Option<f64>,
    max_value: Option<f64>,
    heartbeat_secs: i64,
}

/// Dedupe batch sampel satu siklus: series yang sama hanya boleh
/// muncul sekali, nilai terakhir menang. Tanpa ini, dua poller item
/// yang menunjuk series sama membuat INSERT ... ON CONFLICT DO UPDATE
/// gagal ("cannot affect row a second time") dan seluruh siklus hilang.
fn dedupe_batch(
    ids: &mut Vec<i64>,
    raw: &mut Vec<f64>,
    rate: &mut Vec<Option<f64>>,
    index: &mut HashMap<i64, usize>,
    series_id: i64,
    raw_value: f64,
    rate_value: Option<f64>,
) {
    match index.get(&series_id) {
        Some(&i) => {
            raw[i] = raw_value;
            rate[i] = rate_value;
        }
        None => {
            index.insert(series_id, ids.len());
            ids.push(series_id);
            raw.push(raw_value);
            rate.push(rate_value);
        }
    }
}

struct Outcome {
    item_id: i64,
    action: i16,
    kind: &'static str,
    samples: Vec<SampleOut>,
    /// (unsupported?, pesan aman tanpa secret)
    error: Option<(bool, String)>,
    first_value: Option<f64>,
}

impl Outcome {
    fn ok(item: &Item, samples: Vec<SampleOut>) -> Self {
        let first_value = samples.first().map(|s| s.raw);
        Self {
            item_id: item.id,
            action: item.action,
            kind: item.kind(),
            samples,
            error: None,
            first_value,
        }
    }
    fn err(item: &Item, unsupported: bool, msg: impl Into<String>) -> Self {
        Self {
            item_id: item.id,
            action: item.action,
            kind: item.kind(),
            samples: Vec::new(),
            error: Some((unsupported, msg.into())),
            first_value: None,
        }
    }
}

fn sample_for(target: &SeriesTarget, raw: f64, wrap_bits: u32) -> SampleOut {
    SampleOut {
        series_id: target.id,
        raw,
        wrap_bits,
        ds_type: target.ds_type.clone(),
        min_value: target.min_value,
        max_value: target.max_value,
        heartbeat_secs: target.heartbeat_secs,
    }
}

/// Petakan output multi-field "nama:nilai nama2:nilai2" ke target series.
/// Nama cocok dipakai; bila tidak ada yang cocok (mis. loadavg lama
/// mengeluarkan 1min/5min/10min untuk series load_1min/...), petakan
/// berdasarkan urutan seperti Cacti.
#[must_use]
pub fn map_multi_fields(
    fields: &[(String, Option<f64>)],
    target_names: &[String],
) -> Vec<(usize, f64)> {
    let mut out = Vec::new();
    let any_name_match = fields
        .iter()
        .any(|(name, _)| target_names.iter().any(|t| t == name));
    if any_name_match {
        for (name, value) in fields {
            if let (Some(v), Some(idx)) = (value, target_names.iter().position(|t| t == name)) {
                out.push((idx, *v));
            }
        }
    } else {
        for (idx, (_name, value)) in fields.iter().enumerate() {
            if let Some(v) = value {
                if idx < target_names.len() {
                    out.push((idx, *v));
                }
            }
        }
    }
    out
}

fn multi_outcome(item: &Item, fields: &[(String, Option<f64>)]) -> Outcome {
    let names: Vec<String> = item.targets.iter().map(|t| t.name.clone()).collect();
    let mapped = map_multi_fields(fields, &names);
    if mapped.is_empty() {
        return Outcome::err(item, false, "multi-field output empty/unrecognized");
    }
    let samples = mapped
        .into_iter()
        .map(|(idx, v)| sample_for(&item.targets[idx], v, 64))
        .collect();
    Outcome::ok(item, samples)
}

fn single_outcome(item: &Item, value: &SnmpValue) -> Outcome {
    let Some(target) = item
        .targets
        .iter()
        .find(|t| t.name == item.rrd_name)
        .or_else(|| item.targets.first())
    else {
        return Outcome::err(item, true, "no series for poller item (orphan)");
    };
    match value.as_f64() {
        Some(v) if v.is_finite() => {
            Outcome::ok(item, vec![sample_for(target, v, value.wrap_bits())])
        }
        _ => Outcome::err(item, false, format!("non-numeric SNMP value: {value:?}")),
    }
}

async fn resolve_target(item: &Item, cfg: &EngineConfig) -> Result<SnmpTarget, String> {
    if !(1..=3).contains(&item.snmp_version) {
        return Err(format!(
            "SNMP version {} not supported (v1/v2c/v3)",
            item.snmp_version
        ));
    }
    let port = u16::try_from(item.snmp_port).unwrap_or(161);
    let addr: SocketAddr = if let Ok(ip) = item.hostname.parse::<IpAddr>() {
        SocketAddr::new(ip, port)
    } else {
        tokio::net::lookup_host((item.hostname.as_str(), port))
            .await
            .map_err(|e| format!("hostname resolution failed: {e}"))?
            .next()
            .ok_or_else(|| "hostname did not resolve".to_string())?
    };
    Ok(SnmpTarget {
        addr,
        version: item.snmp_version as u8,
        community: item.community.clone(),
        v3: item.v3.clone(),
        timeout: Duration::from_millis(cfg.snmp_timeout_ms),
        retries: cfg.snmp_retries,
    })
}

async fn load_items(pool: &PgPool, cfg: &EngineConfig) -> Result<Vec<Item>, sqlx::Error> {
    let rows = sqlx::query(
        "WITH chosen AS ( \
           SELECT DISTINCT device_id FROM poller_items \
           WHERE device_id IS NOT NULL ORDER BY device_id \
           LIMIT CASE WHEN $1 > 0 THEN $1 ELSE NULL END) \
         SELECT p.id, p.action, p.rrd_name, COALESCE(p.arg1,'') AS arg1, \
                p.device_id, COALESCE(d.hostname, p.hostname) AS hostname, \
                COALESCE(d.snmp_version,0)::smallint AS snmp_version, \
                COALESCE(d.snmp_community,'') AS community, \
                COALESCE(d.snmp_community_enc,'') AS community_enc, \
                COALESCE(d.snmp_v3_username,'') AS v3_username, \
                COALESCE(d.snmp_v3_auth_protocol,'') AS v3_auth_protocol, \
                COALESCE(d.snmp_v3_auth_password_enc,'') AS v3_auth_enc, \
                COALESCE(d.snmp_v3_priv_protocol,'') AS v3_priv_protocol, \
                COALESCE(d.snmp_v3_priv_password_enc,'') AS v3_priv_enc, \
                COALESCE(d.snmp_v3_context_name,'') AS v3_context, \
                COALESCE(d.snmp_port,161) AS snmp_port, \
                COALESCE(d.metrics_url,'') AS metrics_url, \
                COALESCE(d.metrics_token_enc,'') AS metrics_token_enc, \
                COALESCE(d.metrics_source,'http') AS metrics_source, \
                COALESCE(d.metrics_oid,'') AS metrics_oid, \
                s.id AS series_id, s.name AS series_name, s.ds_type, \
                s.min_value, s.max_value, s.heartbeat_secs \
         FROM poller_items p \
         LEFT JOIN devices d ON d.id = p.device_id \
         LEFT JOIN series s ON (p.rrd_name = '' OR s.name = p.rrd_name) \
              AND ((p.data_source_id IS NOT NULL AND s.data_source_id = p.data_source_id) \
                   OR (p.data_source_id IS NULL \
                       AND s.legacy_data_source_id = p.legacy_data_source_id)) \
         WHERE ($1 = 0 OR p.device_id IN (SELECT device_id FROM chosen)) \
           AND COALESCE(d.disabled, FALSE) = FALSE \
         ORDER BY p.device_id NULLS LAST, p.id, s.legacy_id",
    )
    .bind(cfg.device_limit)
    .fetch_all(pool)
    .await?;
    let mut items: Vec<Item> = Vec::new();
    for r in rows {
        let item_id: i64 = r.get("id");
        if items.last().map(|i: &Item| i.id) != Some(item_id) {
            items.push(Item {
                id: item_id,
                action: r.get("action"),
                rrd_name: r.get("rrd_name"),
                arg1: r.get("arg1"),
                device_id: r.get("device_id"),
                hostname: r.get("hostname"),
                snmp_version: r.get("snmp_version"),
                community: {
                    let enc: String = r.get("community_enc");
                    if enc.is_empty() {
                        r.get("community")
                    } else {
                        decrypt_community(&enc)
                    }
                },
                v3: if r.get::<i16, _>("snmp_version") == 3 {
                    Some(V3Config::new(
                        r.get("v3_username"),
                        AuthProtocol::parse(&r.get::<String, _>("v3_auth_protocol")),
                        decrypt_community(&r.get::<String, _>("v3_auth_enc")),
                        PrivProtocol::parse(&r.get::<String, _>("v3_priv_protocol")),
                        decrypt_community(&r.get::<String, _>("v3_priv_enc")),
                        r.get("v3_context"),
                    ))
                } else {
                    None
                },
                snmp_port: r.get("snmp_port"),
                metrics_url: r.get("metrics_url"),
                metrics_token: decrypt_community(&r.get::<String, _>("metrics_token_enc")),
                metrics_source: r.get("metrics_source"),
                metrics_oid: r.get("metrics_oid"),
                targets: Vec::new(),
            });
        }
        if let Some(series_id) = r.get::<Option<i64>, _>("series_id") {
            let item = items.last_mut().expect("newly created item");
            if !item.targets.iter().any(|t| t.id == series_id) {
                item.targets.push(SeriesTarget {
                    id: series_id,
                    name: r
                        .get::<Option<String>, _>("series_name")
                        .unwrap_or_default(),
                    ds_type: r
                        .get::<Option<String>, _>("ds_type")
                        .unwrap_or_else(|| "gauge".into()),
                    min_value: r.get("min_value"),
                    max_value: r.get("max_value"),
                    heartbeat_secs: r.get::<Option<i32>, _>("heartbeat_secs").unwrap_or(120) as i64,
                });
            }
        }
    }
    Ok(items)
}

fn last_token(arg: &str) -> &str {
    arg.split_whitespace().last().unwrap_or("")
}

/// ss_host_cpu: walk hrProcessorLoad, ambil elemen ke-index.
async fn job_cpu_walk(items: Vec<Item>, cfg: Arc<EngineConfig>) -> Vec<Outcome> {
    let first = items[0].clone();
    let target = match resolve_target(&first, &cfg).await {
        Ok(t) => t,
        Err(e) => {
            return items
                .iter()
                .map(|i| Outcome::err(i, true, e.clone()))
                .collect()
        }
    };
    let base = parse_oid(".1.3.6.1.2.1.25.3.3.1").expect("fixed OID");
    match target.walk(&base).await {
        Ok(varbinds) => {
            let values: Vec<f64> = varbinds.iter().filter_map(|(_, v)| v.as_f64()).collect();
            items
                .iter()
                .map(|item| {
                    let idx: usize = last_token(&item.arg1).parse().unwrap_or(usize::MAX);
                    match values.get(idx) {
                        Some(v) => single_outcome(item, &SnmpValue::Gauge32(*v as u64)),
                        None => Outcome::err(
                            item,
                            false,
                            format!("cpu index {idx} out of walk results ({})", values.len()),
                        ),
                    }
                })
                .collect()
        }
        Err(e) => items
            .iter()
            .map(|i| Outcome::err(i, false, format!("cpu walk: {e}")))
            .collect(),
    }
}

/// ss_host_disk: GET hrStorage total/used x allocation units.
async fn job_disk(items: Vec<Item>, cfg: Arc<EngineConfig>) -> Vec<Outcome> {
    let first = items[0].clone();
    let target = match resolve_target(&first, &cfg).await {
        Ok(t) => t,
        Err(e) => {
            return items
                .iter()
                .map(|i| Outcome::err(i, true, e.clone()))
                .collect()
        }
    };
    // Kumpulkan OID unik: sau (.4), total (.5), used (.6) per index.
    let mut oids: Vec<Oid> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for item in &items {
        let idx = last_token(&item.arg1);
        for col in [4, 5, 6] {
            let oid_str = format!(".1.3.6.1.2.1.25.2.3.1.{col}.{idx}");
            if seen.insert(oid_str.clone()) {
                if let Some(oid) = parse_oid(&oid_str) {
                    oids.push(oid);
                }
            }
        }
    }
    let mut values: HashMap<String, SnmpValue> = HashMap::new();
    let mut last_err: Option<String> = None;
    for chunk in oids.chunks(25) {
        match target.get_many(chunk).await {
            Ok(map) => values.extend(map),
            Err(e) => last_err = Some(e),
        }
    }
    items
        .iter()
        .map(|item| {
            let idx = last_token(&item.arg1);
            let kind = if item.arg1.contains(" get total") {
                5
            } else {
                6
            };
            let sau = values
                .get(&format!(".1.3.6.1.2.1.25.2.3.1.4.{idx}"))
                .and_then(|v| v.as_f64())
                .unwrap_or(1.0);
            match values
                .get(&format!(".1.3.6.1.2.1.25.2.3.1.{kind}.{idx}"))
                .and_then(|v| v.as_f64())
            {
                Some(mut raw) => {
                    if raw < 0.0 {
                        raw += 4_294_967_296.0;
                    }
                    single_outcome(item, &SnmpValue::Gauge32((raw * sau) as u64))
                }
                None => Outcome::err(
                    item,
                    false,
                    format!(
                        "disk get failed{}",
                        last_err
                            .as_ref()
                            .map(|e| format!(": {e}"))
                            .unwrap_or_default()
                    ),
                ),
            }
        })
        .collect()
}

async fn job_snmp_chunk(items: Vec<(Item, Oid)>, cfg: Arc<EngineConfig>) -> Vec<Outcome> {
    let first = items[0].0.clone();
    let target = match resolve_target(&first, &cfg).await {
        Ok(t) => t,
        Err(e) => {
            return items
                .iter()
                .map(|(i, _)| Outcome::err(i, true, e.clone()))
                .collect()
        }
    };
    let oids: Vec<Oid> = items.iter().map(|(_, o)| o.clone()).collect();
    match target.get_many(&oids).await {
        Ok(map) => items
            .iter()
            .map(|(item, oid)| match map.get(&oid_to_string(oid)) {
                Some(v) => single_outcome(item, v),
                None => Outcome::err(item, false, "OID missing from SNMP response"),
            })
            .collect(),
        Err(e) => items
            .iter()
            .map(|(i, _)| Outcome::err(i, false, format!("SNMP get: {e}")))
            .collect(),
    }
}

async fn job_mikrotik_temp(item: Item, cfg: Arc<EngineConfig>) -> Vec<Outcome> {
    let target = match resolve_target(&item, &cfg).await {
        Ok(t) => t,
        Err(e) => return vec![Outcome::err(&item, true, e)],
    };
    let oids: Vec<Oid> = [
        ".1.3.6.1.4.1.14988.1.1.3.10.0", // sys_temp /10
        ".1.3.6.1.4.1.14988.1.1.3.11.0", // cpu_temp /10
        ".1.3.6.1.4.1.14988.1.1.3.9.0",  // fan main/aux
    ]
    .iter()
    .filter_map(|s| parse_oid(s))
    .collect();
    match target.get_many(&oids).await {
        Ok(map) => {
            let get = |oid: &str| map.get(oid).and_then(|v| v.as_f64());
            let fan = match map.get(".1.3.6.1.4.1.14988.1.1.3.9.0") {
                Some(SnmpValue::OctetString(s)) if s == "main" || s == "aux" => Some(1.0),
                Some(_) => Some(0.0),
                None => None,
            };
            let fields = vec![
                (
                    "sys_temp".to_string(),
                    get(".1.3.6.1.4.1.14988.1.1.3.10.0").map(|v| v / 10.0),
                ),
                (
                    "cpu_temp".to_string(),
                    get(".1.3.6.1.4.1.14988.1.1.3.11.0").map(|v| v / 10.0),
                ),
                ("fan".to_string(), fan),
            ];
            vec![multi_outcome(&item, &fields)]
        }
        Err(e) => vec![Outcome::err(&item, false, format!("MikroTik temp: {e}"))],
    }
}

async fn job_walk_count(item: Item, cfg: Arc<EngineConfig>) -> Vec<Outcome> {
    let target = match resolve_target(&item, &cfg).await {
        Ok(t) => t,
        Err(e) => return vec![Outcome::err(&item, true, e)],
    };
    let oid_token = item
        .arg1
        .split_whitespace()
        .find(|t| {
            let t = t.trim_start_matches('.');
            t.starts_with("1.3.") && parse_oid(t).is_some()
        })
        .unwrap_or("");
    let Some(base) = parse_oid(oid_token) else {
        return vec![Outcome::err(&item, true, "unreadable snmpwalk OID")];
    };
    match target.walk(&base).await {
        Ok(varbinds) => vec![single_outcome(
            &item,
            &SnmpValue::Gauge32(varbinds.len() as u64),
        )],
        Err(e) => vec![Outcome::err(&item, false, format!("snmpwalk: {e}"))],
    }
}

fn icmp_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, remainder) = data.as_chunks::<2>();
    for c in chunks {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let [last] = remainder {
        sum += u32::from(*last) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Satu ICMP echo via ping socket (SOCK_DGRAM/IPPROTO_ICMP).
/// Mengembalikan RTT bila dibalas.
fn ping_once(ip: Ipv4Addr, seq: u16, timeout: Duration) -> Option<Duration> {
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_ICMP);
        if fd < 0 {
            return None;
        }
        let tv = libc::timeval {
            tv_sec: timeout.as_secs() as libc::time_t,
            tv_usec: timeout.subsec_micros() as libc::suseconds_t,
        };
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
        let mut packet = [0u8; 64];
        packet[0] = 8; // echo request
        packet[6..8].copy_from_slice(&seq.to_be_bytes());
        let csum = icmp_checksum(&packet);
        packet[2..4].copy_from_slice(&csum.to_be_bytes());
        let addr = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 0,
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes(ip.octets()),
            },
            sin_zero: [0; 8],
        };
        let start = Instant::now();
        let sent = libc::sendto(
            fd,
            packet.as_ptr() as *const libc::c_void,
            packet.len(),
            0,
            &addr as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        );
        if sent < 0 {
            libc::close(fd);
            return None;
        }
        let mut buf = [0u8; 1500];
        loop {
            let n = libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0);
            if n < 8 {
                break;
            }
            // Ping socket: paket ICMP tanpa header IP. Type 0 = echo reply.
            if buf[0] == 0 && u16::from_be_bytes([buf[6], buf[7]]) == seq {
                let rtt = start.elapsed();
                libc::close(fd);
                return Some(rtt);
            }
            if start.elapsed() > timeout {
                break;
            }
        }
        libc::close(fd);
        None
    }
}

/// ss_fping native: N sweep ICMP, output min/avg/max/dev/loss (ms, %).
fn fping_fields(host: &str, sweeps: u32) -> Result<Vec<(String, Option<f64>)>, String> {
    let ip: Ipv4Addr = host
        .parse()
        .map_err(|_| "ss_fping: hostname is not IPv4".to_string())?;
    let mut times: Vec<f64> = Vec::new();
    let mut failed = 0u32;
    for i in 0..sweeps {
        match ping_once(ip, (i + 1) as u16, Duration::from_millis(400)) {
            Some(rtt) => times.push(rtt.as_secs_f64() * 1000.0),
            None => failed += 1,
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let loss = f64::from(failed) / f64::from(sweeps.max(1)) * 100.0;
    if times.is_empty() {
        return Ok(vec![
            ("min".into(), None),
            ("avg".into(), None),
            ("max".into(), None),
            ("dev".into(), None),
            ("loss".into(), Some(100.0)),
        ]);
    }
    let avg = times.iter().sum::<f64>() / times.len() as f64;
    let min = times.iter().copied().fold(f64::INFINITY, f64::min);
    let max = times.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let dev = (times.iter().map(|t| (t - avg).powi(2)).sum::<f64>() / times.len() as f64).sqrt();
    Ok(vec![
        ("min".into(), Some(min)),
        ("avg".into(), Some(avg)),
        ("max".into(), Some(max)),
        ("dev".into(), Some(dev)),
        ("loss".into(), Some(loss)),
    ])
}

async fn job_fping(item: Item) -> Vec<Outcome> {
    // arg: .../ss_fping.php ss_fping <host> <sweeps> ICMP
    let tokens: Vec<&str> = item.arg1.split_whitespace().collect();
    let pos = tokens.iter().position(|t| *t == "ss_fping");
    let (host, sweeps) = match pos {
        Some(p) if tokens.len() > p + 2 => (
            tokens[p + 1].to_string(),
            tokens[p + 2].parse::<u32>().unwrap_or(6).clamp(1, 50),
        ),
        _ => (item.hostname.clone(), 6),
    };
    match tokio::task::spawn_blocking(move || fping_fields(&host, sweeps)).await {
        Ok(Ok(fields)) => vec![multi_outcome(&item, &fields)],
        Ok(Err(e)) => vec![Outcome::err(&item, true, e)],
        Err(e) => vec![Outcome::err(&item, false, format!("fping task: {e}"))],
    }
}

async fn job_local(item: Item) -> Vec<Outcome> {
    let kind = item.kind();
    type LocalResult = Result<Vec<(String, Option<f64>)>, (bool, String)>;
    let result: LocalResult = match kind {
        "linux_memory" => {
            let field = last_token(&item.arg1).trim_end_matches(':').to_string();
            match tokio::fs::read_to_string("/proc/meminfo").await {
                Ok(text) => {
                    let value = text.lines().find_map(|line| {
                        let mut parts = line.split_whitespace();
                        if parts.next()?.trim_end_matches(':') == field {
                            parts.next()?.parse::<f64>().ok()
                        } else {
                            None
                        }
                    });
                    Ok(vec![(item.rrd_name.clone(), value)])
                }
                Err(e) => Err((false, format!("read /proc/meminfo: {e}"))),
            }
        }
        "loadavg" => match tokio::fs::read_to_string("/proc/loadavg").await {
            Ok(text) => {
                let mut parts = text.split_whitespace();
                let fields = ["1min", "5min", "10min"]
                    .iter()
                    .map(|name| {
                        (
                            name.to_string(),
                            parts.next().and_then(|v| v.parse::<f64>().ok()),
                        )
                    })
                    .collect();
                Ok(fields)
            }
            Err(e) => Err((false, format!("read /proc/loadavg: {e}"))),
        },
        "unix_partitions" => {
            // arg: ... query_unix_partitions.pl  get <used|available> <device>
            let tokens: Vec<&str> = item.arg1.split_whitespace().collect();
            let get_pos = tokens.iter().position(|t| *t == "get");
            match get_pos {
                Some(p) if tokens.len() > p + 2 => {
                    let field = tokens[p + 1];
                    let device = tokens[p + 2];
                    match tokio::process::Command::new("df")
                        .args(["-P", "-k", device])
                        .output()
                        .await
                    {
                        Ok(out) if out.status.success() => {
                            let text = String::from_utf8_lossy(&out.stdout);
                            let value = text.lines().nth(1).and_then(|line| {
                                let cols: Vec<&str> = line.split_whitespace().collect();
                                // Filesystem 1024-blocks Used Available Capacity Mounted
                                match field {
                                    "total" => cols.get(1),
                                    "used" => cols.get(2),
                                    "available" => cols.get(3),
                                    _ => None,
                                }
                                .and_then(|v| v.parse::<f64>().ok())
                            });
                            Ok(vec![(item.rrd_name.clone(), value)])
                        }
                        _ => Err((
                            true,
                            "partition device not present on poller host/container".into(),
                        )),
                    }
                }
                _ => Err((true, "unreadable query_unix_partitions arguments".into())),
            }
        }
        "unix_processes" | "unix_users" => Err((
            true,
            "legacy local host script; in the poller container its result does not represent the host (native install: coming later)".into(),
        )),
        _ => Err((true, format!("script {kind} has no native equivalent yet"))),
    };
    match result {
        Ok(fields) => {
            if item.rrd_name.is_empty() {
                vec![multi_outcome(&item, &fields)]
            } else {
                match fields.first().and_then(|(_, v)| *v) {
                    Some(v) => vec![single_outcome(&item, &SnmpValue::Gauge32(v as u64))],
                    None => vec![Outcome::err(&item, false, "empty local value")],
                }
            }
        }
        Err((unsupported, msg)) => vec![Outcome::err(&item, unsupported, msg)],
    }
}

/// Backend-only Cegatan (no dashboard): one SNMP GET of the
/// net-snmp extend output OID per device per cycle; the extend
/// script on the DNS host reads dnsdist web API + unbound-control
/// locally and prints catalog key=value counters. Host CPU/RAM/
/// disk/interface stay on normal SNMP items — same agent, no
/// extra port, no SSH credentials in Bidara.
async fn job_cegatan_snmp(items: Vec<Item>, cfg: Arc<EngineConfig>) -> Vec<Outcome> {
    let first = items[0].clone();
    let oid_str = if first.metrics_oid.trim().is_empty() {
        bidara_core::cegatan::extend_oid(bidara_core::cegatan::DEFAULT_EXTEND_NAME)
    } else {
        first.metrics_oid.trim().to_string()
    };
    let Some(oid) = parse_oid(&oid_str) else {
        return items
            .iter()
            .map(|i| Outcome::err(i, false, "cegatan extend OID invalid".to_string()))
            .collect();
    };
    let mut target = match resolve_target(&first, &cfg).await {
        Ok(t) => t,
        Err(e) => {
            return items
                .iter()
                .map(|i| Outcome::err(i, false, format!("cegatan snmp: {e}")))
                .collect()
        }
    };
    // Extend script runs dnsdist+unbound queries on the host; give
    // it more room than a plain OID get, still bounded.
    target.timeout = target.timeout.max(Duration::from_secs(3));
    target.retries = target.retries.min(1);
    let text = match target.get_many(&[oid]).await {
        Ok(map) => match map.get(&oid_str) {
            Some(SnmpValue::OctetString(t)) => t.clone(),
            Some(_) => {
                return items
                    .iter()
                    .map(|i| {
                        Outcome::err(
                            i,
                            false,
                            "cegatan extend OID answered non-string (extend not installed?)"
                                .to_string(),
                        )
                    })
                    .collect()
            }
            None => {
                return items
                    .iter()
                    .map(|i| {
                        Outcome::err(
                            i,
                            false,
                            "cegatan extend OID no such instance (extend not installed?)"
                                .to_string(),
                        )
                    })
                    .collect()
            }
        },
        Err(e) => {
            return items
                .iter()
                .map(|i| Outcome::err(i, false, format!("cegatan snmp extend: {e}")))
                .collect()
        }
    };
    let values = bidara_core::cegatan::parse_extend_output(&text);
    if values.is_empty() {
        return items
            .iter()
            .map(|i| {
                Outcome::err(
                    i,
                    false,
                    "cegatan extend output had no catalog key=value lines".to_string(),
                )
            })
            .collect();
    }
    items
        .iter()
        .map(|item| {
            let key = item.arg1.trim().strip_prefix("cegatan:").unwrap_or("");
            match (values.get(key).copied(), item.targets.first()) {
                (Some(v), Some(target)) => Outcome::ok(item, vec![sample_for(target, v, 64)]),
                (Some(_), None) => Outcome::err(item, true, "no series for poller item (orphan)"),
                (None, _) => Outcome::err(
                    item,
                    false,
                    format!("cegatan metric '{key}' absent from SNMP extend output"),
                ),
            }
        })
        .collect()
}

/// Cegatan DNS: satu scrape HTTP /metrics per device per siklus,
/// semua item action=3 device itu dipetakan dari hasil scrape yang
/// sama. Timeout keras 5 dtk: host DNS mati tidak menahan siklus.
/// Counter -> QPS lewat compute_rate yang sama (wrap/reset aman:
/// reset menghasilkan rate mustahil yang dibuang spike killer).
async fn job_cegatan(items: Vec<Item>, cfg: Arc<EngineConfig>) -> Vec<Outcome> {
    let first = items[0].clone();
    if first.metrics_source == "snmp_extend" {
        return job_cegatan_snmp(items, cfg).await;
    }
    let url = if first.metrics_url.trim().is_empty() {
        format!("http://{}:8080/metrics", first.hostname)
    } else {
        first.metrics_url.trim().to_string()
    };
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .connect_timeout(Duration::from_secs(3))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            return items
                .iter()
                .map(|i| Outcome::err(i, false, format!("cegatan http client: {e}")))
                .collect()
        }
    };
    let mut req = client.get(&url);
    if !first.metrics_token.is_empty() {
        req = req.bearer_auth(&first.metrics_token);
    }
    let body = match req.send().await {
        Ok(resp) if resp.status().is_success() => match resp.text().await {
            Ok(t) => t,
            Err(e) => {
                return items
                    .iter()
                    .map(|i| Outcome::err(i, false, format!("cegatan metrics body: {e}")))
                    .collect()
            }
        },
        Ok(resp) => {
            let status = resp.status();
            return items
                .iter()
                .map(|i| {
                    Outcome::err(
                        i,
                        false,
                        format!("cegatan metrics HTTP {status} (allowlist/token?)"),
                    )
                })
                .collect();
        }
        Err(e) => {
            // Jangan cetak URL/token; reqwest error bisa memuat URL.
            let msg = if e.is_timeout() {
                "cegatan metrics timeout after 5 s".to_string()
            } else if e.is_connect() {
                "cegatan metrics connect failed".to_string()
            } else {
                "cegatan metrics request failed".to_string()
            };
            return items
                .iter()
                .map(|i| Outcome::err(i, false, msg.clone()))
                .collect();
        }
    };
    let samples = bidara_core::cegatan::parse_prometheus(&body);
    let values = bidara_core::cegatan::catalog_values(&samples);
    items
        .iter()
        .map(|item| {
            let key = item.arg1.trim().strip_prefix("cegatan:").unwrap_or("");
            let value = if let Some(qtype) = key.strip_prefix("qtype:") {
                bidara_core::cegatan::labeled_values(
                    &samples,
                    "cegatan_dns_queries_by_type_total",
                    "qtype",
                )
                .into_iter()
                .find(|(k, _)| k == qtype)
                .map(|(_, v)| v)
            } else if let Some(server) = key.strip_prefix("downstream:") {
                bidara_core::cegatan::labeled_values(
                    &samples,
                    "cegatan_dns_downstream_queries_total",
                    "server",
                )
                .into_iter()
                .find(|(k, _)| k == server)
                .map(|(_, v)| v)
            } else {
                values.get(key).copied()
            };
            match (value, item.targets.first()) {
                (Some(v), Some(target)) => Outcome::ok(item, vec![sample_for(target, v, 64)]),
                (Some(_), None) => Outcome::err(item, true, "no series for poller item (orphan)"),
                (None, _) => Outcome::err(
                    item,
                    false,
                    format!("cegatan metric '{key}' absent from /metrics scrape"),
                ),
            }
        })
        .collect()
}

type JobFuture = std::pin::Pin<Box<dyn std::future::Future<Output = Vec<Outcome>> + Send>>;

/// Satu siklus polling penuh. Mengembalikan statistik siklus.
pub async fn run_cycle(
    pool: &PgPool,
    cfg: &EngineConfig,
) -> Result<CycleStats, Box<dyn std::error::Error + Send + Sync>> {
    let cycle_start = Instant::now();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let cycle_ts = now - now.rem_euclid(cfg.interval_secs.max(1) as i64);
    let run_id: i64 = sqlx::query_scalar(
        "INSERT INTO poller_runs(started_at) VALUES(to_timestamp($1)) RETURNING id",
    )
    .bind(cycle_ts)
    .fetch_one(pool)
    .await?;

    let items = load_items(pool, cfg).await?;
    let cfg = Arc::new(cfg.clone());
    let global = Arc::new(Semaphore::new(cfg.concurrency));
    let mut device_sems: HashMap<i64, Arc<Semaphore>> = HashMap::new();
    let mut jobs: Vec<(Option<Arc<Semaphore>>, JobFuture)> = Vec::new();

    // Kelompokkan per device untuk SNMP batched + walk cpu/disk.
    let mut snmp_by_device: HashMap<i64, Vec<(Item, Oid)>> = HashMap::new();
    let mut cpu_by_device: HashMap<i64, Vec<Item>> = HashMap::new();
    let mut disk_by_device: HashMap<i64, Vec<Item>> = HashMap::new();
    let mut cegatan_by_device: HashMap<i64, Vec<Item>> = HashMap::new();
    let mut outcomes: Vec<Outcome> = Vec::new();

    for item in items {
        if item.targets.is_empty() {
            outcomes.push(Outcome::err(
                &item,
                true,
                "no series for poller item (orphan)",
            ));
            continue;
        }
        match item.kind() {
            "snmp" => {
                let Some(device_id) = item.device_id else {
                    outcomes.push(Outcome::err(
                        &item,
                        true,
                        "poller item without device (orphan)",
                    ));
                    continue;
                };
                match parse_oid(&item.arg1) {
                    Some(oid) => snmp_by_device
                        .entry(device_id)
                        .or_default()
                        .push((item, oid)),
                    None => outcomes.push(Outcome::err(&item, true, "unreadable OID")),
                }
            }
            "ss_host_cpu" => match item.device_id {
                Some(d) => cpu_by_device.entry(d).or_default().push(item),
                None => outcomes.push(Outcome::err(&item, true, "no device (orphan)")),
            },
            "ss_host_disk" => match item.device_id {
                Some(d) => disk_by_device.entry(d).or_default().push(item),
                None => outcomes.push(Outcome::err(&item, true, "no device (orphan)")),
            },
            "mikrotik_temperature" => {
                let sem = item.device_id.map(|d| {
                    device_sems
                        .entry(d)
                        .or_insert_with(|| Arc::new(Semaphore::new(cfg.per_device)))
                        .clone()
                });
                let c = cfg.clone();
                jobs.push((sem, Box::pin(job_mikrotik_temp(item, c))));
            }
            "snmpwalk_count" => {
                let sem = item.device_id.map(|d| {
                    device_sems
                        .entry(d)
                        .or_insert_with(|| Arc::new(Semaphore::new(cfg.per_device)))
                        .clone()
                });
                let c = cfg.clone();
                jobs.push((sem, Box::pin(job_walk_count(item, c))));
            }
            "cegatan_dns" => match item.device_id {
                Some(d) => cegatan_by_device.entry(d).or_default().push(item),
                None => outcomes.push(Outcome::err(&item, true, "no device (orphan)")),
            },
            "ss_fping" => jobs.push((None, Box::pin(job_fping(item)))),
            _ => jobs.push((None, Box::pin(job_local(item)))),
        }
    }
    for (device_id, list) in snmp_by_device {
        let sem = device_sems
            .entry(device_id)
            .or_insert_with(|| Arc::new(Semaphore::new(cfg.per_device)))
            .clone();
        for chunk in list.chunks(25) {
            let c = cfg.clone();
            let chunk = chunk.to_vec();
            jobs.push((Some(sem.clone()), Box::pin(job_snmp_chunk(chunk, c))));
        }
    }
    for (device_id, list) in cpu_by_device {
        let sem = device_sems
            .entry(device_id)
            .or_insert_with(|| Arc::new(Semaphore::new(cfg.per_device)))
            .clone();
        let c = cfg.clone();
        jobs.push((Some(sem), Box::pin(job_cpu_walk(list, c))));
    }
    for (device_id, list) in disk_by_device {
        let sem = device_sems
            .entry(device_id)
            .or_insert_with(|| Arc::new(Semaphore::new(cfg.per_device)))
            .clone();
        let c = cfg.clone();
        jobs.push((Some(sem), Box::pin(job_disk(list, c))));
    }

    for (device_id, list) in cegatan_by_device {
        let sem = device_sems
            .entry(device_id)
            .or_insert_with(|| Arc::new(Semaphore::new(cfg.per_device)))
            .clone();
        jobs.push((Some(sem), Box::pin(job_cegatan(list, cfg.clone()))));
    }

    let mut join = tokio::task::JoinSet::new();
    for (device_sem, job) in jobs {
        let global = global.clone();
        join.spawn(async move {
            let _g = global.acquire_owned().await.expect("semaphore global");
            let _d = match device_sem {
                Some(sem) => Some(sem.acquire_owned().await.expect("semaphore device")),
                None => None,
            };
            job.await
        });
    }
    while let Some(done) = join.join_next().await {
        match done {
            Ok(list) => outcomes.extend(list),
            Err(e) => eprintln!("bidara-poller: job panicked: {e}"),
        }
    }

    // Sampel sebelumnya untuk rate.
    let prev_rows = sqlx::query(
        "SELECT DISTINCT ON (series_id) series_id, \
                extract(epoch FROM ts)::bigint AS ts, raw_value \
         FROM metric_samples WHERE ts > to_timestamp($1) - INTERVAL '15 minutes' \
         ORDER BY series_id, ts DESC",
    )
    .bind(cycle_ts)
    .fetch_all(pool)
    .await?;
    let mut prev: HashMap<i64, (i64, f64)> = HashMap::new();
    for r in prev_rows {
        if let Some(raw) = r.get::<Option<f64>, _>("raw_value") {
            prev.insert(r.get("series_id"), (r.get("ts"), raw));
        }
    }

    let mut stats = CycleStats::default();
    let mut s_ids: Vec<i64> = Vec::new();
    let mut s_raw: Vec<f64> = Vec::new();
    let mut s_rate: Vec<Option<f64>> = Vec::new();
    let mut s_index: HashMap<i64, usize> = HashMap::new();
    let mut st_ids: Vec<i64> = Vec::new();
    let mut st_status: Vec<String> = Vec::new();
    let mut st_error: Vec<Option<String>> = Vec::new();
    let mut st_value: Vec<Option<f64>> = Vec::new();

    let spike_cfg = load_spike_cfg(pool).await;
    let mut spikes_dropped: i64 = 0;
    for outcome in &outcomes {
        stats.items_total += 1;
        let (status, error_text) = match &outcome.error {
            None => {
                stats.items_ok += 1;
                ("ok", None)
            }
            Some((true, msg)) => {
                stats.items_unsupported += 1;
                ("unsupported", Some(msg.clone()))
            }
            Some((false, msg)) => {
                stats.items_failed += 1;
                ("failed", Some(msg.clone()))
            }
        };
        for map_key in [
            (true, outcome.action.to_string()),
            (false, outcome.kind.to_string()),
        ] {
            let entry = if map_key.0 {
                stats.by_action.entry(map_key.1).or_default()
            } else {
                stats.by_kind.entry(map_key.1).or_default()
            };
            match status {
                "ok" => entry.ok += 1,
                "unsupported" => entry.unsupported += 1,
                _ => entry.failed += 1,
            }
        }
        st_ids.push(outcome.item_id);
        st_status.push(status.to_string());
        st_error.push(error_text);
        st_value.push(outcome.first_value);
        for sample in &outcome.samples {
            let computed = compute_rate_cfg(
                sample,
                prev.get(&sample.series_id).copied(),
                cycle_ts,
                &spike_cfg,
            );
            if computed.is_none()
                && sample.ds_type != "gauge"
                && prev.contains_key(&sample.series_id)
            {
                // Kandidat spike/min-max/heartbeat; hitung kasar untuk log.
                spikes_dropped += 1;
            }
            dedupe_batch(
                &mut s_ids,
                &mut s_raw,
                &mut s_rate,
                &mut s_index,
                sample.series_id,
                sample.raw,
                computed,
            );
        }
    }
    stats.samples_written = s_ids.len() as i64;

    if !s_ids.is_empty() {
        sqlx::query(
            "INSERT INTO metric_samples(ts, series_id, raw_value, rate) \
             SELECT to_timestamp($1), u.series_id, u.raw, u.rate \
             FROM unnest($2::bigint[], $3::float8[], $4::float8[]) \
                  AS u(series_id, raw, rate) \
             ON CONFLICT (series_id, ts) DO UPDATE \
               SET raw_value = EXCLUDED.raw_value, rate = EXCLUDED.rate",
        )
        .bind(cycle_ts)
        .bind(&s_ids)
        .bind(&s_raw)
        .bind(&s_rate)
        .execute(pool)
        .await?;
    }
    if !st_ids.is_empty() {
        sqlx::query(
            "UPDATE poller_items p SET last_poll_at = to_timestamp($1), \
                    last_status = u.status, last_error = u.error, \
                    last_value = u.value \
             FROM unnest($2::bigint[], $3::text[], $4::text[], $5::float8[]) \
                  AS u(id, status, error, value) \
             WHERE p.id = u.id",
        )
        .bind(cycle_ts)
        .bind(&st_ids)
        .bind(&st_status)
        .bind(&st_error)
        .bind(&st_value)
        .execute(pool)
        .await?;
    }

    stats.duration_ms = cycle_start.elapsed().as_millis() as i64;
    let detail = serde_json::json!({
        "by_action": stats.by_action,
        "by_kind": stats.by_kind,
        "device_limit": cfg.device_limit,
        "concurrency": cfg.concurrency,
        "per_device": cfg.per_device,
        "snmp_timeout_ms": cfg.snmp_timeout_ms,
        "snmp_retries": cfg.snmp_retries,
        "spike_killer_enabled": spike_cfg.enabled,
        "spike_rates_dropped": spikes_dropped,
    });
    sqlx::query(
        "UPDATE poller_runs SET finished_at = now(), duration_ms = $2, \
                items_total = $3, items_ok = $4, items_failed = $5, \
                items_unsupported = $6, samples_written = $7, detail = $8 \
         WHERE id = $1",
    )
    .bind(run_id)
    .bind(stats.duration_ms)
    .bind(stats.items_total as i32)
    .bind(stats.items_ok as i32)
    .bind(stats.items_failed as i32)
    .bind(stats.items_unsupported as i32)
    .bind(stats.samples_written as i32)
    .bind(detail)
    .execute(pool)
    .await?;
    Ok(stats)
}

#[derive(Debug, Clone)]
pub struct SpikeCfg {
    pub enabled: bool,
    pub max_bps: f64,
    pub speed_multiplier: f64,
}
impl Default for SpikeCfg {
    fn default() -> Self {
        Self {
            enabled: true,
            max_bps: 400e9,
            speed_multiplier: 1.5,
        }
    }
}

async fn load_spike_cfg(pool: &PgPool) -> SpikeCfg {
    let mut cfg = SpikeCfg::default();
    if let Ok(rows) =
        sqlx::query("SELECT name, value FROM settings WHERE name LIKE 'spike_killer_%'")
            .fetch_all(pool)
            .await
    {
        for r in rows {
            let (n, v): (String, String) = (r.get("name"), r.get("value"));
            match n.as_str() {
                "spike_killer_enabled" => {
                    cfg.enabled = v != "0" && !v.eq_ignore_ascii_case("false")
                }
                "spike_killer_max_bps" => {
                    if let Ok(x) = v.parse::<f64>() {
                        if x > 0.0 {
                            cfg.max_bps = x;
                        }
                    }
                }
                "spike_killer_speed_multiplier" => {
                    if let Ok(x) = v.parse::<f64>() {
                        if x > 0.0 {
                            cfg.speed_multiplier = x;
                        }
                    }
                }
                _ => {}
            }
        }
    }
    cfg
}

/// Spike Killer: rate counter mustahil dibuang (raw tetap disimpan).
/// Batas: max_bps absolut (rate byte/s * 8) dan, bila max_value series
/// diketahui (kecepatan interface), speed_multiplier x max_value.
fn spike_kill(sample: &SampleOut, value: f64, cfg: &SpikeCfg) -> bool {
    if !cfg.enabled || sample.ds_type == "gauge" {
        return false;
    }
    if value < 0.0 {
        return true;
    }
    if value * 8.0 > cfg.max_bps {
        return true;
    }
    if let Some(max) = sample.max_value {
        if max > 0.0 && value > max * cfg.speed_multiplier {
            return true;
        }
    }
    false
}

fn compute_rate_cfg(
    sample: &SampleOut,
    prev: Option<(i64, f64)>,
    cycle_ts: i64,
    cfg: &SpikeCfg,
) -> Option<f64> {
    let v = compute_rate(sample, prev, cycle_ts)?;
    if spike_kill(sample, v, cfg) {
        None
    } else {
        Some(v)
    }
}

fn compute_rate(sample: &SampleOut, prev: Option<(i64, f64)>, cycle_ts: i64) -> Option<f64> {
    let ds = match sample.ds_type.as_str() {
        "gauge" => DsType::Gauge,
        "derive" => DsType::Derive,
        "absolute" => DsType::Absolute,
        _ => DsType::Counter,
    };
    let value = if ds == DsType::Gauge {
        Some(sample.raw)
    } else {
        let (prev_ts, prev_raw) = prev?;
        let dt = cycle_ts - prev_ts;
        if dt <= 0 || dt > sample.heartbeat_secs.max(120) {
            return None;
        }
        rate(
            ds,
            RawSample {
                ts: prev_ts,
                value: prev_raw,
            },
            RawSample {
                ts: cycle_ts,
                value: sample.raw,
            },
            sample.wrap_bits,
            None,
        )
    }?;
    if !value.is_finite() {
        return None;
    }
    // Batas 0 = tidak diset (konvensi impor Cacti): series gauge
    // negatif lama (sinyal dBm, suhu) dengan min_value 0/NULL tidak
    // boleh tiba-tiba dibuang. Batas bukan-nol ditegakkan apa adanya,
    // termasuk min negatif eksplisit (SFP DOM -60..15 dBm: lantai
    // no-signal -40 tetap lolos, sentinel di bawah -60 dibuang).
    if let Some(max) = sample.max_value {
        if max != 0.0 && value > max {
            return None;
        }
    }
    if let Some(min) = sample.min_value {
        if min != 0.0 && value < min {
            return None;
        }
    }
    Some(value)
}

/// Loop scheduler: siklus pertama langsung, berikutnya selaras batas menit.
pub async fn run_engine(
    pool: PgPool,
    cfg: EngineConfig,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    bidara_db::migrate(&pool).await?;
    loop {
        match run_cycle(&pool, &cfg).await {
            Ok(s) => eprintln!(
                "bidara-poller: cycle {} ms, items {} ok {} failed {} unsupported {}, samples {}",
                s.duration_ms,
                s.items_total,
                s.items_ok,
                s.items_failed,
                s.items_unsupported,
                s.samples_written
            ),
            Err(e) => eprintln!("bidara-poller: cycle failed: {e}"),
        }
        if cfg.once {
            return Ok(());
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let interval = cfg.interval_secs.max(5);
        let next = (now / interval + 1) * interval + 1;
        tokio::time::sleep(Duration::from_secs(next.saturating_sub(now).max(1))).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regresi 30 Des 2026: dua poller item menunjuk series sama
    /// (DS impor dipakai ulang create graph) membuat batch berisi
    /// series_id duplikat dan seluruh siklus poller gagal di
    /// ON CONFLICT DO UPDATE. Batch wajib unik per series.
    #[test]
    fn dedupe_batch_keeps_last_value_per_series() {
        let (mut ids, mut raw, mut rate) = (Vec::new(), Vec::new(), Vec::new());
        let mut index = HashMap::new();
        dedupe_batch(&mut ids, &mut raw, &mut rate, &mut index, 7, 100.0, Some(1.0));
        dedupe_batch(&mut ids, &mut raw, &mut rate, &mut index, 8, 200.0, None);
        dedupe_batch(&mut ids, &mut raw, &mut rate, &mut index, 7, 150.0, Some(2.0));
        assert_eq!(ids, vec![7, 8]);
        assert_eq!(raw, vec![150.0, 200.0]);
        assert_eq!(rate, vec![Some(2.0), None]);
    }

    #[test]
    fn classify_kinds() {
        assert_eq!(classify(0, ".1.3.6"), "snmp");
        assert_eq!(classify(2, "x ss_host_cpu y"), "ss_host_cpu");
        assert_eq!(classify(2, "x ss_fping y"), "ss_fping");
        assert_eq!(
            classify(1, "php mikrotik_temperature.php"),
            "mikrotik_temperature"
        );
        assert_eq!(classify(1, "/usr/bin/snmpwalk x"), "snmpwalk_count");
        assert_eq!(classify(3, "cegatan:queries"), "cegatan_dns");
        assert_eq!(classify(9, ""), "unknown");
    }

    #[test]
    fn multi_fields_by_name_and_position() {
        let fields = vec![
            ("min".to_string(), Some(1.0)),
            ("avg".to_string(), Some(2.0)),
            ("loss".to_string(), Some(0.0)),
        ];
        let names = vec![
            "avg".into(),
            "dev".into(),
            "loss".into(),
            "max".into(),
            "min".into(),
        ];
        let mapped = map_multi_fields(&fields, &names);
        assert_eq!(mapped, vec![(4, 1.0), (0, 2.0), (2, 0.0)]);
        // loadavg: nama tidak cocok -> urutan
        let fields = vec![
            ("1min".to_string(), Some(0.5)),
            ("5min".to_string(), Some(0.4)),
            ("10min".to_string(), Some(0.3)),
        ];
        let names = vec!["load_1min".into(), "load_5min".into(), "load_15min".into()];
        assert_eq!(
            map_multi_fields(&fields, &names),
            vec![(0, 0.5), (1, 0.4), (2, 0.3)]
        );
    }

    #[test]
    fn icmp_checksum_known() {
        // Echo request type 8 code 0 id 0 seq 1, tanpa payload.
        let mut packet = [8u8, 0, 0, 0, 0, 0, 0, 1];
        let csum = icmp_checksum(&packet);
        packet[2..4].copy_from_slice(&csum.to_be_bytes());
        assert_eq!(icmp_checksum(&packet), 0);
    }

    #[test]
    fn rate_min_max_and_heartbeat() {
        let sample = SampleOut {
            series_id: 1,
            raw: 7000.0,
            wrap_bits: 64,
            ds_type: "counter".into(),
            min_value: Some(0.0),
            max_value: None,
            heartbeat_secs: 120,
        };
        assert_eq!(compute_rate(&sample, Some((0, 1000.0)), 60), Some(100.0));
        // gap melebihi heartbeat -> tidak ada rate
        assert_eq!(compute_rate(&sample, Some((0, 1000.0)), 600), None);
        let gauge = SampleOut {
            ds_type: "gauge".into(),
            raw: 150.0,
            max_value: Some(100.0),
            ..SampleOut {
                series_id: 1,
                raw: 0.0,
                wrap_bits: 64,
                ds_type: "gauge".into(),
                min_value: None,
                max_value: None,
                heartbeat_secs: 120,
            }
        };
        assert_eq!(compute_rate(&gauge, None, 60), None);
        // Gauge negatif (SFP DOM dBm) dengan min/max eksplisit -60..15
        // (satuan raw series; builder DOM menyimpan batas raw-scaled
        // untuk centi/milli-dBm): nilai normal + lantai no-signal -40
        // lolos, sentinel di luar rentang dibuang.
        let dom = |raw: f64| SampleOut {
            series_id: 2,
            raw,
            wrap_bits: 64,
            ds_type: "gauge".into(),
            min_value: Some(-60.0),
            max_value: Some(15.0),
            heartbeat_secs: 120,
        };
        assert_eq!(compute_rate(&dom(-11.06), None, 60), Some(-11.06));
        assert_eq!(compute_rate(&dom(-40.0), None, 60), Some(-40.0));
        assert_eq!(compute_rate(&dom(-999.0), None, 60), None);
        assert_eq!(compute_rate(&dom(99.0), None, 60), None);
        // Regresi legacy: min_value 0 (impor Cacti) tidak membuang
        // gauge negatif yang sah.
        let legacy = SampleOut {
            min_value: Some(0.0),
            max_value: Some(0.0),
            ..dom(-70.0)
        };
        assert_eq!(compute_rate(&legacy, None, 60), Some(-70.0));
    }

    #[test]
    fn spike_killer_cases() {
        let cfg = SpikeCfg::default();
        let mk = |raw: f64, max: Option<f64>| SampleOut {
            series_id: 1,
            raw,
            wrap_bits: 64,
            ds_type: "counter".into(),
            min_value: Some(0.0),
            max_value: max,
            heartbeat_secs: 120,
        };
        // Normal 10 Gbps = 1.25 GB/s selama 60 dtk lolos.
        assert!(compute_rate_cfg(&mk(75e9, None), Some((0, 0.0)), 60, &cfg).is_some());
        // Spike mustahil >400 Gbps dibuang.
        assert_eq!(
            compute_rate_cfg(&mk(1e16, None), Some((0, 0.0)), 60, &cfg),
            None
        );
        // Reboot: counter turun, wrap 64-bit menghasilkan rate raksasa -> dibuang.
        assert_eq!(
            compute_rate_cfg(&mk(1000.0, None), Some((0, 5e12)), 60, &cfg),
            None
        );
        // Di atas kecepatan interface (max 125 MB/s = 1 Gbps, x1.5) dibuang.
        assert_eq!(
            compute_rate_cfg(&mk(60e9, Some(125e6)), Some((0, 0.0)), 60, &cfg),
            None
        );
        // Disabled: lolos.
        let off = SpikeCfg {
            enabled: false,
            ..SpikeCfg::default()
        };
        assert!(compute_rate_cfg(&mk(1e16, None), Some((0, 0.0)), 60, &off).is_some());
    }
}
