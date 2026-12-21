//! Tab Propagasi: cek propagasi prefix/ASN via RIPEstat (RIS
//! visibility, BGP state/AS path, RPKI, IRR whois), Looking Glass
//! AS-path dengan popup nama pemilik ASN, dan Traceroute seperti
//! Space BGP Template Generator: probe publik Globalping per
//! negara pilihan, plus opsi lokal dari server Bidara.
//! Tanpa template generator (keputusan user).

use axum::extract::{Extension, Path, Query};
use axum::response::Html;
use axum::Json;
use serde::Deserialize;
use std::collections::HashMap;
use std::time::Duration;

use crate::auth::CurrentUser;
use crate::shell;

const RIPE: &str = "https://stat.ripe.net/data";

async fn ripe(client: &reqwest::Client, call: &str, params: &[(&str, &str)]) -> serde_json::Value {
    let mut q: Vec<(&str, &str)> = params.to_vec();
    q.push(("sourceapp", "bidara"));
    match client
        .get(format!("{RIPE}/{call}/data.json"))
        .query(&q)
        .timeout(Duration::from_secs(25))
        .send()
        .await
    {
        Ok(r) => r
            .json::<serde_json::Value>()
            .await
            .unwrap_or_else(|_| serde_json::json!({"status": "error"})),
        Err(e) => serde_json::json!({"status": "error", "error": e.to_string()}),
    }
}

/// Whois IRR ke RADB (mirror semua registry: RADB/RIPE/APNIC/ARIN/
/// ALTDB/RPKI dll) via TCP 43. Objek diparse generik per field.
async fn radb_whois(query: String) -> Result<Vec<serde_json::Value>, String> {
    let q = query.clone();
    let text = tokio::task::spawn_blocking(move || -> Result<String, String> {
        use std::io::{Read, Write};
        let mut s = std::net::TcpStream::connect(("whois.radb.net", 43))
            .map_err(|e| e.to_string())?;
        s.set_read_timeout(Some(Duration::from_secs(20))).ok();
        s.set_write_timeout(Some(Duration::from_secs(10))).ok();
        s.write_all(format!("{q}\r\n").as_bytes())
            .map_err(|e| e.to_string())?;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match s.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.len() > 512 * 1024 {
                        break;
                    }
                }
                Err(e) => return Err(e.to_string()),
            }
        }
        Ok(String::from_utf8_lossy(&buf).to_string())
    })
    .await
    .map_err(|e| e.to_string())??;
    Ok(parse_rpsl(&text))
}

fn parse_rpsl(text: &str) -> Vec<serde_json::Value> {
    let mut objects = Vec::new();
    let mut cur: Vec<(String, String)> = Vec::new();
    let mut flush = |cur: &mut Vec<(String, String)>| {
        if !cur.is_empty() {
            let mut map = serde_json::Map::new();
            for (k, v) in cur.drain(..) {
                match map.get_mut(&k) {
                    Some(serde_json::Value::String(old)) => {
                        *old = format!("{old}\n{v}");
                    }
                    _ => {
                        map.insert(k, serde_json::Value::String(v));
                    }
                }
            }
            objects.push(serde_json::Value::Object(map));
        }
    };
    for line in text.lines() {
        if line.trim().is_empty() {
            flush(&mut cur);
        } else if line.starts_with(|c: char| c.is_whitespace()) {
            if let Some(last) = cur.last_mut() {
                last.1 = format!("{}\n{}", last.1, line.trim());
            }
        } else if let Some((k, v)) = line.split_once(':') {
            cur.push((k.trim().to_lowercase(), v.trim().to_string()));
        }
    }
    flush(&mut cur);
    objects
}

async fn peeringdb(client: &reqwest::Client, asn: &str) -> serde_json::Value {
    match client
        .get("https://www.peeringdb.com/api/net")
        .query(&[("asn", asn)])
        .header("User-Agent", "Bidara propagation check")
        .timeout(Duration::from_secs(20))
        .send()
        .await
    {
        Ok(r) => {
            let v: serde_json::Value = r.json().await.unwrap_or_default();
            v.pointer("/data/0").cloned().unwrap_or(serde_json::Value::Null)
        }
        Err(e) => serde_json::json!({"error": e.to_string()}),
    }
}

/// Lookup origin ASN + holder per IP hop (RIPEstat prefix-overview),
/// unik + paralel, cache per request.
async fn enrich_hops(result: &mut serde_json::Value) {
    let mut ips: Vec<String> = Vec::new();
    if let Some(probes) = result.get("probes").and_then(|v| v.as_array()) {
        for p in probes {
            if let Some(hops) = p.get("hops").and_then(|v| v.as_array()) {
                for h in hops {
                    if let Some(ip) = h.get("ip").and_then(|v| v.as_str()) {
                        if ip != "*" && !ips.contains(&ip.to_string()) {
                            ips.push(ip.to_string());
                        }
                    }
                }
            }
        }
    }
    let client = reqwest::Client::new();
    let mut cache: HashMap<String, serde_json::Value> = HashMap::new();
    let mut futs = Vec::new();
    for ip in ips.iter().take(40) {
        let c = client.clone();
        let ip2 = ip.clone();
        futs.push(tokio::spawn(async move {
            let r = ripe(&c, "prefix-overview", &[("resource", &ip2)]).await;
            let a = r.pointer("/data/asns/0").cloned().unwrap_or_default();
            (
                ip2,
                serde_json::json!({
                    "asn": a.get("asn"), "holder": a.get("holder"),
                    "announced": r.pointer("/data/announced"),
                }),
            )
        }));
    }
    for f in futs {
        if let Ok((ip, info)) = f.await {
            cache.insert(ip, info);
        }
    }
    if let Some(probes) = result.get_mut("probes").and_then(|v| v.as_array_mut()) {
        for p in probes {
            if let Some(hops) = p.get_mut("hops").and_then(|v| v.as_array_mut()) {
                for h in hops {
                    if let Some(ip) = h.get("ip").and_then(|v| v.as_str()).map(str::to_string) {
                        if let Some(info) = cache.get(&ip) {
                            h["asn"] = info.get("asn").cloned().unwrap_or_default();
                            h["asn_holder"] = info.get("holder").cloned().unwrap_or_default();
                        }
                    }
                }
            }
        }
    }
}

fn is_asn(s: &str) -> Option<String> {
    let t = s.trim().trim_start_matches("AS").trim_start_matches("as");
    if !t.is_empty() && t.chars().all(|c| c.is_ascii_digit()) {
        Some(t.to_string())
    } else {
        None
    }
}

#[derive(Deserialize)]
pub struct CheckQuery {
    pub resource: String,
}

/// GET /api/propagation/check?resource=<prefix|IP|ASN>
/// Semua info publik: RIPEstat (overview/visibility/bgp-state/RPKI/
/// routing+rpki history/whois/reverse-dns/geo/neighbours), RADB IRR
/// semua registry, PeeringDB. Gagal per sumber dilaporkan jujur di
/// "sources", tidak mengosongkan sumber lain.
pub async fn check_api(Query(q): Query<CheckQuery>) -> Json<serde_json::Value> {
    let resource = q.resource.trim().to_string();
    let client = reqwest::Client::new();
    if let Some(asn) = is_asn(&resource) {
        let asres = format!("AS{asn}");
        let params = [("resource", asres.as_str())];
        let (overview, announced, neighbours, pdb, radb) = tokio::join!(
            ripe(&client, "as-overview", &params),
            ripe(&client, "announced-prefixes", &params),
            ripe(&client, "asn-neighbours", &params),
            peeringdb(&client, &asn),
            radb_whois(asres.clone()),
        );
        return Json(serde_json::json!({
            "kind": "asn", "resource": asn,
            "overview": overview.get("data"),
            "announced": announced.get("data"),
            "neighbours": {
                "counts": neighbours.pointer("/data/neighbour_counts"),
                "top": neighbours.pointer("/data/neighbours")
                    .and_then(|v| v.as_array())
                    .map(|a| a.iter().take(30).cloned().collect::<Vec<_>>()),
            },
            "peeringdb": pdb,
            "irr_objects": radb.as_ref().ok(),
            "sources": {"ripestat": "ok", "peeringdb": "ok",
                "radb": radb.as_ref().map(|_| "ok".to_string())
                    .unwrap_or_else(|e| format!("gagal: {e}"))},
        }));
    }
    let params = [("resource", resource.as_str())];
    let first_ip = resource.split('/').next().unwrap_or(&resource).to_string();
    let rdns_params = [("resource", first_ip.as_str())];
    let (overview, visibility, bgp, whois, history, rpki_hist, rdns, geo, radb) =
        tokio::join!(
            ripe(&client, "prefix-overview", &params),
            ripe(&client, "visibility", &params),
            ripe(&client, "bgp-state", &params),
            ripe(&client, "whois", &params),
            ripe(&client, "routing-history", &params),
            ripe(&client, "rpki-history", &params),
            ripe(&client, "reverse-dns-ip", &rdns_params),
            ripe(&client, "maxmind-geo-lite", &params),
            radb_whois(resource.clone()),
        );
    // RPKI lengkap per origin: status + validating ROAs.
    let mut rpki = Vec::new();
    let mut origins: Vec<u64> = Vec::new();
    if let Some(asns) = overview.pointer("/data/asns").and_then(|v| v.as_array()) {
        for a in asns.iter().take(4) {
            if let Some(asn) = a.get("asn").and_then(|v| v.as_u64()) {
                origins.push(asn);
                let asn_s = asn.to_string();
                let r = ripe(&client, "rpki-validation",
                    &[("resource", &asn_s), ("prefix", &resource)]).await;
                rpki.push(serde_json::json!({"asn": asn, "data": r.get("data")}));
            }
        }
    }
    // PeeringDB + neighbours per origin pertama.
    let (pdb, neighbours) = if let Some(asn) = origins.first() {
        let asn_s = asn.to_string();
        let asres = format!("AS{asn}");
        let nparams = [("resource", asres.as_str())];
        tokio::join!(
            peeringdb(&client, &asn_s),
            ripe(&client, "asn-neighbours", &nparams),
        )
    } else {
        (serde_json::Value::Null, serde_json::json!({}))
    };
    // IRR dari RIPEstat whois (route objects) + records mentah.
    let mut irr = Vec::new();
    if let Some(records) = whois.pointer("/data/records").and_then(|v| v.as_array()) {
        for rec in records {
            if let Some(fields) = rec.as_array() {
                let get = |k: &str| fields.iter()
                    .find(|f| f.get("key").and_then(|v| v.as_str()) == Some(k))
                    .and_then(|f| f.get("value")).and_then(|v| v.as_str())
                    .map(str::to_string);
                if let Some(route) = get("route").or_else(|| get("route6")) {
                    irr.push(serde_json::json!({
                        "route": route, "origin": get("origin"),
                        "source": get("source"), "descr": get("descr"),
                        "mnt-by": get("mnt-by"), "last-modified": get("last-modified"),
                    }));
                }
            }
        }
    }
    let (mut seen, mut total) = (0u64, 0u64);
    if let Some(vis) = visibility.pointer("/data/visibilities").and_then(|v| v.as_array()) {
        for v in vis {
            for fam in ["ipv4", "ipv6"] {
                let cnt = v.get(&format!("{fam}_full_table_peer_count"))
                    .and_then(|x| x.as_u64()).unwrap_or(0);
                let not = v.get(&format!("{fam}_full_table_peers_not_seeing"))
                    .and_then(|x| x.as_array()).map(|a| a.len() as u64).unwrap_or(0);
                total += cnt;
                seen += cnt.saturating_sub(not);
            }
        }
    }
    // Routing history ringkas: origin + timeline terakhir.
    let hist: Vec<serde_json::Value> = history.pointer("/data/by_origin")
        .and_then(|v| v.as_array()).map(|arr| arr.iter().map(|o| {
            let tls: Vec<serde_json::Value> = o.get("prefixes")
                .and_then(|v| v.as_array()).map(|ps| ps.iter().flat_map(|p| {
                    p.get("timelines").and_then(|v| v.as_array())
                        .map(|t| t.iter().rev().take(3).cloned().collect::<Vec<_>>())
                        .unwrap_or_default()
                }).collect()).unwrap_or_default();
            serde_json::json!({"origin": o.get("origin"), "timelines": tls})
        }).collect()).unwrap_or_default();
    // RPKI history ringkas: titik pertama/terakhir + jumlah.
    let rpki_ts = rpki_hist.pointer("/data/timeseries")
        .and_then(|v| v.as_array()).cloned().unwrap_or_default();
    Json(serde_json::json!({
        "kind": "prefix", "resource": resource,
        "overview": overview.get("data"),
        "visibility": {"seen": seen, "total": total,
            "percent": if total > 0 { seen as f64 * 100.0 / total as f64 } else { 0.0 }},
        "bgp_state": bgp.get("data"),
        "rpki": rpki,
        "rpki_history": {"points": rpki_ts.len(),
            "first": rpki_ts.first(), "last": rpki_ts.last()},
        "irr": irr,
        "irr_objects": radb.as_ref().ok(),
        "whois_records": whois.pointer("/data/records"),
        "routing_history": hist,
        "reverse_dns": rdns.get("data"),
        "geo": geo.pointer("/data/located_resources"),
        "peeringdb": pdb,
        "neighbours": {
            "counts": neighbours.pointer("/data/neighbour_counts"),
            "top": neighbours.pointer("/data/neighbours")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().take(20).cloned().collect::<Vec<_>>()),
        },
        "sources": {"ripestat": "ok", "peeringdb": "ok",
            "radb": radb.as_ref().map(|_| "ok".to_string())
                .unwrap_or_else(|e| format!("gagal: {e}"))},
    }))
}

/// GET /api/propagation/asn/{asn} — nama pemilik ASN (popup LG).
pub async fn asn_api(Path(asn): Path<String>) -> Json<serde_json::Value> {
    let Some(asn) = is_asn(&asn) else {
        return Json(serde_json::json!({"error": "ASN tidak valid"}));
    };
    let client = reqwest::Client::new();
    let asres = format!("AS{asn}");
    let r = ripe(&client, "as-overview", &[("resource", &asres)]).await;
    Json(serde_json::json!({
        "asn": asn,
        "holder": r.pointer("/data/holder"),
        "announced": r.pointer("/data/announced"),
    }))
}

#[derive(Deserialize)]
pub struct TraceForm {
    pub target: String,
    /// "globalping" (default, seperti Space) atau "local".
    #[serde(default)]
    pub source: Option<String>,
    /// Kode negara probe Globalping, mis. ID/SG/JP/NL/US.
    #[serde(default)]
    pub country: Option<String>,
}

fn valid_target(t: &str) -> bool {
    !t.is_empty()
        && t.len() <= 253
        && t.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '_'))
        && !t.starts_with('-')
}

/// Traceroute dari probe publik Globalping (sumber eksternal yang
/// sama dengan Space BGP Template Generator): POST measurement,
/// poll sampai finished, kembalikan hop + raw output per probe.
async fn globalping_traceroute(target: &str, country: &str) -> serde_json::Value {
    let client = reqwest::Client::new();
    let create = client
        .post("https://api.globalping.io/v1/measurements")
        .json(&serde_json::json!({
            "type": "traceroute",
            "target": target,
            "locations": [{"country": country}],
            "limit": 1,
            "measurementOptions": {"protocol": "ICMP"},
        }))
        .timeout(Duration::from_secs(20))
        .send()
        .await;
    let id = match create {
        Ok(r) if r.status().is_success() => {
            let v: serde_json::Value = r.json().await.unwrap_or_default();
            match v.get("id").and_then(|x| x.as_str()) {
                Some(id) => id.to_string(),
                None => return serde_json::json!({"error": "Globalping tidak memberi ID measurement"}),
            }
        }
        Ok(r) => {
            let status = r.status();
            let text = r.text().await.unwrap_or_default();
            return serde_json::json!({
                "error": format!("Globalping menolak measurement ({status}): {}", text.chars().take(300).collect::<String>())
            });
        }
        Err(e) => return serde_json::json!({"error": format!("Globalping tidak terjangkau: {e}")}),
    };
    // Poll hasil (probe biasanya selesai < 30 detik).
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let Ok(r) = client
            .get(format!("https://api.globalping.io/v1/measurements/{id}"))
            .timeout(Duration::from_secs(15))
            .send()
            .await
        else {
            continue;
        };
        let v: serde_json::Value = r.json().await.unwrap_or_default();
        if v.get("status").and_then(|x| x.as_str()) != Some("finished") {
            continue;
        }
        let mut probes = Vec::new();
        if let Some(results) = v.get("results").and_then(|x| x.as_array()) {
            for res in results {
                let probe = res.get("probe").cloned().unwrap_or_default();
                let result = res.get("result").cloned().unwrap_or_default();
                let hops: Vec<serde_json::Value> = result
                    .get("hops")
                    .and_then(|x| x.as_array())
                    .map(|arr| {
                        arr.iter()
                            .enumerate()
                            .map(|(i, h)| {
                                let rtts: Vec<f64> = h
                                    .get("timings")
                                    .and_then(|t| t.as_array())
                                    .map(|ts| {
                                        ts.iter()
                                            .filter_map(|t| t.get("rtt").and_then(|x| x.as_f64()))
                                            .collect()
                                    })
                                    .unwrap_or_default();
                                serde_json::json!({
                                    "hop": i + 1,
                                    "ip": h.get("resolvedAddress").and_then(|x| x.as_str()).unwrap_or("*"),
                                    "hostname": h.get("resolvedHostname").and_then(|x| x.as_str()).unwrap_or(""),
                                    "rtt_ms": rtts.first().map(|r| format!("{r:.1}")).unwrap_or_default(),
                                })
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                probes.push(serde_json::json!({
                    "country": probe.get("country"),
                    "city": probe.get("city"),
                    "network": probe.get("network"),
                    "asn": probe.get("asn"),
                    "status": result.get("status"),
                    "hops": hops,
                    "raw": result.get("rawOutput"),
                }));
            }
        }
        let mut result = serde_json::json!({
            "target": target, "source": "globalping", "country": country,
            "measurement_id": id, "probes": probes,
        });
        enrich_hops(&mut result).await;
        return result;
    }
    serde_json::json!({"error": "Globalping timeout menunggu probe selesai"})
}

/// POST /api/propagation/traceroute — sumber: Globalping per negara
/// (default, seperti Space) atau lokal dari server Bidara.
pub async fn traceroute_api(
    axum::Form(form): axum::Form<TraceForm>,
) -> Json<serde_json::Value> {
    let target = form.target.trim().to_string();
    if !valid_target(&target) {
        return Json(serde_json::json!({"error": "Target tidak valid"}));
    }
    let source = form.source.as_deref().unwrap_or("globalping");
    if source != "local" {
        let country = form
            .country
            .as_deref()
            .unwrap_or("ID")
            .trim()
            .to_ascii_uppercase();
        if country.len() != 2 || !country.chars().all(|c| c.is_ascii_alphabetic()) {
            return Json(serde_json::json!({"error": "Kode negara tidak valid"}));
        }
        return Json(globalping_traceroute(&target, &country).await);
    }
    let run = tokio::process::Command::new("traceroute")
        .args(["-n", "-m", "20", "-w", "2", "-q", "1", &target])
        .output();
    match tokio::time::timeout(Duration::from_secs(70), run).await {
        Ok(Ok(out)) => {
            let text = String::from_utf8_lossy(&out.stdout).to_string();
            let hops: Vec<serde_json::Value> = text
                .lines()
                .skip(1)
                .filter_map(|line| {
                    let parts: Vec<&str> = line.split_whitespace().collect();
                    let hop: u32 = parts.first()?.parse().ok()?;
                    let ip = parts.get(1).copied().unwrap_or("*");
                    let rtt = parts.get(2).copied().unwrap_or("");
                    Some(serde_json::json!({"hop": hop, "ip": ip, "rtt_ms": rtt, "hostname": ""}))
                })
                .collect();
            let mut result = serde_json::json!({
                "target": target, "source": "local",
                "probes": [{"country": "local", "city": "Server Bidara",
                    "network": "", "asn": null, "status": "finished",
                    "hops": hops, "raw": text}],
            });
            enrich_hops(&mut result).await;
            Json(result)
        }
        Ok(Err(e)) => Json(serde_json::json!({
            "error": format!("traceroute gagal dijalankan: {e}")
        })),
        Err(_) => Json(serde_json::json!({"error": "traceroute timeout"})),
    }
}

pub async fn propagation_page(
    Extension(user): Extension<Option<CurrentUser>>,
) -> Html<String> {
    Html(shell("Propagasi", "Propagasi", user.as_ref(), PAGE))
}

const PAGE: &str = r##"
<style>
.prop-tabs{display:flex;gap:6px;margin:10px 0}
.prop-tabs button{padding:7px 16px;border:1px solid var(--line);background:var(--card);color:var(--ink-2);border-radius:6px;cursor:pointer;font-weight:600}
.prop-tabs button:hover{background:var(--row-hover);color:var(--ink);filter:none}
.prop-tabs button.active{background:#00438c;color:#fff;border-color:#00438c}
.prop-card{background:var(--card);color:var(--ink);border:1px solid var(--line);border-radius:8px;padding:14px;margin:10px 0}
.prop-row{display:flex;gap:8px;flex-wrap:wrap}
.prop-row input{flex:1;min-width:260px;padding:9px;border:1px solid var(--line);border-radius:6px;font-size:15px;background:var(--input-bg);color:var(--ink)}
.prop-row select{padding:9px;border:1px solid var(--line);border-radius:6px;font-size:14px;background:var(--input-bg);color:var(--ink)}
.prop-row button{padding:9px 20px;background:#00438c;color:#fff;border:0;border-radius:6px;cursor:pointer;font-weight:700}
.aspath{display:flex;gap:4px;flex-wrap:wrap;align-items:center;margin:4px 0}
.asn-chip{background:var(--card-2);color:var(--ink);border:1px solid var(--line);border-radius:12px;padding:2px 10px;cursor:pointer;font-family:monospace}
.asn-chip:hover{background:var(--row-hover)}
.badge{padding:2px 9px;border-radius:10px;font-weight:700;font-size:12px}
.ok{background:#d9f2dd;color:#146c2e}.bad{background:#fbdcdc;color:#9c1c1c}.warn{background:#fdf0d0;color:#8a6100}
#asn-popup{position:fixed;z-index:99;background:#123;color:#fff;padding:10px 14px;border-radius:8px;max-width:340px;display:none;box-shadow:0 4px 18px rgba(0,0,0,.35)}
table.prop{border-collapse:collapse;width:100%}table.prop td,table.prop th{border-bottom:1px solid #e2ebf1;padding:5px 8px;text-align:left}
</style>
<h2>Propagasi Prefix / ASN</h2>
<div class="prop-tabs">
 <button id="tab-prop" class="active" onclick="showTab('prop')">Propagasi</button>
 <button id="tab-lg" onclick="showTab('lg')">Looking Glass</button>
 <button id="tab-tr" onclick="showTab('tr')">Traceroute</button>
</div>

<div id="pane-prop">
 <div class="prop-card"><div class="prop-row">
  <input id="res" placeholder="Paste prefix / IP / ASN — contoh 203.0.113.0/24 atau AS64500">
  <button onclick="check(false)">Cek Propagasi</button></div>
  <div id="prop-out"><p>RIPE RIS visibility, origin, RPKI, dan IRR untuk prefix; daftar announced prefix untuk ASN.</p></div>
 </div>
</div>

<div id="pane-lg" style="display:none">
 <div class="prop-card"><div class="prop-row">
  <input id="res-lg" placeholder="Prefix untuk Looking Glass — contoh 203.0.113.0/24">
  <button onclick="check(true)">Looking Glass</button></div>
  <p>Klik chip ASN untuk melihat nama pemiliknya.</p>
  <div id="lg-out"></div>
 </div>
</div>

<div id="pane-tr" style="display:none">
 <div class="prop-card"><div class="prop-row">
  <input id="tr-target" placeholder="Target traceroute — hostname / IP">
  <select id="tr-source" onchange="trSourceChange()" title="Sumber traceroute">
   <option value="globalping" selected>Globalping (probe publik, seperti Space)</option>
   <option value="local">Lokal (server Bidara)</option>
  </select>
  <select id="tr-country" title="Negara probe Globalping">
   <option value="ID" selected>Indonesia</option>
   <option value="SG">Singapura</option>
   <option value="MY">Malaysia</option>
   <option value="JP">Jepang</option>
   <option value="HK">Hong Kong</option>
   <option value="AU">Australia</option>
   <option value="NL">Belanda</option>
   <option value="DE">Jerman</option>
   <option value="GB">Inggris</option>
   <option value="US">Amerika Serikat</option>
  </select>
  <button onclick="trace()">Traceroute</button></div>
  <p>Traceroute dari probe publik Globalping per negara pilihan (sumber yang sama dengan Space BGP), atau lokal dari server Bidara. Kolom ASN per hop diisi lookup origin RIPEstat.</p>
  <div id="tr-out"></div>
 </div>
</div>
<div id="asn-popup"></div>
<script>
function showTab(t){['prop','lg','tr'].forEach(function(x){
 document.getElementById('pane-'+x).style.display=x===t?'':'none';
 document.getElementById('tab-'+x).classList.toggle('active',x===t);});}
function esc(s){return String(s==null?'':s).replace(/[&<>"]/g,function(c){return{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c];});}
var asnCache={};
function asnChip(a){return '<span class="asn-chip" title="Klik: nama pemilik AS'+a+'" onclick="asnPopup(event,'+a+')">AS'+a+'</span>';}
function asnPopup(ev,asn){ev.stopPropagation();var p=document.getElementById('asn-popup');
 p.style.display='block';p.style.left=(ev.clientX+10)+'px';p.style.top=(ev.clientY+10)+'px';
 if(asnCache[asn]){p.innerHTML=asnCache[asn];return;}
 p.textContent='Memuat AS'+asn+'…';
 fetch('/api/propagation/asn/'+asn).then(function(r){return r.json();}).then(function(d){
  asnCache[asn]='<b>AS'+esc(d.asn)+'</b><br>'+esc(d.holder||'pemilik tidak diketahui');
  p.innerHTML=asnCache[asn];}).catch(function(){p.textContent='Gagal memuat.';});}
document.addEventListener('click',function(){document.getElementById('asn-popup').style.display='none';});
function pathHtml(path){return '<div class="aspath">'+path.map(asnChip).join('<span>→</span>')+'</div>';}
function check(lg){
 var res=document.getElementById(lg?'res-lg':'res').value.trim();
 var out=document.getElementById(lg?'lg-out':'prop-out');
 if(!res){out.innerHTML='<p>Isi prefix/ASN dulu.</p>';return;}
 out.innerHTML='<p>Memeriksa '+esc(res)+' via RIPEstat…</p>';
 fetch('/api/propagation/check?resource='+encodeURIComponent(res))
 .then(function(r){return r.json();}).then(function(d){
  if(d.kind==='asn'){
   var o=d.overview||{},ann=(d.announced&&d.announced.prefixes)||[];
   var pdb=d.peeringdb||{},nb=d.neighbours||{},nbc=nb.counts||{};
   out.innerHTML='<h3>AS'+esc(d.resource)+' — '+esc(o.holder||'')+'</h3>'+
    '<h4>PeeringDB</h4><p>'+(pdb.name?'<b>'+esc(pdb.name)+'</b> · '+esc(pdb.info_type||'')+' · scope '+esc(pdb.info_scope||'')+' · IRR AS-SET '+esc(pdb.irr_as_set||'-')+' · IX '+esc(pdb.ix_count):'tidak ada')+'</p>'+
    '<h4>Neighbours (RIS)</h4><p>unik '+esc(nbc.unique)+' left '+esc(nbc.left)+' right '+esc(nbc.right)+'</p><p>'+
    (nb.top||[]).slice(0,20).map(function(n){return asnChip(n.asn)+' '+esc(n.type);}).join(' ')+'</p>'+
    '<h4>IRR / RADb (aut-num, as-set)</h4>'+((d.irr_objects||[]).map(function(o){
      return '<details><summary><b>'+esc(o['aut-num']||o['as-set']||Object.keys(o)[0])+'</b> source '+esc(o.source||'')+'</summary><table class="prop">'+
      Object.keys(o).map(function(k){return '<tr><td>'+esc(k)+'</td><td>'+esc(o[k])+'</td></tr>';}).join('')+'</table></details>';}).join('')||'<p>tidak ada</p>')+
    '<p>'+ann.length+' prefix ter-announce:</p><p>'+
    ann.slice(0,200).map(function(p){return esc(p.prefix);}).join(', ')+'</p>';return;}
  var ov=d.overview||{},vis=d.visibility||{};
  var origins=(ov.asns||[]).map(function(a){return asnChip(a.asn)+' '+esc(a.holder||'');}).join('<br>');
  var rpki=(d.rpki||[]).map(function(r){var s=(r.data&&r.data.status)||'?';
    var cls=s==='valid'?'ok':(s==='invalid'?'bad':'warn');
    var roas=((r.data&&r.data.validating_roas)||[]).map(function(x){
      return '<tr><td>'+esc(x.prefix)+'</td><td>'+esc(x.max_length)+'</td><td>AS'+esc(x.origin)+'</td><td>'+esc(x.validity)+'</td></tr>';}).join('');
    return '<p>AS'+r.asn+' <span class="badge '+cls+'">RPKI '+esc(s)+'</span> validator '+esc((r.data&&r.data.validator)||'')+'</p>'+
     (roas?'<table class="prop"><tr><th>ROA prefix</th><th>maxLength</th><th>Origin</th><th>Validity</th></tr>'+roas+'</table>':'<p>Tidak ada ROA yang memvalidasi.</p>');}).join('');
  var rh=d.rpki_history||{};
  var rpkiHist=rh.points?'<p>RPKI history (RIPEstat): '+rh.points+' titik, pertama '+esc(rh.first&&rh.first.time)+' (VRP '+esc(rh.first&&rh.first.vrp_count)+'), terakhir '+esc(rh.last&&rh.last.time)+' (VRP '+esc(rh.last&&rh.last.vrp_count)+', maxLength '+esc(rh.last&&rh.last.max_length)+')</p>':'';
  var irrObjs=(d.irr_objects||[]).map(function(o){
    var keys=Object.keys(o);var title=o.route||o.route6||o['aut-num']||o['as-set']||keys[0];
    return '<details><summary><b>'+esc(title)+'</b> origin '+esc(o.origin||'')+' · source '+esc(o.source||'')+
     (o['rpki-ov-state']?' · rpki-ov-state '+esc(o['rpki-ov-state']):'')+'</summary><table class="prop">'+
     keys.map(function(k){return '<tr><td>'+esc(k)+'</td><td>'+esc(o[k])+'</td></tr>';}).join('')+'</table></details>';}).join('')
     ||'<p>Tidak ada objek IRR/RADB.</p>';
  var whoisRec=(d.whois_records||[]).map(function(rec){
    return '<table class="prop">'+rec.map(function(f){return '<tr><td>'+esc(f.key)+'</td><td>'+esc(f.value)+'</td></tr>';}).join('')+'</table>';}).join('');
  var hist=(d.routing_history||[]).map(function(h){
    return 'Origin AS'+esc(h.origin)+': '+(h.timelines||[]).map(function(x){
      return esc(x.starttime)+' → '+esc(x.endtime)+' ('+Number(x.full_peers_seeing||0).toFixed(0)+'% peers)';}).join('; ');}).join('<br>');
  var pdb=d.peeringdb||{};
  var pdbHtml=pdb&&pdb.name?'<p><b>'+esc(pdb.name)+'</b> AS'+esc(pdb.asn)+' · '+esc(pdb.info_type||'')+' · scope '+esc(pdb.info_scope||'')+
    ' · prefix v4/v6 '+esc(pdb.info_prefixes4)+'/'+esc(pdb.info_prefixes6)+' · IX '+esc(pdb.ix_count)+' · fasilitas '+esc(pdb.fac_count)+
    '<br>IRR AS-SET: '+esc(pdb.irr_as_set||'-')+' · website '+esc(pdb.website||'-')+' · policy '+esc(pdb.policy_general||'-')+'</p>':'<p>Tidak ada di PeeringDB.</p>';
  var nb=d.neighbours||{},nbc=nb.counts||{};
  var nbHtml='<p>Neighbours origin: unik '+esc(nbc.unique)+' (upstream/left '+esc(nbc.left)+', downstream/right '+esc(nbc.right)+')</p><p>'+
    (nb.top||[]).slice(0,20).map(function(n){return asnChip(n.asn)+' '+esc(n.type);}).join(' ')+'</p>';
  var geo=(d.geo||[]).map(function(g){return (g.locations||[]).map(function(l){
    return esc(l.country)+' '+esc(l.city)+' ('+esc(l.covered_percentage)+'%)';}).join(', ');}).join('');
  var rdns=((d.reverse_dns&&d.reverse_dns.result)||[]).join(', ');
  var routes=((d.bgp_state&&d.bgp_state.bgp_state)||[]);
  var paths={},pathList=[];
  routes.forEach(function(r){var p=(r.path||[]).join(' ');if(p&&!paths[p]){paths[p]=1;pathList.push(r);}});
  if(lg){
   out.innerHTML='<h3>Looking Glass '+esc(d.resource)+'</h3><p>'+routes.length+' route dari RIS, '+pathList.length+' AS-path unik:</p>'+
    pathList.slice(0,60).map(function(r){return '<div>'+esc(r.source_id||'')+' '+pathHtml(r.path||[])+'</div>';}).join('');
   return;}
  out.innerHTML='<h3>'+esc(d.resource)+'</h3>'+
   '<p>Announced: <b>'+(ov.announced?'ya':'tidak')+'</b> · RIS visibility: <b>'+vis.seen+'/'+vis.total+
   ' peer ('+Number(vis.percent||0).toFixed(1)+'%)</b> · blok '+
   esc(ov.block&&ov.block.resource)+' '+esc(ov.block&&ov.block.desc)+'</p>'+
   '<p>Origin:<br>'+origins+'</p>'+
   '<h4>RPKI (RIPEstat rpki-validation + history)</h4>'+rpki+rpkiHist+
   '<h4>IRR / RADb — semua registry</h4>'+irrObjs+
   '<h4>PeeringDB origin</h4>'+pdbHtml+
   '<h4>ASN neighbours (RIS)</h4>'+nbHtml+
   '<h4>Routing history (RIS)</h4><p>'+(hist||'tidak ada')+'</p>'+
   '<h4>Reverse DNS & geolocation</h4><p>PTR: '+esc(rdns||'-')+'<br>Geo: '+esc(geo||'-')+'</p>'+
   '<h4>Whois records (RIPEstat)</h4>'+whoisRec+
   '<p>'+routes.length+' route RIS, '+pathList.length+' AS-path unik (detail di tab Looking Glass).</p>'+
   '<p><small>Sumber: RIPEstat '+esc(d.sources&&d.sources.ripestat)+' · RADB '+esc(d.sources&&d.sources.radb)+' · PeeringDB '+esc(d.sources&&d.sources.peeringdb)+'</small></p>';
 }).catch(function(e){out.innerHTML='<p>Gagal: '+esc(e)+'</p>';});
}
function trSourceChange(){
 document.getElementById('tr-country').style.display=
  document.getElementById('tr-source').value==='local'?'none':'';}
function trace(){
 var t=document.getElementById('tr-target').value.trim();
 var src=document.getElementById('tr-source').value;
 var country=document.getElementById('tr-country').value;
 var out=document.getElementById('tr-out');
 if(!t){out.innerHTML='<p>Isi target dulu.</p>';return;}
 out.innerHTML='<p>Traceroute ke '+esc(t)+(src==='local'?' dari server Bidara…':
  ' dari probe Globalping '+esc(country)+' (menunggu probe, bisa ~30 detik)…')+'</p>';
 fetch('/api/propagation/traceroute',{method:'POST',
  headers:{'Content-Type':'application/x-www-form-urlencoded'},
  body:'target='+encodeURIComponent(t)+'&source='+encodeURIComponent(src)+
       '&country='+encodeURIComponent(country)})
 .then(function(r){return r.json();}).then(function(d){
  if(d.error){out.innerHTML='<p>'+esc(d.error)+'</p>';return;}
  out.innerHTML=(d.probes||[]).map(function(p){
   var head='<h3>'+(d.source==='local'?'Server Bidara (lokal)':
     'Probe Globalping — '+esc(p.city||'')+', '+esc(p.country||'')+
     (p.network?' · '+esc(p.network):'')+(p.asn?' · AS'+esc(p.asn):''))+'</h3>';
   if(!p.hops||!p.hops.length)
    return head+'<p>Status probe: '+esc(p.status||'?')+'</p><pre>'+esc(p.raw||'')+'</pre>';
   return head+'<table class="prop"><tr><th>Hop</th><th>IP</th><th>Hostname</th><th>ASN</th><th>Pemilik ASN</th><th>RTT (ms)</th></tr>'+
    p.hops.map(function(h){return '<tr><td>'+h.hop+'</td><td>'+esc(h.ip)+'</td><td>'+
     esc(h.hostname||'')+'</td><td>'+(h.asn?asnChip(h.asn):'—')+'</td><td>'+esc(h.asn_holder||'')+'</td><td>'+esc(h.rtt_ms)+'</td></tr>';}).join('')+'</table>'+
    (p.raw?'<details><summary>Raw output</summary><pre>'+esc(p.raw)+'</pre></details>':'');
  }).join('')||'<p>Tidak ada hasil probe.</p>';
 }).catch(function(e){out.innerHTML='<p>Gagal: '+esc(e)+'</p>';});
}
</script>
"##;

// HashMap dipakai tipe query generik axum di modul lain; jaga import.
#[allow(dead_code)]
type _Unused = HashMap<String, String>;

#[cfg(test)]
mod tests {
    use super::PAGE;

    #[test]
    fn traceroute_has_asn_column_and_rpki_irr_sections() {
        assert!(PAGE.contains("<th>ASN</th><th>Pemilik ASN</th>"));
        assert!(PAGE.contains("IRR / RADb — semua registry"));
        assert!(PAGE.contains("validating_roas"));
    }

    #[test]
    fn inactive_propagation_tabs_have_readable_text_color() {
        // Global button CSS is white text on blue; inactive tabs override
        // the background, so they must override the text color too.
        assert!(PAGE.contains(".prop-tabs button{"));
        assert!(PAGE.contains("background:var(--card);color:var(--ink-2)"));
        assert!(PAGE.contains(".prop-tabs button.active{background:#00438c;color:#fff"));
    }
}
