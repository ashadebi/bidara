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
pub async fn check_api(
    Query(q): Query<CheckQuery>,
) -> Json<serde_json::Value> {
    let resource = q.resource.trim().to_string();
    let client = reqwest::Client::new();
    if let Some(asn) = is_asn(&resource) {
        let asres = format!("AS{asn}");
        let params = [("resource", asres.as_str())];
        let (overview, announced) = tokio::join!(
            ripe(&client, "as-overview", &params),
            ripe(&client, "announced-prefixes", &params),
        );
        return Json(serde_json::json!({
            "kind": "asn", "resource": asn,
            "overview": overview.get("data"),
            "announced": announced.get("data"),
        }));
    }
    let params = [("resource", resource.as_str())];
    let (overview, visibility, bgp) = tokio::join!(
        ripe(&client, "prefix-overview", &params),
        ripe(&client, "visibility", &params),
        ripe(&client, "bgp-state", &params),
    );
    // RPKI per origin ASN dari prefix-overview.
    let mut rpki = Vec::new();
    if let Some(asns) = overview
        .pointer("/data/asns")
        .and_then(|v| v.as_array())
    {
        for a in asns.iter().take(4) {
            if let Some(asn) = a.get("asn").and_then(|v| v.as_u64()) {
                let asn_s = asn.to_string();
                let r = ripe(
                    &client,
                    "rpki-validation",
                    &[("resource", &asn_s), ("prefix", &resource)],
                )
                .await;
                rpki.push(serde_json::json!({"asn": asn, "data": r.get("data")}));
            }
        }
    }
    // IRR: objek route/route6 dari whois RIPEstat.
    let whois = ripe(&client, "whois", &[("resource", &resource)]).await;
    let mut irr = Vec::new();
    if let Some(records) = whois.pointer("/data/records").and_then(|v| v.as_array()) {
        for rec in records {
            if let Some(fields) = rec.as_array() {
                let get = |k: &str| {
                    fields
                        .iter()
                        .find(|f| f.get("key").and_then(|v| v.as_str()) == Some(k))
                        .and_then(|f| f.get("value"))
                        .and_then(|v| v.as_str())
                        .map(str::to_string)
                };
                if let Some(route) = get("route").or_else(|| get("route6")) {
                    irr.push(serde_json::json!({
                        "route": route, "origin": get("origin"),
                        "source": get("source"), "descr": get("descr"),
                    }));
                }
            }
        }
    }
    // Ringkas visibility RIS: total full-table peers yang melihat.
    let (mut seen, mut total) = (0u64, 0u64);
    if let Some(vis) = visibility
        .pointer("/data/visibilities")
        .and_then(|v| v.as_array())
    {
        for v in vis {
            for fam in ["ipv4", "ipv6"] {
                let cnt_key = format!("{fam}_full_table_peer_count");
                let cnt = v
                    .get(&cnt_key)
                    .and_then(|x| x.as_u64())
                    .unwrap_or(0);
                let not_key = format!("{fam}_full_table_peers_not_seeing");
                let not = v
                    .get(&not_key)
                    .and_then(|x| x.as_array())
                    .map(|a| a.len() as u64)
                    .unwrap_or(0);
                total += cnt;
                seen += cnt.saturating_sub(not);
            }
        }
    }
    Json(serde_json::json!({
        "kind": "prefix", "resource": resource,
        "overview": overview.get("data"),
        "visibility": {"seen": seen, "total": total,
            "percent": if total > 0 { seen as f64 * 100.0 / total as f64 } else { 0.0 }},
        "bgp_state": bgp.get("data"),
        "rpki": rpki,
        "irr": irr,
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
        return serde_json::json!({
            "target": target, "source": "globalping", "country": country,
            "measurement_id": id, "probes": probes,
        });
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
            Json(serde_json::json!({
                "target": target, "source": "local",
                "probes": [{"country": "local", "city": "Server Bidara",
                    "network": "", "asn": null, "status": "finished",
                    "hops": hops, "raw": text}],
            }))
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
  <p>Traceroute dari probe publik Globalping per negara pilihan (sumber yang sama dengan Space BGP), atau lokal dari server Bidara. Globalping tidak menyediakan AS per hop.</p>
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
   out.innerHTML='<h3>AS'+esc(d.resource)+' — '+esc(o.holder||'')+'</h3><p>'+ann.length+' prefix ter-announce:</p><p>'+
    ann.slice(0,200).map(function(p){return esc(p.prefix);}).join(', ')+'</p>';return;}
  var ov=d.overview||{},vis=d.visibility||{};
  var origins=(ov.asns||[]).map(function(a){return asnChip(a.asn)+' '+esc(a.holder||'');}).join('<br>');
  var rpki=(d.rpki||[]).map(function(r){var s=(r.data&&r.data.status)||'?';
    var cls=s==='valid'?'ok':(s==='invalid'?'bad':'warn');
    return 'AS'+r.asn+' <span class="badge '+cls+'">RPKI '+esc(s)+'</span>';}).join(' ');
  var irr=(d.irr||[]).map(function(i){return esc(i.route)+' origin '+esc(i.origin||'')+' ('+esc(i.source||'')+')';}).join('<br>')||'tidak ada objek route IRR';
  var routes=((d.bgp_state&&d.bgp_state.bgp_state)||[]);
  var paths={},pathList=[];
  routes.forEach(function(r){var p=(r.path||[]).join(' ');if(p&&!paths[p]){paths[p]=1;pathList.push(r);}});
  if(lg){
   out.innerHTML='<h3>Looking Glass '+esc(d.resource)+'</h3><p>'+routes.length+' route dari RIS, '+pathList.length+' AS-path unik:</p>'+
    pathList.slice(0,60).map(function(r){return '<div>'+esc(r.source_id||'')+' '+pathHtml(r.path||[])+'</div>';}).join('');
   return;}
  out.innerHTML='<h3>'+esc(d.resource)+'</h3>'+
   '<p>Announced: <b>'+(ov.announced?'ya':'tidak')+'</b> · RIS visibility: <b>'+vis.seen+'/'+vis.total+
   ' peer ('+Number(vis.percent||0).toFixed(1)+'%)</b></p>'+
   '<p>Origin:<br>'+origins+'</p><p>'+rpki+'</p><p>IRR:<br>'+irr+'</p>'+
   '<p>'+routes.length+' route RIS, '+pathList.length+' AS-path unik (detail di tab Looking Glass).</p>';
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
   return head+'<table class="prop"><tr><th>Hop</th><th>IP</th><th>Hostname</th><th>RTT (ms)</th></tr>'+
    p.hops.map(function(h){return '<tr><td>'+h.hop+'</td><td>'+esc(h.ip)+'</td><td>'+
     esc(h.hostname||'')+'</td><td>'+esc(h.rtt_ms)+'</td></tr>';}).join('')+'</table>'+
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
    fn inactive_propagation_tabs_have_readable_text_color() {
        // Global button CSS is white text on blue; inactive tabs override
        // the background, so they must override the text color too.
        assert!(PAGE.contains(".prop-tabs button{"));
        assert!(PAGE.contains("background:var(--card);color:var(--ink-2)"));
        assert!(PAGE.contains(".prop-tabs button.active{background:#00438c;color:#fff"));
    }
}
