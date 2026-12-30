//! Devices CRUD + Create Graphs ala Cacti lama, di atas arsitektur
//! Bidara (PostgreSQL/TimescaleDB, poller SNMP v1/v2c native).
//!
//! Form Add/Edit mengikuti field host Cacti 0.8.8h: general, SNMP
//! (versi/community/port/timeout/retries/max OID, v3 USM penuh
//! dengan password terenkripsi), ping
//! (method/port/timeout/retries), availability, notes, disabled,
//! Advanced Ping, dan seksi Router Backup yang sudah ada.
//! Community/password tidak pernah tampil plaintext sesudah
//! tersimpan: nilai baru dienkripsi ChaCha20-Poly1305
//! (`snmp_community_enc`), poller mendekripsi saat polling.
//!
//! Create Graphs: discovery OID nyata dari device (walk SNMP
//! ifTable/ifXTable, HOST-RESOURCES, UCD-SNMP, MikroTik health),
//! item yang tidak dijawab device ditandai tidak didukung, hasil
//! create = data source + series + poller item + graph idempoten.

use axum::extract::{Extension, Form, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::Json;
use bidara_poller::snmp::{
    oid_to_string, parse_oid, AuthProtocol, PrivProtocol, SnmpTarget, SnmpValue, V3Config,
};
use sqlx::postgres::PgPool;
use sqlx::Row;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::time::Duration;

use crate::auth::CurrentUser;
use crate::{acl_of, client_ip, esc, page, save_backup_config, secrets, user_of, AppState};

fn f(form: &HashMap<String, String>, key: &str) -> String {
    form.get(key).cloned().unwrap_or_default().trim().to_owned()
}
fn fi(form: &HashMap<String, String>, key: &str, default: i64) -> i64 {
    f(form, key).parse().unwrap_or(default)
}
fn sel(cur: &str, val: &str) -> &'static str {
    if cur == val {
        " selected"
    } else {
        ""
    }
}
fn chk(on: bool) -> &'static str {
    if on {
        " checked"
    } else {
        ""
    }
}

#[derive(Default, Clone)]
struct DeviceRow {
    id: i64,
    description: String,
    hostname: String,
    host_template_id: Option<i64>,
    snmp_version: i16,
    snmp_port: i32,
    snmp_timeout_ms: i32,
    snmp_retries: i16,
    snmp_max_oid: i32,
    availability_method: i16,
    ping_method: Option<i16>,
    ping_port: Option<i32>,
    ping_timeout_ms: i32,
    ping_retries: i16,
    notes: String,
    disabled: bool,
    has_community: bool,
    v3_username: String,
    v3_auth_protocol: String,
    v3_priv_protocol: String,
    v3_context_name: String,
    has_v3_auth: bool,
    has_v3_priv: bool,
    metrics_url: String,
    has_metrics_token: bool,
    host_template_name: String,
}

async fn load_device(db: &PgPool, id: i64) -> Option<DeviceRow> {
    let r = sqlx::query(
        "SELECT id, description, hostname, host_template_id, snmp_version, \
                snmp_port, snmp_timeout_ms, snmp_retries, snmp_max_oid, \
                availability_method, ping_method, ping_port, ping_timeout_ms, \
                ping_retries, notes, disabled, \
                (COALESCE(snmp_community,'')<>'' OR COALESCE(snmp_community_enc,'')<>'') AS has_community, \
                snmp_v3_username, snmp_v3_auth_protocol, snmp_v3_priv_protocol, snmp_v3_context_name, \
                COALESCE(snmp_v3_auth_password_enc,'')<>'' AS has_v3_auth, \
                COALESCE(snmp_v3_priv_password_enc,'')<>'' AS has_v3_priv, \
                COALESCE(metrics_url,'') AS metrics_url, \
                COALESCE(metrics_token_enc,'')<>'' AS has_metrics_token, \
                COALESCE((SELECT name FROM host_templates t \
                          WHERE t.id=devices.host_template_id),'') AS host_template_name \
         FROM devices WHERE id=$1",
    )
    .bind(id)
    .fetch_optional(db)
    .await
    .ok()
    .flatten()?;
    Some(DeviceRow {
        id: r.get("id"),
        description: r.get("description"),
        hostname: r.get("hostname"),
        host_template_id: r.get("host_template_id"),
        snmp_version: r.get("snmp_version"),
        snmp_port: r.get("snmp_port"),
        snmp_timeout_ms: r.get("snmp_timeout_ms"),
        snmp_retries: r.get("snmp_retries"),
        snmp_max_oid: r.get("snmp_max_oid"),
        availability_method: r.get("availability_method"),
        ping_method: r.get("ping_method"),
        ping_port: r.get("ping_port"),
        ping_timeout_ms: r.get("ping_timeout_ms"),
        ping_retries: r.get("ping_retries"),
        notes: r.get("notes"),
        disabled: r.get("disabled"),
        has_community: r.get("has_community"),
        v3_username: r.get("snmp_v3_username"),
        v3_auth_protocol: r.get("snmp_v3_auth_protocol"),
        v3_priv_protocol: r.get("snmp_v3_priv_protocol"),
        v3_context_name: r.get("snmp_v3_context_name"),
        has_v3_auth: r.get("has_v3_auth"),
        has_v3_priv: r.get("has_v3_priv"),
        metrics_url: r.get("metrics_url"),
        has_metrics_token: r.get("has_metrics_token"),
        host_template_name: r.get("host_template_name"),
    })
}

/// Community efektif device (dekripsi bila terenkripsi).
pub(crate) async fn device_community(db: &PgPool, id: i64) -> String {
    let row = sqlx::query(
        "SELECT COALESCE(snmp_community,'') AS plain, \
                COALESCE(snmp_community_enc,'') AS enc FROM devices WHERE id=$1",
    )
    .bind(id)
    .fetch_optional(db)
    .await
    .ok()
    .flatten();
    match row {
        Some(r) => {
            let enc: String = r.get("enc");
            if enc.is_empty() {
                r.get("plain")
            } else {
                secrets::decrypt(&enc).unwrap_or_default()
            }
        }
        None => String::new(),
    }
}

/// Kredensial USM device (password didekripsi dari at-rest).
pub(crate) async fn device_v3_config(db: &PgPool, id: i64) -> Option<V3Config> {
    let r = sqlx::query(
        "SELECT snmp_v3_username, snmp_v3_auth_protocol, \
                COALESCE(snmp_v3_auth_password_enc,'') AS auth_enc, \
                snmp_v3_priv_protocol, \
                COALESCE(snmp_v3_priv_password_enc,'') AS priv_enc, \
                snmp_v3_context_name FROM devices WHERE id=$1",
    )
    .bind(id)
    .fetch_optional(db)
    .await
    .ok()
    .flatten()?;
    let dec = |enc: String| {
        if enc.is_empty() {
            String::new()
        } else {
            secrets::decrypt(&enc).unwrap_or_default()
        }
    };
    Some(V3Config::new(
        r.get("snmp_v3_username"),
        AuthProtocol::parse(&r.get::<String, _>("snmp_v3_auth_protocol")),
        dec(r.get("auth_enc")),
        PrivProtocol::parse(&r.get::<String, _>("snmp_v3_priv_protocol")),
        dec(r.get("priv_enc")),
        r.get("snmp_v3_context_name"),
    ))
}

/// Bar Create Graphs di bagian bawah form Add/Edit Device.
/// Device belum tersimpan (`None`): tombol nonaktif + keterangan
/// "Save the device first". Device sudah tersimpan: tombol aktif
/// mengarah ke discovery OID device itu. Tanpa permission
/// `new_graphs.create` bar tidak ditampilkan sama sekali.
fn create_graphs_bar(device_id: Option<i64>, can_create_graphs: bool) -> String {
    if !can_create_graphs {
        return String::new();
    }
    match device_id {
        Some(id) => format!(
            "<section class=\"create-graphs-bar\" aria-label=\"Create Graphs\">\
             <div><h2>Create Graphs</h2>\
             <p>Choose interfaces and system items (CPU, RAM, storage, …) \
             discovered via SNMP for this host.</p></div>\
             <a id=\"create-graphs-btn\" class=\"btn-create-graphs\" \
             href=\"/admin/devices/{id}/create-graphs\">Create Graphs</a></section>"
        ),
        None => "<section class=\"create-graphs-bar\" aria-label=\"Create Graphs\">\
             <div><h2>Create Graphs</h2>\
             <p>Save the device first — Create Graphs becomes active here \
             once this host is saved.</p></div>\
             <button id=\"create-graphs-btn\" class=\"btn-create-graphs\" \
             type=\"button\" disabled aria-disabled=\"true\" \
             title=\"Save the device first\">Create Graphs</button></section>"
            .to_string(),
    }
}

fn device_form_html(
    dev: Option<&DeviceRow>,
    templates: &[(i64, String)],
    msg: &str,
    advanced_ping: bool,
    can_create_graphs: bool,
) -> String {
    let d = dev.cloned().unwrap_or(DeviceRow {
        snmp_version: 2,
        snmp_port: 161,
        snmp_timeout_ms: 500,
        snmp_retries: 3,
        snmp_max_oid: 10,
        availability_method: 4,
        ping_method: Some(1),
        ping_timeout_ms: 500,
        ping_retries: 3,
        ..Default::default()
    });
    let action = match dev {
        Some(v) => format!("/admin/devices/{}/edit", v.id),
        None => "/admin/devices/new".to_string(),
    };
    let mut tpl_opts = String::from("<option value=\"\">(none)</option>");
    for (id, name) in templates {
        let _ = write!(
            tpl_opts,
            "<option value=\"{id}\"{}>{}</option>",
            sel(
                &d.host_template_id
                    .map(|v| v.to_string())
                    .unwrap_or_default(),
                &id.to_string()
            ),
            esc(name)
        );
    }
    let community_note = if d.has_community {
        "saved (encrypted) — leave blank to keep"
    } else {
        "not set"
    };
    let backup_section = if dev.is_none() {
        "<h2>Backup (Router Backup native)</h2>\
         <div class=\"row\"><label>Enable backup</label>\
         <input type=\"checkbox\" name=\"backup_enabled\" value=\"1\"></div>\
         <div class=\"row\"><label>Type</label><select name=\"backup_type\">\
         <option value=\"auto\">auto-detect</option><option value=\"mikrotik\">mikrotik</option>\
         <option value=\"bsdrp\">bsdrp</option><option value=\"linux\">linux</option>\
         <option value=\"freebsd\">freebsd</option></select></div>\
         <div class=\"row\"><label>Method</label><select name=\"backup_method\">\
         <option value=\"ssh\">SSH</option><option value=\"api\">API</option></select></div>\
         <div class=\"row\"><label>Port</label><input name=\"backup_port\" value=\"22\" size=\"6\"></div>\
         <div class=\"row\"><label>Username</label><input name=\"backup_username\"></div>\
         <div class=\"row\"><label>Password / Private Key</label>\
         <input name=\"backup_secret\" type=\"password\" size=\"50\"> \
         (stored encrypted, never shown again)</div>\
         <div class=\"row\"><label>Credential type</label><select name=\"backup_secret_kind\">\
         <option value=\"password\">password</option><option value=\"key\">private key</option></select></div>\
         <div class=\"row\"><label>Schedule (WIB)</label>\
         <input name=\"backup_schedule\" value=\"08:00,18:00\"></div>"
            .to_string()
    } else {
        format!(
            "<p>Router Backup config: <a href=\"/admin/devices/{}/backup\">open backup section</a></p>             <p><button type=\"submit\" formaction=\"/admin/devices/{}/duplicate\" formmethod=\"post\">Duplicate device</button>              <button type=\"submit\" formaction=\"/admin/devices/{}/toggle-disabled\" formmethod=\"post\">{}</button>              <a href=\"/admin/devices/{}/delete\">Delete device…</a></p>",
            d.id,
            d.id,
            d.id,
            if d.disabled { "Enable device" } else { "Disable device" },
            d.id
        )
    };
    let create_graphs = create_graphs_bar(dev.map(|v| v.id), can_create_graphs);
    format!(
        "{msg}\
        <form method=\"post\" action=\"{action}\" id=\"device-form\">\
        <input type=\"hidden\" name=\"device_id\" value=\"{device_id}\">\
        <h2>General</h2>\
        <div class=\"row\"><label>Description *</label>\
        <input name=\"description\" size=\"50\" required value=\"{desc}\"></div>\
        <div class=\"row\"><label>Hostname / IP *</label>\
        <input name=\"hostname\" size=\"50\" required value=\"{host}\"></div>\
        <div class=\"row\"><label>Host Template</label>\
        <select name=\"host_template_id\">{tpl_opts}</select></div>\
        <div class=\"row\"><label>Disabled</label>\
        <input type=\"checkbox\" name=\"disabled\" value=\"1\"{disabled_chk}> \
        (poller skips disabled devices)</div>\
        <div class=\"row\"><label>Notes</label>\
        <textarea name=\"notes\" rows=\"3\" cols=\"50\">{notes}</textarea></div>\
        <h2>Availability / Ping</h2>\
        <div class=\"row\"><label>Availability Method</label>\
        <select name=\"availability_method\">\
        <option value=\"0\"{av0}>None</option>\
        <option value=\"1\"{av1}>Ping</option>\
        <option value=\"2\"{av2}>SNMP</option>\
        <option value=\"4\"{av4}>Ping and SNMP</option></select></div>\
        <div class=\"row\"><label>Ping Method</label>\
        <select name=\"ping_method\">\
        <option value=\"0\"{pm0}>None</option>\
        <option value=\"1\"{pm1}>ICMP</option>\
        <option value=\"2\"{pm2}>UDP</option>\
        <option value=\"3\"{pm3}>TCP</option></select></div>\
        <div class=\"row\"><label>Ping Port (UDP/TCP)</label>\
        <input name=\"ping_port\" size=\"6\" value=\"{ping_port}\"></div>\
        <div class=\"row\"><label>Ping Timeout (ms)</label>\
        <input name=\"ping_timeout_ms\" size=\"6\" value=\"{ping_timeout}\"></div>\
        <div class=\"row\"><label>Ping Retries</label>\
        <input name=\"ping_retries\" size=\"6\" value=\"{ping_retries}\"></div>\
        <div class=\"row\"><label>Advanced Ping graph</label>\
        <input type=\"checkbox\" name=\"advanced_ping\" value=\"1\"{ap_chk}> \
        enable after save (idempotent)</div>\
        <div class=\"row\"><label></label>\
        <button type=\"button\" id=\"test-ping\">Test Ping</button> \
        <span id=\"test-ping-result\"></span></div>\
        <h2>SNMP</h2>\
        <div class=\"row\"><label>SNMP Version</label>\
        <select name=\"snmp_version\">\
        <option value=\"0\"{sv0}>Not in use</option>\
        <option value=\"1\"{sv1}>Version 1</option>\
        <option value=\"2\"{sv2}>Version 2c</option>\
        <option value=\"3\"{sv3}>Version 3 (USM)</option></select></div>\
        <div class=\"row\"><label>SNMP Community</label>\
        <input name=\"snmp_community\" type=\"password\" size=\"40\" autocomplete=\"new-password\"> \
        ({community_note}; stored encrypted, never shown again)</div>\
        <div class=\"row\"><label>SNMP Port</label>\
        <input name=\"snmp_port\" size=\"6\" value=\"{snmp_port}\"></div>\
        <div class=\"row\"><label>SNMP Timeout (ms)</label>\
        <input name=\"snmp_timeout_ms\" size=\"6\" value=\"{snmp_timeout}\"></div>\
        <div class=\"row\"><label>SNMP Retries</label>\
        <input name=\"snmp_retries\" size=\"6\" value=\"{snmp_retries}\"></div>\
        <div class=\"row\"><label>Maximum OID's per GET</label>\
        <input name=\"snmp_max_oid\" size=\"6\" value=\"{snmp_max_oid}\"></div>\
        <h3>SNMPv3 USM (passwords stored encrypted, never shown again)</h3>\
        <p>Security level follows the protocols below: no auth = noAuthNoPriv, \
        auth only = authNoPriv, auth + privacy = authPriv.</p>\
        <div class=\"row\"><label>v3 Username</label>\
        <input name=\"snmp_v3_username\" size=\"40\" value=\"{v3_user}\"></div>\
        <div class=\"row\"><label>v3 Auth Protocol</label>\
        <select name=\"snmp_v3_auth_protocol\">\
        <option value=\"\"{va0}>[None]</option><option value=\"MD5\"{vamd5}>MD5</option>\
        <option value=\"SHA\"{vasha}>SHA</option><option value=\"SHA224\"{vasha224}>SHA224</option>\
        <option value=\"SHA256\"{vasha256}>SHA256</option><option value=\"SHA384\"{vasha384}>SHA384</option>\
        <option value=\"SHA512\"{vasha512}>SHA512</option></select></div>\
        <div class=\"row\"><label>v3 Auth Password</label>\
        <input name=\"snmp_v3_auth_password\" type=\"password\" size=\"40\" autocomplete=\"new-password\"> \
        ({v3_auth_note})</div>\
        <div class=\"row\"><label>v3 Privacy Protocol</label>\
        <select name=\"snmp_v3_priv_protocol\">\
        <option value=\"\"{vp0}>[None]</option><option value=\"DES\"{vpdes}>DES</option>\
        <option value=\"AES128\"{vpaes}>AES128</option><option value=\"AES192\"{vpaes192}>AES192</option>\
        <option value=\"AES256\"{vpaes256}>AES256</option><option value=\"AES192C\"{vpaes192c}>AES192C (Cisco/Reeder)</option>\
        <option value=\"AES256C\"{vpaes256c}>AES256C (Cisco/Reeder)</option></select></div>\
        <div class=\"row\"><label>v3 Privacy Password</label>\
        <input name=\"snmp_v3_priv_password\" type=\"password\" size=\"40\" autocomplete=\"new-password\"> \
        ({v3_priv_note})</div>\
        <div class=\"row\"><label>v3 Context Name</label>\
        <input name=\"snmp_v3_context_name\" size=\"40\" value=\"{v3_context}\"> \
        (usually empty; some vendors use a context per VPN instance)</div>\
        <section class=\"snmp-test\" aria-label=\"SNMP Query Test\">\
        <h3>SNMP Query Test</h3>\
        <p>Check whether this host answers SNMP with the values above \
        (no need to Save first). If it responds, Create Graphs discovery \
        will list its interfaces and system items right away.</p>\
        <div class=\"snmp-test-row\">\
        <button type=\"button\" id=\"test-snmp\">Test SNMP</button>\
        <span class=\"snmp-test-hint\">Reads sysName, sysDescr, uptime and interface count.</span></div>\
        <div id=\"test-snmp-result\" class=\"snmp-result\" hidden></div>\
        <div class=\"snmp-test-row\">\
        <label class=\"snmp-query-label\">OID\
        <input id=\"snmp-query-oid\" value=\".1.3.6.1.2.1.1.1.0\" size=\"34\" \
        spellcheck=\"false\" autocomplete=\"off\"></label>\
        <label class=\"snmp-query-label\">Mode\
        <select id=\"snmp-query-mode\"><option value=\"get\">GET</option>\
        <option value=\"walk\">WALK</option></select></label>\
        <button type=\"button\" id=\"snmp-query-run\">Run query</button></div>\
        <div id=\"snmp-query-result\" class=\"snmp-result\" hidden></div>\
        </section>\
        <h2>Cegatan DNS Metrics</h2>\
        <p>For the <b>Cegatan DNS</b> host template: Bidara scrapes the \
        Cegatan dashboard Prometheus <span class=\"mono\">/metrics</span> \
        endpoint every poller cycle (QPS first, plus cache, response codes, \
        health, CPU/RAM/disk). Leave the URL empty to use \
        <span class=\"mono\">http://&lt;hostname&gt;:8080/metrics</span>. \
        The Cegatan host must allow this Bidara host in its metrics \
        allowlist, or set a metrics Bearer token there and paste it here.</p>\
        <div class=\"row\"><label>Metrics URL</label>\
        <input name=\"metrics_url\" size=\"50\" value=\"{metrics_url}\" \
        placeholder=\"http://dns-host:8080/metrics\"></div>\
        <div class=\"row\"><label>Metrics Token</label>\
        <input name=\"metrics_token\" type=\"password\" size=\"40\" autocomplete=\"new-password\"> \
        ({metrics_token_note}; stored encrypted, never shown again)</div>\
        <div class=\"row\"><label></label>\
        <button type=\"button\" id=\"test-cegatan\">Test Cegatan Metrics</button> \
        <span id=\"test-cegatan-result\"></span></div>\
        {backup_section}\
        <div id=\"save-loading\" class=\"save-loading\" hidden role=\"status\">\
        <span class=\"spinner\" aria-hidden=\"true\"></span>\
        <span>Saving device and querying SNMP discovery — please wait…</span></div>\
        <div class=\"row\"><label></label><input type=\"submit\" id=\"save-device\" value=\"Save\"> \
        <a href=\"/admin/devices\">Cancel</a></div></form>\
        {create_graphs}\
        <script>{test_js}</script>",
        device_id = d.id,
        desc = esc(&d.description),
        host = esc(&d.hostname),
        notes = esc(&d.notes),
        disabled_chk = chk(d.disabled),
        av0 = sel(&d.availability_method.to_string(), "0"),
        av1 = sel(&d.availability_method.to_string(), "1"),
        av2 = sel(&d.availability_method.to_string(), "2"),
        av4 = sel(&d.availability_method.to_string(), "4"),
        pm0 = sel(&d.ping_method.unwrap_or(0).to_string(), "0"),
        pm1 = sel(&d.ping_method.unwrap_or(0).to_string(), "1"),
        pm2 = sel(&d.ping_method.unwrap_or(0).to_string(), "2"),
        pm3 = sel(&d.ping_method.unwrap_or(0).to_string(), "3"),
        ping_port = d.ping_port.map(|v| v.to_string()).unwrap_or_default(),
        ping_timeout = d.ping_timeout_ms,
        ping_retries = d.ping_retries,
        ap_chk = chk(advanced_ping),
        sv0 = sel(&d.snmp_version.to_string(), "0"),
        sv1 = sel(&d.snmp_version.to_string(), "1"),
        sv2 = sel(&d.snmp_version.to_string(), "2"),
        sv3 = sel(&d.snmp_version.to_string(), "3"),
        snmp_port = d.snmp_port,
        snmp_timeout = d.snmp_timeout_ms,
        snmp_retries = d.snmp_retries,
        snmp_max_oid = d.snmp_max_oid,
        v3_user = esc(&d.v3_username),
        va0 = sel(&d.v3_auth_protocol, ""),
        vamd5 = sel(&d.v3_auth_protocol, "MD5"),
        vasha = sel(&d.v3_auth_protocol, "SHA"),
        vasha224 = sel(&d.v3_auth_protocol, "SHA224"),
        vasha256 = sel(&d.v3_auth_protocol, "SHA256"),
        vasha384 = sel(&d.v3_auth_protocol, "SHA384"),
        vasha512 = sel(&d.v3_auth_protocol, "SHA512"),
        vp0 = sel(&d.v3_priv_protocol, ""),
        vpdes = sel(&d.v3_priv_protocol, "DES"),
        vpaes = sel(if d.v3_priv_protocol == "AES" { "AES128" } else { &d.v3_priv_protocol }, "AES128"),
        vpaes192 = sel(&d.v3_priv_protocol, "AES192"),
        vpaes256 = sel(&d.v3_priv_protocol, "AES256"),
        vpaes192c = sel(&d.v3_priv_protocol, "AES192C"),
        vpaes256c = sel(&d.v3_priv_protocol, "AES256C"),
        v3_context = esc(&d.v3_context_name),
        v3_auth_note = if d.has_v3_auth {
            "saved (encrypted) — leave blank to keep"
        } else {
            "not set"
        },
        v3_priv_note = if d.has_v3_priv {
            "saved (encrypted) — leave blank to keep"
        } else {
            "not set"
        },
        metrics_url = esc(&d.metrics_url),
        metrics_token_note = if d.has_metrics_token {
            "saved (encrypted) — leave blank to keep"
        } else {
            "not set"
        },
        test_js = TEST_JS,
    )
}

const TEST_JS: &str = r#"
(function(){
  function collect(){var o={};new FormData(document.getElementById('device-form')).forEach(function(v,k){o[k]=v;});return o;}
  function esc(t){var d=document.createElement('div');d.textContent=t==null?'':String(t);return d.innerHTML;}
  async function post(url,extra){
    var body=collect(); if(extra) for(var k in extra) body[k]=extra[k];
    var r=await fetch(url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    return await r.json();
  }
  function statusLine(j){
    var cls=j.ok?'snmp-ok':'snmp-bad';
    var label=j.ok?'● Responding':'● Not responding';
    var ms=(j.elapsed_ms!=null)?' · '+j.elapsed_ms+' ms':'';
    return '<div class="snmp-status '+cls+'">'+label+esc(ms)+'</div>';
  }
  var tb=document.getElementById('test-snmp');
  if(tb) tb.addEventListener('click',async function(){
    var out=document.getElementById('test-snmp-result');
    out.hidden=false; out.innerHTML='<div class="snmp-status">Testing…</div>';
    try{
      var j=await post('/admin/devices/test-snmp');
      var h=statusLine(j);
      if(j.ok){
        h+='<table class="data snmp-kv"><tbody>';
        if(j.sys_name) h+='<tr><th>sysName</th><td>'+esc(j.sys_name)+'</td></tr>';
        if(j.sys_descr) h+='<tr><th>sysDescr</th><td>'+esc(j.sys_descr)+'</td></tr>';
        if(j.uptime) h+='<tr><th>Uptime</th><td>'+esc(j.uptime)+'</td></tr>';
        if(j.interfaces!=null) h+='<tr><th>Interfaces</th><td>'+esc(j.interfaces)+'</td></tr>';
        h+='</tbody></table>';
        if(j.create_graphs_url)
          h+='<p class="snmp-ready">Ready — discovery should list this host\'s items now. '+
             '<a class="btn-create-graphs" href="'+esc(j.create_graphs_url)+'">Open Create Graphs</a></p>';
        else
          h+='<p class="snmp-ready">Ready — Save the device, then open Create Graphs to list its items.</p>';
      }else{
        h+='<p class="snmp-error">'+esc(j.detail||'No answer')+'</p>'+
           '<p>Check hostname/IP, SNMP version, community or v3 credentials, and port, then test again.</p>';
      }
      out.innerHTML=h;
    }catch(e){out.innerHTML='<div class="snmp-status snmp-bad">● Not responding</div><p class="snmp-error">'+esc(e.message)+'</p>';}
  });
  var qb=document.getElementById('snmp-query-run');
  if(qb) qb.addEventListener('click',async function(){
    var out=document.getElementById('snmp-query-result');
    var oid=document.getElementById('snmp-query-oid').value.trim();
    var mode=document.getElementById('snmp-query-mode').value;
    out.hidden=false; out.innerHTML='<div class="snmp-status">Running '+esc(mode.toUpperCase())+' '+esc(oid)+'…</div>';
    try{
      var j=await post('/admin/devices/snmp-query',{query_oid:oid,query_mode:mode});
      var h=statusLine(j);
      if(j.rows&&j.rows.length){
        h+='<div class="snmp-table-wrap"><table class="data snmp-rows"><thead><tr><th>OID</th><th>Value</th><th>Type</th></tr></thead><tbody>';
        j.rows.forEach(function(r){
          h+='<tr><td class="mono">'+esc(r.oid)+'</td><td>'+esc(r.value)+'</td><td>'+esc(r.type)+'</td></tr>';
        });
        h+='</tbody></table></div>';
        if(j.truncated) h+='<p class="snmp-note">Showing first '+j.rows.length+' rows — walk truncated. Narrow the OID to see the rest.</p>';
      }else if(j.ok){
        h+='<p class="snmp-note">Device answered, but returned no values under this OID.</p>';
      }else{
        h+='<p class="snmp-error">'+esc(j.detail||'No answer')+'</p>';
      }
      out.innerHTML=h;
    }catch(e){out.innerHTML='<div class="snmp-status snmp-bad">● Not responding</div><p class="snmp-error">'+esc(e.message)+'</p>';}
  });
  var form=document.getElementById('device-form');
  if(form) form.addEventListener('submit',function(e){
    var sub=e.submitter;
    // Duplicate/Disable punya formaction sendiri: bukan Save.
    if(sub&&sub.getAttribute&&sub.getAttribute('formaction')) return;
    var banner=document.getElementById('save-loading');
    if(banner) banner.hidden=false;
    var btn=document.getElementById('save-device');
    if(btn){btn.disabled=true;btn.value='Saving & querying SNMP…';}
    form.querySelectorAll('button[type=submit]').forEach(function(b){b.disabled=true;});
  });
  document.addEventListener('click',function(e){
    var a=e.target.closest?e.target.closest('a.btn-create-graphs'):null;
    if(a){a.classList.add('is-loading');a.textContent='Loading Create Graphs…';}
  });
  var cb=document.getElementById('test-cegatan');
  if(cb) cb.addEventListener('click',async function(){
    var out=document.getElementById('test-cegatan-result'); out.textContent='Testing…';
    try{
      var j=await post('/admin/devices/test-cegatan');
      out.textContent=(j.ok?'OK — ':'Failed — ')+(j.detail||'');
    }catch(e){out.textContent='Failed — '+e.message;}
  });
  var pb=document.getElementById('test-ping');
  if(pb) pb.addEventListener('click',async function(){
    var out=document.getElementById('test-ping-result'); out.textContent='Testing…';
    try{
      var j=await post('/admin/devices/test-ping');
      out.textContent=(j.ok?'OK — ':'Failed — ')+(j.detail||'');
    }catch(e){out.textContent='Failed — '+e.message;}
  });
})();
"#;

async fn templates(db: &PgPool) -> Vec<(i64, String)> {
    sqlx::query("SELECT id, name FROM host_templates ORDER BY name")
        .fetch_all(db)
        .await
        .unwrap_or_default()
        .iter()
        .map(|r| (r.get("id"), r.get("name")))
        .collect()
}

pub async fn device_new_page(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
) -> Html<String> {
    let tpl = match &state.db {
        Some(db) => templates(db).await,
        None => Vec::new(),
    };
    page(
        "Devices (Add)",
        "console",
        user_of(&user),
        &device_form_html(
            None,
            &tpl,
            "",
            false,
            user.as_ref().is_some_and(|u| u.can("new_graphs.create")),
        ),
    )
}

pub async fn device_edit_page(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(id): Path<i64>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let Some(db) = &state.db else {
        return Redirect::to("/admin/devices").into_response();
    };
    let Some(dev) = load_device(db, id).await else {
        return (StatusCode::NOT_FOUND, "device not found").into_response();
    };
    let mut msg = params
        .get("msg")
        .map(|m| format!("<div class=\"notice\">{}</div>", esc(m)))
        .unwrap_or_default();
    // Sesudah Save: alert hasil probe/discovery yang baru dijalankan.
    if params.get("saved").map(|v| v == "1").unwrap_or(false) {
        if let Some(cache) = load_discovery_cache(db, id).await {
            msg.push_str(&probe_alert_html(
                id,
                &cache,
                true,
                user.as_ref().is_some_and(|u| u.can("new_graphs.create")),
            ));
        }
    }
    let has_ping: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM graphs WHERE device_id=$1 AND title ILIKE '%advanced ping%')",
    )
    .bind(id)
    .fetch_one(db)
    .await
    .unwrap_or(false);
    page(
        "Devices (Edit)",
        "console",
        user_of(&user),
        &device_form_html(
            Some(&dev),
            &templates(db).await,
            &msg,
            has_ping,
            user.as_ref().is_some_and(|u| u.can("new_graphs.create")),
        ),
    )
    .into_response()
}

/// Simpan field device dari form. `id=None` = create.
/// Community/password baru wajib terenkripsi; tanpa
/// BIDARA_SECRET_KEY simpan ditolak jujur (tidak plaintext).
async fn save_device(
    db: &PgPool,
    id: Option<i64>,
    form: &HashMap<String, String>,
) -> Result<i64, String> {
    let description = f(form, "description");
    let hostname = f(form, "hostname");
    if description.is_empty() || hostname.is_empty() {
        return Err("Description and Hostname/IP are required".into());
    }
    let enc = |key: &str| -> Result<Option<String>, String> {
        let v = f(form, key);
        if v.is_empty() {
            Ok(None)
        } else {
            secrets::encrypt(&v).map(Some)
        }
    };
    let community_enc = enc("snmp_community")?;
    let v3_auth_enc = enc("snmp_v3_auth_password")?;
    let v3_priv_enc = enc("snmp_v3_priv_password")?;
    let metrics_token_enc = enc("metrics_token")?;
    let metrics_url = f(form, "metrics_url");
    if !metrics_url.is_empty()
        && !metrics_url.starts_with("http://")
        && !metrics_url.starts_with("https://")
    {
        return Err("Metrics URL must start with http:// or https://".into());
    }
    let tpl: Option<i64> = f(form, "host_template_id").parse().ok();
    let ping_port: Option<i64> = f(form, "ping_port").parse().ok();
    let args = (
        description,
        hostname,
        tpl,
        fi(form, "snmp_version", 2),
        fi(form, "snmp_port", 161),
        fi(form, "snmp_timeout_ms", 500),
        fi(form, "snmp_retries", 3),
        fi(form, "snmp_max_oid", 10),
        fi(form, "availability_method", 4),
        fi(form, "ping_method", 1),
        ping_port,
        fi(form, "ping_timeout_ms", 500),
        fi(form, "ping_retries", 3),
        f(form, "notes"),
        form.contains_key("disabled"),
        f(form, "snmp_v3_username"),
        f(form, "snmp_v3_auth_protocol"),
        f(form, "snmp_v3_priv_protocol"),
        f(form, "snmp_v3_context_name"),
    );
    let device_id = match id {
        None => {
            sqlx::query_scalar(
                "INSERT INTO devices (description, hostname, host_template_id, \
                 snmp_version, snmp_port, snmp_timeout_ms, snmp_retries, snmp_max_oid, \
                 availability_method, ping_method, ping_port, ping_timeout_ms, \
                 ping_retries, notes, disabled, snmp_v3_username, \
                 snmp_v3_auth_protocol, snmp_v3_priv_protocol, snmp_v3_context_name, \
                 snmp_community_enc, snmp_v3_auth_password_enc, snmp_v3_priv_password_enc, \
                 metrics_url, metrics_token_enc) \
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24) \
                 RETURNING id",
            )
            .bind(&args.0)
            .bind(&args.1)
            .bind(args.2)
            .bind(args.3 as i16)
            .bind(args.4 as i32)
            .bind(args.5 as i32)
            .bind(args.6 as i16)
            .bind(args.7 as i32)
            .bind(args.8 as i16)
            .bind(args.9 as i16)
            .bind(args.10.map(|v| v as i32))
            .bind(args.11 as i32)
            .bind(args.12 as i16)
            .bind(&args.13)
            .bind(args.14)
            .bind(&args.15)
            .bind(&args.16)
            .bind(&args.17)
            .bind(&args.18)
            .bind(&community_enc)
            .bind(&v3_auth_enc)
            .bind(&v3_priv_enc)
            .bind(&metrics_url)
            .bind(&metrics_token_enc)
            .fetch_one(db)
            .await
            .map_err(|e| e.to_string())?
        }
        Some(id) => {
            sqlx::query(
                "UPDATE devices SET description=$2, hostname=$3, host_template_id=$4, \
                 snmp_version=$5, snmp_port=$6, snmp_timeout_ms=$7, snmp_retries=$8, \
                 snmp_max_oid=$9, availability_method=$10, ping_method=$11, \
                 ping_port=$12, ping_timeout_ms=$13, ping_retries=$14, notes=$15, \
                 disabled=$16, snmp_v3_username=$17, snmp_v3_auth_protocol=$18, \
                 snmp_v3_priv_protocol=$19, snmp_v3_context_name=$20, \
                 snmp_community_enc=COALESCE($21, snmp_community_enc), \
                 snmp_community=CASE WHEN $21 IS NULL THEN snmp_community ELSE NULL END, \
                 snmp_v3_auth_password_enc=COALESCE($22, snmp_v3_auth_password_enc), \
                 snmp_v3_priv_password_enc=COALESCE($23, snmp_v3_priv_password_enc), \
                 metrics_url=$24, \
                 metrics_token_enc=COALESCE($25, metrics_token_enc), \
                 updated_at=now() WHERE id=$1",
            )
            .bind(id)
            .bind(&args.0)
            .bind(&args.1)
            .bind(args.2)
            .bind(args.3 as i16)
            .bind(args.4 as i32)
            .bind(args.5 as i32)
            .bind(args.6 as i16)
            .bind(args.7 as i32)
            .bind(args.8 as i16)
            .bind(args.9 as i16)
            .bind(args.10.map(|v| v as i32))
            .bind(args.11 as i32)
            .bind(args.12 as i16)
            .bind(&args.13)
            .bind(args.14)
            .bind(&args.15)
            .bind(&args.16)
            .bind(&args.17)
            .bind(&args.18)
            .bind(&community_enc)
            .bind(&v3_auth_enc)
            .bind(&v3_priv_enc)
            .bind(&metrics_url)
            .bind(&metrics_token_enc)
            .execute(db)
            .await
            .map_err(|e| e.to_string())?;
            id
        }
    };
    Ok(device_id)
}

pub async fn device_new_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let Some(db) = &state.db else {
        return Redirect::to("/admin/devices").into_response();
    };
    match save_device(db, None, &form).await {
        Ok(device_id) => {
            save_backup_config(db, device_id, &form).await;
            if form.contains_key("advanced_ping") {
                let _ = crate::enable_advanced_ping(db, device_id).await;
            }
            crate::auth::audit(
                db,
                user.as_ref(),
                "",
                "device_create",
                &format!(
                    "{} ({}) id={device_id}",
                    f(&form, "description"),
                    f(&form, "hostname")
                ),
                &client_ip(&headers),
            )
            .await;
            // Query/verbose device sekarang juga: probe + discovery
            // penuh disimpan ke cache untuk Create Graphs, hasilnya
            // jadi alert di halaman edit (saved=1).
            let _ = probe_and_discover(db, device_id).await;
            Redirect::to(&format!("/admin/devices/{device_id}/edit?saved=1")).into_response()
        }
        Err(e) => page(
            "Devices (Add)",
            "console",
            user_of(&user),
            &device_form_html(
                None,
                &templates(db).await,
                &format!("<div class=\"error\">{}</div>", esc(&e)),
                false,
                user.as_ref().is_some_and(|u| u.can("new_graphs.create")),
            ),
        )
        .into_response(),
    }
}

pub async fn device_edit_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(id): Path<i64>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let Some(db) = &state.db else {
        return Redirect::to("/admin/devices").into_response();
    };
    match save_device(db, Some(id), &form).await {
        Ok(_) => {
            if form.contains_key("advanced_ping") {
                let _ = crate::enable_advanced_ping(db, id).await;
            }
            crate::auth::audit(
                db,
                user.as_ref(),
                "",
                "device_edit",
                &format!("device {id}"),
                &client_ip(&headers),
            )
            .await;
            let _ = probe_and_discover(db, id).await;
            Redirect::to(&format!("/admin/devices/{id}/edit?saved=1")).into_response()
        }
        Err(e) => Redirect::to(&format!(
            "/admin/devices/{id}/edit?msg={}",
            crate::urlencode(&e)
        ))
        .into_response(),
    }
}

pub async fn device_duplicate(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(id): Path<i64>,
) -> Response {
    let Some(db) = &state.db else {
        return Redirect::to("/admin/devices").into_response();
    };
    // Clone pengaturan saja (tanpa graph/data source), disabled
    // supaya tidak dobel polling sebelum diedit/diaktifkan.
    let new_id: Result<i64, _> = sqlx::query_scalar(
        "INSERT INTO devices (host_template_id, description, hostname, snmp_version, \
         snmp_community, snmp_community_enc, snmp_port, snmp_timeout_ms, snmp_retries, \
         snmp_max_oid, availability_method, ping_method, ping_port, ping_timeout_ms, \
         ping_retries, notes, disabled, snmp_v3_username, snmp_v3_auth_protocol, \
         snmp_v3_auth_password_enc, snmp_v3_priv_protocol, snmp_v3_priv_password_enc, snmp_v3_context_name, \
         metrics_url, metrics_token_enc) \
         SELECT host_template_id, description || ' (copy)', hostname, snmp_version, \
         snmp_community, snmp_community_enc, snmp_port, snmp_timeout_ms, snmp_retries, \
         snmp_max_oid, availability_method, ping_method, ping_port, ping_timeout_ms, \
         ping_retries, notes, TRUE, snmp_v3_username, snmp_v3_auth_protocol, \
         snmp_v3_auth_password_enc, snmp_v3_priv_protocol, snmp_v3_priv_password_enc, snmp_v3_context_name, \
         metrics_url, metrics_token_enc \
         FROM devices WHERE id=$1 RETURNING id",
    )
    .bind(id)
    .fetch_one(db)
    .await;
    match new_id {
        Ok(nid) => {
            crate::auth::audit(
                db,
                user.as_ref(),
                "",
                "device_duplicate",
                &format!("device {id} -> {nid} (disabled copy)"),
                &client_ip(&headers),
            )
            .await;
            Redirect::to(&format!(
                "/admin/devices/{nid}/edit?msg=Duplicated+as+disabled+copy+-+edit+then+enable"
            ))
            .into_response()
        }
        Err(_) => Redirect::to("/admin/devices?msg=Duplicate+failed").into_response(),
    }
}

pub async fn device_toggle_disabled(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(id): Path<i64>,
) -> Response {
    let Some(db) = &state.db else {
        return Redirect::to("/admin/devices").into_response();
    };
    let _ = sqlx::query("UPDATE devices SET disabled=NOT disabled, updated_at=now() WHERE id=$1")
        .bind(id)
        .execute(db)
        .await;
    crate::auth::audit(
        db,
        user.as_ref(),
        "",
        "device_toggle_disabled",
        &format!("device {id}"),
        &client_ip(&headers),
    )
    .await;
    Redirect::to("/admin/devices?msg=Device+updated").into_response()
}

async fn device_impact(db: &PgPool, id: i64) -> (i64, i64, i64, i64) {
    let row = sqlx::query(
        "SELECT (SELECT count(*) FROM graphs WHERE device_id=$1) AS graphs, \
                (SELECT count(*) FROM data_sources WHERE device_id=$1) AS sources, \
                (SELECT count(*) FROM poller_items WHERE device_id=$1) AS items, \
                (SELECT count(*) FROM graph_tree_items WHERE device_id=$1) AS trees",
    )
    .bind(id)
    .fetch_one(db)
    .await
    .ok();
    match row {
        Some(r) => (
            r.get("graphs"),
            r.get("sources"),
            r.get("items"),
            r.get("trees"),
        ),
        None => (0, 0, 0, 0),
    }
}

pub async fn device_delete_page(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(id): Path<i64>,
) -> Response {
    let Some(db) = &state.db else {
        return Redirect::to("/admin/devices").into_response();
    };
    let Some(dev) = load_device(db, id).await else {
        return (StatusCode::NOT_FOUND, "device not found").into_response();
    };
    let (graphs, sources, items, trees) = device_impact(db, id).await;
    let body = format!(
        "<div class=\"error\">Delete device <b>{}</b> ({})?</div>\
         <p>This also deletes <b>{graphs} graphs</b>, <b>{sources} data sources</b>, \
         <b>{items} poller items</b>, {trees} graph-tree entries, its metric samples, \
         backup config and ACL entries. Topology links referencing its IP/hostname \
         are <b>not</b> removed automatically — edit the topology separately. \
         This cannot be undone.</p>\
         <form method=\"post\" action=\"/admin/devices/{id}/delete\">\
         <input type=\"submit\" value=\"Delete device\"> \
         <a href=\"/admin/devices\">Cancel</a></form>",
        esc(&dev.description),
        esc(&dev.hostname)
    );
    page("Devices (Delete)", "console", user_of(&user), &body).into_response()
}

async fn delete_device(db: &PgPool, id: i64) -> Result<(), String> {
    let mut tx = db.begin().await.map_err(|e| e.to_string())?;
    for sql in [
        "DELETE FROM graph_tree_items WHERE device_id=$1 OR graph_id IN (SELECT id FROM graphs WHERE device_id=$1)",
        "DELETE FROM graph_items WHERE graph_id IN (SELECT id FROM graphs WHERE device_id=$1)",
        "DELETE FROM graphs WHERE device_id=$1",
        "DELETE FROM poller_items WHERE device_id=$1",
        "DELETE FROM metric_samples WHERE series_id IN (SELECT id FROM series WHERE device_id=$1)",
        "DELETE FROM series WHERE device_id=$1",
        "DELETE FROM data_sources WHERE device_id=$1",
        "DELETE FROM devices WHERE id=$1",
    ] {
        sqlx::query(sql)
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
    }
    tx.commit().await.map_err(|e| e.to_string())
}

pub async fn device_delete_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(id): Path<i64>,
) -> Response {
    let Some(db) = &state.db else {
        return Redirect::to("/admin/devices").into_response();
    };
    let desc = load_device(db, id)
        .await
        .map(|d| format!("{} ({})", d.description, d.hostname))
        .unwrap_or_default();
    match delete_device(db, id).await {
        Ok(()) => {
            crate::auth::audit(
                db,
                user.as_ref(),
                "",
                "device_delete",
                &format!("device {id} {desc}"),
                &client_ip(&headers),
            )
            .await;
            Redirect::to("/admin/devices?msg=Device+deleted").into_response()
        }
        Err(e) => Redirect::to(&format!(
            "/admin/devices?msg={}",
            crate::urlencode(&format!("Delete failed: {e}"))
        ))
        .into_response(),
    }
}

/// Bulk actions daftar Devices: advanced-ping (lama), disable,
/// enable, delete (dengan konfirmasi di halaman daftar via JS
/// confirm sebelum submit — server tetap audit).
pub async fn devices_bulk(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    body: String,
) -> Response {
    let Some(db) = &state.db else {
        return Redirect::to("/admin/devices").into_response();
    };
    let mut action = String::new();
    let mut ids: Vec<i64> = Vec::new();
    for pair in body.split('&') {
        if let Some(v) = pair.strip_prefix("action=") {
            action = v.to_string();
        } else if let Some(v) = pair.strip_prefix("device=") {
            if let Ok(id) = v.parse() {
                ids.push(id);
            }
        }
    }
    let can = |p: &str| user.as_ref().is_some_and(|u| u.can(p));
    let mut done = 0;
    let mut skipped = 0;
    for id in &ids {
        let ok = match action.as_str() {
            "advanced-ping" if can("new_graphs.create") => {
                crate::enable_advanced_ping(db, *id).await.unwrap_or(false)
            }
            "disable" if can("devices.edit") => {
                sqlx::query("UPDATE devices SET disabled=TRUE, updated_at=now() WHERE id=$1")
                    .bind(id)
                    .execute(db)
                    .await
                    .is_ok()
            }
            "enable" if can("devices.edit") => {
                sqlx::query("UPDATE devices SET disabled=FALSE, updated_at=now() WHERE id=$1")
                    .bind(id)
                    .execute(db)
                    .await
                    .is_ok()
            }
            "delete" if can("devices.delete") => delete_device(db, *id).await.is_ok(),
            _ => false,
        };
        if ok {
            done += 1;
        } else {
            skipped += 1;
        }
    }
    let msg = format!("Bulk {action}: {done} done, {skipped} skipped.");
    crate::auth::audit(
        db,
        user.as_ref(),
        "",
        "devices_bulk",
        &msg,
        &client_ip(&headers),
    )
    .await;
    Redirect::to(&format!("/admin/devices?msg={}", crate::urlencode(&msg))).into_response()
}

// ---------- Test SNMP / Ping dari form ----------

async fn resolve(hostname: &str, port: u16) -> Result<std::net::SocketAddr, String> {
    if let Ok(ip) = hostname.parse::<std::net::IpAddr>() {
        return Ok(std::net::SocketAddr::new(ip, port));
    }
    tokio::net::lookup_host((hostname, port))
        .await
        .map_err(|e| format!("hostname resolution failed: {e}"))?
        .next()
        .ok_or_else(|| "hostname did not resolve".to_string())
}

fn snmp_target_from_form(form: &HashMap<String, String>) -> Result<SnmpTarget, String> {
    let version = fi(form, "snmp_version", 2);
    if version == 0 {
        return Err("SNMP is set to Not in use".into());
    }
    let v3 = if version == 3 {
        Some(V3Config::new(
            f(form, "snmp_v3_username"),
            AuthProtocol::parse(&f(form, "snmp_v3_auth_protocol")),
            f(form, "snmp_v3_auth_password"),
            PrivProtocol::parse(&f(form, "snmp_v3_priv_protocol")),
            f(form, "snmp_v3_priv_password"),
            f(form, "snmp_v3_context_name"),
        ))
    } else {
        None
    };
    Ok(SnmpTarget {
        addr: std::net::SocketAddr::from(([0, 0, 0, 0], 161)),
        version: version as u8,
        community: f(form, "snmp_community"),
        v3,
        timeout: Duration::from_millis(fi(form, "snmp_timeout_ms", 500).clamp(100, 5000) as u64),
        retries: fi(form, "snmp_retries", 3).clamp(0, 5) as u8,
    })
}

/// Target SNMP dari nilai form saat ini (tanpa Save). Community /
/// password v3 kosong saat edit = pakai yang tersimpan.
async fn target_from_form(
    state: &AppState,
    form: &HashMap<String, String>,
) -> Result<(SnmpTarget, Option<i64>), String> {
    let hostname = f(form, "hostname");
    if hostname.is_empty() {
        return Err("Hostname/IP is empty".into());
    }
    let mut target = snmp_target_from_form(form)?;
    let device_id = f(form, "device_id")
        .parse::<i64>()
        .ok()
        .filter(|id| *id > 0);
    if let (Some(db), Some(id)) = (&state.db, device_id) {
        if target.community.is_empty() {
            target.community = device_community(db, id).await;
        }
        if target.version == 3 {
            if let Some(stored) = device_v3_config(db, id).await {
                let form_cfg = target.v3.take();
                target.v3 = Some(match form_cfg {
                    Some(mut c) => {
                        if c.auth_password.is_empty() {
                            c.auth_password = stored.auth_password.clone();
                        }
                        if c.priv_password.is_empty() {
                            c.priv_password = stored.priv_password.clone();
                        }
                        if c.username.is_empty() {
                            c.username = stored.username.clone();
                        }
                        c
                    }
                    None => stored,
                });
            }
        }
    }
    let port = fi(form, "snmp_port", 161).clamp(1, 65535) as u16;
    target.addr = resolve(&hostname, port).await?;
    Ok((target, device_id))
}

fn format_uptime(ticks: f64) -> String {
    let secs = (ticks / 100.0).max(0.0) as u64;
    let (d, h, m) = (secs / 86_400, (secs % 86_400) / 3_600, (secs % 3_600) / 60);
    if d > 0 {
        format!("{d}d {h}h {m}m")
    } else if h > 0 {
        format!("{h}h {m}m")
    } else {
        format!("{m}m")
    }
}

pub async fn test_snmp(
    State(state): State<AppState>,
    Extension(_user): Extension<Option<CurrentUser>>,
    Json(form): Json<HashMap<String, String>>,
) -> Response {
    let started = std::time::Instant::now();
    let (target, device_id) = match target_from_form(&state, &form).await {
        Ok(v) => v,
        Err(e) => {
            return Json(serde_json::json!({
                "ok": false, "detail": e,
                "elapsed_ms": started.elapsed().as_millis() as u64
            }))
            .into_response();
        }
    };
    let oids: Vec<Vec<u32>> = [
        ".1.3.6.1.2.1.1.1.0",
        ".1.3.6.1.2.1.1.5.0",
        ".1.3.6.1.2.1.1.3.0",
        ".1.3.6.1.2.1.2.1.0",
    ]
    .iter()
    .filter_map(|s| parse_oid(s))
    .collect();
    match target.get_many(&oids).await {
        Ok(map) => {
            let text = |oid: &str| match map.get(oid) {
                Some(SnmpValue::OctetString(s)) => s.trim().to_owned(),
                Some(v) => v.as_f64().map(|n| n.to_string()).unwrap_or_default(),
                None => String::new(),
            };
            let sys_name = text(".1.3.6.1.2.1.1.5.0");
            let sys_descr = text(".1.3.6.1.2.1.1.1.0");
            let uptime = map
                .get(".1.3.6.1.2.1.1.3.0")
                .and_then(|v| v.as_f64())
                .map(format_uptime);
            let interfaces = map
                .get(".1.3.6.1.2.1.2.1.0")
                .and_then(|v| v.as_f64())
                .map(|n| n as i64);
            Json(serde_json::json!({
                "ok": true,
                "detail": format!("sysName={sys_name} sysDescr={sys_descr}"),
                "elapsed_ms": started.elapsed().as_millis() as u64,
                "sys_name": sys_name,
                "sys_descr": sys_descr,
                "uptime": uptime,
                "interfaces": interfaces,
                "create_graphs_url": device_id.map(|id| format!("/admin/devices/{id}/create-graphs")),
            }))
            .into_response()
        }
        Err(e) => Json(serde_json::json!({
            "ok": false, "detail": e,
            "elapsed_ms": started.elapsed().as_millis() as u64
        }))
        .into_response(),
    }
}

/// Validasi OID dari input user: bentuk numerik bertitik, minimal
/// dua arc, arc pertama 0..=2, arc kedua < 40 bila arc pertama < 2.
fn validate_query_oid(raw: &str) -> Result<Vec<u32>, String> {
    let oid = parse_oid(raw).ok_or_else(|| {
        "Invalid OID — use numeric dotted form, e.g. .1.3.6.1.2.1.1.1.0".to_string()
    })?;
    if oid.len() < 2 || oid.len() > 64 {
        return Err("Invalid OID — expected between 2 and 64 numeric arcs".into());
    }
    if oid[0] > 2 || (oid[0] < 2 && oid[1] >= 40) {
        return Err(
            "Invalid OID — first arc must be 0, 1 or 2 (second arc < 40 unless first is 2)".into(),
        );
    }
    Ok(oid)
}

fn snmp_value_display(v: &SnmpValue) -> (&'static str, String) {
    match v {
        SnmpValue::Integer(n) => ("INTEGER", n.to_string()),
        SnmpValue::Counter32(n) => ("Counter32", n.to_string()),
        SnmpValue::Counter64(n) => ("Counter64", n.to_string()),
        SnmpValue::Gauge32(n) => ("Gauge32", n.to_string()),
        SnmpValue::TimeTicks(n) => ("TimeTicks", format!("{n} ({})", format_uptime(*n as f64))),
        SnmpValue::OctetString(s) => ("OCTET STRING", s.trim().to_owned()),
        SnmpValue::Opaque(n) => ("Opaque", n.to_string()),
        SnmpValue::Null => ("NULL", String::new()),
        SnmpValue::NoSuchObject => ("NoSuchObject", String::new()),
        SnmpValue::NoSuchInstance => ("NoSuchInstance", String::new()),
        SnmpValue::EndOfMibView => ("EndOfMibView", String::new()),
        SnmpValue::Other => ("Other", String::new()),
    }
}

const SNMP_QUERY_MAX_ROWS: usize = 100;

/// Query SNMP interaktif dari form device: GET satu OID atau WALK
/// subtree (maks 100 baris). Credential dari form / tersimpan,
/// tidak pernah di-echo atau masuk audit detail.
pub async fn snmp_query(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    headers: HeaderMap,
    Json(form): Json<HashMap<String, String>>,
) -> Response {
    let started = std::time::Instant::now();
    let fail = |detail: String| {
        Json(serde_json::json!({
            "ok": false, "detail": detail, "rows": [],
            "elapsed_ms": started.elapsed().as_millis() as u64
        }))
        .into_response()
    };
    let oid = match validate_query_oid(&f(&form, "query_oid")) {
        Ok(o) => o,
        Err(e) => return fail(e),
    };
    let mode = f(&form, "query_mode").to_lowercase();
    if mode != "get" && mode != "walk" {
        return fail("Mode must be GET or WALK".into());
    }
    let (target, device_id) = match target_from_form(&state, &form).await {
        Ok(v) => v,
        Err(e) => return fail(e),
    };
    // Batas waktu total interaktif: timeout per request tetap dari
    // form, walk dibatasi baris + deadline keseluruhan 20 detik.
    let query = async {
        if mode == "get" {
            let map = target.get_many(std::slice::from_ref(&oid)).await?;
            let rows: Vec<(Vec<u32>, SnmpValue)> = map
                .into_iter()
                .filter_map(|(k, v)| parse_oid(&k).map(|o| (o, v)))
                .collect();
            Ok::<_, String>((rows, false))
        } else {
            target.walk_limited(&oid, SNMP_QUERY_MAX_ROWS).await
        }
    };
    let result = tokio::time::timeout(Duration::from_secs(20), query).await;
    let elapsed_ms = started.elapsed().as_millis() as u64;
    match result {
        Ok(Ok((rows, truncated))) => {
            let json_rows: Vec<_> = rows
                .iter()
                .map(|(o, v)| {
                    let (ty, value) = snmp_value_display(v);
                    serde_json::json!({
                        "oid": oid_to_string(o), "value": value, "type": ty
                    })
                })
                .collect();
            if let Some(db) = &state.db {
                crate::auth::audit(
                    db,
                    user.as_ref(),
                    "",
                    "device_snmp_query",
                    &format!(
                        "device_id={} host={} mode={} oid={} rows={} truncated={}",
                        device_id
                            .map(|i| i.to_string())
                            .unwrap_or_else(|| "-".into()),
                        f(&form, "hostname"),
                        mode,
                        oid_to_string(&oid),
                        json_rows.len(),
                        truncated
                    ),
                    &client_ip(&headers),
                )
                .await;
            }
            Json(serde_json::json!({
                "ok": true, "rows": json_rows, "truncated": truncated,
                "elapsed_ms": elapsed_ms
            }))
            .into_response()
        }
        Ok(Err(e)) => fail(e),
        Err(_) => fail("Query timed out after 20 s — narrow the OID or raise SNMP timeout".into()),
    }
}

pub async fn test_ping(Json(form): Json<HashMap<String, String>>) -> Response {
    let hostname = f(&form, "hostname");
    if hostname.is_empty() {
        return Json(serde_json::json!({"ok": false, "detail": "Hostname/IP is empty"}))
            .into_response();
    }
    let method = fi(&form, "ping_method", 1);
    let timeout_ms = fi(&form, "ping_timeout_ms", 500).clamp(100, 5000) as u64;
    let started = std::time::Instant::now();
    let result: Result<String, String> = match method {
        0 => Err("Ping method is None".into()),
        3 => {
            let port = fi(&form, "ping_port", 80).clamp(1, 65535) as u16;
            match resolve(&hostname, port).await {
                Ok(addr) => tokio::time::timeout(
                    Duration::from_millis(timeout_ms),
                    tokio::net::TcpStream::connect(addr),
                )
                .await
                .map_err(|_| "TCP connect timed out".to_string())
                .and_then(|r| {
                    r.map(|_| format!("TCP {port} open"))
                        .map_err(|e| e.to_string())
                }),
                Err(e) => Err(e),
            }
        }
        2 => {
            let port = fi(&form, "ping_port", 33434).clamp(1, 65535) as u16;
            match resolve(&hostname, port).await {
                Ok(addr) => {
                    // UDP tidak punya handshake: kirim probe, ICMP
                    // port-unreachable (recv error) = host menjawab.
                    let sock = tokio::net::UdpSocket::bind("0.0.0.0:0").await;
                    match sock {
                        Ok(s) => {
                            let _ = s.connect(addr).await;
                            let _ = s.send(b"bidara-ping").await;
                            let mut buf = [0u8; 64];
                            match tokio::time::timeout(
                                Duration::from_millis(timeout_ms),
                                s.recv(&mut buf),
                            )
                            .await
                            {
                                Ok(Ok(_)) => Ok(format!("UDP {port} replied")),
                                Ok(Err(e)) => Ok(format!("host answered (ICMP unreachable: {e})")),
                                Err(_) => Err("UDP probe timed out (no answer)".into()),
                            }
                        }
                        Err(e) => Err(e.to_string()),
                    }
                }
                Err(e) => Err(e),
            }
        }
        _ => {
            // ICMP lewat ping sistem (tanpa raw socket privilege).
            let secs = ((timeout_ms as f64) / 1000.0).ceil().max(1.0) as u64;
            let out = tokio::process::Command::new("ping")
                .args(["-c", "1", "-W", &secs.to_string(), &hostname])
                .output()
                .await;
            match out {
                Ok(o) if o.status.success() => Ok("ICMP echo reply".into()),
                Ok(o) => Err(format!(
                    "ICMP no reply ({})",
                    String::from_utf8_lossy(&o.stdout)
                        .lines()
                        .last()
                        .unwrap_or("unreachable")
                )),
                Err(e) => Err(format!("ping command failed: {e}")),
            }
        }
    };
    let ms = started.elapsed().as_millis();
    match result {
        Ok(detail) => {
            Json(serde_json::json!({"ok": true, "detail": format!("{detail} in {ms} ms")}))
                .into_response()
        }
        Err(e) => Json(serde_json::json!({"ok": false, "detail": e})).into_response(),
    }
}

// ---------- Create Graphs: discovery OID + pembuatan idempoten ----------

/// Item graph hasil discovery. String owned + serde supaya hasil
/// discovery bisa di-cache JSONB di device_discovery_cache dan
/// halaman Create Graphs tampil seketika tanpa query ulang.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct SeriesSpec {
    name: String,
    ds_type: String,
    oid: String,
    /// Pengali formula graph (CDEF): bytes->bits 8, KB->bytes 1024, dll.
    multiplier: Option<f64>,
    label: String,
    #[serde(default)]
    color: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct GraphSpec {
    key: String,
    section: String,
    title: String,
    detail: String,
    graph_template: String,
    series: Vec<SeriesSpec>,
    #[serde(default = "default_true")]
    default_checked: bool,
}

fn spec(
    key: String,
    section: &str,
    title: String,
    detail: String,
    graph_template: &str,
    series: Vec<SeriesSpec>,
) -> GraphSpec {
    GraphSpec {
        key,
        section: section.to_string(),
        title,
        detail,
        graph_template: graph_template.to_string(),
        series,
        default_checked: true,
    }
}

fn ss(name: &str, ds_type: &str, oid: String, multiplier: Option<f64>, label: &str) -> SeriesSpec {
    SeriesSpec {
        name: name.to_string(),
        ds_type: ds_type.to_string(),
        oid,
        multiplier,
        label: label.to_string(),
        color: None,
    }
}

async fn device_target(db: &PgPool, id: i64) -> Result<(DeviceRow, SnmpTarget), String> {
    let dev = load_device(db, id).await.ok_or("device not found")?;
    if dev.snmp_version == 0 {
        return Err("SNMP is disabled on this device".into());
    }
    let addr = resolve(&dev.hostname, dev.snmp_port.clamp(1, 65535) as u16).await?;
    Ok((
        dev.clone(),
        SnmpTarget {
            addr,
            version: dev.snmp_version as u8,
            community: device_community(db, id).await,
            v3: if dev.snmp_version == 3 {
                device_v3_config(db, id).await
            } else {
                None
            },
            timeout: Duration::from_millis(dev.snmp_timeout_ms.clamp(200, 3000) as u64),
            retries: dev.snmp_retries.clamp(0, 3) as u8,
        },
    ))
}

fn walk_map(rows: &[(Vec<u32>, SnmpValue)]) -> HashMap<i64, SnmpValue> {
    rows.iter()
        .filter_map(|(oid, v)| oid.last().map(|i| (*i as i64, v.clone())))
        .collect()
}
fn text_map(rows: &[(Vec<u32>, SnmpValue)]) -> HashMap<i64, String> {
    rows.iter()
        .filter_map(|(oid, v)| match v {
            SnmpValue::OctetString(s) => oid.last().map(|i| (*i as i64, s.trim().to_owned())),
            _ => None,
        })
        .collect()
}

// ---------- Cegatan DNS template: /metrics discovery + test ----------

fn cegatan_url(dev: &DeviceRow) -> String {
    if dev.metrics_url.trim().is_empty() {
        format!("http://{}:8080/metrics", dev.hostname)
    } else {
        dev.metrics_url.trim().to_string()
    }
}

async fn cegatan_token(db: &PgPool, id: i64) -> String {
    let enc: Option<String> =
        sqlx::query_scalar("SELECT COALESCE(metrics_token_enc,'') FROM devices WHERE id=$1")
            .bind(id)
            .fetch_optional(db)
            .await
            .ok()
            .flatten();
    match enc {
        Some(e) if !e.is_empty() => secrets::decrypt(&e).unwrap_or_default(),
        _ => String::new(),
    }
}

/// Scrape Cegatan /metrics (timeout keras 5 dtk). Error tidak pernah
/// memuat URL/token.
async fn fetch_cegatan_metrics(
    url: &str,
    token: &str,
) -> Result<Vec<bidara_core::cegatan::PromSample>, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .connect_timeout(Duration::from_secs(3))
        .build()
        .map_err(|e| format!("http client: {e}"))?;
    let mut req = client.get(url);
    if !token.is_empty() {
        req = req.bearer_auth(token);
    }
    let resp = req.send().await.map_err(|e| {
        if e.is_timeout() {
            "Cegatan metrics timeout after 5 s".to_string()
        } else if e.is_connect() {
            "Cegatan metrics connect failed (host/port/allowlist?)".to_string()
        } else {
            "Cegatan metrics request failed".to_string()
        }
    })?;
    if !resp.status().is_success() {
        return Err(format!(
            "Cegatan metrics HTTP {} (allowlist/token?)",
            resp.status()
        ));
    }
    let body = resp
        .text()
        .await
        .map_err(|_| "Cegatan metrics body read failed".to_string())?;
    let samples = bidara_core::cegatan::parse_prometheus(&body);
    if samples.is_empty() {
        return Err("Cegatan metrics endpoint answered but no Prometheus samples parsed".into());
    }
    Ok(samples)
}

fn cegatan_series(
    values: &std::collections::HashMap<&'static str, f64>,
    keys: &[(&str, &str)],
) -> Vec<SeriesSpec> {
    keys.iter()
        .filter_map(|(key, color)| {
            let metric = bidara_core::cegatan::metric_by_key(key)?;
            values.get(key)?;
            let mut s = ss(
                key,
                metric.ds_type,
                format!("cegatan:{key}"),
                None,
                metric.label_text,
            );
            s.color = Some((*color).to_string());
            Some(s)
        })
        .collect()
}

/// GraphSpec Cegatan dari satu scrape. Hanya metric yang benar-benar
/// ada yang ditawarkan; sisanya jadi catatan unsupported jujur.
fn cegatan_specs(
    dev: &DeviceRow,
    samples: &[bidara_core::cegatan::PromSample],
) -> (Vec<GraphSpec>, Vec<String>) {
    let values = bidara_core::cegatan::catalog_values(samples);
    let desc = &dev.description;
    let section = "Cegatan DNS — QPS / Cache / Health (metrics)";
    let mut specs = Vec::new();
    let mut notes = Vec::new();
    let add = |key: &str,
               title: String,
               detail: &str,
               tpl: &str,
               series: Vec<SeriesSpec>,
               checked: bool,
               specs: &mut Vec<GraphSpec>| {
        if !series.is_empty() {
            let mut sp = spec(key.into(), section, title, detail.into(), tpl, series);
            sp.default_checked = checked;
            specs.push(sp);
        }
    };
    // QPS first, default checked: the key graph.
    add(
        "cegatan:qps",
        format!("{desc} - Cegatan DNS - QPS"),
        "queries/allowed/drops/SERVFAIL per second (counter rate from /metrics)",
        "Cegatan DNS - QPS",
        cegatan_series(
            &values,
            &[
                ("queries", "00CF00"),
                ("allowed", "002A97"),
                ("responses", "FF8000"),
                ("drops", "F51D30"),
                ("servfail", "7C3AED"),
            ],
        ),
        true,
        &mut specs,
    );
    add(
        "cegatan:blocked",
        format!("{desc} - Cegatan DNS - Blocked (CDB)"),
        "CDB spoof-blocked qps + blocked % (only when exporter provides it)",
        "Cegatan DNS - Blocked",
        cegatan_series(
            &values,
            &[("blocked_cdb", "F51D30"), ("blocked_pct", "FF8000")],
        ),
        false,
        &mut specs,
    );
    if !values.contains_key("blocked_cdb") {
        notes.push(
            "Cegatan DNS - Blocked (CDB) qps/%: not in /metrics today \
             (CDB blocked lives in dnstap aggregates; /metrics blocked_total \
             is dnsdist drops, graphed as Drops in the QPS graph)."
                .into(),
        );
    }
    add(
        "cegatan:cache",
        format!("{desc} - Cegatan DNS - Cache"),
        "Unbound cache hits / misses / recursed qps + hit % when exported",
        "Cegatan DNS - Cache",
        cegatan_series(
            &values,
            &[
                ("cache_hits", "00CF00"),
                ("cache_misses", "F51D30"),
                ("recursed", "002A97"),
                ("cache_hit_pct", "FF8000"),
            ],
        ),
        true,
        &mut specs,
    );
    add(
        "cegatan:rcodes",
        format!("{desc} - Cegatan DNS - Response Codes"),
        "SERVFAIL/NXDOMAIN/REFUSED/timeouts qps when exported",
        "Cegatan DNS - Response Codes",
        cegatan_series(
            &values,
            &[
                ("servfail", "F51D30"),
                ("nxdomain", "FF8000"),
                ("refused", "7C3AED"),
                ("timeouts", "002A97"),
            ],
        ),
        false,
        &mut specs,
    );
    for (key, name) in [
        ("nxdomain", "NXDOMAIN"),
        ("refused", "REFUSED"),
        ("timeouts", "timeouts/no-answer"),
        ("latency_avg_ms", "latency avg"),
        ("latency_p95_ms", "latency p95"),
    ] {
        if !values.contains_key(key) {
            notes.push(format!(
                "Cegatan DNS - {name}: not exported by /metrics on this host."
            ));
        }
    }
    add(
        "cegatan:latency",
        format!("{desc} - Cegatan DNS - Latency"),
        "average / p95 latency ms when exported",
        "Cegatan DNS - Latency",
        cegatan_series(
            &values,
            &[("latency_avg_ms", "002A97"), ("latency_p95_ms", "F51D30")],
        ),
        false,
        &mut specs,
    );
    // Query types (dynamic labels, only when exported).
    let qtypes =
        bidara_core::cegatan::labeled_values(samples, "cegatan_dns_queries_by_type_total", "qtype");
    if qtypes.is_empty() {
        notes.push(
            "Cegatan DNS - Query Types (A/AAAA/HTTPS/...): not exported by /metrics on this host."
                .into(),
        );
    } else {
        let palette = ["00CF00", "002A97", "FF8000", "F51D30", "7C3AED", "0E7490"];
        let series = qtypes
            .iter()
            .enumerate()
            .map(|(i, (qtype, _))| {
                let mut s = ss(
                    &format!("qtype_{}", qtype.to_lowercase()),
                    "counter",
                    format!("cegatan:qtype:{qtype}"),
                    None,
                    qtype,
                );
                s.color = Some(palette[i % palette.len()].to_string());
                s
            })
            .collect();
        add(
            "cegatan:qtypes",
            format!("{desc} - Cegatan DNS - Query Types"),
            "queries per second by qtype",
            "Cegatan DNS - Query Types",
            series,
            false,
            &mut specs,
        );
    }
    let downstream = bidara_core::cegatan::labeled_values(
        samples,
        "cegatan_dns_downstream_queries_total",
        "server",
    );
    if downstream.is_empty() {
        notes.push("Cegatan DNS - Downstream backends: per-backend queries not exported by /metrics on this host.".into());
    } else {
        let palette = ["00CF00", "002A97", "FF8000", "F51D30"];
        let series = downstream
            .iter()
            .enumerate()
            .map(|(i, (server, _))| {
                let safe: String = server
                    .chars()
                    .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                    .collect();
                let mut s = ss(
                    &format!("downstream_{safe}"),
                    "counter",
                    format!("cegatan:downstream:{server}"),
                    None,
                    server,
                );
                s.color = Some(palette[i % palette.len()].to_string());
                s
            })
            .collect();
        add(
            "cegatan:downstream",
            format!("{desc} - Cegatan DNS - Downstream"),
            "queries per second per downstream backend",
            "Cegatan DNS - Downstream",
            series,
            false,
            &mut specs,
        );
    }
    add(
        "cegatan:health",
        format!("{desc} - Cegatan DNS - Health"),
        "dnsdist/Unbound/BIRD up, BGP, RTBH routes, CDB entries, sync age",
        "Cegatan DNS - Health",
        cegatan_series(
            &values,
            &[
                ("dnsdist_up", "00CF00"),
                ("unbound_up", "002A97"),
                ("bird_up", "FF8000"),
                ("bgp_established", "7C3AED"),
                ("rtbh_routes", "0E7490"),
                ("cdb_entries", "F51D30"),
                ("sync_age", "64748B"),
            ],
        ),
        true,
        &mut specs,
    );
    add(
        "cegatan:host",
        format!("{desc} - Cegatan DNS - Host Load/RAM/Disk"),
        "load1, RAM used %, disk used % from /metrics (CPU/interface via SNMP below)",
        "Cegatan DNS - Host",
        cegatan_series(
            &values,
            &[
                ("load1", "002A97"),
                ("mem_used_pct", "F51D30"),
                ("disk_used_pct", "FF8000"),
            ],
        ),
        true,
        &mut specs,
    );
    (specs, notes)
}

fn is_cegatan_device(dev: &DeviceRow) -> bool {
    dev.host_template_name == "Cegatan DNS" || !dev.metrics_url.trim().is_empty()
}

/// Test button: scrape twice ~2 s apart so live QPS is shown
/// before Save. Token from form, else stored token.
pub async fn test_cegatan(
    State(state): State<AppState>,
    Json(form): Json<HashMap<String, String>>,
) -> Response {
    let hostname = f(&form, "hostname");
    let mut url = f(&form, "metrics_url");
    if url.is_empty() {
        if hostname.is_empty() {
            return Json(serde_json::json!({"ok": false,
                "detail": "Hostname/IP is empty and no Metrics URL set"}))
            .into_response();
        }
        url = format!("http://{hostname}:8080/metrics");
    }
    let mut token = f(&form, "metrics_token");
    let device_id = f(&form, "device_id").parse::<i64>().ok().filter(|i| *i > 0);
    if token.is_empty() {
        if let (Some(db), Some(id)) = (&state.db, device_id) {
            token = cegatan_token(db, id).await;
        }
    }
    let first = match fetch_cegatan_metrics(&url, &token).await {
        Ok(s) => s,
        Err(e) => {
            return Json(serde_json::json!({"ok": false, "detail": e})).into_response();
        }
    };
    let v1 = bidara_core::cegatan::catalog_values(&first);
    tokio::time::sleep(Duration::from_secs(2)).await;
    let qps = match fetch_cegatan_metrics(&url, &token).await {
        Ok(second) => {
            let v2 = bidara_core::cegatan::catalog_values(&second);
            match (v1.get("queries"), v2.get("queries")) {
                (Some(a), Some(b)) if b >= a => Some((b - a) / 2.0),
                _ => None,
            }
        }
        Err(_) => None,
    };
    let items = v1.len();
    let detail = match qps {
        Some(q) => format!(
            "live QPS {q:.1}, {items} catalog metrics present, \
             dnsdist_up={} unbound_up={}",
            v1.get("dnsdist_up").copied().unwrap_or(-1.0),
            v1.get("unbound_up").copied().unwrap_or(-1.0)
        ),
        None => format!("{items} catalog metrics present (QPS needs the queries counter)"),
    };
    Json(serde_json::json!({"ok": true, "detail": detail, "qps": qps})).into_response()
}

/// Discovery nyata: hanya item yang dijawab device yang ditawarkan.
async fn discover(
    db: &PgPool,
    id: i64,
) -> Result<(DeviceRow, Vec<GraphSpec>, Vec<String>), String> {
    // Cegatan DNS first: QPS specs lead Create Graphs. SNMP items
    // (CPU/RAM/storage/interfaces) follow when SNMP is enabled.
    let dev0 = load_device(db, id).await.ok_or("device not found")?;
    let mut specs: Vec<GraphSpec> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    if is_cegatan_device(&dev0) {
        let token = cegatan_token(db, id).await;
        match fetch_cegatan_metrics(&cegatan_url(&dev0), &token).await {
            Ok(samples) => {
                let (cs, cn) = cegatan_specs(&dev0, &samples);
                specs.extend(cs);
                notes.extend(cn);
            }
            Err(e) => notes.push(format!("Cegatan DNS metrics: {e}")),
        }
    }
    if dev0.snmp_version == 0 {
        if specs.is_empty() {
            return Err("SNMP is disabled and no Cegatan metrics items were discovered".into());
        }
        notes.push("SNMP is set to Not in use: host CPU/interface items need SNMP.".into());
        return Ok((dev0, specs, notes));
    }
    let (dev, target) = device_target(db, id).await?;
    let desc = dev.description.clone();

    // --- Interface (IF-MIB ifTable + ifXTable) ---
    // Error walk pertama disimpan: bila tidak ada item sama sekali,
    // discovery gagal dengan alasan SNMP yang jelas (auth v3 salah,
    // timeout, dst), bukan list kosong tanpa penjelasan.
    let names_result = target.walk(&[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 1]).await;
    let first_walk_error = names_result.as_ref().err().cloned();
    let names = names_result.unwrap_or_default();
    let descrs = target
        .walk(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 2])
        .await
        .unwrap_or_default();
    let aliases = target
        .walk(&[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 18])
        .await
        .unwrap_or_default();
    let oper = walk_map(
        &target
            .walk(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 8])
            .await
            .unwrap_or_default(),
    );
    let speeds = walk_map(
        &target
            .walk(&[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 15])
            .await
            .unwrap_or_default(),
    );
    let mut if_names = text_map(&names);
    if if_names.is_empty() {
        if_names = text_map(&descrs);
    }
    let alias_map = text_map(&aliases);
    let mut idxs: Vec<i64> = if_names.keys().copied().collect();
    idxs.sort_unstable();
    if idxs.is_empty() {
        notes.push("SNMP - Interface Statistics: no interfaces answered (unsupported or SNMP unreachable).".into());
    }
    for &idx in &idxs {
        let name = if_names.get(&idx).cloned().unwrap_or_default();
        let alias = alias_map.get(&idx).cloned().unwrap_or_default();
        let label = if alias.is_empty() || alias == name {
            name.clone()
        } else {
            format!("{name} ({alias})")
        };
        let oper_s = match oper.get(&idx).and_then(|v| v.as_f64()) {
            Some(1.0) => "up",
            Some(2.0) => "down",
            _ => "unknown",
        };
        let speed = speeds
            .get(&idx)
            .and_then(|v| v.as_f64())
            .filter(|s| *s > 0.0)
            .map(|s| format!(", {s:.0} Mbps"))
            .unwrap_or_default();
        specs.push(spec(
            format!("iface:{idx}"),
            "Interfaces — Traffic (SNMP - Interface Statistics)",
            format!("{desc} - Traffic - {label}"),
            format!("ifIndex {idx}, oper {oper_s}{speed}, ifHCInOctets/ifHCOutOctets"),
            "Interface - Traffic (bits/sec)",
            vec![
                ss(
                    "traffic_in",
                    "counter",
                    format!(".1.3.6.1.2.1.31.1.1.1.6.{idx}"),
                    Some(8.0),
                    "Inbound",
                ),
                ss(
                    "traffic_out",
                    "counter",
                    format!(".1.3.6.1.2.1.31.1.1.1.10.{idx}"),
                    Some(8.0),
                    "Outbound",
                ),
            ],
        ));
        specs.push(spec(
            format!("iface_err:{idx}"),
            "Interfaces — Errors/Discards",
            format!("{desc} - Errors - {label}"),
            format!("ifIndex {idx}, ifInErrors/ifOutErrors/ifInDiscards/ifOutDiscards"),
            "Interface - Traffic (bits/sec)",
            vec![
                ss(
                    "errors_in",
                    "counter",
                    format!(".1.3.6.1.2.1.2.2.1.14.{idx}"),
                    None,
                    "Errors In",
                ),
                ss(
                    "errors_out",
                    "counter",
                    format!(".1.3.6.1.2.1.2.2.1.20.{idx}"),
                    None,
                    "Errors Out",
                ),
                ss(
                    "discards_in",
                    "counter",
                    format!(".1.3.6.1.2.1.2.2.1.13.{idx}"),
                    None,
                    "Discards In",
                ),
                ss(
                    "discards_out",
                    "counter",
                    format!(".1.3.6.1.2.1.2.2.1.19.{idx}"),
                    None,
                    "Discards Out",
                ),
            ],
        ));
    }

    for idx in &idxs {
        let name = if_names.get(idx).cloned().unwrap_or_default();
        specs.push(spec(
            format!("iface_status:{idx}"),
            "Interfaces — Status / Speed",
            format!("{desc} - Status - {name}"),
            format!("ifIndex {idx}, ifOperStatus (1=up) + ifHighSpeed (Mbps)"),
            "Interface - Status/Speed",
            vec![
                ss(
                    "oper_status",
                    "gauge",
                    format!(".1.3.6.1.2.1.2.2.1.8.{idx}"),
                    None,
                    "Oper Status",
                ),
                ss(
                    "high_speed",
                    "gauge",
                    format!(".1.3.6.1.2.1.31.1.1.1.15.{idx}"),
                    None,
                    "Speed Mbps",
                ),
            ],
        ));
    }

    // --- CPU: HOST-RESOURCES hrProcessorLoad per CPU ---
    let cpus = walk_map(
        &target
            .walk(&[1, 3, 6, 1, 2, 1, 25, 3, 3, 1, 2])
            .await
            .unwrap_or_default(),
    );
    if cpus.is_empty() {
        notes.push("Host MIB - CPU Utilization: hrProcessorLoad did not answer.".into());
    }
    let mut cpu_idxs: Vec<i64> = cpus.keys().copied().collect();
    cpu_idxs.sort_unstable();
    for (n, idx) in cpu_idxs.iter().enumerate() {
        let cur = cpus.get(idx).and_then(|v| v.as_f64()).unwrap_or(0.0);
        specs.push(spec(
            format!("cpu_hr:{idx}"),
            "System — CPU / Memory / Storage (Host MIB + UCD-SNMP)",
            format!("{desc} - CPU Utilization - CPU {}", n + 1),
            format!("hrProcessorLoad.{idx}, now {cur:.0}%"),
            "Host MIB - CPU Utilization",
            vec![ss(
                "cpu",
                "gauge",
                format!(".1.3.6.1.2.1.25.3.3.1.2.{idx}"),
                None,
                "CPU %",
            )],
        ));
    }

    // --- Storage + RAM: hrStorageTable ---
    let st_descr = text_map(
        &target
            .walk(&[1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 3])
            .await
            .unwrap_or_default(),
    );
    let st_units = walk_map(
        &target
            .walk(&[1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 4])
            .await
            .unwrap_or_default(),
    );
    let st_size = walk_map(
        &target
            .walk(&[1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 5])
            .await
            .unwrap_or_default(),
    );
    let st_used = walk_map(
        &target
            .walk(&[1, 3, 6, 1, 2, 1, 25, 2, 3, 1, 6])
            .await
            .unwrap_or_default(),
    );
    if st_descr.is_empty() {
        notes.push(
            "Host MIB - Available Disk Space / Memory: hrStorageTable did not answer.".into(),
        );
    }
    let mut st_idxs: Vec<i64> = st_descr.keys().copied().collect();
    st_idxs.sort_unstable();
    for idx in st_idxs {
        let name = st_descr.get(&idx).cloned().unwrap_or_default();
        let units = st_units
            .get(&idx)
            .and_then(|v| v.as_f64())
            .filter(|u| *u > 0.0)
            .unwrap_or(1.0);
        let size_b = st_size.get(&idx).and_then(|v| v.as_f64()).unwrap_or(0.0) * units;
        let used_b = st_used.get(&idx).and_then(|v| v.as_f64()).unwrap_or(0.0) * units;
        let is_ram = name.to_lowercase().contains("memory") || name.to_lowercase().contains("ram");
        let (title, tpl) = if is_ram {
            (
                format!("{desc} - Memory Usage - {name}"),
                "Host MIB - Available Disk Space",
            )
        } else {
            (
                format!("{desc} - Disk Space - {name}"),
                "Host MIB - Available Disk Space",
            )
        };
        specs.push(spec(
            format!("storage:{idx}"),
            "System — CPU / Memory / Storage (Host MIB + UCD-SNMP)",
            title,
            format!(
                "hrStorage {name}: used {:.2} GB / {:.2} GB",
                used_b / 1e9,
                size_b / 1e9
            ),
            tpl,
            vec![
                ss(
                    "used",
                    "gauge",
                    format!(".1.3.6.1.2.1.25.2.3.1.6.{idx}"),
                    Some(units),
                    "Used",
                ),
                ss(
                    "size",
                    "gauge",
                    format!(".1.3.6.1.2.1.25.2.3.1.5.{idx}"),
                    Some(units),
                    "Total",
                ),
            ],
        ));
    }

    // --- Skalar sistem: GET batch, hanya yang menjawab numerik ---
    let scalars: Vec<(&str, &str, &str, Vec<SeriesSpec>, &str)> = vec![
        (
            "cpu_ucd",
            "ucd/net - CPU Usage",
            "ssCpuUser/ssCpuSystem/ssCpuIdle (%)",
            vec![
                ss(
                    "cpu_user",
                    "gauge",
                    ".1.3.6.1.4.1.2021.11.9.0".into(),
                    None,
                    "User",
                ),
                ss(
                    "cpu_system",
                    "gauge",
                    ".1.3.6.1.4.1.2021.11.10.0".into(),
                    None,
                    "System",
                ),
                ss(
                    "cpu_idle",
                    "gauge",
                    ".1.3.6.1.4.1.2021.11.11.0".into(),
                    None,
                    "Idle",
                ),
            ],
            "ucd/net - CPU Usage",
        ),
        (
            "mem_ucd",
            "ucd/net - Memory Usage",
            "memTotalReal/memAvailReal (KB)",
            vec![
                ss(
                    "mem_total",
                    "gauge",
                    ".1.3.6.1.4.1.2021.4.5.0".into(),
                    Some(1024.0),
                    "Total",
                ),
                ss(
                    "mem_avail",
                    "gauge",
                    ".1.3.6.1.4.1.2021.4.6.0".into(),
                    Some(1024.0),
                    "Available",
                ),
                ss(
                    "mem_buffer",
                    "gauge",
                    ".1.3.6.1.4.1.2021.4.14.0".into(),
                    Some(1024.0),
                    "Buffers",
                ),
                ss(
                    "mem_cache",
                    "gauge",
                    ".1.3.6.1.4.1.2021.4.15.0".into(),
                    Some(1024.0),
                    "Cache",
                ),
            ],
            "ucd/net - Memory Usage",
        ),
        (
            "load",
            "Load Average",
            "laLoadInt.1/2/3 (1/5/15 min)",
            vec![
                ss(
                    "load1",
                    "gauge",
                    ".1.3.6.1.4.1.2021.10.1.5.1".into(),
                    Some(0.01),
                    "Load 1m",
                ),
                ss(
                    "load5",
                    "gauge",
                    ".1.3.6.1.4.1.2021.10.1.5.2".into(),
                    Some(0.01),
                    "Load 5m",
                ),
                ss(
                    "load15",
                    "gauge",
                    ".1.3.6.1.4.1.2021.10.1.5.3".into(),
                    Some(0.01),
                    "Load 15m",
                ),
            ],
            "ucd/net - CPU Usage",
        ),
        (
            "processes",
            "Processes / Users",
            "hrSystemProcesses + hrSystemNumUsers",
            vec![
                ss(
                    "processes",
                    "gauge",
                    ".1.3.6.1.2.1.25.1.6.0".into(),
                    None,
                    "Processes",
                ),
                ss(
                    "users",
                    "gauge",
                    ".1.3.6.1.2.1.25.1.5.0".into(),
                    None,
                    "Users",
                ),
            ],
            "Host MIB - CPU Utilization",
        ),
        (
            "uptime",
            "Uptime (days)",
            "sysUpTime",
            vec![ss(
                "uptime",
                "gauge",
                ".1.3.6.1.2.1.1.3.0".into(),
                Some(1.0 / 8_640_000.0),
                "Uptime days",
            )],
            "Host MIB - CPU Utilization",
        ),
    ];
    for (key, title_suffix, detail, series, tpl) in scalars {
        let oids: Vec<Vec<u32>> = series.iter().filter_map(|s| parse_oid(&s.oid)).collect();
        let answered = match target.get_many(&oids).await {
            Ok(map) => series
                .iter()
                .filter(|s| map.get(&s.oid).and_then(|v| v.as_f64()).is_some())
                .count(),
            Err(_) => 0,
        };
        if answered == 0 {
            notes.push(format!(
                "{title_suffix}: OID did not answer on this device."
            ));
            continue;
        }
        // Hanya series yang menjawab yang dibuat.
        let map = target.get_many(&oids).await.unwrap_or_default();
        let live: Vec<SeriesSpec> = series
            .into_iter()
            .filter(|s| map.get(&s.oid).and_then(|v| v.as_f64()).is_some())
            .collect();
        specs.push(spec(
            key.to_string(),
            "System — CPU / Memory / Storage (Host MIB + UCD-SNMP)",
            format!("{desc} - {title_suffix}"),
            detail.to_string(),
            tpl,
            live,
        ));
    }

    // --- Sensor suhu LM-SENSORS (Linux) ---
    let temps = walk_map(
        &target
            .walk(&[1, 3, 6, 1, 4, 1, 2021, 13, 16, 2, 1, 3])
            .await
            .unwrap_or_default(),
    );
    let mut t_idxs: Vec<i64> = temps.keys().copied().collect();
    t_idxs.sort_unstable();
    for idx in t_idxs {
        let cur = temps.get(&idx).and_then(|v| v.as_f64()).unwrap_or(0.0);
        specs.push(spec(
            format!("temp:{idx}"),
            "System — CPU / Memory / Storage (Host MIB + UCD-SNMP)",
            format!("{desc} - Temperature - sensor {idx}"),
            format!("lmTempSensorsValue.{idx}, now {:.1} °C", cur / 1000.0),
            "Host MIB - CPU Utilization",
            vec![ss(
                "temperature",
                "gauge",
                format!(".1.3.6.1.4.1.2021.13.16.2.1.3.{idx}"),
                Some(0.001),
                "Temperature °C",
            )],
        ));
    }

    // --- MikroTik RouterOS (MIKROTIK-MIB 14988) + sesi/routing standar ---
    // Hanya item yang dijawab device yang ditawarkan. OID diverifikasi dari
    // MIKROTIK-MIB: wireless .1.1, queues .1.2, health .1.3, hotspot .1.5,
    // DHCP .1.6.1, conntrack .1.22, IPsec .1.20. PPP active memakai
    // CISCO-AAA-SESSION-MIB casnActiveTableEntries yang diimplementasikan
    // RouterOS. BGP/OSPF memakai MIB standar (peer state per peer).
    let mt_scalars: Vec<(&str, &str, &str, Vec<SeriesSpec>)> = vec![
        (
            "mt_health",
            "MikroTik - Health (temperature/voltage/fan)",
            "mtxrHlTemperature/CpuTemperature/Voltage (0.1 unit), FanSpeed1/2 (rpm)",
            vec![
                ss(
                    "temperature",
                    "gauge",
                    ".1.3.6.1.4.1.14988.1.1.3.10.0".into(),
                    Some(0.1),
                    "Temperature °C",
                ),
                ss(
                    "cpu_temperature",
                    "gauge",
                    ".1.3.6.1.4.1.14988.1.1.3.11.0".into(),
                    Some(0.1),
                    "CPU Temperature °C",
                ),
                ss(
                    "voltage",
                    "gauge",
                    ".1.3.6.1.4.1.14988.1.1.3.8.0".into(),
                    Some(0.1),
                    "Voltage V",
                ),
                ss(
                    "fan1",
                    "gauge",
                    ".1.3.6.1.4.1.14988.1.1.3.17.0".into(),
                    None,
                    "Fan1 rpm",
                ),
                ss(
                    "fan2",
                    "gauge",
                    ".1.3.6.1.4.1.14988.1.1.3.18.0".into(),
                    None,
                    "Fan2 rpm",
                ),
            ],
        ),
        (
            "mt_sessions",
            "MikroTik - Sessions (PPP/DHCP/Hotspot/Wireless clients)",
            "PPP active + DHCP leases + hotspot active/hosts + wireless registration count",
            vec![
                ss(
                    "ppp_active",
                    "gauge",
                    ".1.3.6.1.4.1.9.9.150.1.1.1.0".into(),
                    None,
                    "PPP Active",
                ),
                ss(
                    "dhcp_leases",
                    "gauge",
                    ".1.3.6.1.4.1.14988.1.1.6.1.0".into(),
                    None,
                    "DHCP Leases",
                ),
                ss(
                    "hotspot_active",
                    "gauge",
                    ".1.3.6.1.4.1.14988.1.1.5.2.0".into(),
                    None,
                    "Hotspot Active",
                ),
                ss(
                    "hotspot_hosts",
                    "gauge",
                    ".1.3.6.1.4.1.14988.1.1.5.3.0".into(),
                    None,
                    "Hotspot Hosts",
                ),
                ss(
                    "wireless_clients",
                    "gauge",
                    ".1.3.6.1.4.1.14988.1.1.1.4.0".into(),
                    None,
                    "Wireless Clients",
                ),
                ss(
                    "ipsec_sa",
                    "gauge",
                    ".1.3.6.1.4.1.14988.1.1.20.1.0".into(),
                    None,
                    "IPsec IKE SA",
                ),
            ],
        ),
        (
            "mt_conntrack",
            "MikroTik - Firewall Connections (conntrack)",
            "mtxrCtTotalEntries/IP4/IP6",
            vec![
                ss(
                    "ct_total",
                    "gauge",
                    ".1.3.6.1.4.1.14988.1.1.22.1.0".into(),
                    None,
                    "Connections Total",
                ),
                ss(
                    "ct_ipv4",
                    "gauge",
                    ".1.3.6.1.4.1.14988.1.1.22.2.0".into(),
                    None,
                    "Connections IPv4",
                ),
                ss(
                    "ct_ipv6",
                    "gauge",
                    ".1.3.6.1.4.1.14988.1.1.22.3.0".into(),
                    None,
                    "Connections IPv6",
                ),
            ],
        ),
    ];
    for (key, title_suffix, detail, series) in mt_scalars {
        let oids: Vec<Vec<u32>> = series.iter().filter_map(|s| parse_oid(&s.oid)).collect();
        let map = target.get_many(&oids).await.unwrap_or_default();
        let live: Vec<SeriesSpec> = series
            .into_iter()
            .filter(|s| map.get(&s.oid).and_then(|v| v.as_f64()).is_some())
            .collect();
        if live.is_empty() {
            notes.push(format!(
                "{title_suffix}: OID did not answer on this device."
            ));
            continue;
        }
        specs.push(spec(
            key.to_string(),
            "MikroTik — Health / Sessions / Wireless / Queues",
            format!("{desc} - {title_suffix}"),
            detail.to_string(),
            "MikroTik - Health/Sessions",
            live,
        ));
    }

    // Health gauge table RouterOS 7 (mtxrGaugeTable): baris per sensor,
    // nama dari device; voltage/poe dalam 0.1 unit, suhu derajat penuh.
    let gauge_names = text_map(
        &target
            .walk(&[1, 3, 6, 1, 4, 1, 14988, 1, 1, 3, 100, 1, 2])
            .await
            .unwrap_or_default(),
    );
    let gauge_vals = walk_map(
        &target
            .walk(&[1, 3, 6, 1, 4, 1, 14988, 1, 1, 3, 100, 1, 3])
            .await
            .unwrap_or_default(),
    );
    let mut g_idxs: Vec<i64> = gauge_names.keys().copied().collect();
    g_idxs.sort_unstable();
    for idx in g_idxs {
        let name = gauge_names.get(&idx).cloned().unwrap_or_default();
        if name.is_empty() || !gauge_vals.contains_key(&idx) {
            continue;
        }
        let mult = if name.contains("voltage") || name.contains("poe") {
            Some(0.1)
        } else {
            None
        };
        specs.push(spec(
            format!("mt_gauge:{idx}"),
            "MikroTik — Health / Sessions / Wireless / Queues",
            format!("{desc} - MikroTik Health - {name}"),
            format!("mtxrGaugeValue.{idx} ({name})"),
            "MikroTik - Health/Sessions",
            vec![ss(
                "gauge",
                "gauge",
                format!(".1.3.6.1.4.1.14988.1.1.3.100.1.3.{idx}"),
                mult,
                &name,
            )],
        ));
    }

    // Wireless AP table: clients/CCQ/noise per radio.
    let ap_ssid = text_map(
        &target
            .walk(&[1, 3, 6, 1, 4, 1, 14988, 1, 1, 1, 3, 1, 4])
            .await
            .unwrap_or_default(),
    );
    let ap_clients = walk_map(
        &target
            .walk(&[1, 3, 6, 1, 4, 1, 14988, 1, 1, 1, 3, 1, 6])
            .await
            .unwrap_or_default(),
    );
    let mut ap_idxs: Vec<i64> = ap_clients.keys().copied().collect();
    ap_idxs.sort_unstable();
    for idx in ap_idxs {
        let ssid = ap_ssid.get(&idx).cloned().unwrap_or_default();
        specs.push(spec(
            format!("mt_wifi_ap:{idx}"),
            "MikroTik — Health / Sessions / Wireless / Queues",
            format!("{desc} - Wireless AP {idx} {ssid} - Clients/CCQ"),
            "mtxrWlApClientCount/AuthClientCount/OverallTxCCQ/NoiseFloor".into(),
            "MikroTik - Wireless",
            vec![
                ss(
                    "clients",
                    "gauge",
                    format!(".1.3.6.1.4.1.14988.1.1.1.3.1.6.{idx}"),
                    None,
                    "Clients",
                ),
                ss(
                    "auth_clients",
                    "gauge",
                    format!(".1.3.6.1.4.1.14988.1.1.1.3.1.11.{idx}"),
                    None,
                    "Auth Clients",
                ),
                ss(
                    "tx_ccq",
                    "gauge",
                    format!(".1.3.6.1.4.1.14988.1.1.1.3.1.10.{idx}"),
                    None,
                    "TX CCQ %",
                ),
                ss(
                    "noise_floor",
                    "gauge",
                    format!(".1.3.6.1.4.1.14988.1.1.1.3.1.9.{idx}"),
                    None,
                    "Noise Floor dBm",
                ),
            ],
        ));
    }

    // Wireless station/link table: signal/CCQ/rate per link.
    let wl_ssid = text_map(
        &target
            .walk(&[1, 3, 6, 1, 4, 1, 14988, 1, 1, 1, 1, 1, 5])
            .await
            .unwrap_or_default(),
    );
    let wl_strength = walk_map(
        &target
            .walk(&[1, 3, 6, 1, 4, 1, 14988, 1, 1, 1, 1, 1, 4])
            .await
            .unwrap_or_default(),
    );
    let mut wl_idxs: Vec<i64> = wl_strength.keys().copied().collect();
    wl_idxs.sort_unstable();
    for idx in wl_idxs {
        let ssid = wl_ssid.get(&idx).cloned().unwrap_or_default();
        let cur = wl_strength
            .get(&idx)
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0);
        specs.push(spec(
            format!("mt_wifi_link:{idx}"),
            "MikroTik — Health / Sessions / Wireless / Queues",
            format!("{desc} - Wireless Link {idx} {ssid} - Signal/CCQ"),
            format!("mtxrWlStatStrength now {cur:.0} dBm, Tx/Rx CCQ, Tx/Rx rate"),
            "MikroTik - Wireless",
            vec![
                ss(
                    "signal",
                    "gauge",
                    format!(".1.3.6.1.4.1.14988.1.1.1.1.1.4.{idx}"),
                    None,
                    "Signal dBm",
                ),
                ss(
                    "tx_ccq",
                    "gauge",
                    format!(".1.3.6.1.4.1.14988.1.1.1.1.1.9.{idx}"),
                    None,
                    "TX CCQ %",
                ),
                ss(
                    "rx_ccq",
                    "gauge",
                    format!(".1.3.6.1.4.1.14988.1.1.1.1.1.10.{idx}"),
                    None,
                    "RX CCQ %",
                ),
                ss(
                    "tx_rate",
                    "gauge",
                    format!(".1.3.6.1.4.1.14988.1.1.1.1.1.2.{idx}"),
                    None,
                    "TX Rate bps",
                ),
                ss(
                    "rx_rate",
                    "gauge",
                    format!(".1.3.6.1.4.1.14988.1.1.1.1.1.3.{idx}"),
                    None,
                    "RX Rate bps",
                ),
            ],
        ));
    }

    // Queues: simple queue traffic + tree queue traffic.
    let q_names = text_map(
        &target
            .walk(&[1, 3, 6, 1, 4, 1, 14988, 1, 1, 2, 1, 1, 2])
            .await
            .unwrap_or_default(),
    );
    let mut q_idxs: Vec<i64> = q_names.keys().copied().collect();
    q_idxs.sort_unstable();
    for idx in q_idxs {
        let name = q_names.get(&idx).cloned().unwrap_or_default();
        specs.push(spec(
            format!("mt_queue_simple:{idx}"),
            "MikroTik — Health / Sessions / Wireless / Queues",
            format!("{desc} - Queue Simple - {name}"),
            "mtxrQueueSimpleBytesIn/Out (Counter64)".into(),
            "MikroTik - Queues",
            vec![
                ss(
                    "queue_in",
                    "counter",
                    format!(".1.3.6.1.4.1.14988.1.1.2.1.1.8.{idx}"),
                    Some(8.0),
                    "Inbound",
                ),
                ss(
                    "queue_out",
                    "counter",
                    format!(".1.3.6.1.4.1.14988.1.1.2.1.1.9.{idx}"),
                    Some(8.0),
                    "Outbound",
                ),
            ],
        ));
    }
    let qt_names = text_map(
        &target
            .walk(&[1, 3, 6, 1, 4, 1, 14988, 1, 1, 2, 2, 1, 2])
            .await
            .unwrap_or_default(),
    );
    let mut qt_idxs: Vec<i64> = qt_names.keys().copied().collect();
    qt_idxs.sort_unstable();
    for idx in qt_idxs {
        let name = qt_names.get(&idx).cloned().unwrap_or_default();
        specs.push(spec(
            format!("mt_queue_tree:{idx}"),
            "MikroTik — Health / Sessions / Wireless / Queues",
            format!("{desc} - Queue Tree - {name}"),
            "mtxrQueueTreeHCBytes (Counter64)".into(),
            "MikroTik - Queues",
            vec![ss(
                "queue_bytes",
                "counter",
                format!(".1.3.6.1.4.1.14988.1.1.2.2.1.7.{idx}"),
                Some(8.0),
                "Traffic",
            )],
        ));
    }

    // BGP peer state (BGP4-MIB bgpPeerState: 6=established) per peer.
    let bgp = target
        .walk(&[1, 3, 6, 1, 2, 1, 15, 3, 1, 2])
        .await
        .unwrap_or_default();
    for (oid, v) in &bgp {
        if oid.len() < 4 {
            continue;
        }
        let peer = oid[oid.len() - 4..]
            .iter()
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(".");
        let state = v.as_f64().unwrap_or(0.0);
        specs.push(spec(
            format!("bgp_peer:{peer}"),
            "Routing — BGP / OSPF Peers",
            format!("{desc} - BGP Peer {peer} - State"),
            format!("bgpPeerState now {state:.0} (6=established)"),
            "Routing - BGP/OSPF Peers",
            vec![ss(
                "bgp_state",
                "gauge",
                format!(".1.3.6.1.2.1.15.3.1.2.{peer}"),
                None,
                "BGP State",
            )],
        ));
    }
    if bgp.is_empty() {
        notes.push("BGP peers: BGP4-MIB bgpPeerTable did not answer.".into());
    }

    // OSPF neighbor state (OSPF-MIB ospfNbrState: 8=full) per neighbor.
    let ospf = target
        .walk(&[1, 3, 6, 1, 2, 1, 14, 10, 1, 6])
        .await
        .unwrap_or_default();
    for (oid, v) in &ospf {
        if oid.len() < 5 {
            continue;
        }
        let suffix = oid[oid.len() - 5..]
            .iter()
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(".");
        let nbr = oid[oid.len() - 5..oid.len() - 1]
            .iter()
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(".");
        let state = v.as_f64().unwrap_or(0.0);
        specs.push(spec(
            format!("ospf_nbr:{suffix}"),
            "Routing — BGP / OSPF Peers",
            format!("{desc} - OSPF Neighbor {nbr} - State"),
            format!("ospfNbrState now {state:.0} (8=full)"),
            "Routing - BGP/OSPF Peers",
            vec![ss(
                "ospf_state",
                "gauge",
                format!(".1.3.6.1.2.1.14.10.1.6.{suffix}"),
                None,
                "OSPF State",
            )],
        ));
    }
    if ospf.is_empty() {
        notes.push("OSPF neighbors: OSPF-MIB ospfNbrTable did not answer.".into());
    }

    // Kerangka vendor: template Huawei/ZTE memakai MIB standar di atas;
    // OID privat vendor dipetakan saat host nyata pertama di-walk.
    if let Some(tpl_id) = dev.host_template_id {
        let tpl_name: Option<String> =
            sqlx::query_scalar("SELECT name FROM host_templates WHERE id=$1")
                .bind(tpl_id)
                .fetch_optional(db)
                .await
                .ok()
                .flatten();
        match tpl_name.as_deref() {
            Some(n) if n.contains("Huawei") => notes.push(
                "Huawei framework template: standard IF-MIB/Host-MIB items above apply; \
                 Huawei private MIB (1.3.6.1.4.1.2011) CPU/memory/optical mapping is \
                 pending a walk of the first real Huawei host — no unverified OIDs are offered."
                    .into(),
            ),
            Some(n) if n.contains("ZTE") => notes.push(
                "ZTE framework template: standard IF-MIB/Host-MIB items above apply; \
                 ZTE private MIB (1.3.6.1.4.1.3902) CPU/memory/optical mapping is \
                 pending a walk of the first real ZTE host — no unverified OIDs are offered."
                    .into(),
            ),
            _ => {}
        }
    }

    if specs.is_empty() {
        if let Some(e) = first_walk_error {
            return Err(format!("no items discovered — first SNMP walk failed: {e}"));
        }
    }
    Ok((dev, specs, notes))
}

// ---------- Cache discovery: probe saat Save, Create Graphs seketika ----------

/// Hasil probe + discovery terakhir device (tabel
/// device_discovery_cache, migrasi 0022). Diisi saat Save dan saat
/// Refresh/Rediscover; halaman Create Graphs membaca dari sini.
#[derive(Clone, Default)]
struct DiscoveryCache {
    fingerprint: String,
    /// "ok" | "partial" | "error" | "skipped"
    status: String,
    error: String,
    sys_name: String,
    sys_descr: String,
    interface_count: Option<i64>,
    specs: Vec<GraphSpec>,
    notes: Vec<String>,
    discovered_epoch: Option<i64>,
    probed_epoch: Option<i64>,
}

impl DiscoveryCache {
    fn has_specs(&self) -> bool {
        !self.specs.is_empty()
    }
}

/// Fingerprint field yang memengaruhi hasil discovery. Cache hanya
/// valid bila fingerprint tersimpan sama dengan fingerprint device
/// saat ini (hostname/description/template/SNMP/kredensial berubah
/// = cache basi). Kredensial masuk sebagai ciphertext at-rest,
/// tidak pernah plaintext.
fn fingerprint_from_parts(parts: &[String]) -> String {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut h = DefaultHasher::new();
    for part in parts {
        part.hash(&mut h);
        0xffu8.hash(&mut h);
    }
    format!("{:016x}", h.finish())
}

async fn device_fingerprint(db: &PgPool, id: i64) -> Option<String> {
    let r = sqlx::query(
        "SELECT description, hostname, COALESCE(host_template_id,0) AS tpl, \
                snmp_version, snmp_port, COALESCE(snmp_community,'') AS community, \
                COALESCE(snmp_community_enc,'') AS community_enc, \
                snmp_v3_username, snmp_v3_auth_protocol, \
                COALESCE(snmp_v3_auth_password_enc,'') AS v3_auth_enc, \
                snmp_v3_priv_protocol, \
                COALESCE(snmp_v3_priv_password_enc,'') AS v3_priv_enc, \
                snmp_v3_context_name, COALESCE(metrics_url,'') AS metrics_url, \
                COALESCE(metrics_token_enc,'') AS metrics_token_enc \
         FROM devices WHERE id=$1",
    )
    .bind(id)
    .fetch_optional(db)
    .await
    .ok()
    .flatten()?;
    let parts: Vec<String> = vec![
        r.get("description"),
        r.get("hostname"),
        r.get::<i64, _>("tpl").to_string(),
        r.get::<i16, _>("snmp_version").to_string(),
        r.get::<i32, _>("snmp_port").to_string(),
        r.get("community"),
        r.get("community_enc"),
        r.get("snmp_v3_username"),
        r.get("snmp_v3_auth_protocol"),
        r.get("v3_auth_enc"),
        r.get("snmp_v3_priv_protocol"),
        r.get("v3_priv_enc"),
        r.get("snmp_v3_context_name"),
        r.get("metrics_url"),
        r.get("metrics_token_enc"),
    ];
    Some(fingerprint_from_parts(&parts))
}

async fn load_discovery_cache(db: &PgPool, id: i64) -> Option<DiscoveryCache> {
    let r = sqlx::query(
        "SELECT fingerprint, status, error, sys_name, sys_descr, interface_count, \
                specs, notes, \
                extract(epoch FROM discovered_at)::bigint AS discovered_epoch, \
                extract(epoch FROM probed_at)::bigint AS probed_epoch \
         FROM device_discovery_cache WHERE device_id=$1",
    )
    .bind(id)
    .fetch_optional(db)
    .await
    .ok()
    .flatten()?;
    Some(DiscoveryCache {
        fingerprint: r.get("fingerprint"),
        status: r.get("status"),
        error: r.get("error"),
        sys_name: r.get("sys_name"),
        sys_descr: r.get("sys_descr"),
        interface_count: r.get("interface_count"),
        specs: serde_json::from_value(r.get("specs")).unwrap_or_default(),
        notes: serde_json::from_value(r.get("notes")).unwrap_or_default(),
        discovered_epoch: r.get("discovered_epoch"),
        probed_epoch: r.get("probed_epoch"),
    })
}

async fn store_discovery_cache(db: &PgPool, id: i64, c: &DiscoveryCache) {
    let _ = sqlx::query(
        "INSERT INTO device_discovery_cache \
         (device_id, fingerprint, status, error, sys_name, sys_descr, \
          interface_count, item_count, specs, notes, discovered_at, probed_at) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10, \
                 CASE WHEN $11 THEN now() ELSE NULL END, now()) \
         ON CONFLICT (device_id) DO UPDATE SET \
          fingerprint=EXCLUDED.fingerprint, status=EXCLUDED.status, \
          error=EXCLUDED.error, sys_name=EXCLUDED.sys_name, \
          sys_descr=EXCLUDED.sys_descr, \
          interface_count=EXCLUDED.interface_count, \
          item_count=EXCLUDED.item_count, specs=EXCLUDED.specs, \
          notes=EXCLUDED.notes, \
          discovered_at=CASE WHEN $11 THEN now() \
                             ELSE device_discovery_cache.discovered_at END, \
          probed_at=now()",
    )
    .bind(id)
    .bind(&c.fingerprint)
    .bind(&c.status)
    .bind(&c.error)
    .bind(&c.sys_name)
    .bind(&c.sys_descr)
    .bind(c.interface_count)
    .bind(c.specs.len() as i64)
    .bind(serde_json::to_value(&c.specs).unwrap_or_else(|_| serde_json::json!([])))
    .bind(serde_json::to_value(&c.notes).unwrap_or_else(|_| serde_json::json!([])))
    .bind(c.status == "ok")
    .execute(db)
    .await;
}

/// Probe SNMP + discovery penuh sekarang juga, simpan ke cache.
/// Dipakai saat Save device dan Refresh/Rediscover. Tidak pernah
/// menggagalkan save: hasil apa pun (merespon/tidak) dikembalikan
/// sebagai status untuk alert. Specs lama dipertahankan hanya bila
/// fingerprint sama (device tidak berubah), supaya list terakhir
/// tetap bisa dipakai saat refresh sesaat gagal.
async fn probe_and_discover(db: &PgPool, id: i64) -> DiscoveryCache {
    let fingerprint = device_fingerprint(db, id).await.unwrap_or_default();
    let old = load_discovery_cache(db, id).await;
    let retain = old
        .as_ref()
        .filter(|o| o.fingerprint == fingerprint && o.has_specs());
    let mut cache = DiscoveryCache {
        fingerprint: fingerprint.clone(),
        specs: retain.map(|o| o.specs.clone()).unwrap_or_default(),
        notes: retain.map(|o| o.notes.clone()).unwrap_or_default(),
        discovered_epoch: retain.and_then(|o| o.discovered_epoch),
        ..Default::default()
    };
    let Some(dev) = load_device(db, id).await else {
        cache.status = "error".into();
        cache.error = "device not found".into();
        return cache;
    };
    if dev.snmp_version == 0 && !is_cegatan_device(&dev) {
        cache.status = "skipped".into();
        cache.error = "SNMP is set to Not in use on this device".into();
        cache.specs.clear();
        cache.notes.clear();
        store_discovery_cache(db, id, &cache).await;
        return cache;
    }
    if dev.snmp_version == 0 {
        // Cegatan DNS over HTTP only: discovery = /metrics scrape.
        match tokio::time::timeout(Duration::from_secs(30), discover(db, id)).await {
            Ok(Ok((_d, specs, notes))) => {
                cache.specs = specs;
                cache.notes = notes;
                cache.sys_name = "Cegatan DNS".into();
                cache.status = "ok".into();
                cache.error = String::new();
            }
            Ok(Err(e)) => {
                cache.status = "error".into();
                cache.error = e;
            }
            Err(_) => {
                cache.status = "error".into();
                cache.error = "Cegatan metrics discovery timed out".into();
            }
        }
        store_discovery_cache(db, id, &cache).await;
        return load_discovery_cache(db, id).await.unwrap_or(cache);
    }
    // Probe dulu: sysDescr/sysName/uptime/ifNumber.
    let probe = async {
        let (_dev, target) = device_target(db, id).await?;
        let oids: Vec<Vec<u32>> = [
            ".1.3.6.1.2.1.1.1.0",
            ".1.3.6.1.2.1.1.5.0",
            ".1.3.6.1.2.1.1.3.0",
            ".1.3.6.1.2.1.2.1.0",
        ]
        .iter()
        .filter_map(|s| parse_oid(s))
        .collect();
        target.get_many(&oids).await
    };
    let probe_map = match tokio::time::timeout(Duration::from_secs(20), probe).await {
        Ok(Ok(map)) => map,
        Ok(Err(e)) => {
            // Cegatan metrics may still work when SNMP does not.
            if is_cegatan_device(&dev) {
                if let Ok(Ok((_d, specs, notes))) =
                    tokio::time::timeout(Duration::from_secs(30), discover(db, id)).await
                {
                    if !specs.is_empty() {
                        cache.specs = specs;
                        cache.notes = notes;
                        cache.status = "partial".into();
                        cache.error = format!("SNMP probe failed ({e}); Cegatan metrics OK");
                        store_discovery_cache(db, id, &cache).await;
                        return load_discovery_cache(db, id).await.unwrap_or(cache);
                    }
                }
            }
            cache.status = "error".into();
            cache.error = e;
            store_discovery_cache(db, id, &cache).await;
            return cache;
        }
        Err(_) => {
            cache.status = "error".into();
            cache.error = "SNMP probe timed out after 20 s".into();
            store_discovery_cache(db, id, &cache).await;
            return cache;
        }
    };
    let text = |oid: &str| match probe_map.get(oid) {
        Some(SnmpValue::OctetString(s)) => s.trim().to_owned(),
        Some(v) => v.as_f64().map(|n| n.to_string()).unwrap_or_default(),
        None => String::new(),
    };
    cache.sys_name = text(".1.3.6.1.2.1.1.5.0");
    cache.sys_descr = text(".1.3.6.1.2.1.1.1.0");
    cache.interface_count = probe_map
        .get(".1.3.6.1.2.1.2.1.0")
        .and_then(|v| v.as_f64())
        .map(|n| n as i64);
    // Discovery penuh item graph, batas total 90 detik.
    match tokio::time::timeout(Duration::from_secs(90), discover(db, id)).await {
        Ok(Ok((_dev, specs, notes))) => {
            if cache.interface_count.is_none() {
                cache.interface_count =
                    Some(specs.iter().filter(|s| s.key.starts_with("iface:")).count() as i64);
            }
            cache.specs = specs;
            cache.notes = notes;
            cache.status = "ok".into();
            cache.error = String::new();
        }
        Ok(Err(e)) => {
            cache.status = "partial".into();
            cache.error = format!("device answered the probe, but discovery failed: {e}");
        }
        Err(_) => {
            cache.status = "partial".into();
            cache.error = "device answered the probe, but discovery timed out after 90 s".into();
        }
    }
    store_discovery_cache(db, id, &cache).await;
    // Baca ulang supaya timestamp discovered/probed akurat dari DB.
    load_discovery_cache(db, id).await.unwrap_or(cache)
}

/// Epoch detik -> "YYYY-MM-DD HH:MM:SS WIB" (UTC+7, tanpa chrono).
fn fmt_wib(epoch: i64) -> String {
    let t = epoch + 7 * 3600;
    let days = t.div_euclid(86_400);
    let secs = t.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} WIB",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// Alert mencolok hasil probe saat Save / Refresh: hijau merespon
/// (+ tombol Open Create Graphs), orange sebagian, merah tidak
/// merespon + alasan + petunjuk. `saved` = konteks sesudah Save.
fn probe_alert_html(id: i64, c: &DiscoveryCache, saved: bool, can_create_graphs: bool) -> String {
    let prefix = if saved { "Device saved. " } else { "" };
    let open_btn = if can_create_graphs {
        format!(
            " <a class=\"btn-create-graphs probe-alert-btn\" \
             href=\"/admin/devices/{id}/create-graphs\">Open Create Graphs</a>"
        )
    } else {
        String::new()
    };
    match c.status.as_str() {
        "ok" => {
            let sys = if c.sys_name.is_empty() {
                String::new()
            } else {
                format!(" sysName <b>{}</b>.", esc(&c.sys_name))
            };
            let ifaces = c
                .interface_count
                .map(|n| format!("{n} interface(s), "))
                .unwrap_or_default();
            format!(
                "<div class=\"probe-alert probe-alert-ok\" role=\"alert\">\
                 <b>● SNMP responding.</b> {prefix}{sys} Discovery found \
                 {ifaces}{} graph item(s) — Create Graphs opens instantly \
                 from this data.{open_btn}</div>",
                c.specs.len()
            )
        }
        "partial" => format!(
            "<div class=\"probe-alert probe-alert-warn\" role=\"alert\">\
             <b>● SNMP responding, discovery incomplete.</b> {prefix}{} \
             Use Refresh / Rediscover on the Create Graphs page to retry.{}</div>",
            esc(&c.error),
            if c.has_specs() {
                open_btn
            } else {
                String::new()
            }
        ),
        "skipped" => format!(
            "<div class=\"probe-alert probe-alert-warn\" role=\"alert\">\
             <b>● SNMP not queried.</b> {prefix}{}. Set an SNMP version \
             and Save again to run discovery.</div>",
            esc(&c.error)
        ),
        _ => format!(
            "<div class=\"probe-alert probe-alert-bad\" role=\"alert\">\
             <b>● SNMP not responding.</b> {prefix}Reason: {} \
             Check hostname/IP, SNMP version, community or v3 \
             username/auth/privacy credentials and port, then Save \
             again or use Test SNMP below.{}</div>",
            esc(&c.error),
            if c.has_specs() {
                format!(" Showing the last successful discovery list meanwhile.{open_btn}")
            } else {
                String::new()
            }
        ),
    }
}

pub async fn create_graphs_page(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(id): Path<i64>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let Some(db) = &state.db else {
        return Redirect::to("/admin/devices").into_response();
    };
    // Loading page (cache kosong/basi) mengarahkan ke ?refresh=1:
    // probe+discovery dijalankan sekarang, lalu redirect bersih
    // supaya reload tidak query ulang.
    if params.get("refresh").map(|v| v == "1").unwrap_or(false) {
        let _ = probe_and_discover(db, id).await;
        return Redirect::to(&format!("/admin/devices/{id}/create-graphs?refreshed=1"))
            .into_response();
    }
    let Some(dev) = load_device(db, id).await else {
        return (StatusCode::NOT_FOUND, "device not found").into_response();
    };
    let mut msg = params
        .get("msg")
        .map(|m| format!("<div class=\"notice\">{}</div>", esc(m)))
        .unwrap_or_default();
    let cache = load_discovery_cache(db, id).await;
    let fingerprint = device_fingerprint(db, id).await.unwrap_or_default();
    let valid = cache
        .as_ref()
        .filter(|c| !fingerprint.is_empty() && c.fingerprint == fingerprint);
    if params.get("refreshed").map(|v| v == "1").unwrap_or(false) {
        if let Some(c) = valid {
            msg.push_str(&probe_alert_html(id, c, false, false));
        }
    }
    match valid {
        Some(c) if c.has_specs() => {
            // Cache valid: tampil seketika, tanpa query SNMP.
            render_create_graphs(db, &user, &dev, c, &msg).await
        }
        Some(c) => {
            // Probe terakhir gagal / SNMP mati: alert jelas + retry,
            // bukan list kosong diam.
            let body = format!(
                "{msg}{}\
                 <form method=\"post\" action=\"/admin/devices/{id}/create-graphs/refresh\" \
                 class=\"cg-refresh-form\">\
                 <button type=\"submit\" class=\"cg-refresh-btn\">Retry discovery</button> \
                 <a href=\"/admin/devices/{id}/edit\">Back to device form (Test SNMP)</a></form>\
                 <div class=\"save-loading\" hidden role=\"status\">\
                 <span class=\"spinner\" aria-hidden=\"true\"></span>\
                 <span>Querying SNMP discovery — please wait…</span></div>\
                 <script>{}</script>",
                probe_alert_html(id, c, false, false),
                REFRESH_LOADING_JS
            );
            page("Create Graphs", "console", user_of(&user), &body).into_response()
        }
        None => {
            // Belum ada cache (device lama) atau setting berubah:
            // halaman loading jelas, lalu discovery otomatis.
            let reason = if cache.is_none() {
                "No discovery data yet for this device."
            } else {
                "Device settings changed since the last discovery."
            };
            let body = format!(
                "{msg}<div class=\"save-loading\" role=\"status\">\
                 <span class=\"spinner\" aria-hidden=\"true\"></span>\
                 <span>{reason} Querying SNMP discovery for <b>{}</b> ({}) \
                 — please wait…</span></div>\
                 <p class=\"snmp-note\">This runs once; afterwards the list is \
                 cached and opens instantly. \
                 <a href=\"/admin/devices/{id}/create-graphs?refresh=1\">Run discovery now</a></p>\
                 <script>setTimeout(function(){{location.replace(\
                 '/admin/devices/{id}/create-graphs?refresh=1');}},50);</script>",
                esc(&dev.description),
                esc(&dev.hostname)
            );
            page("Create Graphs", "console", user_of(&user), &body).into_response()
        }
    }
}

/// Refresh/Rediscover manual dari halaman Create Graphs.
pub async fn create_graphs_refresh(
    State(state): State<AppState>,
    Extension(_user): Extension<Option<CurrentUser>>,
    Path(id): Path<i64>,
) -> Response {
    let Some(db) = &state.db else {
        return Redirect::to("/admin/devices").into_response();
    };
    let _ = probe_and_discover(db, id).await;
    Redirect::to(&format!("/admin/devices/{id}/create-graphs?refreshed=1")).into_response()
}

const REFRESH_LOADING_JS: &str = r#"
(function(){
  document.querySelectorAll('form.cg-refresh-form').forEach(function(form){
    form.addEventListener('submit',function(){
      var btn=form.querySelector('button[type=submit]');
      if(btn){btn.disabled=true;btn.textContent='Querying SNMP…';}
      var banner=document.querySelector('.save-loading[hidden]');
      if(banner) banner.hidden=false;
    });
  });
})();
"#;

/// Kelompokkan item discovery per kategori: SATU section per
/// kategori (discovery menghasilkan traffic/errors/status bergantian
/// per interface, jadi tanpa grouping section yang sama berulang
/// satu baris-satu section — halaman sangat panjang di MikroTik
/// PPPoE). Urutan section = kemunculan pertama. Di section
/// interface: interface fisik dulu, lalu dinamis/PPPoE, alfabetis.
/// Berlaku sama untuk data cache maupun discovery segar.
fn group_specs(specs: &[GraphSpec]) -> Vec<(String, Vec<GraphSpec>)> {
    let mut groups: Vec<(String, Vec<GraphSpec>)> = Vec::new();
    for sp in specs {
        match groups.iter_mut().find(|(name, _)| name == &sp.section) {
            Some((_, items)) => items.push(sp.clone()),
            None => groups.push((sp.section.clone(), vec![sp.clone()])),
        }
    }
    for (name, items) in &mut groups {
        if name.starts_with("Interfaces") {
            items.sort_by_key(interface_sort_key);
        }
    }
    groups
}

/// Kunci urut interface: (dinamis?, label alfabetis). Label diambil
/// dari judul sesudah " - Traffic - " / " - Errors - " /
/// " - Status - ". Dinamis = nama terbungkus <...> ala RouterOS
/// (<pppoe-...>, <l2tp-...>) atau berawalan pppoe-/l2tp-/pptp-/
/// ovpn-/sstp-.
fn interface_sort_key(sp: &GraphSpec) -> (bool, String) {
    let label = [" - Traffic - ", " - Errors - ", " - Status - "]
        .iter()
        .find_map(|sep| sp.title.split_once(sep).map(|(_, rest)| rest))
        .unwrap_or(&sp.title)
        .trim()
        .to_lowercase();
    let dynamic = label.starts_with('<')
        || [
            "pppoe-", "l2tp-", "pptp-", "ovpn-", "sstp-", "pppoe_", "l2tp_",
        ]
        .iter()
        .any(|prefix| label.starts_with(prefix));
    (dynamic, label)
}

/// Render tabel Create Graphs dari cache discovery (tanpa query).
async fn render_create_graphs(
    db: &PgPool,
    user: &Option<CurrentUser>,
    dev: &DeviceRow,
    cache: &DiscoveryCache,
    msg: &str,
) -> Response {
    let id = dev.id;
    let specs = &cache.specs;
    let notes = &cache.notes;
    // Graph yang sudah ada untuk device ini ditandai.
    let existing: Vec<String> = sqlx::query_scalar("SELECT title FROM graphs WHERE device_id=$1")
        .bind(id)
        .fetch_all(db)
        .await
        .unwrap_or_default();
    let trees: Vec<(i64, String)> = sqlx::query("SELECT id, name FROM graph_trees ORDER BY name")
        .fetch_all(db)
        .await
        .unwrap_or_default()
        .iter()
        .map(|r| (r.get("id"), r.get("name")))
        .collect();
    let when = cache
        .discovered_epoch
        .or(cache.probed_epoch)
        .map(fmt_wib)
        .unwrap_or_else(|| "unknown time".into());
    let stale_note = if cache.status == "ok" {
        String::new()
    } else {
        format!(
            "<div class=\"probe-alert probe-alert-warn\" role=\"alert\">\
             Last probe: {} — list below is the last successful discovery.</div>",
            esc(&cache.error)
        )
    };
    let mut body = format!(
        "{msg}{stale_note}<p>Create graphs for <b>{}</b> ({}) — {} item(s) \
         from SNMP discovery. Already-existing graphs are marked and \
         re-creating them is a no-op (idempotent). Poller starts \
         collecting on the next cycle.</p>\
         <div class=\"cg-discovery-bar\">\
         <span>Discovery data from <b>{when}</b></span>\
         <form method=\"post\" action=\"/admin/devices/{id}/create-graphs/refresh\" \
         class=\"cg-refresh-form\">\
         <button type=\"submit\" class=\"cg-refresh-btn\">Refresh / Rediscover</button></form>\
         </div>\
         <div class=\"save-loading\" hidden role=\"status\">\
         <span class=\"spinner\" aria-hidden=\"true\"></span>\
         <span>Querying SNMP discovery — please wait…</span></div>\
         <form method=\"post\" action=\"/admin/devices/{id}/create-graphs\" id=\"create-graphs-form\">\
         <div class=\"cg-toolbar\">\
         <button type=\"button\" class=\"cg-select\" data-cg-select=\"all\">Select all</button>\
         <button type=\"button\" class=\"cg-select\" data-cg-select=\"none\">Select none</button>\
         <span class=\"cg-count\" id=\"cg-count\"></span></div>",
        esc(&dev.description),
        esc(&dev.hostname),
        specs.len()
    );
    let groups = group_specs(specs);
    let mut section_idx = 0usize;
    for (section, items) in &groups {
        section_idx += 1;
        let _ = write!(
            body,
            "<div class=\"cg-section-head\"><h2>{} <span class=\"cg-section-count\">({} item{})</span></h2>\
             <span class=\"cg-section-actions\">\
             <button type=\"button\" class=\"cg-select\" data-cg-section=\"{section_idx}\" data-cg-select=\"all\">Select all</button>\
             <button type=\"button\" class=\"cg-select\" data-cg-section=\"{section_idx}\" data-cg-select=\"none\">Select none</button>\
             </span></div>\
             <div class=\"cg-table-wrap\"><table class=\"data cg-table\">\
             <thead><tr><th class=\"cg-check-col\" aria-label=\"Select\"></th>\
             <th>Graph title</th><th>Detail / OID</th><th class=\"cg-status-col\">Status</th></tr></thead><tbody>",
            esc(section),
            items.len(),
            if items.len() == 1 { "" } else { "s" }
        );
        for sp in items {
            let exists = existing.iter().any(|t| t == &sp.title);
            let _ = write!(
            body,
            "<tr><td class=\"cg-check-col\">\
             <input type=\"checkbox\" name=\"item\" value=\"{}\" data-cg-section=\"{section_idx}\"{} \
             aria-label=\"Select {}\"></td>\
             <td class=\"cg-title\">{}</td>\
             <td class=\"cg-detail\">{}</td>\
             <td class=\"cg-status-col\"><span class=\"cg-badge {}\">{}</span></td></tr>",
            esc(&sp.key),
            if exists || !sp.default_checked { "" } else { " checked" },
            esc(&sp.title),
            esc(&sp.title),
            esc(&sp.detail),
            if exists { "cg-badge-exists" } else { "cg-badge-new" },
            if exists { "already exists" } else { "new" }
        );
        }
        body.push_str("</tbody></table></div>");
    }
    if !notes.is_empty() {
        body.push_str("<h2>Not supported / no answer on this device</h2><ul>");
        for n in notes {
            let _ = write!(body, "<li>{}</li>", esc(n));
        }
        body.push_str("</ul>");
    }
    body.push_str("<div class=\"row\"><label>Add created graphs to tree</label><select name=\"tree_id\"><option value=\"\">(none)</option>");
    for (tid, name) in &trees {
        let _ = write!(body, "<option value=\"{tid}\">{}</option>", esc(name));
    }
    body.push_str(
        "</select></div><div class=\"row\"><label></label>\
         <input type=\"submit\" value=\"Create selected graphs\"> \
         <a href=\"/admin/devices\">Back to Devices</a></div></form>\
         <script>(function(){\
         var boxes=function(sec){return Array.prototype.slice.call(document.querySelectorAll(\
         'input[name=item]'+(sec?'[data-cg-section=\"'+sec+'\"]':'')));};\
         var count=function(){var all=boxes(null);var n=all.filter(function(b){return b.checked;}).length;\
         var el=document.getElementById('cg-count');if(el)el.textContent=n+' of '+all.length+' selected';};\
         document.querySelectorAll('[data-cg-select]').forEach(function(btn){\
         btn.addEventListener('click',function(){var on=btn.getAttribute('data-cg-select')==='all';\
         boxes(btn.getAttribute('data-cg-section')).forEach(function(b){b.checked=on;});count();});});\
         boxes(null).forEach(function(b){b.addEventListener('change',count);});count();})();</script>",
    );
    let _ = write!(body, "<script>{REFRESH_LOADING_JS}</script>");
    page("Create Graphs", "console", user_of(user), &body).into_response()
}

async fn ensure_cdef_multiplier(db: &PgPool, mult: f64) -> Option<i64> {
    if (mult - 8.0).abs() < f64::EPSILON {
        if let Ok(Some(id)) = sqlx::query_scalar::<_, i64>(
            "SELECT id FROM cdefs WHERE name='Turn Bytes into Bits' ORDER BY id LIMIT 1",
        )
        .fetch_optional(db)
        .await
        {
            return Some(id);
        }
    }
    let name = format!("Bidara multiply by {mult}");
    if let Ok(Some(id)) =
        sqlx::query_scalar::<_, i64>("SELECT id FROM cdefs WHERE name=$1 ORDER BY id LIMIT 1")
            .bind(&name)
            .fetch_optional(db)
            .await
    {
        return Some(id);
    }
    let items = serde_json::json!([
        {"type": 4, "value": "CURRENT_DATA_SOURCE", "sequence": 1},
        {"type": 6, "value": mult.to_string(), "sequence": 2},
        {"type": 2, "value": "3", "sequence": 3}
    ]);
    sqlx::query_scalar("INSERT INTO cdefs (name, items) VALUES ($1,$2) RETURNING id")
        .bind(&name)
        .bind(items)
        .fetch_one(db)
        .await
        .ok()
}

/// Buat satu graph + data source + series + poller item secara
/// idempoten (kunci: device + judul graph; data source per judul).
async fn create_one_graph(
    db: &PgPool,
    dev: &DeviceRow,
    sp: &GraphSpec,
    tree_id: Option<i64>,
) -> Result<(i64, bool), String> {
    let existing: Option<i64> = sqlx::query_scalar(
        "SELECT id FROM graphs WHERE device_id=$1 AND title=$2 ORDER BY id LIMIT 1",
    )
    .bind(dev.id)
    .bind(&sp.title)
    .fetch_optional(db)
    .await
    .map_err(|e| e.to_string())?;
    // Graph sudah ada: tetap lanjut memastikan data source/series/
    // poller item-nya ada (repair graph lama tanpa poller item),
    // graph_items tidak diduplikasi.
    let existing_graph = existing;
    let graph_template_id: Option<i64> =
        sqlx::query_scalar("SELECT id FROM graph_templates WHERE name=$1 ORDER BY id LIMIT 1")
            .bind(&sp.graph_template)
            .fetch_optional(db)
            .await
            .ok()
            .flatten();
    let is_cegatan = sp.series.iter().all(|s| s.oid.starts_with("cegatan:"));
    let input_method_name = if is_cegatan {
        "Get Cegatan DNS Metrics (HTTP)"
    } else {
        "Get SNMP Data"
    };
    let input_method_id: Option<i64> =
        sqlx::query_scalar("SELECT id FROM data_input_methods WHERE name=$1 ORDER BY id LIMIT 1")
            .bind(input_method_name)
            .fetch_optional(db)
            .await
            .ok()
            .flatten();

    // Data source per graph (name_cache = judul).
    let ds_id: i64 = match sqlx::query_scalar::<_, i64>(
        "SELECT id FROM data_sources WHERE device_id=$1 AND name_cache=$2 ORDER BY id LIMIT 1",
    )
    .bind(dev.id)
    .bind(&sp.title)
    .fetch_optional(db)
    .await
    .map_err(|e| e.to_string())?
    {
        Some(id) => id,
        None => sqlx::query_scalar(
            "INSERT INTO data_sources (device_id, data_input_method_id, name, name_cache, \
             active, step_secs) VALUES ($1,$2,$3,$3,true,60) RETURNING id",
        )
        .bind(dev.id)
        .bind(input_method_id)
        .bind(&sp.title)
        .fetch_one(db)
        .await
        .map_err(|e| e.to_string())?,
    };

    let mut series_ids: Vec<(i64, &SeriesSpec)> = Vec::new();
    for s in &sp.series {
        let sid: i64 = match sqlx::query_scalar::<_, i64>(
            "SELECT id FROM series WHERE data_source_id=$1 AND name=$2 ORDER BY id LIMIT 1",
        )
        .bind(ds_id)
        .bind(&s.name)
        .fetch_optional(db)
        .await
        .map_err(|e| e.to_string())?
        {
            Some(id) => id,
            None => sqlx::query_scalar(
                "INSERT INTO series (device_id, data_input_method_id, name, ds_type, \
                 heartbeat_secs, active, data_source_id, legacy_data_source_id, poll_arg1) \
                 VALUES ($1,$2,$3,$4,120,true,$5,-$5,$6) RETURNING id",
            )
            .bind(dev.id)
            .bind(input_method_id)
            .bind(&s.name)
            .bind(&s.ds_type)
            .bind(ds_id)
            .bind(&s.oid)
            .fetch_one(db)
            .await
            .map_err(|e| e.to_string())?,
        };
        // Poller item: SNMP action 0, Cegatan metrics action 3.
        // Idempoten per (ds, series name, action).
        // legacy_data_source_id DS lokal = -ds_id: ruang legacy_id impor
        // Cacti tumpang tindih dengan id DS lokal, memakai +ds_id membuat
        // item ini menimpa poller item impor (bug graph tanpa data).
        sqlx::query(
            "INSERT INTO poller_items (legacy_data_source_id, data_source_id, device_id, \
             action, hostname, rrd_name, rrd_step, arg1) VALUES (-$1,$1,$2,$6,$3,$4,60,$5) \
             ON CONFLICT (legacy_data_source_id, rrd_name, action) \
             DO UPDATE SET arg1=EXCLUDED.arg1, hostname=EXCLUDED.hostname, \
             device_id=EXCLUDED.device_id, data_source_id=EXCLUDED.data_source_id",
        )
        .bind(ds_id)
        .bind(dev.id)
        .bind(&dev.hostname)
        .bind(&s.name)
        .bind(&s.oid)
        .bind(if s.oid.starts_with("cegatan:") {
            3i16
        } else {
            0i16
        })
        .execute(db)
        .await
        .map_err(|e| e.to_string())?;
        series_ids.push((sid, s));
    }

    let graph_id: i64 = match existing_graph {
        Some(gid) => gid,
        None => sqlx::query_scalar(
            "INSERT INTO graphs (device_id, graph_template_id, title) VALUES ($1,$2,$3) RETURNING id",
        )
        .bind(dev.id)
        .bind(graph_template_id)
        .bind(&sp.title)
        .fetch_one(db)
        .await
        .map_err(|e| e.to_string())?,
    };
    if existing_graph.is_some() {
        return Ok((graph_id, false));
    }

    let colors = ["00CF00", "002A97", "FF8000", "F51D30"];
    let mut seq = 1i32;
    for (i, (sid, s)) in series_ids.iter().enumerate() {
        let cdef_id = match s.multiplier {
            Some(m) if (m - 1.0).abs() > f64::EPSILON => ensure_cdef_multiplier(db, m).await,
            _ => None,
        };
        // Area series pertama (download hijau), line berikutnya
        // (upload biru), legend current/average/maximum di bawah.
        let item_type: i16 = if i == 0 { 4 } else { 7 };
        sqlx::query(
            "INSERT INTO graph_items (graph_id, graph_template_id, series_id, cdef_id, \
             item_type, color_hex, text_format, sequence) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
        )
        .bind(graph_id)
        .bind(graph_template_id)
        .bind(sid)
        .bind(cdef_id)
        .bind(item_type)
        .bind(
            s.color
                .clone()
                .unwrap_or_else(|| colors[i % colors.len()].to_string()),
        )
        .bind(&s.label)
        .bind(seq)
        .execute(db)
        .await
        .map_err(|e| e.to_string())?;
        seq += 1;
        for label in ["Current:", "Average:", "Maximum:"] {
            sqlx::query(
                "INSERT INTO graph_items (graph_id, graph_template_id, series_id, cdef_id, \
                 item_type, text_format, sequence) VALUES ($1,$2,$3,$4,9,$5,$6)",
            )
            .bind(graph_id)
            .bind(graph_template_id)
            .bind(sid)
            .bind(cdef_id)
            .bind(label)
            .bind(seq)
            .execute(db)
            .await
            .map_err(|e| e.to_string())?;
            seq += 1;
        }
    }

    if let Some(tree_id) = tree_id {
        let pos: String = sqlx::query_scalar(
            "SELECT COALESCE(max(position),'') FROM graph_tree_items WHERE tree_id=$1",
        )
        .bind(tree_id)
        .fetch_one(db)
        .await
        .unwrap_or_default();
        let _ = sqlx::query(
            "INSERT INTO graph_tree_items (tree_id, title, graph_id, device_id, position) \
             VALUES ($1,$2,$3,$4,$5)",
        )
        .bind(tree_id)
        .bind(&sp.title)
        .bind(graph_id)
        .bind(dev.id)
        .bind(format!("{pos}z"))
        .execute(db)
        .await;
    }
    Ok((graph_id, true))
}

pub async fn create_graphs_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(id): Path<i64>,
    body: String,
) -> Response {
    let Some(db) = &state.db else {
        return Redirect::to("/admin/devices").into_response();
    };
    let mut keys: Vec<String> = Vec::new();
    let mut tree_id: Option<i64> = None;
    for pair in body.split('&') {
        if let Some(v) = pair.strip_prefix("item=") {
            keys.push(urldecode(v));
        } else if let Some(v) = pair.strip_prefix("tree_id=") {
            tree_id = v.parse().ok();
        }
    }
    // Item dari cache discovery yang sama dengan yang user lihat;
    // hanya query ulang bila cache kosong/basi.
    let Some(dev) = load_device(db, id).await else {
        return (StatusCode::NOT_FOUND, "device not found").into_response();
    };
    let fingerprint = device_fingerprint(db, id).await.unwrap_or_default();
    let cache = match load_discovery_cache(db, id).await {
        Some(c) if c.fingerprint == fingerprint && c.has_specs() => c,
        _ => probe_and_discover(db, id).await,
    };
    if !cache.has_specs() {
        return Redirect::to(&format!(
            "/admin/devices/{id}/create-graphs?msg={}",
            crate::urlencode(&format!("Discovery failed: {}", cache.error))
        ))
        .into_response();
    }
    let specs = cache.specs;
    let mut created: Vec<(i64, String)> = Vec::new();
    let mut skipped = 0;
    let mut failed: Vec<String> = Vec::new();
    for key in &keys {
        match specs.iter().find(|s| &s.key == key) {
            Some(sp) => match create_one_graph(db, &dev, sp, tree_id).await {
                Ok((gid, true)) => created.push((gid, sp.title.clone())),
                Ok((_, false)) => skipped += 1,
                Err(e) => failed.push(format!("{}: {e}", sp.title)),
            },
            None => skipped += 1,
        }
    }
    crate::auth::audit(
        db,
        user.as_ref(),
        "",
        "device_create_graphs",
        &format!(
            "device {id}: {} created, {skipped} skipped, {} failed",
            created.len(),
            failed.len()
        ),
        &client_ip(&headers),
    )
    .await;
    let mut html = format!(
        "<p>Created {} graph(s), {skipped} already existed/skipped. \
         Poller collects on the next cycle (within a minute).</p><ul>",
        created.len()
    );
    for (gid, title) in &created {
        let _ = write!(
            html,
            "<li><a href=\"/graphs/{gid}\">{}</a></li>",
            esc(title)
        );
    }
    html.push_str("</ul>");
    for f in &failed {
        let _ = write!(html, "<div class=\"error\">{}</div>", esc(f));
    }
    let _ = write!(
        html,
        "<p><a href=\"/admin/devices/{id}/create-graphs\">Create more graphs</a> · \
         <a href=\"/graphs?device_id={id}\">View device graphs</a> · \
         <a href=\"/admin/devices\">Devices</a></p>"
    );
    page("Create Graphs", "console", user_of(&user), &html).into_response()
}

fn urldecode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                out.push(u8::from_str_radix(hex, 16).unwrap_or(b'%'));
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ACL client: halaman create-graphs hanya device dalam ACL-nya
// (permission new_graphs.create tetap syarat utama di middleware).
pub fn acl_allows(user: &Option<CurrentUser>, device_id: i64) -> bool {
    match acl_of(user) {
        None => true,
        Some(ids) => ids.contains(&device_id),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        cegatan_specs, create_graphs_bar, create_one_graph, device_form_html,
        fingerprint_from_parts, fmt_wib, format_uptime, group_specs, probe_alert_html,
        snmp_value_display, spec, ss, validate_query_oid, DeviceRow, DiscoveryCache, GraphSpec,
        SeriesSpec,
    };
    use bidara_poller::snmp::SnmpValue;

    #[test]
    fn cegatan_specs_qps_first_and_honest_notes() {
        let dev = DeviceRow {
            id: 1,
            description: "NS-TEST".into(),
            hostname: "dns.example".into(),
            host_template_id: None,
            snmp_version: 0,
            snmp_port: 161,
            snmp_timeout_ms: 1000,
            snmp_retries: 1,
            snmp_max_oid: 10,
            availability_method: 0,
            ping_method: None,
            ping_port: None,
            ping_timeout_ms: 1000,
            ping_retries: 1,
            notes: String::new(),
            disabled: false,
            has_community: false,
            v3_username: String::new(),
            v3_auth_protocol: String::new(),
            v3_priv_protocol: String::new(),
            v3_context_name: String::new(),
            has_v3_auth: false,
            has_v3_priv: false,
            metrics_url: String::new(),
            has_metrics_token: false,
            host_template_name: "Cegatan DNS".into(),
        };
        let samples = bidara_core::cegatan::parse_prometheus(
            "cegatan_dns_queries_total{component=\"dnsdist\"} 1000\n\
             cegatan_dns_allowed_total{component=\"dnsdist\"} 900\n\
             cegatan_dns_blocked_total{component=\"dnsdist\"} 3\n\
             cegatan_dns_cache_hits_total{component=\"unbound\"} 700\n\
             cegatan_dnsdist_up 1\ncegatan_unbound_up 1\n\
             cegatan_system_load1 0.5\ncegatan_system_mem_used_pct 40\n",
        );
        let (specs, notes) = cegatan_specs(&dev, &samples);
        assert_eq!(specs[0].key, "cegatan:qps");
        assert!(specs[0].default_checked);
        assert_eq!(specs[0].series[0].oid, "cegatan:queries");
        assert!(specs.iter().all(|s| !s.title.contains("Blocked (CDB)")));
        assert!(notes.iter().any(|n| n.contains("Blocked (CDB)")));
        assert!(notes.iter().any(|n| n.contains("NXDOMAIN")));
        assert!(notes.iter().any(|n| n.contains("Query Types")));
    }

    #[test]
    fn create_graphs_disabled_before_save() {
        let html = create_graphs_bar(None, true);
        assert!(html.contains("disabled"));
        assert!(html.contains("Save the device first"));
        assert!(!html.contains("/create-graphs\""));
    }

    #[test]
    fn create_graphs_active_after_save() {
        let html = create_graphs_bar(Some(42), true);
        assert!(html.contains("href=\"/admin/devices/42/create-graphs\""));
        assert!(!html.contains("disabled"));
    }

    #[test]
    fn create_graphs_hidden_without_permission() {
        assert!(create_graphs_bar(Some(42), false).is_empty());
        assert!(create_graphs_bar(None, false).is_empty());
    }

    #[test]
    fn query_oid_validation() {
        assert_eq!(
            validate_query_oid(".1.3.6.1.2.1.1.1.0").unwrap(),
            vec![1, 3, 6, 1, 2, 1, 1, 1, 0]
        );
        assert!(validate_query_oid("1.3.6.1").is_ok());
        assert!(validate_query_oid("").is_err());
        assert!(validate_query_oid("sysDescr").is_err());
        assert!(validate_query_oid(".1").is_err());
        assert!(validate_query_oid(".3.6.1").is_err());
        assert!(validate_query_oid(".1.40.1").is_err());
        assert!(validate_query_oid(".1.3.6.1.2.1.1.1.0; rm").is_err());
    }

    #[test]
    fn snmp_value_and_uptime_format() {
        assert_eq!(
            snmp_value_display(&SnmpValue::Counter64(123)),
            ("Counter64", "123".to_string())
        );
        assert_eq!(
            snmp_value_display(&SnmpValue::OctetString(" RouterOS ".into())),
            ("OCTET STRING", "RouterOS".to_string())
        );
        assert_eq!(format_uptime(8_640_000.0), "1d 0h 0m");
        assert_eq!(format_uptime(360_000.0), "1h 0m");
    }

    #[test]
    fn discovery_fingerprint_stable_and_sensitive() {
        let a = vec![
            "ADITYA".to_string(),
            "10.0.0.1".to_string(),
            "2".to_string(),
        ];
        assert_eq!(
            fingerprint_from_parts(&a),
            fingerprint_from_parts(&a.clone())
        );
        let mut b = a.clone();
        b[1] = "10.0.0.2".to_string();
        assert_ne!(fingerprint_from_parts(&a), fingerprint_from_parts(&b));
        // Batas antar-field tidak ambigu: ["ab","c"] != ["a","bc"].
        assert_ne!(
            fingerprint_from_parts(&["ab".into(), "c".into()]),
            fingerprint_from_parts(&["a".into(), "bc".into()])
        );
    }

    #[test]
    fn discovery_specs_json_roundtrip() {
        let specs = vec![spec(
            "iface:4".into(),
            "Interfaces — Traffic (SNMP - Interface Statistics)",
            "ADITYA - Traffic - ether4".into(),
            "ifIndex 4".into(),
            "Interface - Traffic (bits/sec)",
            vec![ss(
                "traffic_in",
                "counter",
                ".1.3.6.1.2.1.31.1.1.1.6.4".into(),
                Some(8.0),
                "Inbound",
            )],
        )];
        let json = serde_json::to_value(&specs).unwrap();
        let back: Vec<GraphSpec> = serde_json::from_value(json).unwrap();
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].key, "iface:4");
        assert_eq!(back[0].series[0].oid, ".1.3.6.1.2.1.31.1.1.1.6.4");
        assert_eq!(back[0].series[0].multiplier, Some(8.0));
    }

    #[test]
    fn probe_alert_ok_and_bad() {
        let ok = DiscoveryCache {
            status: "ok".into(),
            sys_name: "ADITYA".into(),
            interface_count: Some(12),
            specs: vec![spec(
                "iface:1".into(),
                "S",
                "T".into(),
                "D".into(),
                "Interface - Traffic (bits/sec)",
                vec![],
            )],
            ..Default::default()
        };
        let html = probe_alert_html(37, &ok, true, true);
        assert!(html.contains("SNMP responding"));
        assert!(html.contains("Device saved."));
        assert!(html.contains("12 interface(s)"));
        assert!(html.contains("/admin/devices/37/create-graphs"));
        let bad = DiscoveryCache {
            status: "error".into(),
            error: "timeout".into(),
            ..Default::default()
        };
        let html = probe_alert_html(37, &bad, true, true);
        assert!(html.contains("SNMP not responding"));
        assert!(html.contains("timeout"));
        assert!(!html.contains("Open Create Graphs"));
    }

    #[test]
    fn fmt_wib_known_epoch() {
        // Epoch yang sama dengan test api::fmt_ts: 17:53:40 WIB.
        assert_eq!(fmt_wib(1_797_936_820), "2026-12-22 17:53:40 WIB");
    }

    #[test]
    fn device_form_has_save_loading() {
        let html = device_form_html(None, &[], "", false, true);
        assert!(html.contains("id=\"save-loading\""));
        assert!(html.contains("Saving device and querying SNMP discovery"));
        assert!(html.contains("Saving & querying SNMP"));
        assert!(html.contains("id=\"save-device\""));
    }

    #[test]
    fn group_specs_one_section_per_category() {
        // Discovery MikroTik: traffic/errors/status bergantian per
        // interface — grouping harus jadi satu section per kategori,
        // fisik dulu lalu PPPoE alfabetis.
        let mk = |key: &str, section: &str, title: &str| {
            spec(key.into(), section, title.into(), "d".into(), "T", vec![])
        };
        let specs = vec![
            mk(
                "iface:9",
                "Interfaces — Traffic (SNMP - Interface Statistics)",
                "ADITYA - Traffic - <pppoe-zeta>",
            ),
            mk(
                "iface_err:9",
                "Interfaces — Errors/Discards",
                "ADITYA - Errors - <pppoe-zeta>",
            ),
            mk(
                "iface:2",
                "Interfaces — Traffic (SNMP - Interface Statistics)",
                "ADITYA - Traffic - ether2",
            ),
            mk(
                "iface_err:2",
                "Interfaces — Errors/Discards",
                "ADITYA - Errors - ether2",
            ),
            mk(
                "iface:1",
                "Interfaces — Traffic (SNMP - Interface Statistics)",
                "ADITYA - Traffic - ether1",
            ),
            mk(
                "iface:8",
                "Interfaces — Traffic (SNMP - Interface Statistics)",
                "ADITYA - Traffic - <pppoe-alpha>",
            ),
            mk(
                "cpu:0",
                "System — CPU / Memory / Storage (Host MIB + UCD-SNMP)",
                "ADITYA - CPU 0",
            ),
        ];
        let groups = group_specs(&specs);
        assert_eq!(groups.len(), 3);
        assert_eq!(groups[0].1.len(), 4);
        assert_eq!(groups[1].1.len(), 2);
        let titles: Vec<&str> = groups[0].1.iter().map(|s| s.title.as_str()).collect();
        assert_eq!(
            titles,
            vec![
                "ADITYA - Traffic - ether1",
                "ADITYA - Traffic - ether2",
                "ADITYA - Traffic - <pppoe-alpha>",
                "ADITYA - Traffic - <pppoe-zeta>",
            ]
        );
    }

    #[test]
    fn device_form_has_snmp_query_test() {
        let html = device_form_html(None, &[], "", false, true);
        assert!(html.contains("SNMP Query Test"));
        assert!(html.contains("id=\"snmp-query-oid\""));
        assert!(html.contains("value=\".1.3.6.1.2.1.1.1.0\""));
        assert!(html.contains("id=\"snmp-query-run\""));
        assert!(html.contains("/admin/devices/snmp-query"));
        assert!(html.contains("Open Create Graphs"));
    }

    /// Regresi: DS lokal yang id-nya sama dengan legacy_id DS impor
    /// tidak boleh menimpa poller item impor; graph baru wajib punya
    /// poller item sendiri (legacy negatif).
    #[tokio::test]
    #[ignore = "butuh DATABASE_URL"]
    async fn create_graph_legacy_collision_keeps_both_poller_items() {
        let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
        let db = sqlx::PgPool::connect(&url).await.unwrap();
        let tag = format!("legacy-collision-{}", std::process::id());
        let dev_id: i64 = sqlx::query_scalar(
            "INSERT INTO devices (description, hostname) VALUES ($1,'10.0.0.99') RETURNING id",
        )
        .bind(&tag)
        .fetch_one(&db)
        .await
        .unwrap();
        let title = format!("{tag} - Traffic - ether9");
        // DS lokal yang akan dipakai ulang create_one_graph.
        let local_ds: i64 = sqlx::query_scalar(
            "INSERT INTO data_sources (device_id, name, name_cache) VALUES ($1,$2,$2) RETURNING id",
        )
        .bind(dev_id)
        .bind(&title)
        .fetch_one(&db)
        .await
        .unwrap();
        // DS impor dengan legacy_id == id DS lokal + poller item-nya.
        let imported_ds: i64 = sqlx::query_scalar(
            "INSERT INTO data_sources (legacy_id, device_id, name, name_cache) \
             VALUES ($1,$2,$3,$3) RETURNING id",
        )
        .bind(local_ds)
        .bind(dev_id)
        .bind(&tag)
        .fetch_one(&db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO poller_items (legacy_data_source_id, data_source_id, device_id, \
             action, hostname, rrd_name, arg1) VALUES ($1,$2,$3,0,'10.0.0.1','traffic_in','.1.2.3.4')",
        ).bind(local_ds).bind(imported_ds).bind(dev_id).execute(&db).await.unwrap();

        let dev = DeviceRow {
            id: dev_id,
            description: tag.clone(),
            hostname: "10.0.0.99".into(),
            host_template_id: None,
            snmp_version: 2,
            snmp_port: 161,
            snmp_timeout_ms: 1000,
            snmp_retries: 1,
            snmp_max_oid: 10,
            availability_method: 0,
            ping_method: None,
            ping_port: None,
            ping_timeout_ms: 1000,
            ping_retries: 1,
            notes: String::new(),
            disabled: false,
            has_community: false,
            v3_username: String::new(),
            v3_auth_protocol: String::new(),
            v3_priv_protocol: String::new(),
            v3_context_name: String::new(),
            has_v3_auth: false,
            has_v3_priv: false,
            metrics_url: String::new(),
            has_metrics_token: false,
            host_template_name: String::new(),
        };
        let sp = GraphSpec {
            key: tag.clone(),
            section: "Interfaces Traffic".into(),
            title: title.clone(),
            detail: String::new(),
            graph_template: "Interface - Traffic (bits/sec)".into(),
            series: vec![SeriesSpec {
                name: "traffic_in".into(),
                ds_type: "counter".into(),
                oid: ".1.3.6.1.2.1.31.1.1.1.6.9".into(),
                multiplier: Some(8.0),
                label: "Inbound".into(),
                color: None,
            }],
            default_checked: true,
        };
        let (gid, created) = create_one_graph(&db, &dev, &sp, None).await.unwrap();
        assert!(created);
        let new_item: (i64, String) = sqlx::query_as(
            "SELECT legacy_data_source_id, hostname FROM poller_items \
             WHERE data_source_id=$1 AND rrd_name='traffic_in'",
        )
        .bind(local_ds)
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(new_item, (-local_ds, "10.0.0.99".to_string()));
        let imported_item: (i64, String, String) = sqlx::query_as(
            "SELECT legacy_data_source_id, hostname, arg1 FROM poller_items \
             WHERE data_source_id=$1 AND rrd_name='traffic_in'",
        )
        .bind(imported_ds)
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(
            imported_item,
            (local_ds, "10.0.0.1".to_string(), ".1.2.3.4".to_string())
        );

        for q in [
            "DELETE FROM graph_items WHERE graph_id=$1",
            "DELETE FROM graphs WHERE id=$1",
        ] {
            sqlx::query(q).bind(gid).execute(&db).await.unwrap();
        }
        sqlx::query("DELETE FROM poller_items WHERE data_source_id IN ($1,$2)")
            .bind(local_ds)
            .bind(imported_ds)
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("DELETE FROM series WHERE data_source_id IN ($1,$2)")
            .bind(local_ds)
            .bind(imported_ds)
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("DELETE FROM data_sources WHERE id IN ($1,$2)")
            .bind(local_ds)
            .bind(imported_ds)
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("DELETE FROM devices WHERE id=$1")
            .bind(dev_id)
            .execute(&db)
            .await
            .unwrap();
    }
}
