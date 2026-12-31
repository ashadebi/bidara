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
pub(crate) struct DeviceRow {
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
    metrics_source: String,
    metrics_oid: String,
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
                COALESCE(metrics_source,'http') AS metrics_source, \
                COALESCE(metrics_oid,'') AS metrics_oid, \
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
        metrics_source: r.get("metrics_source"),
        metrics_oid: r.get("metrics_oid"),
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
    let d = if d.metrics_source.is_empty() {
        DeviceRow {
            metrics_source: "http".into(),
            ..d
        }
    } else {
        d
    };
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
         <option value=\"auto\">auto-detect (follow detected vendor)</option>\
         <option value=\"mikrotik\">MikroTik RouterOS</option>\
         <option value=\"juniper\">Juniper Junos</option>\
         <option value=\"cisco-nexus\">Cisco Nexus NX-OS</option>\
         <option value=\"zte\">ZTE ZXROS</option>\
         <option value=\"huawei\">Huawei VRP</option>\
         <option value=\"tp-link\">TP-Link OLT</option>\
         <option value=\"bsdrp\">BSDRP</option><option value=\"linux\">Linux</option>\
         <option value=\"freebsd\">FreeBSD</option></select></div>\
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
        <p>For the <b>Cegatan DNS</b> host template (QPS first, plus cache, \
        response codes, health, CPU/RAM/disk). Choose where Bidara reads \
        the DNS counters from:</p>\
        <div class=\"row\"><label>Metrics Source</label>\
        <select name=\"metrics_source\">\
        <option value=\"http\"{ms_http}>Dashboard /metrics (HTTP scrape)</option>\
        <option value=\"snmp_extend\"{ms_snmp}>Backend only — SNMP extend (no dashboard)</option>\
        </select></div>\
        <div class=\"row\"><label>Metrics URL</label>\
        <input name=\"metrics_url\" size=\"50\" value=\"{metrics_url}\" \
        placeholder=\"http://dns-host:8080/metrics\"> \
        (HTTP source only; empty = http://&lt;hostname&gt;:8080/metrics. \
        The Cegatan host must allow this Bidara host in its metrics \
        allowlist, or set a metrics Bearer token there and paste it below.)</div>\
        <div class=\"row\"><label>Metrics Token</label>\
        <input name=\"metrics_token\" type=\"password\" size=\"40\" autocomplete=\"new-password\"> \
        ({metrics_token_note}; stored encrypted, never shown again)</div>\
        <div class=\"row\"><label>Extend OID</label>\
        <input name=\"metrics_oid\" size=\"50\" value=\"{metrics_oid}\" \
        placeholder=\"{extend_oid_default}\"> \
        (SNMP extend source only; empty = default token \"cegatan\". \
        Uses this device's SNMP version/community above — same agent \
        as CPU/RAM/disk/interface, no extra port.)</div>\
        <div class=\"row\"><label></label>\
        <button type=\"button\" id=\"test-cegatan\">Test Cegatan Metrics</button> \
        <span id=\"test-cegatan-result\"></span></div>\
        <details class=\"cegatan-backend-only\"><summary>Backend-only install (no dashboard): one-time setup on the DNS host</summary>\
        <p>dnsdist/Unbound have no SNMP agent of their own and host SNMP \
        alone has no DNS QPS, so a tiny net-snmp <span class=\"mono\">extend</span> \
        script reads dnsdist + Unbound locally and Bidara polls it over SNMP:</p>\
        <ol><li>Install net-snmp on the DNS host and enable SNMP for this device above.</li>\
        <li>Copy <span class=\"mono\">deploy/cegatan-snmp/cegatan-stats.py</span> from the Bidara repo to \
        <span class=\"mono\">/usr/local/bin/cegatan-stats.py</span>, make it executable. \
        It reads the dnsdist web API on 127.0.0.1:8083 (api key file \
        <span class=\"mono\">/etc/dnsdist/api.key</span> if present) and \
        <span class=\"mono\">unbound-control stats_noreset</span> — the snmpd user needs \
        read access to that key file and the unbound-control socket.</li>\
        <li>Add to <span class=\"mono\">snmpd.conf</span>: \
        <span class=\"mono\">extend cegatan /usr/local/bin/cegatan-stats.py</span>, restart snmpd.</li>\
        <li>Pick \"Backend only — SNMP extend\" above, Test, Save, then Create Graphs.</li></ol></details>\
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
        metrics_oid = esc(&d.metrics_oid),
        extend_oid_default = bidara_core::cegatan::extend_oid(
            bidara_core::cegatan::DEFAULT_EXTEND_NAME
        ),
        ms_http = sel(&d.metrics_source, "http"),
        ms_snmp = sel(&d.metrics_source, "snmp_extend"),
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
    msg.push_str(&format!(
        "<form method=\"post\" action=\"/admin/devices/{id}/refresh-metadata\" style=\"display:inline\">\
         <input type=\"submit\" value=\"Refresh metadata (dynamic titles)\"></form> \
         <span>Updates interface/VLAN names for graph titles; runs automatically on the Settings interval.</span>"
    ));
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
    let metrics_source = match f(form, "metrics_source").as_str() {
        "snmp_extend" => "snmp_extend".to_string(),
        _ => "http".to_string(),
    };
    let metrics_oid = f(form, "metrics_oid");
    if !metrics_oid.is_empty() && parse_oid(&metrics_oid).is_none() {
        return Err("Extend OID is not a valid OID".into());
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
                 metrics_url, metrics_token_enc, metrics_source, metrics_oid) \
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26) \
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
            .bind(&metrics_source)
            .bind(&metrics_oid)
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
                 metrics_source=$26, metrics_oid=$27, \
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
            .bind(&metrics_source)
            .bind(&metrics_oid)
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
         metrics_url, metrics_token_enc, metrics_source, metrics_oid) \
         SELECT host_template_id, description || ' (copy)', hostname, snmp_version, \
         snmp_community, snmp_community_enc, snmp_port, snmp_timeout_ms, snmp_retries, \
         snmp_max_oid, availability_method, ping_method, ping_port, ping_timeout_ms, \
         ping_retries, notes, TRUE, snmp_v3_username, snmp_v3_auth_protocol, \
         snmp_v3_auth_password_enc, snmp_v3_priv_protocol, snmp_v3_priv_password_enc, snmp_v3_context_name, \
         metrics_url, metrics_token_enc, metrics_source, metrics_oid \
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
        SnmpValue::Oid(oid) => ("OID", oid_to_string(oid)),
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
    /// Batas bawah/atas dalam satuan RAW series (poller menyimpan raw,
    /// skala tampil via CDEF multiplier): SFP DOM tampil -60..15 dBm
    /// disimpan -6000..1500 untuk centi-dBm Juniper, -60000..15000
    /// milli-dBm MikroTik, -60..15 string dBm ZTE. Cache discovery
    /// lama tanpa field ini tetap terbaca (serde default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    min: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max: Option<f64>,
}

fn default_true() -> bool {
    true
}

/// Palet 8 warna graph CPU gabungan: satu warna per core, urutan
/// konsisten mengikuti nomor core dalam graph (maks 8 core/graph).
const CPU_CORE_COLORS: [&str; 8] = [
    "00CF00", "002A97", "FF8000", "F51D30", "7C3AED", "0E7490", "DB2777", "65A30D",
];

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
    /// Description port/interface (SNMP ifAlias) untuk baris kecil
    /// di bawah judul graph; disimpan ke data_sources.port_description.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    port_description: String,
    /// ifIndex interface asal spec (untuk snmp_index data source).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    if_index: Option<i64>,
    /// Metadata nama untuk judul graph dinamis (0031).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    if_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    vlan_id: Option<i64>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    vlan_name: String,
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
        port_description: String::new(),
        if_index: None,
        if_name: String::new(),
        vlan_id: None,
        vlan_name: String::new(),
    }
}

/// Tandai spec sebagai graph interface: description port (ifAlias)
/// + ifIndex ikut tersimpan ke data source saat graph dibuat.
fn with_port(mut sp: GraphSpec, alias: &str, idx: i64) -> GraphSpec {
    sp.port_description = alias.trim().to_string();
    sp.if_index = Some(idx);
    sp
}

/// Pasang description port (ifAlias) ke semua spec per-port yang
/// belum punya: traffic, errors, status, SFP DOM Rx/Tx, module
/// health — dicocokkan dari nama interface di judul graph
/// (nama terpanjang menang, batas kata spasi/akhir judul).
fn attach_port_descriptions(
    specs: &mut [GraphSpec],
    if_names: &HashMap<i64, String>,
    alias_map: &HashMap<i64, String>,
) {
    let mut ports: Vec<(&i64, &String, &String)> = if_names
        .iter()
        .filter_map(|(idx, name)| {
            let alias = alias_map.get(idx)?;
            if name.len() < 3 || alias.trim().is_empty() {
                None
            } else {
                Some((idx, name, alias))
            }
        })
        .collect();
    ports.sort_by_key(|(_, name, _)| std::cmp::Reverse(name.len()));
    for sp in specs.iter_mut() {
        // Metadata judul dinamis: if_name + alias dari ifIndex spec.
        if let Some(idx) = sp.if_index {
            if sp.if_name.is_empty() {
                if let Some(n) = if_names.get(&idx) {
                    sp.if_name = n.clone();
                }
            }
            if sp.port_description.trim().is_empty() {
                if let Some(a) = alias_map.get(&idx) {
                    sp.port_description = a.trim().to_string();
                }
            }
        }
        if !sp.port_description.trim().is_empty() && !sp.if_name.is_empty() {
            continue;
        }
        for (idx, name, alias) in &ports {
            let title = &sp.title;
            let matched = title.match_indices(name.as_str()).any(|(pos, _)| {
                let before_ok =
                    pos == 0 || title[..pos].ends_with(|c: char| c.is_whitespace() || c == '-');
                let after = &title[pos + name.len()..];
                let after_ok =
                    after.is_empty() || after.starts_with(|c: char| c.is_whitespace() || c == '(');
                before_ok && after_ok
            });
            if matched {
                sp.port_description = alias.trim().to_string();
                if sp.if_name.is_empty() {
                    sp.if_name = (*name).clone();
                }
                if sp.if_index.is_none() {
                    sp.if_index = Some(**idx);
                }
                break;
            }
        }
    }
}

/// Graph CPU gabungan: maksimal 8 core per graph, tiap core satu
/// series warna berbeda (CPU_CORE_COLORS) + legend nama core.
/// Judul "{device} - CPU Cores 1-8", berikutnya 9-16, dst.
fn cpu_core_specs(
    desc: &str,
    cpu_idxs: &[i64],
    cpus: &HashMap<i64, SnmpValue>,
) -> Vec<GraphSpec> {
    let mut out = Vec::new();
    for (chunk_no, chunk) in cpu_idxs.chunks(8).enumerate() {
        let first = chunk_no * 8 + 1;
        let last = first + chunk.len() - 1;
        let series: Vec<SeriesSpec> = chunk
            .iter()
            .enumerate()
            .map(|(i, idx)| {
                let core = first + i;
                let mut s = ss(
                    &format!("cpu_{core}"),
                    "gauge",
                    format!(".1.3.6.1.2.1.25.3.3.1.2.{idx}"),
                    None,
                    &format!("CPU {core} %"),
                );
                s.color = Some(CPU_CORE_COLORS[i].to_string());
                s
            })
            .collect();
        let now: Vec<String> = chunk
            .iter()
            .enumerate()
            .map(|(i, idx)| {
                let cur = cpus.get(idx).and_then(|v| v.as_f64()).unwrap_or(0.0);
                format!("CPU {} {cur:.0}%", first + i)
            })
            .collect();
        out.push(spec(
            format!("cpu_cores:{}-{}", chunk[0], chunk[chunk.len() - 1]),
            "System \u{2014} CPU / Memory / Storage (Host MIB + UCD-SNMP)",
            format!("{desc} - CPU Cores {first}-{last}"),
            format!("hrProcessorLoad per core, now {}", now.join(", ")),
            "Host MIB - CPU Utilization",
            series,
        ));
    }
    out
}

fn ss(name: &str, ds_type: &str, oid: String, multiplier: Option<f64>, label: &str) -> SeriesSpec {
    SeriesSpec {
        name: name.to_string(),
        ds_type: ds_type.to_string(),
        oid,
        multiplier,
        label: label.to_string(),
        color: None,
        min: None,
        max: None,
    }
}

/// ss + batas raw min/max (lihat SeriesSpec.min).
fn ssr(
    name: &str,
    ds_type: &str,
    oid: String,
    multiplier: Option<f64>,
    label: &str,
    min: Option<f64>,
    max: Option<f64>,
) -> SeriesSpec {
    SeriesSpec {
        min,
        max,
        ..ss(name, ds_type, oid, multiplier, label)
    }
}

/// Series Rx/Tx optical DOM: batas tampil -60..15 dBm dikonversi ke
/// satuan raw lewat multiplier (raw = tampil / multiplier).
fn dom_series(name: &str, oid: String, multiplier: Option<f64>, label: &str) -> SeriesSpec {
    let scale = multiplier.filter(|m| *m != 0.0).unwrap_or(1.0);
    ssr(
        name,
        "gauge",
        oid,
        multiplier,
        label,
        Some(-60.0 / scale),
        Some(15.0 / scale),
    )
}

// ---------- Discovery vendor: Juniper / ZTE / MikroTik SFP DOM ----------
// Builder murni dari baris walk (tanpa SNMP/DB) supaya ter-test
// fixture generik. Gate vendor = sysObjectID.0 (satu GET di awal
// discover), bukan nama template: device Generic SNMP yang ternyata
// Juniper/ZTE/MikroTik tetap dapat item vendornya. OID terverifikasi
// walk nyata 2026-12-30 (MX204 Junos 23.4, ZXCTN 6120H-S V5.10,
// CRS328 RouterOS 6.47.10); tabel besar tidak di-walk (inetCidrRoute
// Table, BGP path-attr, MikroTik .14).

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Vendor {
    Juniper,
    Zte,
    Mikrotik,
    Cisco,
    TpLink,
    Other,
}

fn vendor_from_sys_oid(oid: &[u32]) -> Vendor {
    const ENTERPRISES: [u32; 6] = [1, 3, 6, 1, 4, 1];
    if oid.len() > 6 && oid[..6] == ENTERPRISES {
        return match oid[6] {
            2636 => Vendor::Juniper,
            3902 => Vendor::Zte,
            14988 => Vendor::Mikrotik,
            9 => Vendor::Cisco,
            11863 => Vendor::TpLink,
            _ => Vendor::Other,
        };
    }
    Vendor::Other
}

type WalkRows = [(Vec<u32>, SnmpValue)];

/// Sel tabel terindeks: kunci (kolom, suffix index) dari walk satu
/// entry tabel. OID baris = base + kolom + suffix.
fn table_cells(rows: &WalkRows, base: &[u32]) -> HashMap<(u32, Vec<u32>), SnmpValue> {
    let mut cells = HashMap::new();
    for (oid, v) in rows {
        if oid.len() > base.len() && oid[..base.len()] == *base {
            cells.insert((oid[base.len()], oid[base.len() + 1..].to_vec()), v.clone());
        }
    }
    cells
}

fn cell_num(cells: &HashMap<(u32, Vec<u32>), SnmpValue>, col: u32, suffix: &[u32]) -> Option<f64> {
    cells
        .get(&(col, suffix.to_vec()))
        .and_then(|v| v.as_f64())
        .filter(|n| n.is_finite())
}

fn cell_text(
    cells: &HashMap<(u32, Vec<u32>), SnmpValue>,
    col: u32,
    suffix: &[u32],
) -> Option<String> {
    match cells.get(&(col, suffix.to_vec())) {
        Some(SnmpValue::OctetString(s)) => {
            let s = s.trim().to_owned();
            if s.is_empty() {
                None
            } else {
                Some(s)
            }
        }
        _ => None,
    }
}

fn oid_join(base: &str, col: u32, suffix: &[u32]) -> String {
    let mut out = format!("{base}.{col}");
    for part in suffix {
        out.push_str(&format!(".{part}"));
    }
    out
}

fn suffix_join(suffix: &[u32]) -> String {
    suffix
        .iter()
        .map(|n| n.to_string())
        .collect::<Vec<_>>()
        .join(".")
}

/// Suffix index unik terurut dari sel tabel (semua kolom).
fn table_suffixes(cells: &HashMap<(u32, Vec<u32>), SnmpValue>) -> Vec<Vec<u32>> {
    let mut suffixes: Vec<Vec<u32>> = cells.keys().map(|(_, s)| s.clone()).collect();
    suffixes.sort();
    suffixes.dedup();
    suffixes
}

const JNX_DOM_MODULE_BASE: [u32; 13] = [1, 3, 6, 1, 4, 1, 2636, 3, 60, 1, 1, 1, 1];
const JNX_DOM_MODULE_OID: &str = ".1.3.6.1.4.1.2636.3.60.1.1.1.1";
const JNX_DOM_LANE_BASE: [u32; 13] = [1, 3, 6, 1, 4, 1, 2636, 3, 60, 1, 2, 1, 1];
const JNX_DOM_LANE_OID: &str = ".1.3.6.1.4.1.2636.3.60.1.2.1.1";
const JNX_OPERATING_BASE: [u32; 11] = [1, 3, 6, 1, 4, 1, 2636, 3, 1, 13, 1];
const JNX_OPERATING_OID: &str = ".1.3.6.1.4.1.2636.3.1.13.1";
const MT_OPTICAL_BASE: [u32; 12] = [1, 3, 6, 1, 4, 1, 14988, 1, 1, 19, 1, 1];
const MT_OPTICAL_OID: &str = ".1.3.6.1.4.1.14988.1.1.19.1.1";
const ZTE_OPTICAL_BASE: [u32; 12] = [1, 3, 6, 1, 4, 1, 3902, 3, 103, 11, 1, 1];
const ZTE_OPTICAL_OID: &str = ".1.3.6.1.4.1.3902.3.103.11.1.1";
const JNX_BGP_PEER_BASE: [u32; 14] = [1, 3, 6, 1, 4, 1, 2636, 5, 1, 1, 2, 1, 1, 1];
const JNX_BGP_PREFIX_BASE: [u32; 14] = [1, 3, 6, 1, 4, 1, 2636, 5, 1, 1, 2, 6, 2, 1];
const JNX_BGP_PREFIX_OID: &str = ".1.3.6.1.4.1.2636.5.1.1.2.6.2.1";
const CISCO_SENSOR_BASE: [u32; 13] = [1, 3, 6, 1, 4, 1, 9, 9, 91, 1, 1, 1, 1];
const CISCO_SENSOR_OID: &str = ".1.3.6.1.4.1.9.9.91.1.1.1.1";
const CISCO_CPU_BASE: [u32; 13] = [1, 3, 6, 1, 4, 1, 9, 9, 109, 1, 1, 1, 1];
const CISCO_CPU_OID: &str = ".1.3.6.1.4.1.9.9.109.1.1.1.1";
const CISCO_MEMPOOL_BASE: [u32; 13] = [1, 3, 6, 1, 4, 1, 9, 9, 221, 1, 1, 1, 1];
const CISCO_MEMPOOL_OID: &str = ".1.3.6.1.4.1.9.9.221.1.1.1.1";
const CISCO_FAN_SPEED_BASE: [u32; 13] = [1, 3, 6, 1, 4, 1, 9, 9, 117, 1, 4, 2, 1];
const CISCO_FAN_SPEED_OID: &str = ".1.3.6.1.4.1.9.9.117.1.4.2.1";
const CISCO_POWER_BASE: [u32; 13] = [1, 3, 6, 1, 4, 1, 9, 9, 117, 1, 1, 1, 1];
const CISCO_POWER_OID: &str = ".1.3.6.1.4.1.9.9.117.1.1.1.1";
const CISCO_PSU_STATUS_BASE: [u32; 13] = [1, 3, 6, 1, 4, 1, 9, 9, 117, 1, 1, 2, 1];
const CISCO_PSU_STATUS_OID: &str = ".1.3.6.1.4.1.9.9.117.1.1.2.1";
const CISCO_FAN_TRAY_BASE: [u32; 13] = [1, 3, 6, 1, 4, 1, 9, 9, 117, 1, 4, 1, 1];
const CISCO_FAN_TRAY_OID: &str = ".1.3.6.1.4.1.9.9.117.1.4.1.1";

/// Juniper SFP DOM (jnxDomCurrentTable + lane table). Rx/Tx
/// centi-dBm (x0.01), bias 0.001 mA, voltage mV (x0.001), temp °C.
/// Port multilane (QSFP): graph Rx per lane dan Tx per lane terpisah
/// — 8 series satu graph tidak terbaca dan legend-nya panjang;
/// single-lane: satu graph Rx+Tx. Nilai 0 = no-data (DAC, port
/// down tanpa modul): arah itu di-skip, port tanpa Rx+Tx valid tidak
/// ditawarkan. Health modul (temp/bias/voltage) graph terpisah.
fn juniper_dom_specs(
    desc: &str,
    if_names: &HashMap<i64, String>,
    module_rows: &WalkRows,
    lane_rows: &WalkRows,
) -> Vec<GraphSpec> {
    let module = table_cells(module_rows, &JNX_DOM_MODULE_BASE);
    let lane = table_cells(lane_rows, &JNX_DOM_LANE_BASE);
    // Port = suffix modul [ifIndex] + ifIndex dari suffix lane.
    let mut ports: Vec<i64> = table_suffixes(&module)
        .iter()
        .filter(|s| s.len() == 1)
        .map(|s| i64::from(s[0]))
        .collect();
    for suffix in table_suffixes(&lane) {
        if suffix.len() == 2 {
            ports.push(i64::from(suffix[0]));
        }
    }
    ports.sort_unstable();
    ports.dedup();

    let mut specs = Vec::new();
    for idx in ports {
        let suffix = [idx as u32];
        let port = if_names
            .get(&idx)
            .cloned()
            .unwrap_or_else(|| format!("ifIndex {idx}"));
        // Lane valid per arah: (lane, centi-dBm) dengan nilai != 0.
        let lanes_of = |col: u32| -> Vec<(u32, f64)> {
            let mut lanes: Vec<(u32, f64)> = table_suffixes(&lane)
                .into_iter()
                .filter(|s| s.len() == 2 && i64::from(s[0]) == idx)
                .filter_map(|s| {
                    cell_num(&lane, col, &s)
                        .filter(|v| *v != 0.0)
                        .map(|v| (s[1], v))
                })
                .collect();
            lanes.sort_by_key(|(lane_no, _)| *lane_no);
            lanes
        };
        let rx_lanes = lanes_of(6);
        let tx_lanes = lanes_of(8);
        let lane_count = cell_num(&module, 30, &suffix).unwrap_or(0.0);
        let multilane = lane_count > 1.0 || rx_lanes.len() > 1 || tx_lanes.len() > 1;
        let module_rx = cell_num(&module, 5, &suffix).filter(|v| *v != 0.0);
        let module_tx = cell_num(&module, 7, &suffix).filter(|v| *v != 0.0);

        if multilane {
            for (dir, lanes, col) in [("Rx", &rx_lanes, 6u32), ("Tx", &tx_lanes, 8u32)] {
                if lanes.is_empty() {
                    continue;
                }
                let series: Vec<SeriesSpec> = lanes
                    .iter()
                    .map(|(lane_no, _)| {
                        dom_series(
                            &format!("{}_lane{lane_no}", dir.to_lowercase()),
                            oid_join(JNX_DOM_LANE_OID, col, &[idx as u32, *lane_no]),
                            Some(0.01),
                            &format!("{dir} Power Lane {lane_no} dBm"),
                        )
                    })
                    .collect();
                let now: Vec<String> = lanes
                    .iter()
                    .map(|(lane_no, v)| format!("L{lane_no} {:.2}", v * 0.01))
                    .collect();
                specs.push(spec(
                    format!("jnx_dom_{}:{}", dir.to_lowercase(), idx),
                    "Juniper — SFP DOM (Rx/Tx dBm)",
                    format!("{desc} - SFP DOM - {port} {dir}"),
                    format!(
                        "{port} (ifIndex {idx}), {} lanes, {dir} now {} dBm",
                        lanes.len(),
                        now.join(", ")
                    ),
                    "Interface - Optical DOM (dBm)",
                    series,
                ));
            }
        } else {
            // Single-lane: modul dulu, lane pertama sebagai fallback
            // (OID series mengikuti sumber nilainya).
            let rx_src = module_rx
                .map(|v| (v, oid_join(JNX_DOM_MODULE_OID, 5, &suffix)))
                .or_else(|| {
                    rx_lanes.first().map(|(lane_no, v)| {
                        (*v, oid_join(JNX_DOM_LANE_OID, 6, &[idx as u32, *lane_no]))
                    })
                });
            let tx_src = module_tx
                .map(|v| (v, oid_join(JNX_DOM_MODULE_OID, 7, &suffix)))
                .or_else(|| {
                    tx_lanes.first().map(|(lane_no, v)| {
                        (*v, oid_join(JNX_DOM_LANE_OID, 8, &[idx as u32, *lane_no]))
                    })
                });
            let rx = rx_src.as_ref().map(|(v, _)| *v);
            let tx = tx_src.as_ref().map(|(v, _)| *v);
            if rx.is_none() && tx.is_none() {
                // No-data (DAC/down): health di bawah juga kosong
                // karena temp/bias/voltage ikut 0.
            } else {
                let mut series = Vec::new();
                if let Some((_, oid)) = &rx_src {
                    series.push(dom_series(
                        "rx_power",
                        oid.clone(),
                        Some(0.01),
                        "Rx Power dBm",
                    ));
                }
                if let Some((_, oid)) = &tx_src {
                    series.push(dom_series(
                        "tx_power",
                        oid.clone(),
                        Some(0.01),
                        "Tx Power dBm",
                    ));
                }
                let now = |v: Option<f64>| {
                    v.map(|n| format!("{:.2} dBm", n * 0.01))
                        .unwrap_or_else(|| "no data".into())
                };
                specs.push(spec(
                    format!("jnx_dom:{idx}"),
                    "Juniper — SFP DOM (Rx/Tx dBm)",
                    format!("{desc} - SFP DOM - {port}"),
                    format!(
                        "{port} (ifIndex {idx}), Rx now {}, Tx now {}",
                        now(rx),
                        now(tx)
                    ),
                    "Interface - Optical DOM (dBm)",
                    series,
                ));
            }
        }

        // Health modul: temp °C, bias mA (per lane bila multilane),
        // voltage V. Series 0/tidak menjawab di-skip.
        let mut health: Vec<SeriesSpec> = Vec::new();
        if cell_num(&module, 8, &suffix).is_some_and(|v| v != 0.0) {
            health.push(ssr(
                "module_temperature",
                "gauge",
                oid_join(JNX_DOM_MODULE_OID, 8, &suffix),
                None,
                "Module Temperature °C",
                Some(-40.0),
                Some(125.0),
            ));
        }
        if multilane {
            for (lane_no, _) in lanes_of(7) {
                health.push(ssr(
                    &format!("bias_lane{lane_no}"),
                    "gauge",
                    oid_join(JNX_DOM_LANE_OID, 7, &[idx as u32, lane_no]),
                    Some(0.001),
                    &format!("Bias Lane {lane_no} mA"),
                    None,
                    Some(200_000.0),
                ));
            }
        } else if cell_num(&module, 6, &suffix).is_some_and(|v| v != 0.0) {
            health.push(ssr(
                "bias_current",
                "gauge",
                oid_join(JNX_DOM_MODULE_OID, 6, &suffix),
                Some(0.001),
                "Bias Current mA",
                None,
                Some(200_000.0),
            ));
        }
        if cell_num(&module, 25, &suffix).is_some_and(|v| v != 0.0) {
            health.push(ssr(
                "module_voltage",
                "gauge",
                oid_join(JNX_DOM_MODULE_OID, 25, &suffix),
                Some(0.001),
                "Module Voltage V",
                None,
                Some(10_000.0),
            ));
        }
        if !health.is_empty() {
            specs.push(spec(
                format!("jnx_sfp_health:{idx}"),
                "SFP Module Health",
                format!("{desc} - SFP Module Health - {port}"),
                format!("{port} (ifIndex {idx}), module temperature/bias/voltage"),
                "Juniper - Health",
                health,
            ));
        }
    }
    specs
}

/// Juniper component health (jnxOperatingTable): temp + CPU per
/// komponen (RE/FPC/PEM/CB/fan/PIC), buffer/heap % untuk Routing
/// Engine. DRAM (col10) dan load (col20-22) skala belum terverifikasi
/// — tidak ditawarkan.
fn juniper_health_specs(desc: &str, rows: &WalkRows) -> Vec<GraphSpec> {
    let cells = table_cells(rows, &JNX_OPERATING_BASE);
    let mut specs = Vec::new();
    let mut seen_titles: Vec<String> = Vec::new();
    for suffix in table_suffixes(&cells) {
        let Some(name) = cell_text(&cells, 5, &suffix) else {
            continue;
        };
        let temp = cell_num(&cells, 7, &suffix).filter(|v| *v != 0.0);
        let cpu = cell_num(&cells, 8, &suffix);
        let is_re = name.contains("Routing Engine");
        let buffer = if is_re {
            cell_num(&cells, 11, &suffix)
        } else {
            None
        };
        let heap = if is_re {
            cell_num(&cells, 12, &suffix)
        } else {
            None
        };
        // Komponen tanpa sensor nyata (PSU/fan/PIC di QFX5200
        // menjawab temp/cpu/buffer/heap semua 0) tidak ditawarkan:
        // graph CPU 0% permanen bukan data health.
        let any_real = temp.is_some()
            || cpu.is_some_and(|v| v != 0.0)
            || buffer.is_some_and(|v| v != 0.0)
            || heap.is_some_and(|v| v != 0.0)
            || (is_re && (cpu.is_some() || buffer.is_some() || heap.is_some()));
        if !any_real {
            continue;
        }
        let mut series = Vec::new();
        if temp.is_some() {
            series.push(ssr(
                "temperature",
                "gauge",
                oid_join(JNX_OPERATING_OID, 7, &suffix),
                None,
                "Temperature °C",
                Some(-40.0),
                Some(125.0),
            ));
        }
        if cpu.is_some() {
            series.push(ssr(
                "cpu",
                "gauge",
                oid_join(JNX_OPERATING_OID, 8, &suffix),
                None,
                "CPU %",
                None,
                Some(100.0),
            ));
        }
        if buffer.is_some() {
            series.push(ssr(
                "buffer",
                "gauge",
                oid_join(JNX_OPERATING_OID, 11, &suffix),
                None,
                "Buffer %",
                None,
                Some(100.0),
            ));
        }
        if heap.is_some() {
            series.push(ssr(
                "heap",
                "gauge",
                oid_join(JNX_OPERATING_OID, 12, &suffix),
                None,
                "Heap %",
                None,
                Some(100.0),
            ));
        }
        let mut title = format!("{desc} - Juniper Health - {name}");
        if seen_titles.contains(&title) {
            title = format!("{title} ({})", suffix_join(&suffix));
        }
        seen_titles.push(title.clone());
        let mut detail = format!("jnxOperating {name}");
        if let Some(t) = temp {
            detail.push_str(&format!(", temp now {t:.0} °C"));
        }
        if let Some(c) = cpu {
            detail.push_str(&format!(", CPU now {c:.0}%"));
        }
        specs.push(spec(
            format!("jnx_health:{}", suffix_join(&suffix)),
            "Juniper — Health",
            title,
            detail,
            "Juniper - Health",
            series,
        ));
    }
    specs
}

/// MikroTik SFP DOM (mtxrOpticalTable): Rx/Tx milli-dBm (x0.001),
/// wavelength /100 nm, voltage /1000 V, temp °C, bias mA. Baris
/// non-DDM semua 0 di-skip; Rx 0 = no-data (arah di-skip) sedangkan
/// lantai -40.000 dBm dengan RxLoss=1 adalah data sah (link putus).
fn mikrotik_dom_specs(
    desc: &str,
    if_names: &HashMap<i64, String>,
    rows: &WalkRows,
) -> Vec<GraphSpec> {
    let cells = table_cells(rows, &MT_OPTICAL_BASE);
    let mut specs = Vec::new();
    for suffix in table_suffixes(&cells) {
        if suffix.len() != 1 {
            continue;
        }
        let idx = i64::from(suffix[0]);
        let port = cell_text(&cells, 2, &suffix)
            .or_else(|| if_names.get(&idx).cloned())
            .unwrap_or_else(|| format!("ifIndex {idx}"));
        let rx = cell_num(&cells, 10, &suffix).filter(|v| *v != 0.0);
        let tx = cell_num(&cells, 9, &suffix).filter(|v| *v != 0.0);
        if rx.is_some() || tx.is_some() {
            let mut series = Vec::new();
            if rx.is_some() {
                series.push(dom_series(
                    "rx_power",
                    oid_join(MT_OPTICAL_OID, 10, &suffix),
                    Some(0.001),
                    "Rx Power dBm",
                ));
            }
            if tx.is_some() {
                series.push(dom_series(
                    "tx_power",
                    oid_join(MT_OPTICAL_OID, 9, &suffix),
                    Some(0.001),
                    "Tx Power dBm",
                ));
            }
            let mut detail = format!("{port} (ifIndex {idx})");
            if let Some(wl) = cell_num(&cells, 5, &suffix).filter(|v| *v > 0.0) {
                detail.push_str(&format!(", {:.0} nm", wl / 100.0));
            }
            let now = |v: Option<f64>| {
                v.map(|n| format!("{:.3} dBm", n * 0.001))
                    .unwrap_or_else(|| "no data".into())
            };
            detail.push_str(&format!(", Rx now {}, Tx now {}", now(rx), now(tx)));
            if cell_num(&cells, 3, &suffix).is_some_and(|v| v != 0.0) {
                detail.push_str(", RxLoss");
            }
            if cell_num(&cells, 4, &suffix).is_some_and(|v| v != 0.0) {
                detail.push_str(", TxFault");
            }
            specs.push(spec(
                format!("mt_dom:{idx}"),
                "MikroTik — SFP DOM (Rx/Tx dBm)",
                format!("{desc} - SFP DOM - {port}"),
                detail,
                "Interface - Optical DOM (dBm)",
                series,
            ));
        }
        let mut health = Vec::new();
        if cell_num(&cells, 6, &suffix).is_some_and(|v| v != 0.0) {
            health.push(ssr(
                "module_temperature",
                "gauge",
                oid_join(MT_OPTICAL_OID, 6, &suffix),
                None,
                "Module Temperature °C",
                Some(-40.0),
                Some(125.0),
            ));
        }
        if cell_num(&cells, 8, &suffix).is_some_and(|v| v != 0.0) {
            health.push(ssr(
                "bias_current",
                "gauge",
                oid_join(MT_OPTICAL_OID, 8, &suffix),
                None,
                "Bias Current mA",
                None,
                Some(200.0),
            ));
        }
        if cell_num(&cells, 7, &suffix).is_some_and(|v| v != 0.0) {
            health.push(ssr(
                "module_voltage",
                "gauge",
                oid_join(MT_OPTICAL_OID, 7, &suffix),
                Some(0.001),
                "Module Voltage V",
                None,
                Some(10_000.0),
            ));
        }
        if !health.is_empty() {
            specs.push(spec(
                format!("mt_sfp_health:{idx}"),
                "SFP Module Health",
                format!("{desc} - SFP Module Health - {port}"),
                format!("{port} (ifIndex {idx}), module temperature/bias/voltage"),
                "MikroTik - Health/Sessions",
                health,
            ));
        }
    }
    specs
}

/// Angka ZTE optical: string desimal ("-10.056"), kosong/"N/A"/
/// sentinel di luar rentang fisik = None. Poller as_f64 mem-parse
/// string numerik yang sama, jadi series tanpa multiplier.
fn zte_num(
    cells: &HashMap<(u32, Vec<u32>), SnmpValue>,
    col: u32,
    suffix: &[u32],
    lo: f64,
    hi: f64,
) -> Option<f64> {
    let v = cell_num(cells, col, suffix)?;
    if v < lo || v > hi {
        None
    } else {
        Some(v)
    }
}

/// ZTE ZXROS optical DOM: index = panjang + ASCII nama port,
/// Rx/Tx/bias/temp string desimal dBm/mA/°C, wavelength nm,
/// voltage diduga /100 V. Port tidak present / Rx+Tx kosong
/// (QSFP28 tanpa DOM per arah) tidak ditawarkan graph DOM-nya;
/// health tetap ditawarkan bila temp/bias/voltage valid.
fn zte_dom_specs(desc: &str, rows: &WalkRows) -> Vec<GraphSpec> {
    let cells = table_cells(rows, &ZTE_OPTICAL_BASE);
    let mut specs = Vec::new();
    for suffix in table_suffixes(&cells) {
        if cell_num(&cells, 3, &suffix).is_some_and(|v| v == 0.0) {
            continue;
        }
        // Nama port dari index ASCII bila konsisten, else kolom nama.
        let from_index = if suffix.len() > 1 && suffix[0] as usize == suffix.len() - 1 {
            let bytes: Vec<u8> = suffix[1..]
                .iter()
                .filter_map(|n| u8::try_from(*n).ok())
                .collect();
            if bytes.len() == suffix.len() - 1 {
                String::from_utf8(bytes)
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            } else {
                None
            }
        } else {
            None
        };
        let port = from_index
            .or_else(|| cell_text(&cells, 2, &suffix))
            .unwrap_or_else(|| format!("port {}", suffix_join(&suffix)));
        let rx = zte_num(&cells, 18, &suffix, -60.0, 15.0).filter(|v| *v != 0.0);
        let tx = zte_num(&cells, 20, &suffix, -60.0, 15.0).filter(|v| *v != 0.0);
        if rx.is_some() || tx.is_some() {
            let mut series = Vec::new();
            if rx.is_some() {
                series.push(dom_series(
                    "rx_power",
                    oid_join(ZTE_OPTICAL_OID, 18, &suffix),
                    None,
                    "Rx Power dBm",
                ));
            }
            if tx.is_some() {
                series.push(dom_series(
                    "tx_power",
                    oid_join(ZTE_OPTICAL_OID, 20, &suffix),
                    None,
                    "Tx Power dBm",
                ));
            }
            let mut detail = port.clone();
            if let Some(wl) = zte_num(&cells, 16, &suffix, 100.0, 100_000.0) {
                detail.push_str(&format!(", {wl:.0} nm"));
            }
            if let Some(part) = cell_text(&cells, 29, &suffix) {
                detail.push_str(&format!(", {part}"));
            }
            let now = |v: Option<f64>| {
                v.map(|n| format!("{n:.3} dBm"))
                    .unwrap_or_else(|| "no data".into())
            };
            detail.push_str(&format!(", Rx now {}, Tx now {}", now(rx), now(tx)));
            specs.push(spec(
                format!("zte_dom:{}", suffix_join(&suffix)),
                "ZTE — SFP DOM (Rx/Tx dBm)",
                format!("{desc} - SFP DOM - {port}"),
                detail,
                "Interface - Optical DOM (dBm)",
                series,
            ));
        }
        let mut health = Vec::new();
        if zte_num(&cells, 24, &suffix, -40.0, 125.0).is_some_and(|v| v != 0.0) {
            health.push(ssr(
                "module_temperature",
                "gauge",
                oid_join(ZTE_OPTICAL_OID, 24, &suffix),
                None,
                "Module Temperature °C",
                Some(-40.0),
                Some(125.0),
            ));
        }
        if zte_num(&cells, 22, &suffix, 0.0, 200.0).is_some_and(|v| v != 0.0) {
            health.push(ssr(
                "bias_current",
                "gauge",
                oid_join(ZTE_OPTICAL_OID, 22, &suffix),
                None,
                "Bias Current mA",
                None,
                Some(200.0),
            ));
        }
        if zte_num(&cells, 57, &suffix, 0.0, 2_000.0).is_some_and(|v| v != 0.0) {
            health.push(ssr(
                "module_voltage",
                "gauge",
                oid_join(ZTE_OPTICAL_OID, 57, &suffix),
                Some(0.01),
                "Module Voltage V",
                None,
                Some(1_000.0),
            ));
        }
        if !health.is_empty() {
            specs.push(spec(
                format!("zte_sfp_health:{}", suffix_join(&suffix)),
                "SFP Module Health",
                format!("{desc} - SFP Module Health - {port}"),
                format!("{port}, module temperature/bias/voltage (voltage assumed V/100)"),
                "ZTE - Health",
                health,
            ));
        }
    }
    specs
}

/// Baris walk Cisco Nexus yang dibutuhkan builder (dipisah supaya
/// builder murni dan ter-test fixture generik).
struct CiscoRows<'a> {
    sensors: &'a WalkRows,
    cpu: &'a WalkRows,
    mempool: &'a WalkRows,
    fan_speed: &'a WalkRows,
    psu_status: &'a WalkRows,
    fan_tray: &'a WalkRows,
    power: &'a WalkRows,
}

#[derive(Clone)]
struct CiscoSensor {
    index: u32,
    typ: i64,
    scale: i64,
    precision: i64,
    value: f64,
    name: Option<String>,
}

impl CiscoSensor {
    /// Pengali raw -> satuan tampil. entPhySensorScale: 7=micro,
    /// 8=milli, 9=units, 10=kilo (dst), precision = desimal ekstra.
    /// extra_exp untuk konversi satuan tampil (bias A -> mA = +3).
    fn multiplier(&self, extra_exp: i32) -> f64 {
        let exp = match self.scale {
            1 => -24,
            2 => -21,
            3 => -18,
            4 => -15,
            5 => -12,
            6 => -9,
            7 => -6,
            8 => -3,
            9 => 0,
            10 => 3,
            11 => 6,
            12 => 9,
            13 => 12,
            14 => 15,
            15 => 18,
            16 => 21,
            17 => 24,
            _ => 0,
        };
        10f64.powi(exp - self.precision as i32 + extra_exp)
    }
    fn display(&self, extra_exp: i32) -> f64 {
        self.value * self.multiplier(extra_exp)
    }
    fn oid(&self) -> String {
        oid_join(CISCO_SENSOR_OID, 4, &[self.index])
    }
}

/// (label port, key stabil, lane terurut, nama dari ENTITY-MIB?)
type CiscoPortGroup = (String, String, Vec<(u32, CiscoLane)>, bool);

/// Satu lane optik Cisco: sensor Rx/Tx + health modulnya.
#[derive(Default, Clone)]
struct CiscoLane {
    rx: Option<CiscoSensor>,
    tx: Option<CiscoSensor>,
    temperature: Option<CiscoSensor>,
    bias: Option<CiscoSensor>,
    voltage: Option<CiscoSensor>,
}

/// Cisco Nexus (NX-OS) template, terverifikasi walk nyata
/// N3K-C3232C NX-OS 9.3(9) 2026-12-30: CISCO-ENTITY-SENSOR-MIB
/// (dBm milli, voltage milli-V, bias micro-A, suhu milli-°C /
/// units °C), CISCO-PROCESS-MIB CPU, CISCO-ENHANCED-MEMPOOL-MIB
/// HC used/free, CISCO-ENTITY-FRU-CONTROL-MIB fan speed + FRU
/// status + total drawn current/voltage. Sensor transceiver
/// bernama "Ethernet1/3 Lane 1 Transceiver Receive Power Sensor";
/// satu grup transceiver di host terverifikasi tidak punya nama
/// ENTITY-MIB sama sekali — grup itu dilabeli jujur per index
/// sensor, bukan ditebak port-nya. Pasangan Rx/Tx = index
/// berurutan, lane berikutnya stride 16, health lane di
/// Rx-10 (voltage) / Rx-9 (bias) / Rx-6 (temperature).
fn cisco_nexus_specs(
    desc: &str,
    physical_names: &HashMap<u32, String>,
    rows: &CiscoRows,
) -> Vec<GraphSpec> {
    let cells = table_cells(rows.sensors, &CISCO_SENSOR_BASE);
    let mut sensors: Vec<CiscoSensor> = Vec::new();
    for suffix in table_suffixes(&cells) {
        if suffix.len() != 1 {
            continue;
        }
        let index = suffix[0];
        let (Some(typ), Some(value)) = (cell_num(&cells, 1, &suffix), cell_num(&cells, 4, &suffix))
        else {
            continue;
        };
        let scale = cell_num(&cells, 2, &suffix).unwrap_or(9.0) as i64;
        let precision = cell_num(&cells, 3, &suffix).unwrap_or(0.0) as i64;
        // Scale/precision di luar range MIB: skala tidak bisa
        // dipercaya, sensor dilewati daripada graph salah satuan.
        if !(1..=17).contains(&scale) || !(0..=9).contains(&precision) {
            continue;
        }
        sensors.push(CiscoSensor {
            index,
            typ: typ as i64,
            scale,
            precision,
            value,
            name: physical_names.get(&index).cloned(),
        });
    }
    let by_index: HashMap<u32, CiscoSensor> =
        sensors.iter().map(|s| (s.index, s.clone())).collect();

    // --- Kelompokkan lane optik per port ---
    // (label port, key stabil, lane terurut, catatan nama)
    let mut ports: Vec<CiscoPortGroup> = Vec::new();
    let mut named: Vec<(String, u32, String, CiscoSensor)> = Vec::new();
    for s in &sensors {
        let Some(name) = &s.name else { continue };
        let mut parts = name.split_whitespace();
        let Some(port) = parts.next() else { continue };
        // "Ethernet1/3 Lane 1 Transceiver ..." atau single-lane
        // "Ethernet1/33 Transceiver ..." (lane 1).
        let lane_no = match (parts.next(), parts.next(), parts.next()) {
            (Some("Lane"), Some(n), Some("Transceiver")) => match n.parse::<u32>() {
                Ok(n) => n,
                Err(_) => continue,
            },
            (Some("Transceiver"), _, _) => 1,
            _ => continue,
        };
        named.push((port.to_string(), lane_no, name.clone(), s.clone()));
    }
    let mut named_ports: Vec<String> = named.iter().map(|(p, _, _, _)| p.clone()).collect();
    // Urut natural: Ethernet1/2 sebelum Ethernet1/10.
    named_ports.sort_by(|a, b| {
        let key = |p: &str| {
            p.split(|c: char| !c.is_ascii_digit())
                .filter(|t| !t.is_empty())
                .map(|t| t.parse::<u64>().unwrap_or(0))
                .collect::<Vec<u64>>()
        };
        key(a).cmp(&key(b)).then_with(|| a.cmp(b))
    });
    named_ports.dedup();
    for port in named_ports {
        let mut lanes: Vec<(u32, CiscoLane)> = Vec::new();
        for (_, lane_no, name, s) in named.iter().filter(|(p, _, _, _)| *p == port) {
            let entry = match lanes.iter_mut().find(|(n, _)| n == lane_no) {
                Some(e) => &mut e.1,
                None => {
                    lanes.push((*lane_no, CiscoLane::default()));
                    &mut lanes.last_mut().expect("lane baru").1
                }
            };
            if name.contains("Receive Power") {
                entry.rx = Some(s.clone());
            } else if name.contains("Transmit Power") {
                entry.tx = Some(s.clone());
            } else if name.contains("Temperature") {
                entry.temperature = Some(s.clone());
            } else if name.contains("Bias Current") {
                entry.bias = Some(s.clone());
            } else if name.contains("Voltage") {
                entry.voltage = Some(s.clone());
            }
        }
        lanes.sort_by_key(|(n, _)| *n);
        ports.push((port.clone(), format!("cisco_dom:{port}"), lanes, true));
    }
    // Grup tanpa nama ENTITY-MIB: pasangan dBm Rx/Tx index
    // berurutan yang belum terpakai grup bernama.
    let named_indexes: Vec<u32> = named.iter().map(|(_, _, _, s)| s.index).collect();
    let mut unnamed_rx: Vec<&CiscoSensor> = sensors
        .iter()
        .filter(|s| {
            s.typ == 14
                && s.name.is_none()
                && !named_indexes.contains(&s.index)
                && s.index
                    .checked_add(1)
                    .and_then(|i| by_index.get(&i))
                    .is_some_and(|tx| tx.typ == 14 && tx.name.is_none())
        })
        .collect();
    unnamed_rx.sort_by_key(|s| s.index);
    let mut clusters: Vec<Vec<&CiscoSensor>> = Vec::new();
    for rx in unnamed_rx {
        match clusters.last_mut() {
            Some(last) if rx.index - last.last().expect("cluster").index == 16 => last.push(rx),
            _ => clusters.push(vec![rx]),
        }
    }
    for cluster in clusters {
        let first = cluster[0].index;
        let lanes: Vec<(u32, CiscoLane)> = cluster
            .iter()
            .enumerate()
            .map(|(i, rx)| {
                let lane = CiscoLane {
                    rx: Some((*rx).clone()),
                    tx: rx
                        .index
                        .checked_add(1)
                        .and_then(|i| by_index.get(&i))
                        .cloned(),
                    temperature: rx
                        .index
                        .checked_sub(6)
                        .and_then(|i| by_index.get(&i))
                        .filter(|s| s.typ == 8)
                        .cloned(),
                    bias: rx
                        .index
                        .checked_sub(9)
                        .and_then(|i| by_index.get(&i))
                        .filter(|s| s.typ == 5)
                        .cloned(),
                    voltage: rx
                        .index
                        .checked_sub(10)
                        .and_then(|i| by_index.get(&i))
                        .filter(|s| s.typ == 4)
                        .cloned(),
                };
                (i as u32 + 1, lane)
            })
            .collect();
        ports.push((
            format!("Transceiver (sensor {first})"),
            format!("cisco_dom:sensor{first}"),
            lanes,
            false,
        ));
    }

    let mut specs = Vec::new();
    for (port, key, lanes, named_port) in &ports {
        let multilane = lanes.len() > 1;
        let name_note = if *named_port {
            String::new()
        } else {
            ", ENTITY-MIB name not exposed for this transceiver".to_string()
        };
        for (dir, pick) in [
            (
                "Rx",
                &(|l: &CiscoLane| l.rx.clone()) as &dyn Fn(&CiscoLane) -> Option<CiscoSensor>,
            ),
            (
                "Tx",
                &(|l: &CiscoLane| l.tx.clone()) as &dyn Fn(&CiscoLane) -> Option<CiscoSensor>,
            ),
        ] {
            let present: Vec<(u32, CiscoSensor)> = lanes
                .iter()
                .filter_map(|(n, l)| pick(l).map(|s| (*n, s)))
                .collect();
            if present.is_empty() {
                continue;
            }
            if multilane {
                let series: Vec<SeriesSpec> = present
                    .iter()
                    .map(|(lane_no, s)| {
                        dom_series(
                            &format!("{}_lane{lane_no}", dir.to_lowercase()),
                            s.oid(),
                            Some(s.multiplier(0)),
                            &format!("{dir} Power Lane {lane_no} dBm"),
                        )
                    })
                    .collect();
                let now: Vec<String> = present
                    .iter()
                    .map(|(lane_no, s)| format!("L{lane_no} {:.2}", s.display(0)))
                    .collect();
                specs.push(spec(
                    format!("{key}:{}", dir.to_lowercase()),
                    "Cisco — SFP DOM (Rx/Tx dBm)",
                    format!("{desc} - SFP DOM - {port} {dir}"),
                    format!(
                        "{port}, {} lanes, {dir} now {} dBm{name_note}",
                        present.len(),
                        now.join(", ")
                    ),
                    "Interface - Optical DOM (dBm)",
                    series,
                ));
            }
        }
        if !multilane {
            let lane = &lanes[0].1;
            let mut series = Vec::new();
            if let Some(s) = &lane.rx {
                series.push(dom_series(
                    "rx_power",
                    s.oid(),
                    Some(s.multiplier(0)),
                    "Rx Power dBm",
                ));
            }
            if let Some(s) = &lane.tx {
                series.push(dom_series(
                    "tx_power",
                    s.oid(),
                    Some(s.multiplier(0)),
                    "Tx Power dBm",
                ));
            }
            if !series.is_empty() {
                let now = |s: &Option<CiscoSensor>| {
                    s.as_ref()
                        .map(|s| format!("{:.2} dBm", s.display(0)))
                        .unwrap_or_else(|| "no data".into())
                };
                specs.push(spec(
                    key.clone(),
                    "Cisco — SFP DOM (Rx/Tx dBm)",
                    format!("{desc} - SFP DOM - {port}"),
                    format!(
                        "{port}, Rx now {}, Tx now {}{name_note}",
                        now(&lane.rx),
                        now(&lane.tx)
                    ),
                    "Interface - Optical DOM (dBm)",
                    series,
                ));
            }
        }
        // Health modul: suhu + voltage lane pertama, bias per lane.
        let mut health: Vec<SeriesSpec> = Vec::new();
        if let Some(s) = lanes.iter().find_map(|(_, l)| l.temperature.clone()) {
            health.push(ssr(
                "module_temperature",
                "gauge",
                s.oid(),
                Some(s.multiplier(0)),
                "Module Temperature °C",
                Some(-40.0 / s.multiplier(0)),
                Some(125.0 / s.multiplier(0)),
            ));
        }
        for (lane_no, lane) in lanes {
            if let Some(s) = &lane.bias {
                health.push(ssr(
                    &format!("bias_lane{lane_no}"),
                    "gauge",
                    s.oid(),
                    Some(s.multiplier(3)),
                    &format!("Bias Lane {lane_no} mA"),
                    None,
                    Some(200.0 / s.multiplier(3)),
                ));
            }
        }
        if let Some(s) = lanes.iter().find_map(|(_, l)| l.voltage.clone()) {
            health.push(ssr(
                "module_voltage",
                "gauge",
                s.oid(),
                Some(s.multiplier(0)),
                "Module Voltage V",
                None,
                Some(10.0 / s.multiplier(0)),
            ));
        }
        if !health.is_empty() {
            specs.push(spec(
                format!("{}:health", key.replace("cisco_dom", "cisco_sfp_health")),
                "SFP Module Health",
                format!("{desc} - SFP Module Health - {port}"),
                format!("{port}, module temperature/bias/voltage{name_note}"),
                "Cisco - Health",
                health,
            ));
        }
    }

    // --- Health chassis ---
    // CPU per prosesor (5s/1m/5m %).
    let cpu_cells = table_cells(rows.cpu, &CISCO_CPU_BASE);
    let mut seen_cpu_titles: Vec<String> = Vec::new();
    for suffix in table_suffixes(&cpu_cells) {
        let mut series = Vec::new();
        for (col, name, label) in [
            (6, "cpu_5s", "CPU 5s %"),
            (7, "cpu_1m", "CPU 1m %"),
            (8, "cpu_5m", "CPU 5m %"),
        ] {
            if cell_num(&cpu_cells, col, &suffix).is_some() {
                series.push(ssr(
                    name,
                    "gauge",
                    oid_join(CISCO_CPU_OID, col, &suffix),
                    None,
                    label,
                    None,
                    Some(100.0),
                ));
            }
        }
        if !series.is_empty() {
            let now = cell_num(&cpu_cells, 7, &suffix)
                .map(|v| format!(", CPU 1m now {v:.0}%"))
                .unwrap_or_default();
            let mut title = format!("{desc} - Cisco Health - CPU");
            if seen_cpu_titles.contains(&title) {
                title = format!("{title} ({})", suffix_join(&suffix));
            }
            seen_cpu_titles.push(title.clone());
            specs.push(spec(
                format!("cisco_cpu:{}", suffix_join(&suffix)),
                "Cisco — Health",
                title,
                format!("CISCO-PROCESS-MIB cpmCPUTotal{now}"),
                "Cisco - Health",
                series,
            ));
        }
    }
    // Memory pool HC used/free (bytes), fallback gauge32.
    let mem_cells = table_cells(rows.mempool, &CISCO_MEMPOOL_BASE);
    let mut seen_mem_titles: Vec<String> = Vec::new();
    for suffix in table_suffixes(&mem_cells) {
        let pool = cell_text(&mem_cells, 3, &suffix).unwrap_or_else(|| "Memory".into());
        let (used_col, free_col) = if cell_num(&mem_cells, 18, &suffix).is_some() {
            (18, 20)
        } else {
            (7, 8)
        };
        let mut series = Vec::new();
        if cell_num(&mem_cells, used_col, &suffix).is_some() {
            series.push(ss(
                "memory_used",
                "gauge",
                oid_join(CISCO_MEMPOOL_OID, used_col, &suffix),
                None,
                "Memory Used bytes",
            ));
        }
        if cell_num(&mem_cells, free_col, &suffix).is_some() {
            series.push(ss(
                "memory_free",
                "gauge",
                oid_join(CISCO_MEMPOOL_OID, free_col, &suffix),
                None,
                "Memory Free bytes",
            ));
        }
        if !series.is_empty() {
            let mut title = format!("{desc} - Cisco Health - Memory {pool}");
            if seen_mem_titles.contains(&title) {
                title = format!("{title} ({})", suffix_join(&suffix));
            }
            seen_mem_titles.push(title.clone());
            specs.push(spec(
                format!("cisco_memory:{}", suffix_join(&suffix)),
                "Cisco — Health",
                title,
                "CISCO-ENHANCED-MEMPOOL-MIB HC used/free".into(),
                "Cisco - Health",
                series,
            ));
        }
    }
    // Suhu modul/chassis (sensor celsius bernama, bukan transceiver).
    let module_temps: Vec<&CiscoSensor> = sensors
        .iter()
        .filter(|s| {
            s.typ == 8
                && s.name
                    .as_deref()
                    .is_some_and(|n| !n.contains("Transceiver"))
        })
        .collect();
    if !module_temps.is_empty() {
        let series: Vec<SeriesSpec> = module_temps
            .iter()
            .map(|s| {
                ssr(
                    &format!("temp_{}", s.index),
                    "gauge",
                    s.oid(),
                    Some(s.multiplier(0)),
                    &format!("{} °C", s.name.as_deref().unwrap_or("Temperature")),
                    Some(-40.0 / s.multiplier(0)),
                    Some(125.0 / s.multiplier(0)),
                )
            })
            .collect();
        specs.push(spec(
            "cisco_temperature".into(),
            "Cisco — Health",
            format!("{desc} - Cisco Health - Temperature"),
            "CISCO-ENTITY-SENSOR-MIB module temperature sensors".into(),
            "Cisco - Health",
            series,
        ));
    }
    // Fan speed rpm + persen.
    let fan_cells = table_cells(rows.fan_speed, &CISCO_FAN_SPEED_BASE);
    let fan_suffixes: Vec<Vec<u32>> = table_suffixes(&fan_cells)
        .into_iter()
        .filter(|s| s.len() == 1)
        .collect();
    if !fan_suffixes.is_empty() {
        let fan_label = |suffix: &[u32]| {
            physical_names
                .get(&suffix[0])
                .cloned()
                .unwrap_or_else(|| format!("Fan {}", suffix[0]))
        };
        let rpm: Vec<SeriesSpec> = fan_suffixes
            .iter()
            .filter(|s| cell_num(&fan_cells, 1, s).is_some())
            .map(|s| {
                ss(
                    &format!("fan_rpm_{}", s[0]),
                    "gauge",
                    oid_join(CISCO_FAN_SPEED_OID, 1, s),
                    None,
                    &format!("{} rpm", fan_label(s)),
                )
            })
            .collect();
        if !rpm.is_empty() {
            specs.push(spec(
                "cisco_fan_rpm".into(),
                "Cisco — Health",
                format!("{desc} - Cisco Health - Fan Speed"),
                "CISCO-ENTITY-FRU-CONTROL-MIB cefcFanSpeed".into(),
                "Cisco - Health",
                rpm,
            ));
        }
        let pct: Vec<SeriesSpec> = fan_suffixes
            .iter()
            .filter(|s| cell_num(&fan_cells, 2, s).is_some_and(|v| v >= 0.0))
            .map(|s| {
                ssr(
                    &format!("fan_pct_{}", s[0]),
                    "gauge",
                    oid_join(CISCO_FAN_SPEED_OID, 2, s),
                    None,
                    &format!("{} %", fan_label(s)),
                    Some(0.0),
                    Some(100.0),
                )
            })
            .collect();
        if !pct.is_empty() {
            specs.push(spec(
                "cisco_fan_pct".into(),
                "Cisco — Health",
                format!("{desc} - Cisco Health - Fan Percent"),
                "CISCO-ENTITY-FRU-CONTROL-MIB cefcFanSpeedPercent".into(),
                "Cisco - Health",
                pct,
            ));
        }
    }
    // Status PSU (cefcFRUPowerOperStatus col2, 2=on, 8=failed) +
    // fan tray (cefcFanTrayOperStatus col1, 2=up). BUKAN
    // cefcPhysicalStatus (.117.1.5) yang nilainya supported/
    // unsupported — PSU failed tetap terbaca 2 di sana.
    let mut status_series: Vec<SeriesSpec> = Vec::new();
    let psu_cells = table_cells(rows.psu_status, &CISCO_PSU_STATUS_BASE);
    for suffix in table_suffixes(&psu_cells) {
        if suffix.len() != 1 || cell_num(&psu_cells, 2, &suffix).is_none() {
            continue;
        }
        let name = physical_names
            .get(&suffix[0])
            .cloned()
            .unwrap_or_else(|| format!("PowerSupply {}", suffix[0]));
        status_series.push(ss(
            &format!("psu_status_{}", suffix[0]),
            "gauge",
            oid_join(CISCO_PSU_STATUS_OID, 2, &suffix),
            None,
            &format!("{name} status (2=on, 8=failed)"),
        ));
    }
    let tray_cells = table_cells(rows.fan_tray, &CISCO_FAN_TRAY_BASE);
    for suffix in table_suffixes(&tray_cells) {
        if suffix.len() != 1 || cell_num(&tray_cells, 1, &suffix).is_none() {
            continue;
        }
        let name = physical_names
            .get(&suffix[0])
            .cloned()
            .unwrap_or_else(|| format!("Fan Tray {}", suffix[0]));
        status_series.push(ss(
            &format!("fan_status_{}", suffix[0]),
            "gauge",
            oid_join(CISCO_FAN_TRAY_OID, 1, &suffix),
            None,
            &format!("{name} status (2=up)"),
        ));
    }
    if !status_series.is_empty() {
        specs.push(spec(
            "cisco_fru_status".into(),
            "Cisco — Health",
            format!("{desc} - Cisco Health - PSU/Fan Status"),
            "CISCO-ENTITY-FRU-CONTROL-MIB cefcFRUPowerOperStatus (2=on, 8=failed) + cefcFanTrayOperStatus (2=up)"
                .into(),
            "Cisco - Health",
            status_series,
        ));
    }
    // Arus chassis: col3 cefcTotalAvailableCurrent, col4
    // cefcTotalDrawnCurrent; satuan dari cefcPowerUnits (col2) —
    // hanya ditawarkan bila centiAmps (x0.01 A), satuan lain tidak
    // ditebak skalanya.
    let power_cells = table_cells(rows.power, &CISCO_POWER_BASE);
    let mut seen_power_titles: Vec<String> = Vec::new();
    for suffix in table_suffixes(&power_cells) {
        let units = cell_text(&power_cells, 2, &suffix).unwrap_or_default();
        if !units.to_lowercase().contains("centiamp") {
            continue;
        }
        let mut series = Vec::new();
        if cell_num(&power_cells, 4, &suffix).is_some() {
            series.push(ss(
                "drawn_current",
                "gauge",
                oid_join(CISCO_POWER_OID, 4, &suffix),
                Some(0.01),
                "Total Drawn Current A",
            ));
        }
        if cell_num(&power_cells, 3, &suffix).is_some() {
            series.push(ss(
                "available_current",
                "gauge",
                oid_join(CISCO_POWER_OID, 3, &suffix),
                Some(0.01),
                "Total Available Current A",
            ));
        }
        if !series.is_empty() {
            let mut title = format!("{desc} - Cisco Health - Power");
            if seen_power_titles.contains(&title) {
                title = format!("{title} ({})", suffix_join(&suffix));
            }
            seen_power_titles.push(title.clone());
            specs.push(spec(
                format!("cisco_power:{}", suffix_join(&suffix)),
                "Cisco — Health",
                title,
                format!(
                    "CISCO-ENTITY-FRU-CONTROL-MIB cefcTotalDrawnCurrent/cefcTotalAvailableCurrent ({units})"
                ),
                "Cisco - Health",
                series,
            ));
        }
    }
    specs
}

fn bgp_state_label(state: f64) -> String {
    match state as i64 {
        1 => "idle".into(),
        2 => "connect".into(),
        3 => "active".into(),
        4 => "opensent".into(),
        5 => "openconfirm".into(),
        6 => "established".into(),
        other => format!("state {other}"),
    }
}

fn afi_safi_label(afi: u32, safi: u32) -> String {
    match (afi, safi) {
        (1, 1) => "IPv4 Unicast".into(),
        (2, 1) => "IPv6 Unicast".into(),
        (1, 2) => "IPv4 Multicast".into(),
        (2, 2) => "IPv6 Multicast".into(),
        (1, 128) => "IPv4 VPN".into(),
        (2, 128) => "IPv6 VPN".into(),
        (25, 70) => "EVPN".into(),
        _ => format!("AFI {afi} SAFI {safi}"),
    }
}

/// Alamat peer dari index jnxBgpMib2: tipe 1=IPv4 (4 oktet),
/// 2=IPv6 (16 oktet). Mengembalikan (alamat, sisa suffix).
fn bgp_peer_addr(suffix: &[u32]) -> Option<(String, &[u32])> {
    let (addr_type, rest) = suffix.split_first()?;
    let len = match addr_type {
        1 => 4,
        2 => 16,
        _ => return None,
    };
    if rest.len() < len {
        return None;
    }
    let octets: Vec<u8> = rest[..len]
        .iter()
        .map(|n| u8::try_from(*n).ok())
        .collect::<Option<Vec<u8>>>()?;
    let addr = if len == 4 {
        format!("{}.{}.{}.{}", octets[0], octets[1], octets[2], octets[3])
    } else {
        let bytes: [u8; 16] = octets.try_into().ok()?;
        std::net::Ipv6Addr::from(bytes).to_string()
    };
    Some((addr, &rest[len..]))
}

/// Juniper BGP (jnxBgpMib2): graph prefix received+advertised per
/// peer established (per AFI/SAFI), peer non-established hanya
/// disebut di note dengan state-nya — tanpa graph prefix kosong.
/// Prefix table di-index peerIndex (col14 peer table).
fn juniper_bgp_specs(
    desc: &str,
    peer_rows: &WalkRows,
    prefix_rows: &WalkRows,
) -> (Vec<GraphSpec>, Vec<String>) {
    let peers = table_cells(peer_rows, &JNX_BGP_PEER_BASE);
    let prefixes = table_cells(prefix_rows, &JNX_BGP_PREFIX_BASE);
    let mut specs = Vec::new();
    let mut notes = Vec::new();
    let mut total = 0usize;
    let mut established = 0usize;
    let mut down: Vec<String> = Vec::new();
    let mut no_counters: Vec<String> = Vec::new();
    let mut seen_titles: Vec<String> = Vec::new();
    for suffix in table_suffixes(&peers) {
        // Index: instance, localType, localAddr, remoteType, remoteAddr.
        let Some((instance, rest)) = suffix.split_first() else {
            continue;
        };
        let Some((_local, rest)) = bgp_peer_addr(rest) else {
            continue;
        };
        let Some((peer_ip, tail)) = bgp_peer_addr(rest) else {
            continue;
        };
        if !tail.is_empty() {
            continue;
        }
        let Some(state) = cell_num(&peers, 2, &suffix) else {
            continue;
        };
        total += 1;
        let remote_as = cell_num(&peers, 13, &suffix);
        let local_as = cell_num(&peers, 9, &suffix);
        let as_text = remote_as
            .map(|n| format!("AS{n:.0}"))
            .unwrap_or_else(|| "AS unknown".into());
        if state != 6.0 {
            down.push(format!("{peer_ip} ({as_text}, {})", bgp_state_label(state)));
            continue;
        }
        established += 1;
        let peer_index = cell_num(&peers, 14, &suffix).map(|n| n as u32);
        // Baris prefix peer ini: suffix [peerIndex, afi, safi].
        let mut afi_rows: Vec<(u32, u32, Vec<u32>)> = Vec::new();
        if let Some(peer_index) = peer_index {
            for s in table_suffixes(&prefixes) {
                if s.len() == 3 && s[0] == peer_index {
                    afi_rows.push((s[1], s[2], s));
                }
            }
        }
        afi_rows.sort();
        afi_rows.dedup();
        let mut series = Vec::new();
        let mut counts: Vec<String> = Vec::new();
        for (afi, safi, s) in &afi_rows {
            let label = afi_safi_label(*afi, *safi);
            let received = cell_num(&prefixes, 7, s);
            let advertised = cell_num(&prefixes, 10, s);
            if received.is_some() {
                series.push(ss(
                    &format!("prefixes_received_{afi}_{safi}"),
                    "gauge",
                    oid_join(JNX_BGP_PREFIX_OID, 7, s),
                    None,
                    &format!("Received {label}"),
                ));
            }
            if advertised.is_some() {
                series.push(ss(
                    &format!("prefixes_advertised_{afi}_{safi}"),
                    "gauge",
                    oid_join(JNX_BGP_PREFIX_OID, 10, s),
                    None,
                    &format!("Advertised {label}"),
                ));
            }
            counts.push(format!(
                "{label} received {} advertised {}",
                received
                    .map(|n| format!("{n:.0}"))
                    .unwrap_or_else(|| "-".into()),
                advertised
                    .map(|n| format!("{n:.0}"))
                    .unwrap_or_else(|| "-".into())
            ));
        }
        if series.is_empty() {
            no_counters.push(format!("{peer_ip} ({as_text})"));
            continue;
        }
        let mut title = format!("{desc} - BGP Prefixes - {peer_ip}");
        if seen_titles.contains(&title) {
            title = format!("{title} (instance {instance})");
        }
        seen_titles.push(title.clone());
        let local_text = local_as
            .map(|n| format!(", local AS{n:.0}"))
            .unwrap_or_default();
        // JUNIPER-BGP4V2-MIB jnxBgpM2PeerTable (14 kolom) tidak punya
        // kolom description/group: description konfigurasi peer Junos
        // tidak terekspos SNMP. Baris kecil di bawah judul memakai
        // identitas yang terekspos: remote AS + state. Nama peer bisa
        // diisi manual per graph (manual_description, tidak ditimpa).
        let mut sp = spec(
            format!("jnx_bgp:{}", suffix_join(&suffix)),
            "Juniper — BGP Peers",
            title,
            format!(
                "peer {peer_ip}, remote {as_text}{local_text}, established, {}. \
                 Peer description is not exposed via SNMP (jnxBgpM2PeerTable \
                 has no description column); set a manual description on \
                 the graph if you want the peer name shown.",
                counts.join("; ")
            ),
            "Routing - BGP/OSPF Peers",
            series,
        );
        sp.port_description = format!("{as_text} · established");
        specs.push(sp);
    }
    if total > 0 {
        let mut note = format!(
            "Juniper BGP peers: {total} peer(s), {established} established \
             (prefix graphs offered above)."
        );
        if !down.is_empty() {
            note.push_str(&format!(" Not established: {}.", down.join("; ")));
        }
        if !no_counters.is_empty() {
            note.push_str(&format!(
                " Established without prefix counters (no graph): {}.",
                no_counters.join("; ")
            ));
        }
        notes.push(note);
    }
    (specs, notes)
}

/// Total route inetCidrRouteNumber (skalar; tabel route tidak
/// di-walk). Per-tabel/per-protokol tidak terekspos di MX.
fn route_count_spec(desc: &str, value: Option<f64>) -> Option<GraphSpec> {
    let value = value.filter(|v| v.is_finite() && *v >= 0.0)?;
    Some(spec(
        "jnx_routes_total".into(),
        "Juniper — Routing",
        format!("{desc} - Routing - Total Routes"),
        format!("inetCidrRouteNumber now {value:.0} routes (all tables/protocols)"),
        "Routing - BGP/OSPF Peers",
        vec![ss(
            "routes_total",
            "gauge",
            ".1.3.6.1.2.1.4.24.3.0".into(),
            None,
            "Total Routes",
        )],
    ))
}

pub(crate) async fn device_target(db: &PgPool, id: i64) -> Result<(DeviceRow, SnmpTarget), String> {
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

/// Catalog values from either source. Returns
/// (values, qtypes, downstream, source_label).
type CegatanValues = (
    std::collections::HashMap<&'static str, f64>,
    Vec<(String, f64)>,
    Vec<(String, f64)>,
    &'static str,
);

async fn fetch_cegatan_snmp_values(
    target: &SnmpTarget,
    oid_str: &str,
) -> Result<std::collections::HashMap<&'static str, f64>, String> {
    let oid = parse_oid(oid_str).ok_or("Extend OID is not a valid OID")?;
    let mut target = target.clone();
    target.timeout = target.timeout.max(Duration::from_secs(3));
    target.retries = target.retries.min(1);
    let map = target
        .get_many(&[oid])
        .await
        .map_err(|e| format!("Cegatan SNMP extend: {e} (snmpd/extend installed?)"))?;
    match map.get(oid_str) {
        Some(SnmpValue::OctetString(text)) => {
            let values = bidara_core::cegatan::parse_extend_output(text);
            if values.is_empty() {
                Err("Cegatan SNMP extend answered but no catalog key=value lines parsed".into())
            } else {
                Ok(values)
            }
        }
        Some(_) => {
            Err("Cegatan extend OID answered non-string (extend not installed on DNS host?)".into())
        }
        None => {
            Err("Cegatan extend OID no such instance (extend not installed on DNS host?)".into())
        }
    }
}

fn cegatan_oid(dev: &DeviceRow) -> String {
    if dev.metrics_oid.trim().is_empty() {
        bidara_core::cegatan::extend_oid(bidara_core::cegatan::DEFAULT_EXTEND_NAME)
    } else {
        dev.metrics_oid.trim().to_string()
    }
}

/// Discovery fetch for a saved device, either source.
async fn fetch_cegatan_values(db: &PgPool, dev: &DeviceRow) -> Result<CegatanValues, String> {
    if dev.metrics_source == "snmp_extend" {
        let (_, target) = device_target(db, dev.id).await?;
        let values = fetch_cegatan_snmp_values(&target, &cegatan_oid(dev)).await?;
        Ok((values, Vec::new(), Vec::new(), "SNMP extend"))
    } else {
        let token = cegatan_token(db, dev.id).await;
        let samples = fetch_cegatan_metrics(&cegatan_url(dev), &token).await?;
        let values = bidara_core::cegatan::catalog_values(&samples);
        let qtypes = bidara_core::cegatan::labeled_values(
            &samples,
            "cegatan_dns_queries_by_type_total",
            "qtype",
        );
        let downstream = bidara_core::cegatan::labeled_values(
            &samples,
            "cegatan_dns_downstream_queries_total",
            "server",
        );
        Ok((values, qtypes, downstream, "/metrics"))
    }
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
#[cfg(test)]
fn cegatan_specs(
    dev: &DeviceRow,
    samples: &[bidara_core::cegatan::PromSample],
) -> (Vec<GraphSpec>, Vec<String>) {
    let values = bidara_core::cegatan::catalog_values(samples);
    let qtypes =
        bidara_core::cegatan::labeled_values(samples, "cegatan_dns_queries_by_type_total", "qtype");
    let downstream = bidara_core::cegatan::labeled_values(
        samples,
        "cegatan_dns_downstream_queries_total",
        "server",
    );
    cegatan_specs_values(dev, &values, &qtypes, &downstream, "/metrics")
}

/// Same graph items regardless of source (HTTP /metrics or SNMP
/// extend); only the source label in details/notes differs.
fn cegatan_specs_values(
    dev: &DeviceRow,
    values: &std::collections::HashMap<&'static str, f64>,
    qtypes_in: &[(String, f64)],
    downstream_in: &[(String, f64)],
    source_label: &str,
) -> (Vec<GraphSpec>, Vec<String>) {
    let values = values.clone();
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
        "queries/allowed/drops/SERVFAIL per second (counter rate)",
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
            "Cegatan DNS - Blocked (CDB) qps/%: not exported by this source today \
             (CDB blocked lives in dnstap aggregates; blocked_total \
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
                "Cegatan DNS - {name}: not exported by {source_label} on this host."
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
    let qtypes = qtypes_in;
    if qtypes.is_empty() {
        notes.push(
            "Cegatan DNS - Query Types (A/AAAA/HTTPS/...): not exported by this source on this host."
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
    let downstream = downstream_in;
    if downstream.is_empty() {
        notes.push("Cegatan DNS - Downstream backends: per-backend queries not exported by this source on this host.".into());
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
        "load1, RAM used %, disk used % (CPU/interface via SNMP below)",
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
    dev.host_template_name == "Cegatan DNS"
        || !dev.metrics_url.trim().is_empty()
        || dev.metrics_source == "snmp_extend"
}

/// Test button: scrape twice ~2 s apart so live QPS is shown
/// before Save. Token from form, else stored token.
pub async fn test_cegatan(
    State(state): State<AppState>,
    Json(form): Json<HashMap<String, String>>,
) -> Response {
    // Fetch catalog values twice ~2 s apart (either source) so live
    // QPS is shown before Save.
    let fetch = |state: AppState, form: HashMap<String, String>| async move {
        if f(&form, "metrics_source") == "snmp_extend" {
            let (target, _) = target_from_form(&state, &form).await?;
            let oid = {
                let o = f(&form, "metrics_oid");
                if o.is_empty() {
                    bidara_core::cegatan::extend_oid(bidara_core::cegatan::DEFAULT_EXTEND_NAME)
                } else {
                    o
                }
            };
            fetch_cegatan_snmp_values(&target, &oid).await
        } else {
            let hostname = f(&form, "hostname");
            let mut url = f(&form, "metrics_url");
            if url.is_empty() {
                if hostname.is_empty() {
                    return Err("Hostname/IP is empty and no Metrics URL set".to_string());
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
            let samples = fetch_cegatan_metrics(&url, &token).await?;
            Ok(bidara_core::cegatan::catalog_values(&samples))
        }
    };
    let v1 = match fetch(state.clone(), form.clone()).await {
        Ok(v) => v,
        Err(e) => {
            return Json(serde_json::json!({"ok": false, "detail": e})).into_response();
        }
    };
    tokio::time::sleep(Duration::from_secs(2)).await;
    let qps = match fetch(state, form).await {
        Ok(v2) => match (v1.get("queries"), v2.get("queries")) {
            (Some(a), Some(b)) if b >= a => Some((b - a) / 2.0),
            _ => None,
        },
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

// ---------- MikroTik Switch + TP-Link OLT (walk nyata 2026-12-30) ----------
// CRS328-4C-20S-4S+ RouterOS 6.47.10: dot1d FDB 2358 MAC, Q-BRIDGE
// FDB per VLAN, PVID per port, dot1dStp port state/transitions.
// POWER-ETHERNET-MIB + LAG MIB tidak dijawab model ini; PoE/bonding
// hanya ditawarkan bila tabel/interface-nya benar-benar ada.
// DS-P7001-04 DeltaStream: IF-MIB + FDB + health privat 11863.6.4
// (CPU/mem/temp). MIB resmi vendor (TPLINK-OLT-MIB 11863.6.100 +
// TPLINK-DDMSTATUS-MIB 11863.6.96, diuji ke device 2026-12-30):
// tpOltPortInfoTable online ONU per PON, onuInfoTable per-ONU
// (status/description/Rx/Tx/OLT-Rx string dBm), ddmStatusTable
// DOM per port. Subtree "easy" 11863.6.107 tidak dijawab firmware.

fn stp_state_label(v: f64) -> &'static str {
    match v as i64 {
        1 => "disabled",
        2 => "blocking",
        3 => "listening",
        4 => "learning",
        5 => "forwarding",
        6 => "broken",
        _ => "unknown",
    }
}

struct SwitchRows<'a> {
    fdb_rows: &'a WalkRows,
    qfdb_rows: &'a WalkRows,
    pvid: &'a HashMap<i64, SnmpValue>,
    stp_state: &'a HashMap<i64, SnmpValue>,
    stp_transitions: &'a HashMap<i64, SnmpValue>,
    base_port_ifindex: &'a HashMap<i64, SnmpValue>,
    poe_rows: &'a WalkRows,
    vlan_names: &'a HashMap<i64, String>,
}

fn mikrotik_switch_specs(
    desc: &str,
    if_names: &HashMap<i64, String>,
    rows: &SwitchRows,
) -> Vec<GraphSpec> {
    let mut specs = Vec::new();
    let section = "Switch — Bridge / VLAN / STP / PoE / Bonding";
    if !rows.fdb_rows.is_empty() {
        let mut vlans: Vec<(u32, usize)> = Vec::new();
        for (oid, _) in rows.qfdb_rows {
            if let Some(vlan) = oid.get(13) {
                match vlans.iter_mut().find(|(v, _)| v == vlan) {
                    Some((_, c)) => *c += 1,
                    None => vlans.push((*vlan, 1)),
                }
            }
        }
        vlans.sort_by_key(|(_, c)| std::cmp::Reverse(*c));
        let vlan_detail = vlans
            .iter()
            .take(12)
            .map(|(v, c)| format!("VLAN {v}: {c} MAC"))
            .collect::<Vec<_>>()
            .join(", ");
        let mut pvid_list: Vec<String> = rows
            .pvid
            .iter()
            .filter_map(|(port, v)| v.as_f64().map(|p| format!("port {port} PVID {p:.0}")))
            .collect();
        pvid_list.sort();
        specs.push(spec(
            "switch_mac_total".into(),
            section,
            format!("{desc} - Switch - Bridge MAC Count"),
            format!(
                "dot1dTpFdb learned MACs now {}; {vlan_detail}. {}",
                rows.fdb_rows.len(),
                pvid_list.join(", ")
            ),
            "MikroTik - Switch",
            vec![ss(
                "mac_count",
                "gauge",
                "walkcount:.1.3.6.1.2.1.17.4.3.1.1".into(),
                None,
                "MAC Count",
            )],
        ));
        for (vlan, count) in vlans.iter().take(12) {
            let vlan_name = rows
                .vlan_names
                .get(&(*vlan as i64))
                .cloned()
                .unwrap_or_default();
            let title = if vlan_name.is_empty() {
                format!("{desc} - Switch - MAC Count VLAN {vlan}")
            } else {
                format!("{desc} - Switch - MAC Count VLAN {vlan} ({vlan_name})")
            };
            let mut sp = spec(
                format!("switch_mac_vlan:{vlan}"),
                section,
                title,
                format!("Q-BRIDGE FDB learned MACs in VLAN {vlan}, now {count}"),
                "MikroTik - Switch",
                vec![ss(
                    "mac_count",
                    "gauge",
                    format!("walkcount:.1.3.6.1.2.1.17.7.1.2.2.1.1.{vlan}"),
                    None,
                    "MAC Count",
                )],
            );
            sp.vlan_id = Some(*vlan as i64);
            sp.vlan_name = vlan_name;
            specs.push(sp);
        }
    }
    let mut ports: Vec<i64> = rows.stp_state.keys().copied().collect();
    ports.sort_unstable();
    for port in ports {
        let state = rows
            .stp_state
            .get(&port)
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0);
        let ifindex = rows
            .base_port_ifindex
            .get(&port)
            .and_then(|v| v.as_f64())
            .map(|v| v as i64);
        let name = ifindex
            .and_then(|i| if_names.get(&i).cloned())
            .unwrap_or_else(|| format!("bridge port {port}"));
        let mut series = vec![ss(
            "stp_state",
            "gauge",
            format!(".1.3.6.1.2.1.17.2.15.1.3.{port}"),
            None,
            "STP State",
        )];
        if rows.stp_transitions.contains_key(&port) {
            series.push(ss(
                "stp_transitions",
                "counter",
                format!(".1.3.6.1.2.1.17.2.15.1.10.{port}"),
                None,
                "Forward Transitions",
            ));
        }
        let sp = spec(
            format!("switch_stp:{port}"),
            section,
            format!("{desc} - Switch - STP {name}"),
            format!(
                "dot1dStpPortState now {state:.0} ({}) + forward transitions; 5=forwarding, 2=blocking",
                stp_state_label(state)
            ),
            "MikroTik - Switch",
            series,
        );
        specs.push(match ifindex {
            Some(idx) => with_port(sp, "", idx),
            None => sp,
        });
    }
    // PoE-out standar (POWER-ETHERNET-MIB pethPsePortTable): hanya
    // bila device menjawab; CRS328 tidak mengeksposnya.
    let poe = table_cells(rows.poe_rows, &[1, 3, 6, 1, 2, 1, 105, 1, 1, 1]);
    for suffix in table_suffixes(&poe) {
        if suffix.len() != 2 {
            continue;
        }
        let (group, port) = (suffix[0], suffix[1]);
        let power_mw = cell_num(&poe, 11, &suffix);
        let mut series = vec![ss(
            "poe_status",
            "gauge",
            format!(".1.3.6.1.2.1.105.1.1.1.6.{group}.{port}"),
            None,
            "PoE Status",
        )];
        if power_mw.is_some() {
            series.push(ss(
                "poe_power",
                "gauge",
                format!(".1.3.6.1.2.1.105.1.1.1.11.{group}.{port}"),
                Some(0.001),
                "PoE Power W",
            ));
        }
        specs.push(spec(
            format!("switch_poe:{group}.{port}"),
            section,
            format!("{desc} - Switch - PoE Out {group}/{port}"),
            "POWER-ETHERNET-MIB detection status + power".into(),
            "MikroTik - Switch",
            series,
        ));
    }
    // Bonding/LACP: interface bond yang benar-benar ada.
    let mut bonds: Vec<(&i64, &String)> = if_names
        .iter()
        .filter(|(_, n)| n.to_lowercase().contains("bond"))
        .collect();
    bonds.sort();
    for (idx, name) in bonds {
        specs.push(with_port(
            spec(
                format!("switch_bond:{idx}"),
                section,
                format!("{desc} - Switch - Bonding {name}"),
                format!("bond interface ifIndex {idx}: traffic + oper status"),
                "MikroTik - Switch",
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
                    ss(
                        "oper_status",
                        "gauge",
                        format!(".1.3.6.1.2.1.2.2.1.8.{idx}"),
                        None,
                        "Oper Status",
                    ),
                ],
            ),
            "",
            *idx,
        ));
    }
    specs
}

struct TpLinkOltRows<'a> {
    health_rows: &'a WalkRows,
    fdb_rows: &'a WalkRows,
    /// tpOltPortInfoTable 11863.6.100.1.1.2.1.<col>.0.<port>
    port_info_rows: &'a WalkRows,
    /// ddmStatusTable 11863.6.96.1.7.1.1.<col>.<ifIndex>
    ddm_rows: &'a WalkRows,
    /// onuInfoTable online 11863.6.100.1.7.2.1.11.0.<port>.<onu>
    onu_online_rows: &'a WalkRows,
    /// onuInfoTable description col 5 (nama pelanggan di device)
    onu_desc_rows: &'a WalkRows,
    /// onuInfoTable Rx col 26 (string dBm, kosong bila offline)
    onu_rx_rows: &'a WalkRows,
}

fn tplink_olt_specs(
    desc: &str,
    if_names: &HashMap<i64, String>,
    rows: &TpLinkOltRows,
) -> Vec<GraphSpec> {
    let health_rows = rows.health_rows;
    let fdb_rows = rows.fdb_rows;
    let mut specs = Vec::new();
    let health: HashMap<String, f64> = health_rows
        .iter()
        .filter_map(|(oid, v)| {
            v.as_f64()
                .map(|n| (oid_join("", 0, oid).trim_start_matches(".0").to_string(), n))
        })
        .collect();
    let get = |suffix: &str| {
        health
            .get(&format!(".1.3.6.1.4.1.11863.6.4.{suffix}"))
            .copied()
    };
    let mut cpu = Vec::new();
    for (col, label) in [(2, "CPU % A"), (3, "CPU % B"), (4, "CPU % C")] {
        if get(&format!("1.1.1.1.{col}.1")).is_some() {
            cpu.push(ss(
                &format!("cpu_{col}"),
                "gauge",
                format!(".1.3.6.1.4.1.11863.6.4.1.1.1.1.{col}.1"),
                None,
                label,
            ));
        }
    }
    if !cpu.is_empty() {
        specs.push(spec(
            "olt_cpu".into(),
            "OLT — Health / PON / ONU",
            format!("{desc} - OLT CPU Utilization"),
            "TP-Link private health 11863.6.4.1.1 (percent)".into(),
            "TP-Link OLT - Health",
            cpu,
        ));
    }
    if get("1.2.1.1.2.1").is_some() {
        specs.push(spec(
            "olt_memory".into(),
            "OLT — Health / PON / ONU",
            format!("{desc} - OLT Memory Utilization"),
            "TP-Link private health 11863.6.4.1.2 (percent)".into(),
            "TP-Link OLT - Health",
            vec![ss(
                "memory",
                "gauge",
                ".1.3.6.1.4.1.11863.6.4.1.2.1.1.2.1".into(),
                None,
                "Memory %",
            )],
        ));
    }
    if get("1.3.1.1.2.1").is_some() {
        specs.push(spec(
            "olt_temperature".into(),
            "OLT — Health / PON / ONU",
            format!("{desc} - OLT Temperature"),
            "TP-Link private health 11863.6.4.1.3 (degrees C)".into(),
            "TP-Link OLT - Health",
            vec![ss(
                "temperature",
                "gauge",
                ".1.3.6.1.4.1.11863.6.4.1.3.1.1.2.1".into(),
                None,
                "Temperature C",
            )],
        ));
    }
    if !fdb_rows.is_empty() {
        specs.push(spec(
            "olt_mac_count".into(),
            "OLT — Health / PON / ONU",
            format!("{desc} - OLT Learned MAC Count"),
            format!("dot1dTpFdb learned MACs now {}", fdb_rows.len()),
            "TP-Link OLT - Health",
            vec![ss(
                "mac_count",
                "gauge",
                "walkcount:.1.3.6.1.2.1.17.4.3.1.1".into(),
                None,
                "MAC Count",
            )],
        ));
    }
    let mut pons: Vec<(&i64, &String)> = if_names
        .iter()
        .filter(|(_, n)| n.to_lowercase().starts_with("gpon"))
        .collect();
    pons.sort();
    for (idx, name) in pons {
        specs.push(with_port(
            spec(
                format!("olt_pon:{idx}"),
                "OLT — Health / PON / ONU",
                format!("{desc} - PON {name} - Traffic/Status"),
                format!("GPON port ifIndex {idx}: traffic + oper status"),
                "TP-Link OLT - PON",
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
                    ss(
                        "oper_status",
                        "gauge",
                        format!(".1.3.6.1.2.1.2.2.1.8.{idx}"),
                        None,
                        "Oper Status",
                    ),
                ],
            ),
            "",
            *idx,
        ));
    }

    // --- MIB vendor: ONU per PON + DOM GPON + per-ONU optik ---
    // tpOltPortInfoTable: col 3 nama port, col 5 online ONU count.
    let mut pon_ports: Vec<(u32, String, f64)> = Vec::new();
    for (oid, v) in rows.port_info_rows {
        // ...100.1.1.2.1.<col>.0.<port>
        if oid.len() == 16 && oid[13] == 5 {
            let port = oid[15];
            let name = rows
                .port_info_rows
                .iter()
                .find(|(o, _)| o.len() == 16 && o[13] == 3 && o[15] == port)
                .and_then(|(_, nv)| match nv {
                    SnmpValue::OctetString(t) => Some(t.trim().to_string()),
                    _ => None,
                })
                .unwrap_or_else(|| format!("GPON 1/0/{port}"));
            if let Some(online) = v.as_f64() {
                pon_ports.push((port, name, online));
            }
        }
    }
    pon_ports.sort_by_key(|(p, _, _)| *p);
    for (port, name, online) in &pon_ports {
        specs.push(spec(
            format!("olt_onu_count:{port}"),
            "OLT — Health / PON / ONU",
            format!("{desc} - PON {name} - ONU Count"),
            format!(
                "TPLINK-OLT-MIB tpOltPortInfoTable: {online:.0} ONU online now; registered = onuInfoTable rows on this PON"
            ),
            "TP-Link OLT - ONU",
            vec![
                ss(
                    "onu_online",
                    "gauge",
                    format!(".1.3.6.1.4.1.11863.6.100.1.1.2.1.5.0.{port}"),
                    None,
                    "ONU Online",
                ),
                ss(
                    "onu_registered",
                    "gauge",
                    format!("walkcount:.1.3.6.1.4.1.11863.6.100.1.7.2.1.11.0.{port}"),
                    None,
                    "ONU Registered",
                ),
            ],
        ));
    }
    // ddmStatusTable per ifIndex: 1 nama, 2 suhu, 3 tegangan,
    // 4 bias, 5 Tx dBm, 6 Rx dBm (string; N/A = tidak ditawarkan).
    let mut ddm: HashMap<i64, HashMap<u32, String>> = HashMap::new();
    for (oid, v) in rows.ddm_rows {
        if oid.len() == 15 {
            if let SnmpValue::OctetString(t) = v {
                ddm.entry(oid[14] as i64)
                    .or_default()
                    .insert(oid[13], t.trim().to_string());
            }
        }
    }
    let mut ddm_idxs: Vec<i64> = ddm.keys().copied().collect();
    ddm_idxs.sort_unstable();
    for idx in ddm_idxs {
        let cols = &ddm[&idx];
        let name = cols
            .get(&1)
            .cloned()
            .filter(|n| !n.is_empty())
            .or_else(|| if_names.get(&idx).cloned())
            .unwrap_or_else(|| format!("ifIndex {idx}"));
        let numeric = |col: u32| cols.get(&col).and_then(|t| t.parse::<f64>().ok());
        let base = ".1.3.6.1.4.1.11863.6.96.1.7.1.1";
        if numeric(6).is_some() || numeric(5).is_some() {
            let mut series = Vec::new();
            if numeric(6).is_some() {
                series.push(dom_series(
                    "rx_dbm",
                    format!("{base}.6.{idx}"),
                    None,
                    "Rx dBm",
                ));
            }
            if numeric(5).is_some() {
                series.push(dom_series(
                    "tx_dbm",
                    format!("{base}.5.{idx}"),
                    None,
                    "Tx dBm",
                ));
            }
            specs.push(with_port(
                spec(
                    format!("olt_dom:{idx}"),
                    "OLT — Health / PON / ONU",
                    format!("{desc} - PON {name} - SFP DOM"),
                    "TPLINK-DDMSTATUS-MIB ddmStatusTable Rx/Tx dBm".into(),
                    "TP-Link OLT - Optical",
                    series,
                ),
                "",
                idx,
            ));
        }
        if numeric(2).is_some() || numeric(3).is_some() || numeric(4).is_some() {
            let mut series = Vec::new();
            if numeric(2).is_some() {
                series.push(ss(
                    "temperature",
                    "gauge",
                    format!("{base}.2.{idx}"),
                    None,
                    "Temperature C",
                ));
            }
            if numeric(3).is_some() {
                series.push(ss(
                    "voltage",
                    "gauge",
                    format!("{base}.3.{idx}"),
                    None,
                    "Voltage V",
                ));
            }
            if numeric(4).is_some() {
                series.push(ss(
                    "bias",
                    "gauge",
                    format!("{base}.4.{idx}"),
                    None,
                    "Bias mA",
                ));
            }
            specs.push(with_port(
                spec(
                    format!("olt_dom_health:{idx}"),
                    "OLT — Health / PON / ONU",
                    format!("{desc} - PON {name} - Module Health"),
                    "TPLINK-DDMSTATUS-MIB module temperature/voltage/bias".into(),
                    "TP-Link OLT - Optical",
                    series,
                ),
                "",
                idx,
            ));
        }
    }
    // Per-ONU optik: hanya ONU online yang Rx-nya dijawab, batas
    // 512 spec, tidak tercentang default (poller item hanya bila
    // user memilih). Description ONU = baris kecil bawah judul.
    let onu_desc: HashMap<(u32, u32), String> = rows
        .onu_desc_rows
        .iter()
        .filter(|(oid, _)| oid.len() == 17)
        .filter_map(|(oid, v)| match v {
            SnmpValue::OctetString(t) if !t.trim().is_empty() => {
                Some(((oid[15], oid[16]), t.trim().to_string()))
            }
            _ => None,
        })
        .collect();
    let onu_rx: HashMap<(u32, u32), f64> = rows
        .onu_rx_rows
        .iter()
        .filter(|(oid, _)| oid.len() == 17)
        .filter_map(|(oid, v)| v.as_f64().map(|n| ((oid[15], oid[16]), n)))
        .collect();
    let mut onus: Vec<(u32, u32)> = rows
        .onu_online_rows
        .iter()
        .filter(|(oid, v)| oid.len() == 17 && v.as_f64() == Some(1.0))
        .map(|(oid, _)| (oid[15], oid[16]))
        .filter(|k| onu_rx.contains_key(k))
        .collect();
    onus.sort_unstable();
    onus.dedup();
    for (port, onu) in onus.iter().take(512) {
        let base = ".1.3.6.1.4.1.11863.6.100.1.7.2.1";
        let mut sp = spec(
            format!("olt_onu_optical:{port}:{onu}"),
            "OLT — ONU Optical (per ONU)",
            format!("{desc} - ONU GPON 1/0/{port} #{onu} - Optical"),
            format!(
                "TPLINK-OLT-MIB onuInfoTable: ONU Rx now {:.2} dBm; Tx + OLT-side Rx + temperature",
                onu_rx[&(*port, *onu)]
            ),
            "TP-Link OLT - ONU",
            vec![
                dom_series(
                    "onu_rx_dbm",
                    format!("{base}.26.0.{port}.{onu}"),
                    None,
                    "ONU Rx dBm",
                ),
                dom_series(
                    "onu_tx_dbm",
                    format!("{base}.27.0.{port}.{onu}"),
                    None,
                    "ONU Tx dBm",
                ),
                dom_series(
                    "olt_rx_dbm",
                    format!("{base}.28.0.{port}.{onu}"),
                    None,
                    "OLT Rx dBm",
                ),
                ss(
                    "temperature",
                    "gauge",
                    format!("{base}.31.0.{port}.{onu}"),
                    None,
                    "Temperature C",
                ),
            ],
        );
        sp.default_checked = false;
        sp.port_description = onu_desc.get(&(*port, *onu)).cloned().unwrap_or_default();
        specs.push(sp);
    }
    specs
}

/// Walk yang hanya jalan bila gate vendor cocok (device lain tidak
/// diperlambat walk yang pasti kosong).
async fn walk_gated(target: &SnmpTarget, run: bool, base: &[u32]) -> Vec<(Vec<u32>, SnmpValue)> {
    if run {
        target.walk(base).await.unwrap_or_default()
    } else {
        Vec::new()
    }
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
        match fetch_cegatan_values(db, &dev0).await {
            Ok((values, qtypes, downstream, label)) => {
                let (cs, cn) = cegatan_specs_values(&dev0, &values, &qtypes, &downstream, label);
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

    // Gate vendor dari sysObjectID.0 (satu GET): blok Juniper/ZTE/
    // MikroTik hanya jalan di vendornya, device lain tidak
    // diperlambat walk vendor. GET gagal/tidak menjawab = vendor
    // tidak diketahui, perilaku lama dipertahankan (blok MikroTik +
    // BGP/OSPF generik tetap dicoba, blok vendor baru dilewati).
    let vendor: Option<Vendor> = target
        .get_many(&[vec![1, 3, 6, 1, 2, 1, 1, 2, 0]])
        .await
        .ok()
        .and_then(|map| match map.get(".1.3.6.1.2.1.1.2.0") {
            Some(SnmpValue::Oid(oid)) => Some(vendor_from_sys_oid(oid)),
            _ => None,
        });
    let run_mikrotik = matches!(vendor, None | Some(Vendor::Mikrotik));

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
        specs.push(with_port(
            spec(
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
            ),
            &alias,
            idx,
        ));
        specs.push(with_port(
            spec(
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
            ),
            &alias,
            idx,
        ));
    }

    // Backfill/refresh description port data source yang sudah ada
    // (graph lama & graph yang dibuat ulang): ifAlias per ifIndex.
    for (&idx, alias) in &alias_map {
        let _ = sqlx::query(
            "UPDATE data_sources SET port_description=NULLIF($3,'') \
             WHERE device_id=$1 AND snmp_index=$2",
        )
        .bind(id)
        .bind(idx.to_string())
        .bind(alias.trim())
        .execute(db)
        .await;
    }

    for idx in &idxs {
        let name = if_names.get(idx).cloned().unwrap_or_default();
        let alias = alias_map.get(idx).cloned().unwrap_or_default();
        specs.push(with_port(
            spec(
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
            ),
            &alias,
            *idx,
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
    specs.extend(cpu_core_specs(&desc, &cpu_idxs, &cpus));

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
    for (key, title_suffix, detail, series) in if run_mikrotik { mt_scalars } else { Vec::new() } {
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
        &walk_gated(
            &target,
            run_mikrotik,
            &[1, 3, 6, 1, 4, 1, 14988, 1, 1, 3, 100, 1, 2],
        )
        .await,
    );
    let gauge_vals = walk_map(
        &walk_gated(
            &target,
            run_mikrotik,
            &[1, 3, 6, 1, 4, 1, 14988, 1, 1, 3, 100, 1, 3],
        )
        .await,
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
        &walk_gated(
            &target,
            run_mikrotik,
            &[1, 3, 6, 1, 4, 1, 14988, 1, 1, 1, 3, 1, 4],
        )
        .await,
    );
    let ap_clients = walk_map(
        &walk_gated(
            &target,
            run_mikrotik,
            &[1, 3, 6, 1, 4, 1, 14988, 1, 1, 1, 3, 1, 6],
        )
        .await,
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
        &walk_gated(
            &target,
            run_mikrotik,
            &[1, 3, 6, 1, 4, 1, 14988, 1, 1, 1, 1, 1, 5],
        )
        .await,
    );
    let wl_strength = walk_map(
        &walk_gated(
            &target,
            run_mikrotik,
            &[1, 3, 6, 1, 4, 1, 14988, 1, 1, 1, 1, 1, 4],
        )
        .await,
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
        &walk_gated(
            &target,
            run_mikrotik,
            &[1, 3, 6, 1, 4, 1, 14988, 1, 1, 2, 1, 1, 2],
        )
        .await,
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
        &walk_gated(
            &target,
            run_mikrotik,
            &[1, 3, 6, 1, 4, 1, 14988, 1, 1, 2, 2, 1, 2],
        )
        .await,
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

    // --- Vendor terverifikasi walk nyata 2026-12-30 (gate sysObjectID) ---
    match vendor {
        Some(Vendor::Juniper) => {
            let module_rows = target.walk(&JNX_DOM_MODULE_BASE).await.unwrap_or_default();
            let lane_rows = target.walk(&JNX_DOM_LANE_BASE).await.unwrap_or_default();
            specs.extend(juniper_dom_specs(
                &desc,
                &if_names,
                &module_rows,
                &lane_rows,
            ));
            let operating_rows = target.walk(&JNX_OPERATING_BASE).await.unwrap_or_default();
            specs.extend(juniper_health_specs(&desc, &operating_rows));
            let peer_rows = target.walk(&JNX_BGP_PEER_BASE).await.unwrap_or_default();
            let prefix_rows = target.walk(&JNX_BGP_PREFIX_BASE).await.unwrap_or_default();
            let (bgp_specs, bgp_notes) = juniper_bgp_specs(&desc, &peer_rows, &prefix_rows);
            if bgp_specs.is_empty() && bgp_notes.is_empty() {
                notes.push("Juniper BGP peers: jnxBgpMib2 peer table did not answer.".into());
            }
            specs.extend(bgp_specs);
            notes.extend(bgp_notes);
            let routes = target
                .get_many(&[vec![1, 3, 6, 1, 2, 1, 4, 24, 3, 0]])
                .await
                .ok()
                .and_then(|map| map.get(".1.3.6.1.2.1.4.24.3.0").and_then(|v| v.as_f64()));
            match route_count_spec(&desc, routes) {
                Some(sp) => specs.push(sp),
                None => notes.push("Routing total: inetCidrRouteNumber did not answer.".into()),
            }
            notes.push(
                "Juniper Junos template (verified on MX204 Junos 23.4 and \
                 QFX5200-32C Junos 17.3): SFP DOM, \
                 component health, BGP peer prefixes and total route count are \
                 discovered by sysObjectID, whatever host template is selected. \
                 Per-table/per-protocol route counts and OSPF/IS-IS neighbors are \
                 not exposed over SNMP on this platform, so they are not offered."
                    .into(),
            );
        }
        Some(Vendor::Zte) => {
            let optical_rows = target.walk(&ZTE_OPTICAL_BASE).await.unwrap_or_default();
            let zte_specs = zte_dom_specs(&desc, &optical_rows);
            if zte_specs.is_empty() {
                notes.push(
                    "ZTE SFP DOM: optical table (1.3.6.1.4.1.3902.3.103) did not \
                     answer or no module with DOM data was present."
                        .into(),
                );
            }
            specs.extend(zte_specs);
            notes.push(
                "ZTE ZXROS template (verified on ZXCTN 6120H-S V5.10): SFP DOM is \
                 discovered by sysObjectID, whatever host template is selected. \
                 HostResources CPU/memory did not answer on the verified host and \
                 no private CPU/memory OID is mapped yet, so CPU/memory graphs \
                 are not offered for ZTE."
                    .into(),
            );
        }
        Some(Vendor::Mikrotik) => {
            let optical_rows = target.walk(&MT_OPTICAL_BASE).await.unwrap_or_default();
            let mt_specs = mikrotik_dom_specs(&desc, &if_names, &optical_rows);
            if mt_specs.is_empty() {
                notes.push(
                    "MikroTik SFP DOM: mtxrOpticalTable did not answer or no \
                     DDM module was present."
                        .into(),
                );
            }
            specs.extend(mt_specs);
            let fdb_rows = target
                .walk(&[1, 3, 6, 1, 2, 1, 17, 4, 3, 1, 1])
                .await
                .unwrap_or_default();
            let qfdb_rows = target
                .walk(&[1, 3, 6, 1, 2, 1, 17, 7, 1, 2, 2, 1, 1])
                .await
                .unwrap_or_default();
            let pvid = walk_map(
                &target
                    .walk(&[1, 3, 6, 1, 2, 1, 17, 7, 1, 4, 5, 1, 1])
                    .await
                    .unwrap_or_default(),
            );
            let stp_state = walk_map(
                &target
                    .walk(&[1, 3, 6, 1, 2, 1, 17, 2, 15, 1, 3])
                    .await
                    .unwrap_or_default(),
            );
            let stp_transitions = walk_map(
                &target
                    .walk(&[1, 3, 6, 1, 2, 1, 17, 2, 15, 1, 10])
                    .await
                    .unwrap_or_default(),
            );
            let base_port_ifindex = walk_map(
                &target
                    .walk(&[1, 3, 6, 1, 2, 1, 17, 1, 4, 1, 2])
                    .await
                    .unwrap_or_default(),
            );
            let poe_rows = target
                .walk(&[1, 3, 6, 1, 2, 1, 105, 1, 1, 1])
                .await
                .unwrap_or_default();
            // Nama VLAN (dot1qVlanStaticName) untuk judul dinamis.
            let vlan_names = text_map(
                &target
                    .walk(&[1, 3, 6, 1, 2, 1, 17, 7, 1, 4, 3, 1, 1])
                    .await
                    .unwrap_or_default(),
            );
            let switch_specs = mikrotik_switch_specs(
                &desc,
                &if_names,
                &SwitchRows {
                    fdb_rows: &fdb_rows,
                    qfdb_rows: &qfdb_rows,
                    pvid: &pvid,
                    stp_state: &stp_state,
                    stp_transitions: &stp_transitions,
                    base_port_ifindex: &base_port_ifindex,
                    poe_rows: &poe_rows,
                    vlan_names: &vlan_names,
                },
            );
            if switch_specs.is_empty() {
                notes.push(
                    "Switch category: bridge/STP MIB did not answer on this \
                     MikroTik, so no Switch items are offered."
                        .into(),
                );
            } else if poe_rows.is_empty() {
                notes.push(
                    "Switch category: bridge MAC count (total + per VLAN), \
                     VLAN PVID list and STP port state/transitions are offered. \
                     PoE-out (POWER-ETHERNET-MIB) and bonding/LACP did not \
                     answer on this device, so they are not offered here; \
                     switch-chip temperature is not labelled separately by \
                     RouterOS SNMP (board/CPU temperature is in MikroTik Health)."
                        .into(),
                );
            }
            specs.extend(switch_specs);
            notes.push(
                "MikroTik RouterOS template: health/sessions/wireless/queues, \
                 SFP DOM and the Switch category are discovered by sysObjectID, \
                 whatever host template is selected."
                    .into(),
            );
        }
        Some(Vendor::TpLink) => {
            let health_rows = target
                .walk(&[1, 3, 6, 1, 4, 1, 11863, 6, 4])
                .await
                .unwrap_or_default();
            let fdb_rows = target
                .walk(&[1, 3, 6, 1, 2, 1, 17, 4, 3, 1, 1])
                .await
                .unwrap_or_default();
            // MIB resmi vendor: port info + DDM + tabel ONU.
            let port_info_rows = target
                .walk(&[1, 3, 6, 1, 4, 1, 11863, 6, 100, 1, 1, 2])
                .await
                .unwrap_or_default();
            let ddm_rows = target
                .walk(&[1, 3, 6, 1, 4, 1, 11863, 6, 96, 1, 7, 1, 1])
                .await
                .unwrap_or_default();
            let onu_online_rows = target
                .walk(&[1, 3, 6, 1, 4, 1, 11863, 6, 100, 1, 7, 2, 1, 11])
                .await
                .unwrap_or_default();
            let onu_desc_rows = target
                .walk(&[1, 3, 6, 1, 4, 1, 11863, 6, 100, 1, 7, 2, 1, 5])
                .await
                .unwrap_or_default();
            let onu_rx_rows = target
                .walk(&[1, 3, 6, 1, 4, 1, 11863, 6, 100, 1, 7, 2, 1, 26])
                .await
                .unwrap_or_default();
            specs.extend(tplink_olt_specs(
                &desc,
                &if_names,
                &TpLinkOltRows {
                    health_rows: &health_rows,
                    fdb_rows: &fdb_rows,
                    port_info_rows: &port_info_rows,
                    ddm_rows: &ddm_rows,
                    onu_online_rows: &onu_online_rows,
                    onu_desc_rows: &onu_desc_rows,
                    onu_rx_rows: &onu_rx_rows,
                },
            ));
            notes.push(
                "TP-Link OLT template (verified on DeltaStream DS-P7001-04, \
                 firmware 1.1.0, vendor MIB TPLINK-OLT-MIB + \
                 TPLINK-DDMSTATUS-MIB): PON traffic, CPU/memory/temperature, \
                 learned MAC count, ONU online/registered per PON, GPON \
                 optical DOM and per-ONU optical (online ONUs, unchecked by \
                 default) are discovered by sysObjectID."
                    .into(),
            );
        }
        Some(Vendor::Cisco) => {
            let sensor_rows = target.walk(&CISCO_SENSOR_BASE).await.unwrap_or_default();
            let cpu_rows = target.walk(&CISCO_CPU_BASE).await.unwrap_or_default();
            let mempool_rows = target.walk(&CISCO_MEMPOOL_BASE).await.unwrap_or_default();
            let fan_rows = target.walk(&CISCO_FAN_SPEED_BASE).await.unwrap_or_default();
            let psu_rows = target
                .walk(&CISCO_PSU_STATUS_BASE)
                .await
                .unwrap_or_default();
            let tray_rows = target.walk(&CISCO_FAN_TRAY_BASE).await.unwrap_or_default();
            let power_rows = target.walk(&CISCO_POWER_BASE).await.unwrap_or_default();
            let physical_names: HashMap<u32, String> = target
                .walk(&[1, 3, 6, 1, 2, 1, 47, 1, 1, 1, 1, 7])
                .await
                .unwrap_or_default()
                .iter()
                .filter_map(|(oid, v)| match (oid.last(), v) {
                    (Some(idx), SnmpValue::OctetString(name)) if !name.trim().is_empty() => {
                        Some((*idx, name.trim().to_string()))
                    }
                    _ => None,
                })
                .collect();
            let cisco_specs = cisco_nexus_specs(
                &desc,
                &physical_names,
                &CiscoRows {
                    sensors: &sensor_rows,
                    cpu: &cpu_rows,
                    mempool: &mempool_rows,
                    fan_speed: &fan_rows,
                    psu_status: &psu_rows,
                    fan_tray: &tray_rows,
                    power: &power_rows,
                },
            );
            if cisco_specs.is_empty() {
                notes.push(
                    "Cisco Nexus SFP DOM/health: CISCO-ENTITY-SENSOR-MIB did not \
                     answer or no transceiver with DOM data was present."
                        .into(),
                );
            }
            specs.extend(cisco_specs);
            notes.push(
                "Cisco Nexus template (verified on N3K-C3232C, NX-OS 9.3(9)): \
                 SFP DOM, CPU/memory, temperature, fan and PSU status are \
                 discovered by sysObjectID, whatever host template is selected. \
                 A transceiver group without an ENTITY-MIB name is labelled by \
                 sensor index, not guessed to a port."
                    .into(),
            );
        }
        _ => {}
    }

    // BGP peer state (BGP4-MIB bgpPeerState: 6=established) per peer.
    // Juniper memakai jnxBgpMib2 di atas (prefix per peer), jadi
    // state generik tidak diduplikasi di sana.
    let run_generic_routing = vendor != Some(Vendor::Juniper);
    let bgp = walk_gated(
        &target,
        run_generic_routing,
        &[1, 3, 6, 1, 2, 1, 15, 3, 1, 2],
    )
    .await;
    // bgpPeerRemoteAs (col 9) untuk baris description kecil.
    let bgp_remote_as: HashMap<String, f64> = walk_gated(
        &target,
        run_generic_routing,
        &[1, 3, 6, 1, 2, 1, 15, 3, 1, 9],
    )
    .await
    .iter()
    .filter_map(|(oid, v)| {
        if oid.len() < 4 { return None; }
        let peer = oid[oid.len() - 4..].iter().map(|n| n.to_string()).collect::<Vec<_>>().join(".");
        v.as_f64().map(|n| (peer, n))
    })
    .collect();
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
        let mut sp = spec(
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
        );
        // BGP4-MIB tidak punya kolom description/comment peer:
        // baris kecil = remote AS + state; nama manual per graph.
        sp.port_description = match bgp_remote_as.get(&peer) {
            Some(asn) => format!("AS{asn:.0} · {}", bgp_state_label(state)),
            None => bgp_state_label(state).to_string(),
        };
        specs.push(sp);
    }
    if run_generic_routing && bgp.is_empty() {
        if vendor == Some(Vendor::Mikrotik) {
            notes.push(
                "BGP peers: RouterOS SNMP has no BGP peer table \
                 (MIKROTIK-MIB has no mtxrBgpPeerTable and BGP4-MIB \
                 bgpPeerTable did not answer), so peer name/comment \
                 and prefix counts are not available via SNMP; they \
                 exist only in the RouterOS CLI/REST API."
                    .into(),
            );
        } else {
            notes.push("BGP peers: BGP4-MIB bgpPeerTable did not answer.".into());
        }
    }

    // OSPF neighbor state (OSPF-MIB ospfNbrState: 8=full) per neighbor.
    let ospf = walk_gated(
        &target,
        run_generic_routing,
        &[1, 3, 6, 1, 2, 1, 14, 10, 1, 6],
    )
    .await;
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
    if run_generic_routing && ospf.is_empty() {
        notes.push("OSPF neighbors: OSPF-MIB ospfNbrTable did not answer.".into());
    }

    // Template Huawei masih kerangka (belum ada walk host nyata).
    // Juniper/ZTE/MikroTik terverifikasi dan di-gate sysObjectID:
    // template hanya label, jadi mismatch template vs sysObjectID
    // disebut eksplisit supaya tidak dikira discovery-nya rusak.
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
            Some(n)
                if (n.contains("Juniper") && vendor != Some(Vendor::Juniper))
                    || (n.contains("ZTE") && vendor != Some(Vendor::Zte))
                    || (n.contains("MikroTik") && vendor != Some(Vendor::Mikrotik))
                    || (n.contains("Cisco Nexus") && vendor != Some(Vendor::Cisco))
                    || (n.contains("TP-Link") && vendor != Some(Vendor::TpLink)) =>
            {
                notes.push(format!(
                    "Host template is '{n}' but sysObjectID did not identify this \
                     device as that vendor, so vendor items were not offered. \
                     Vendor discovery is gated by sysObjectID, not by template."
                ))
            }
            _ => {}
        }
    }

    if specs.is_empty() {
        if let Some(e) = first_walk_error {
            return Err(format!("no items discovered — first SNMP walk failed: {e}"));
        }
    }
    attach_port_descriptions(&mut specs, &if_names, &alias_map);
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
/// Versi logika discovery. Naikkan bila item discovery berubah
/// (v2: Juniper/ZTE/MikroTik SFP DOM + MX BGP/routing; v3: Cisco
/// Nexus SFP DOM/health + QFX health) supaya cache
/// lama terinvalidasi dan Create Graphs menawarkan item baru tanpa
/// user harus Refresh manual.
const DISCOVERY_VERSION: &str = "7";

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
        DISCOVERY_VERSION.to_string(),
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
    // Cocokkan judul ATAU spec_key: judul dinamis bisa berubah
    // mengikuti metadata, spec_key adalah identitas stabilnya.
    let existing: Option<i64> = sqlx::query_scalar(
        "SELECT id FROM graphs WHERE device_id=$1 AND (title=$2 OR spec_key=$3) \
         ORDER BY (spec_key=$3) DESC, id LIMIT 1",
    )
    .bind(dev.id)
    .bind(&sp.title)
    .bind(&sp.key)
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
        "SELECT id FROM data_sources WHERE device_id=$1 AND (name_cache=$2 \
         OR ($3::bigint IS NOT NULL AND vlan_id=$3 AND name_cache LIKE '%MAC Count VLAN%') \
         OR ($4::text IS NOT NULL AND snmp_index=$4 AND if_name=$5)) \
         ORDER BY (name_cache=$2) DESC, id LIMIT 1",
    )
    .bind(dev.id)
    .bind(&sp.title)
    .bind(sp.vlan_id)
    .bind(sp.if_index.map(|i| i.to_string()))
    .bind(sp.if_name.trim())
    .fetch_optional(db)
    .await
    .map_err(|e| e.to_string())?
    {
        Some(id) => id,
        None => sqlx::query_scalar(
            "INSERT INTO data_sources (device_id, data_input_method_id, name, name_cache, \
             active, step_secs, port_description, snmp_index, if_name, vlan_id, vlan_name) \
             VALUES ($1,$2,$3,$3,true,60,NULLIF($4,''),$5,NULLIF($6,''),$7,NULLIF($8,'')) RETURNING id",
        )
        .bind(dev.id)
        .bind(input_method_id)
        .bind(&sp.title)
        .bind(sp.port_description.trim())
        .bind(sp.if_index.map(|i| i.to_string()))
        .bind(sp.if_name.trim())
        .bind(sp.vlan_id)
        .bind(sp.vlan_name.trim())
        .fetch_one(db)
        .await
        .map_err(|e| e.to_string())?,
    };
    // Graph dibuat ulang / repair: description port spec terbaru
    // menimpa yang lama di data source (refresh ifAlias).
    if !sp.port_description.trim().is_empty()
        || sp.if_index.is_some()
        || !sp.if_name.trim().is_empty()
        || sp.vlan_id.is_some()
    {
        let _ = sqlx::query(
            "UPDATE data_sources SET \
             port_description=COALESCE(NULLIF($2,''),port_description), \
             snmp_index=COALESCE($3,snmp_index), \
             if_name=COALESCE(NULLIF($4,''),if_name), \
             vlan_id=COALESCE($5,vlan_id), \
             vlan_name=COALESCE(NULLIF($6,''),vlan_name) WHERE id=$1",
        )
        .bind(ds_id)
        .bind(sp.port_description.trim())
        .bind(sp.if_index.map(|i| i.to_string()))
        .bind(sp.if_name.trim())
        .bind(sp.vlan_id)
        .bind(sp.vlan_name.trim())
        .execute(db)
        .await;
    }

    let mut series_ids: Vec<(i64, &SeriesSpec)> = Vec::new();
    for s in &sp.series {
        // Series yang sama (OID persis sama di device yang sama)
        // dipakai ulang walau data source-nya beda: graph CPU
        // gabungan memakai series per-core lama sehingga history
        // tetap tampil dan poller tidak dobel. Poller item
        // dipastikan pada data source series asal.
        let existing_series: Option<(i64, i64, String)> = sqlx::query_as(
            "SELECT id, data_source_id, name FROM series \
             WHERE device_id=$1 AND poll_arg1=$2 \
             ORDER BY (data_source_id=$3) DESC, id LIMIT 1",
        )
        .bind(dev.id)
        .bind(&s.oid)
        .bind(ds_id)
        .fetch_optional(db)
        .await
        .map_err(|e| e.to_string())?;
        let (sid, series_ds_id, series_name) = match existing_series {
            Some((id, sds, name)) => (id, sds, name),
            None => {
                let id: i64 = sqlx::query_scalar(
                    "INSERT INTO series (device_id, data_input_method_id, name, ds_type, \
                     heartbeat_secs, min_value, max_value, active, data_source_id, \
                     legacy_data_source_id, poll_arg1) \
                     VALUES ($1,$2,$3,$4,120,$7,$8,true,$5,-$5,$6) RETURNING id",
                )
                .bind(dev.id)
                .bind(input_method_id)
                .bind(&s.name)
                .bind(&s.ds_type)
                .bind(ds_id)
                .bind(&s.oid)
                .bind(s.min)
                .bind(s.max)
                .fetch_one(db)
                .await
                .map_err(|e| e.to_string())?;
                (id, ds_id, s.name.clone())
            }
        };
        // Series lama (repair/re-create): batas raw spec diterapkan
        // tanpa menimpa sisi yang tidak diset spec.
        if s.min.is_some() || s.max.is_some() {
            sqlx::query(
                "UPDATE series SET min_value=COALESCE($2,min_value), \
                 max_value=COALESCE($3,max_value) WHERE id=$1",
            )
            .bind(sid)
            .bind(s.min)
            .bind(s.max)
            .execute(db)
            .await
            .map_err(|e| e.to_string())?;
        }
        // Poller item: SNMP action 0, Cegatan metrics action 3.
        // legacy_data_source_id DS lokal = -ds_id: ruang legacy_id impor
        // Cacti tumpang tindih dengan id DS lokal, memakai +ds_id membuat
        // item ini menimpa poller item impor (bug graph tanpa data).
        // Tapi bila DS ini DS impor yang dipakai ulang, poller item
        // impornya (legacy positif) sudah ada untuk series yang sama:
        // perbarui item itu, jangan buat item kedua — dua item untuk
        // series sama membuat batch poller duplikat dan seluruh siklus
        // gagal (insiden 30 Des 2026, STH).
        let poll_arg = match s.oid.strip_prefix("walkcount:") {
            Some(oid) => format!("snmpwalk {oid}"),
            None => s.oid.clone(),
        };
        let poll_action: i16 = if s.oid.starts_with("cegatan:") {
            3
        } else if s.oid.starts_with("walkcount:") {
            1
        } else {
            0
        };
        let updated = sqlx::query(
            "UPDATE poller_items SET arg1=$3, hostname=$4, device_id=$5, action=$6 \
             WHERE data_source_id=$1 AND rrd_name=$2",
        )
        .bind(series_ds_id)
        .bind(&series_name)
        .bind(&poll_arg)
        .bind(&dev.hostname)
        .bind(dev.id)
        .bind(poll_action)
        .execute(db)
        .await
        .map_err(|e| e.to_string())?;
        if updated.rows_affected() == 0 {
            sqlx::query(
                "INSERT INTO poller_items (legacy_data_source_id, data_source_id, device_id, \
                 action, hostname, rrd_name, rrd_step, arg1) VALUES (-$1,$1,$2,$6,$3,$4,60,$5) \
                 ON CONFLICT (legacy_data_source_id, rrd_name, action) \
                 DO UPDATE SET arg1=EXCLUDED.arg1, hostname=EXCLUDED.hostname, \
                 device_id=EXCLUDED.device_id, data_source_id=EXCLUDED.data_source_id",
            )
            .bind(series_ds_id)
            .bind(dev.id)
            .bind(&dev.hostname)
            .bind(&series_name)
            .bind(&poll_arg)
            .bind(poll_action)
            .execute(db)
            .await
            .map_err(|e| e.to_string())?;
        }
        series_ids.push((sid, s));
    }

    // Judul dinamis: pola + kunci metadata; judul tampil adalah
    // render dari metadata terbaru (refresh berkala/manual).
    let title_meta = crate::titles::TitleMeta {
        device: dev.description.clone(),
        if_name: sp.if_name.clone(),
        if_alias: sp.port_description.clone(),
        vlan_id: sp.vlan_id,
        vlan_name: sp.vlan_name.clone(),
    };
    let mut title_template = crate::titles::derive_template(&sp.title, &title_meta);
    // Graph VLAN yang dibuat saat nama VLAN belum dijawab device
    // tetap membawa placeholder-nya: nama muncul belakangan ->
    // refresh metadata mengisi dan judul ikut menampilkannya.
    if sp.vlan_id.is_some() && !title_template.contains("{vlan_name}") {
        title_template.push_str(" ({vlan_name})");
    }
    let graph_id: i64 = match existing_graph {
        Some(gid) => {
            // Repair/rediscovery: metadata + pola diperbarui, judul
            // manual user tidak ditimpa.
            let _ = sqlx::query(
                "UPDATE graphs SET title_template=$2, spec_key=$3, \
                 meta_if_index=COALESCE($4,meta_if_index), \
                 meta_vlan_id=COALESCE($5,meta_vlan_id) \
                 WHERE id=$1 AND NOT title_manual",
            )
            .bind(gid)
            .bind(&title_template)
            .bind(&sp.key)
            .bind(sp.if_index)
            .bind(sp.vlan_id)
            .execute(db)
            .await;
            crate::titles::rerender_device_titles(db, dev.id).await;
            gid
        }
        None => sqlx::query_scalar(
            "INSERT INTO graphs (device_id, graph_template_id, title, title_template, \
             spec_key, meta_if_index, meta_vlan_id) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id",
        )
        .bind(dev.id)
        .bind(graph_template_id)
        .bind(&sp.title)
        .bind(&title_template)
        .bind(&sp.key)
        .bind(sp.if_index)
        .bind(sp.vlan_id)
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
        attach_port_descriptions, bgp_state_label, cegatan_specs, cisco_nexus_specs,
        create_graphs_bar, create_one_graph, device_form_html, fingerprint_from_parts, fmt_wib,
        format_uptime, group_specs, juniper_bgp_specs, juniper_dom_specs, juniper_health_specs,
        mikrotik_dom_specs, mikrotik_switch_specs, probe_alert_html, route_count_spec,
        snmp_value_display, spec, ss, tplink_olt_specs, validate_query_oid, vendor_from_sys_oid,
        zte_dom_specs, CiscoRows, DeviceRow, DiscoveryCache, GraphSpec, SeriesSpec, SwitchRows,
        TpLinkOltRows, Vendor, CISCO_CPU_BASE, CISCO_FAN_SPEED_BASE, CISCO_FAN_TRAY_BASE,
        CISCO_MEMPOOL_BASE, CISCO_POWER_BASE, CISCO_PSU_STATUS_BASE, CISCO_SENSOR_BASE,
        DISCOVERY_VERSION, JNX_BGP_PEER_BASE, JNX_BGP_PREFIX_BASE, JNX_DOM_LANE_BASE,
        JNX_DOM_MODULE_BASE, JNX_OPERATING_BASE, MT_OPTICAL_BASE, ZTE_OPTICAL_BASE,
    };
    use bidara_poller::snmp::SnmpValue;
    use std::collections::HashMap;

    #[test]
    fn attach_port_descriptions_covers_dom_and_traffic() {
        let if_names: HashMap<i64, String> =
            [(501, "et-0/0/2".to_owned()), (502, "et-0/0/20".to_owned())]
                .into_iter()
                .collect();
        let alias: HashMap<i64, String> = [
            (501, "Uplink to peer A".to_owned()),
            (502, "Uplink to peer B".to_owned()),
        ]
        .into_iter()
        .collect();
        let mut specs = vec![
            spec(
                "jnx_dom_rx:501".into(),
                "Juniper — SFP DOM (Rx/Tx dBm)",
                "MX204 - SFP DOM - et-0/0/2 Rx".into(),
                String::new(),
                "Juniper SFP DOM",
                vec![],
            ),
            spec(
                "iface:502".into(),
                "Interfaces",
                "MX204 - Traffic - et-0/0/20".into(),
                String::new(),
                "Interface - Traffic (bits/sec)",
                vec![],
            ),
            spec(
                "cpu".into(),
                "System",
                "MX204 - CPU Utilization".into(),
                String::new(),
                "Host MIB - CPU Utilization",
                vec![],
            ),
        ];
        attach_port_descriptions(&mut specs, &if_names, &alias);
        assert_eq!(specs[0].port_description, "Uplink to peer A");
        assert_eq!(specs[0].if_index, Some(501));
        assert_eq!(specs[1].port_description, "Uplink to peer B");
        assert_eq!(specs[2].port_description, "");
    }

    /// Baris walk fixture: base + kolom + suffix index.
    fn row(base: &[u32], col: u32, suffix: &[u32], v: SnmpValue) -> (Vec<u32>, SnmpValue) {
        let mut oid = base.to_vec();
        oid.push(col);
        oid.extend_from_slice(suffix);
        (oid, v)
    }
    fn int(n: i64) -> SnmpValue {
        SnmpValue::Integer(n)
    }
    fn text(s: &str) -> SnmpValue {
        SnmpValue::OctetString(s.into())
    }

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
            metrics_source: "http".into(),
            metrics_oid: String::new(),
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
    fn cpu_cores_grouped_max_eight_per_graph() {
        let idxs: Vec<i64> = (1..=20).collect();
        let cpus: std::collections::HashMap<i64, SnmpValue> = idxs
            .iter()
            .map(|i| (*i, SnmpValue::Gauge32(10)))
            .collect();
        let specs = crate::devices::cpu_core_specs("MX204", &idxs, &cpus);
        assert_eq!(specs.len(), 3);
        assert_eq!(specs[0].title, "MX204 - CPU Cores 1-8");
        assert_eq!(specs[1].title, "MX204 - CPU Cores 9-16");
        assert_eq!(specs[2].title, "MX204 - CPU Cores 17-20");
        assert_eq!(specs[0].series.len(), 8);
        assert_eq!(specs[2].series.len(), 4);
        let colors: std::collections::HashSet<_> = specs[0]
            .series
            .iter()
            .map(|s| s.color.clone().unwrap())
            .collect();
        assert_eq!(colors.len(), 8);
        assert_eq!(specs[0].series[0].label, "CPU 1 %");
        assert_eq!(specs[1].series[0].label, "CPU 9 %");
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
    fn switch_and_olt_specs_from_answered_rows_only() {
        use bidara_poller::snmp::SnmpValue;
        use std::collections::HashMap;
        let fdb = vec![(
            vec![1, 3, 6, 1, 2, 1, 17, 4, 3, 1, 1, 0, 1, 2, 3, 4, 5, 6],
            SnmpValue::OctetString("x".into()),
        )];
        let qfdb = vec![(
            vec![
                1, 3, 6, 1, 2, 1, 17, 7, 1, 2, 2, 1, 1, 244, 0, 1, 2, 3, 4, 5, 6,
            ],
            SnmpValue::OctetString("x".into()),
        )];
        let pvid: HashMap<i64, SnmpValue> = [(1, SnmpValue::Integer(244))].into_iter().collect();
        let stp: HashMap<i64, SnmpValue> = [(1, SnmpValue::Integer(5))].into_iter().collect();
        let trans: HashMap<i64, SnmpValue> = [(1, SnmpValue::Counter32(10))].into_iter().collect();
        let base: HashMap<i64, SnmpValue> = [(1, SnmpValue::Integer(22))].into_iter().collect();
        let if_names: HashMap<i64, String> =
            [(22, "sfp-sfpplus1".to_string())].into_iter().collect();
        let specs = mikrotik_switch_specs(
            "SW",
            &if_names,
            &SwitchRows {
                fdb_rows: &fdb,
                qfdb_rows: &qfdb,
                pvid: &pvid,
                stp_state: &stp,
                stp_transitions: &trans,
                base_port_ifindex: &base,
                poe_rows: &[],
                vlan_names: &HashMap::new(),
            },
        );
        let titles: Vec<&str> = specs.iter().map(|s| s.title.as_str()).collect();
        assert!(titles.contains(&"SW - Switch - Bridge MAC Count"));
        assert!(titles.contains(&"SW - Switch - MAC Count VLAN 244"));
        assert!(titles.contains(&"SW - Switch - STP sfp-sfpplus1"));
        assert!(!titles.iter().any(|t| t.contains("PoE")));
        assert!(specs[0].series[0].oid.starts_with("walkcount:"));

        let health = vec![
            (
                vec![1, 3, 6, 1, 4, 1, 11863, 6, 4, 1, 1, 1, 1, 2, 1],
                SnmpValue::Integer(13),
            ),
            (
                vec![1, 3, 6, 1, 4, 1, 11863, 6, 4, 1, 3, 1, 1, 2, 1],
                SnmpValue::OctetString(" 58.1\n".into()),
            ),
        ];
        let olt_names: HashMap<i64, String> =
            [(114689, "gpon 1/0/1".to_string())].into_iter().collect();
        let port_info = vec![
            (
                vec![1, 3, 6, 1, 4, 1, 11863, 6, 100, 1, 1, 2, 1, 3, 0, 1],
                SnmpValue::OctetString("GPON 1/0/1".into()),
            ),
            (
                vec![1, 3, 6, 1, 4, 1, 11863, 6, 100, 1, 1, 2, 1, 5, 0, 1],
                SnmpValue::Integer(62),
            ),
        ];
        let ddm = vec![
            (
                vec![1, 3, 6, 1, 4, 1, 11863, 6, 96, 1, 7, 1, 1, 1, 114689],
                SnmpValue::OctetString("GPON 1/0/1".into()),
            ),
            (
                vec![1, 3, 6, 1, 4, 1, 11863, 6, 96, 1, 7, 1, 1, 5, 114689],
                SnmpValue::OctetString("7.16".into()),
            ),
            (
                vec![1, 3, 6, 1, 4, 1, 11863, 6, 96, 1, 7, 1, 1, 6, 114689],
                SnmpValue::OctetString("-32.22".into()),
            ),
            (
                vec![1, 3, 6, 1, 4, 1, 11863, 6, 96, 1, 7, 1, 1, 6, 49153],
                SnmpValue::OctetString("N/A".into()),
            ),
        ];
        let onu_online = vec![
            (
                vec![1, 3, 6, 1, 4, 1, 11863, 6, 100, 1, 7, 2, 1, 11, 0, 1, 0],
                SnmpValue::Integer(1),
            ),
            (
                vec![1, 3, 6, 1, 4, 1, 11863, 6, 100, 1, 7, 2, 1, 11, 0, 1, 1],
                SnmpValue::Integer(0),
            ),
        ];
        let onu_desc = vec![(
            vec![1, 3, 6, 1, 4, 1, 11863, 6, 100, 1, 7, 2, 1, 5, 0, 1, 0],
            SnmpValue::OctetString("CLIENT-EXAMPLE".into()),
        )];
        let onu_rx = vec![(
            vec![1, 3, 6, 1, 4, 1, 11863, 6, 100, 1, 7, 2, 1, 26, 0, 1, 0],
            SnmpValue::OctetString("-22.36".into()),
        )];
        let olt = tplink_olt_specs(
            "OLT",
            &olt_names,
            &TpLinkOltRows {
                health_rows: &health,
                fdb_rows: &fdb,
                port_info_rows: &port_info,
                ddm_rows: &ddm,
                onu_online_rows: &onu_online,
                onu_desc_rows: &onu_desc,
                onu_rx_rows: &onu_rx,
            },
        );
        let titles: Vec<&str> = olt.iter().map(|s| s.title.as_str()).collect();
        assert!(titles.contains(&"OLT - OLT CPU Utilization"));
        assert!(titles.contains(&"OLT - OLT Temperature"));
        assert!(titles.contains(&"OLT - PON gpon 1/0/1 - Traffic/Status"));
        assert!(!titles.iter().any(|t| t.contains("Memory")));
        assert!(titles.contains(&"OLT - PON GPON 1/0/1 - ONU Count"));
        assert!(titles.contains(&"OLT - PON GPON 1/0/1 - SFP DOM"));
        assert!(titles.contains(&"OLT - ONU GPON 1/0/1 #0 - Optical"));
        assert!(!titles.iter().any(|t| t.contains("#1 - Optical")));
        let onu_spec = olt.iter().find(|s| s.key == "olt_onu_optical:1:0").unwrap();
        assert!(!onu_spec.default_checked);
        assert_eq!(onu_spec.port_description, "CLIENT-EXAMPLE");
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

    #[test]
    fn vendor_gate_from_sys_oid() {
        assert_eq!(
            vendor_from_sys_oid(&[1, 3, 6, 1, 4, 1, 2636, 1, 1, 1, 2, 144]),
            Vendor::Juniper
        );
        assert_eq!(
            vendor_from_sys_oid(&[1, 3, 6, 1, 4, 1, 3902, 3, 100, 8000, 34]),
            Vendor::Zte
        );
        assert_eq!(
            vendor_from_sys_oid(&[1, 3, 6, 1, 4, 1, 14988, 1]),
            Vendor::Mikrotik
        );
        assert_eq!(
            vendor_from_sys_oid(&[1, 3, 6, 1, 4, 1, 9, 12, 3, 1, 3, 1697]),
            Vendor::Cisco
        );
        assert_eq!(
            vendor_from_sys_oid(&[1, 3, 6, 1, 4, 1, 11863, 5, 1048576]),
            Vendor::TpLink
        );
        assert_eq!(vendor_from_sys_oid(&[1, 3, 6, 1, 2, 1]), Vendor::Other);
        // Versi discovery ikut fingerprint: cache lama terinvalidasi.
        let parts = vec!["MX".to_string(), "host".to_string()];
        let mut versioned = vec![DISCOVERY_VERSION.to_string()];
        versioned.extend(parts.clone());
        assert_ne!(
            fingerprint_from_parts(&parts),
            fingerprint_from_parts(&versioned)
        );
    }

    #[test]
    fn juniper_dom_multilane_single_and_no_data() {
        let if_names: HashMap<i64, String> = [
            (10, "et-0/0/1".to_string()),
            (20, "xe-0/0/0".to_string()),
            (30, "et-0/0/9".to_string()),
        ]
        .into_iter()
        .collect();
        let module = vec![
            // QSFP multilane: temp/voltage/lane count.
            row(&JNX_DOM_MODULE_BASE, 8, &[10], int(45)),
            row(&JNX_DOM_MODULE_BASE, 25, &[10], int(3300)),
            row(&JNX_DOM_MODULE_BASE, 30, &[10], int(4)),
            // Single-lane SFP.
            row(&JNX_DOM_MODULE_BASE, 5, &[20], int(-550)),
            row(&JNX_DOM_MODULE_BASE, 7, &[20], int(-320)),
            row(&JNX_DOM_MODULE_BASE, 6, &[20], int(6000)),
            row(&JNX_DOM_MODULE_BASE, 8, &[20], int(40)),
            row(&JNX_DOM_MODULE_BASE, 25, &[20], int(3300)),
            row(&JNX_DOM_MODULE_BASE, 30, &[20], int(1)),
            // DAC: semua 0 = no-data.
            row(&JNX_DOM_MODULE_BASE, 5, &[30], int(0)),
            row(&JNX_DOM_MODULE_BASE, 7, &[30], int(0)),
            row(&JNX_DOM_MODULE_BASE, 6, &[30], int(0)),
            row(&JNX_DOM_MODULE_BASE, 8, &[30], int(0)),
            row(&JNX_DOM_MODULE_BASE, 25, &[30], int(0)),
            row(&JNX_DOM_MODULE_BASE, 30, &[30], int(0)),
        ];
        let mut lane = Vec::new();
        for (lane_no, rx, tx) in [
            (1, -443, -63),
            (2, -400, -100),
            (3, -380, -180),
            (4, -331, -240),
        ] {
            lane.push(row(&JNX_DOM_LANE_BASE, 6, &[10, lane_no], int(rx)));
            lane.push(row(&JNX_DOM_LANE_BASE, 8, &[10, lane_no], int(tx)));
            lane.push(row(&JNX_DOM_LANE_BASE, 7, &[10, lane_no], int(5000)));
        }
        let specs = juniper_dom_specs("MX", &if_names, &module, &lane);
        let titles: Vec<&str> = specs.iter().map(|s| s.title.as_str()).collect();
        assert_eq!(
            titles,
            vec![
                "MX - SFP DOM - et-0/0/1 Rx",
                "MX - SFP DOM - et-0/0/1 Tx",
                "MX - SFP Module Health - et-0/0/1",
                "MX - SFP DOM - xe-0/0/0",
                "MX - SFP Module Health - xe-0/0/0",
            ]
        );
        let rx = &specs[0];
        assert_eq!(rx.section, "Juniper — SFP DOM (Rx/Tx dBm)");
        assert_eq!(rx.graph_template, "Interface - Optical DOM (dBm)");
        assert_eq!(rx.series.len(), 4);
        assert_eq!(rx.series[0].label, "Rx Power Lane 1 dBm");
        assert_eq!(rx.series[0].multiplier, Some(0.01));
        // Batas raw centi-dBm, bukan dBm tampil.
        assert_eq!(rx.series[0].min, Some(-6000.0));
        assert_eq!(rx.series[0].max, Some(1500.0));
        assert!(rx.detail.contains("-4.43"), "{}", rx.detail);
        let single = &specs[3];
        assert_eq!(single.series.len(), 2);
        assert_eq!(single.series[0].label, "Rx Power dBm");
        assert_eq!(single.series[1].label, "Tx Power dBm");
        assert!(single.detail.contains("-5.50 dBm"), "{}", single.detail);
        // Health multilane: temp + 4 bias lane + voltage.
        assert_eq!(specs[2].section, "SFP Module Health");
        assert_eq!(specs[2].series.len(), 6);
        let groups = group_specs(&specs);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].1.len(), 3);
        assert_eq!(groups[1].1.len(), 2);
    }

    #[test]
    fn juniper_health_components() {
        let rows = vec![
            row(
                &JNX_OPERATING_BASE,
                5,
                &[1, 0, 0, 0],
                text("Routing Engine 0"),
            ),
            row(&JNX_OPERATING_BASE, 7, &[1, 0, 0, 0], int(40)),
            row(&JNX_OPERATING_BASE, 8, &[1, 0, 0, 0], int(12)),
            row(&JNX_OPERATING_BASE, 11, &[1, 0, 0, 0], int(30)),
            row(&JNX_OPERATING_BASE, 12, &[1, 0, 0, 0], int(55)),
            row(&JNX_OPERATING_BASE, 5, &[2, 0, 0, 0], text("FPC 0")),
            row(&JNX_OPERATING_BASE, 7, &[2, 0, 0, 0], int(45)),
            row(&JNX_OPERATING_BASE, 8, &[2, 0, 0, 0], int(8)),
            row(&JNX_OPERATING_BASE, 5, &[3, 0, 0, 0], text("PEM 0")),
            row(&JNX_OPERATING_BASE, 7, &[3, 0, 0, 0], int(35)),
            // Tanpa sensor: tidak ditawarkan.
            row(&JNX_OPERATING_BASE, 5, &[4, 0, 0, 0], text("Fan Tray 0")),
            // PSU QFX: semua 0 = tidak terekspos, tidak ditawarkan.
            row(
                &JNX_OPERATING_BASE,
                5,
                &[2, 1, 1, 0],
                text("Power Supply 0"),
            ),
            row(&JNX_OPERATING_BASE, 7, &[2, 1, 1, 0], int(0)),
            row(&JNX_OPERATING_BASE, 8, &[2, 1, 1, 0], int(0)),
        ];
        let specs = juniper_health_specs("MX", &rows);
        assert_eq!(specs.len(), 3);
        assert_eq!(specs[0].title, "MX - Juniper Health - Routing Engine 0");
        assert_eq!(specs[0].section, "Juniper — Health");
        assert_eq!(specs[0].series.len(), 4);
        assert_eq!(specs[1].series.len(), 2);
        assert_eq!(specs[2].series.len(), 1);
        assert!(
            specs[0].detail.contains("CPU now 12%"),
            "{}",
            specs[0].detail
        );
    }

    #[test]
    fn mikrotik_dom_floor_no_data_and_non_ddm() {
        let if_names: HashMap<i64, String> = HashMap::new();
        let rows = vec![
            row(&MT_OPTICAL_BASE, 2, &[1], text("sfp1")),
            row(&MT_OPTICAL_BASE, 5, &[1], int(131000)),
            row(&MT_OPTICAL_BASE, 6, &[1], int(45)),
            row(&MT_OPTICAL_BASE, 7, &[1], int(3300)),
            row(&MT_OPTICAL_BASE, 8, &[1], int(5)),
            row(&MT_OPTICAL_BASE, 9, &[1], int(-2500)),
            row(&MT_OPTICAL_BASE, 10, &[1], int(-3200)),
            // Non-DDM: semua 0.
            row(&MT_OPTICAL_BASE, 2, &[2], text("sfp2")),
            row(&MT_OPTICAL_BASE, 9, &[2], int(0)),
            row(&MT_OPTICAL_BASE, 10, &[2], int(0)),
            // Link putus: RxLoss + lantai -40.000 sah.
            row(&MT_OPTICAL_BASE, 2, &[7], text("sfp7")),
            row(&MT_OPTICAL_BASE, 3, &[7], int(1)),
            row(&MT_OPTICAL_BASE, 9, &[7], int(-1000)),
            row(&MT_OPTICAL_BASE, 10, &[7], int(-40000)),
            // Rx 0 = no-data, Tx valid.
            row(&MT_OPTICAL_BASE, 2, &[14], text("sfp14")),
            row(&MT_OPTICAL_BASE, 9, &[14], int(-867)),
            row(&MT_OPTICAL_BASE, 10, &[14], int(0)),
        ];
        let specs = mikrotik_dom_specs("CRS", &if_names, &rows);
        let titles: Vec<&str> = specs.iter().map(|s| s.title.as_str()).collect();
        assert_eq!(
            titles,
            vec![
                "CRS - SFP DOM - sfp1",
                "CRS - SFP Module Health - sfp1",
                "CRS - SFP DOM - sfp7",
                "CRS - SFP DOM - sfp14",
            ]
        );
        assert_eq!(specs[0].section, "MikroTik — SFP DOM (Rx/Tx dBm)");
        assert_eq!(specs[0].series[0].min, Some(-60000.0));
        assert_eq!(specs[0].series[0].max, Some(15000.0));
        assert!(specs[0].detail.contains("1310 nm"), "{}", specs[0].detail);
        assert!(specs[2].detail.contains("RxLoss"), "{}", specs[2].detail);
        assert!(
            specs[2].detail.contains("-40.000 dBm"),
            "{}",
            specs[2].detail
        );
        assert_eq!(specs[3].series.len(), 1);
        assert_eq!(specs[3].series[0].label, "Tx Power dBm");
    }

    #[test]
    fn zte_dom_string_values_sentinel_and_empty() {
        let suffix = |port: &str| -> Vec<u32> {
            let mut s = vec![port.len() as u32];
            s.extend(port.bytes().map(u32::from));
            s
        };
        let p1 = suffix("xgei-1/1/0/1");
        let p2 = suffix("xxvgei-1/1/0/16");
        let p3 = suffix("cgei-1/1/0/35");
        let rows = vec![
            row(&ZTE_OPTICAL_BASE, 2, &p1, text("xgei-1/1/0/1")),
            row(&ZTE_OPTICAL_BASE, 3, &p1, int(1)),
            row(&ZTE_OPTICAL_BASE, 16, &p1, int(1310)),
            row(&ZTE_OPTICAL_BASE, 18, &p1, text("-10.056")),
            row(&ZTE_OPTICAL_BASE, 20, &p1, text("-2.500")),
            row(&ZTE_OPTICAL_BASE, 22, &p1, text("5.100")),
            row(&ZTE_OPTICAL_BASE, 24, &p1, text("42.0")),
            row(&ZTE_OPTICAL_BASE, 29, &p1, text("SFP-10G-LR")),
            row(&ZTE_OPTICAL_BASE, 57, &p1, int(330)),
            // N/A + sentinel: tidak ada spec sama sekali.
            row(&ZTE_OPTICAL_BASE, 3, &p2, int(1)),
            row(&ZTE_OPTICAL_BASE, 18, &p2, text("N/A")),
            row(&ZTE_OPTICAL_BASE, 20, &p2, text("-9999")),
            row(&ZTE_OPTICAL_BASE, 22, &p2, text("")),
            row(&ZTE_OPTICAL_BASE, 24, &p2, text("N/A")),
            // QSFP28 Rx/Tx kosong: health saja.
            row(&ZTE_OPTICAL_BASE, 3, &p3, int(1)),
            row(&ZTE_OPTICAL_BASE, 18, &p3, text("")),
            row(&ZTE_OPTICAL_BASE, 20, &p3, text("")),
            row(&ZTE_OPTICAL_BASE, 24, &p3, text("40.0")),
            row(&ZTE_OPTICAL_BASE, 57, &p3, int(330)),
        ];
        let specs = zte_dom_specs("ZTE", &rows);
        let titles: Vec<&str> = specs.iter().map(|s| s.title.as_str()).collect();
        assert_eq!(
            titles,
            vec![
                "ZTE - SFP DOM - xgei-1/1/0/1",
                "ZTE - SFP Module Health - xgei-1/1/0/1",
                "ZTE - SFP Module Health - cgei-1/1/0/35",
            ]
        );
        let dom = &specs[0];
        assert_eq!(dom.section, "ZTE — SFP DOM (Rx/Tx dBm)");
        assert_eq!(dom.series[0].multiplier, None);
        assert_eq!(dom.series[0].min, Some(-60.0));
        assert_eq!(dom.series[0].max, Some(15.0));
        assert!(dom.detail.contains("1310 nm"), "{}", dom.detail);
        assert!(dom.detail.contains("SFP-10G-LR"), "{}", dom.detail);
        assert!(dom.detail.contains("-10.056 dBm"), "{}", dom.detail);
        assert_eq!(specs[1].graph_template, "ZTE - Health");
    }

    #[test]
    fn cisco_nexus_dom_named_unnamed_scale_and_health() {
        // Fixture generik pola Nexus 3232C: port bernama 2 lane,
        // satu grup transceiver tanpa nama ENTITY-MIB, suhu modul,
        // CPU/memory/fan/PSU/power.
        let mut sensors = Vec::new();
        let mut sensor = |index: u32, typ: i64, scale: i64, value: i64| {
            sensors.push(row(&CISCO_SENSOR_BASE, 1, &[index], int(typ)));
            sensors.push(row(&CISCO_SENSOR_BASE, 2, &[index], int(scale)));
            sensors.push(row(&CISCO_SENSOR_BASE, 3, &[index], int(0)));
            sensors.push(row(&CISCO_SENSOR_BASE, 4, &[index], int(value)));
        };
        // Ethernet1/3 lane 1: volt/bias/temp/Rx/Tx (milli/micro).
        sensor(1000, 4, 8, 3272);
        sensor(1001, 5, 7, 64754);
        sensor(1004, 8, 8, 33609);
        sensor(1010, 14, 8, -5850);
        sensor(1011, 14, 8, 1322);
        // Lane 2 (stride 16).
        sensor(1016, 4, 8, 3272);
        sensor(1017, 5, 7, 49892);
        sensor(1020, 8, 8, 33609);
        sensor(1026, 14, 8, -6161);
        sensor(1027, 14, 8, 1673);
        // Grup tanpa nama, 1 lane.
        sensor(2000, 4, 8, 3277);
        sensor(2001, 5, 7, 55914);
        sensor(2004, 8, 8, 35003);
        sensor(2010, 14, 8, 962);
        sensor(2011, 14, 8, 1559);
        // Suhu modul units °C.
        sensor(300, 8, 9, 32);
        let physical_names: HashMap<u32, String> = [
            (1000, "Ethernet1/3 Lane 1 Transceiver Voltage Sensor"),
            (1001, "Ethernet1/3 Lane 1 Transceiver Bias Current Sensor"),
            (1004, "Ethernet1/3 Lane 1 Transceiver Temperature Sensor"),
            (1010, "Ethernet1/3 Lane 1 Transceiver Receive Power Sensor"),
            (1011, "Ethernet1/3 Lane 1 Transceiver Transmit Power Sensor"),
            (1016, "Ethernet1/3 Lane 2 Transceiver Voltage Sensor"),
            (1017, "Ethernet1/3 Lane 2 Transceiver Bias Current Sensor"),
            (1020, "Ethernet1/3 Lane 2 Transceiver Temperature Sensor"),
            (1026, "Ethernet1/3 Lane 2 Transceiver Receive Power Sensor"),
            (1027, "Ethernet1/3 Lane 2 Transceiver Transmit Power Sensor"),
            (300, "module-1 CPU"),
            (470, "PowerSupply-1"),
            (534, "Fan Module-1"),
            (119000, "Fan Module-1 Fan-1"),
        ]
        .into_iter()
        .map(|(k, v)| (k, v.to_string()))
        .collect();
        let cpu = vec![
            row(&CISCO_CPU_BASE, 6, &[22], int(20)),
            row(&CISCO_CPU_BASE, 7, &[22], int(17)),
            row(&CISCO_CPU_BASE, 8, &[22], int(12)),
        ];
        let mempool = vec![
            row(&CISCO_MEMPOOL_BASE, 3, &[22, 1], text("Processor")),
            row(&CISCO_MEMPOOL_BASE, 18, &[22, 1], int(5_180_366_848)),
            row(&CISCO_MEMPOOL_BASE, 20, &[22, 1], int(3_169_406_976)),
        ];
        let fan_speed = vec![
            row(&CISCO_FAN_SPEED_BASE, 1, &[119000], int(9625)),
            row(&CISCO_FAN_SPEED_BASE, 2, &[119000], int(80)),
        ];
        let psu_status = vec![row(&CISCO_PSU_STATUS_BASE, 2, &[470], int(2))];
        let fan_tray = vec![row(&CISCO_FAN_TRAY_BASE, 1, &[534], int(2))];
        let power = vec![
            row(&CISCO_POWER_BASE, 2, &[116950], text("centiAmps @ 12V")),
            row(&CISCO_POWER_BASE, 3, &[116950], int(5416)),
            row(&CISCO_POWER_BASE, 4, &[116950], int(1233)),
        ];
        let specs = cisco_nexus_specs(
            "Nexus",
            &physical_names,
            &CiscoRows {
                sensors: &sensors,
                cpu: &cpu,
                mempool: &mempool,
                fan_speed: &fan_speed,
                psu_status: &psu_status,
                fan_tray: &fan_tray,
                power: &power,
            },
        );
        let titles: Vec<&str> = specs.iter().map(|s| s.title.as_str()).collect();
        assert_eq!(
            titles,
            vec![
                "Nexus - SFP DOM - Ethernet1/3 Rx",
                "Nexus - SFP DOM - Ethernet1/3 Tx",
                "Nexus - SFP Module Health - Ethernet1/3",
                "Nexus - SFP DOM - Transceiver (sensor 2010)",
                "Nexus - SFP Module Health - Transceiver (sensor 2010)",
                "Nexus - Cisco Health - CPU",
                "Nexus - Cisco Health - Memory Processor",
                "Nexus - Cisco Health - Temperature",
                "Nexus - Cisco Health - Fan Speed",
                "Nexus - Cisco Health - Fan Percent",
                "Nexus - Cisco Health - PSU/Fan Status",
                "Nexus - Cisco Health - Power",
            ]
        );
        let rx = &specs[0];
        assert_eq!(rx.section, "Cisco — SFP DOM (Rx/Tx dBm)");
        assert_eq!(rx.series.len(), 2);
        // milli-dBm: multiplier 0.001, batas raw -60000..15000.
        assert_eq!(rx.series[0].multiplier, Some(0.001));
        assert_eq!(rx.series[0].min, Some(-60000.0));
        assert_eq!(rx.series[0].max, Some(15000.0));
        assert!(rx.detail.contains("-5.85"), "{}", rx.detail);
        // Health: suhu + bias 2 lane (micro-A -> mA) + voltage.
        assert_eq!(specs[2].series.len(), 4);
        assert_eq!(specs[2].series[1].label, "Bias Lane 1 mA");
        assert_eq!(specs[2].series[1].multiplier, Some(0.001));
        // Grup tanpa nama dilabeli jujur, Rx/Tx satu graph.
        assert_eq!(specs[3].series.len(), 2);
        assert!(specs[3].detail.contains("0.96 dBm"), "{}", specs[3].detail);
        assert!(
            specs[3].detail.contains("ENTITY-MIB name not exposed"),
            "{}",
            specs[3].detail
        );
        assert_eq!(specs[5].series.len(), 3);
        assert_eq!(specs[6].series[0].label, "Memory Used bytes");
        assert_eq!(specs[10].series.len(), 2);
    }

    #[test]
    fn juniper_bgp_prefix_specs_and_down_note() {
        assert_eq!(bgp_state_label(6.0), "established");
        assert_eq!(bgp_state_label(3.0), "active");
        assert_eq!(bgp_state_label(2.0), "connect");
        assert_eq!(bgp_state_label(99.0), "state 99");
        // Index peer: instance, localType+addr, remoteType+addr.
        let peer = |remote: [u32; 4]| -> Vec<u32> {
            let mut s = vec![1, 1, 198, 51, 100, 2, 1];
            s.extend_from_slice(&remote);
            s
        };
        let p1 = peer([192, 0, 2, 1]);
        let p2 = peer([192, 0, 2, 2]);
        let mut p3 = vec![1, 1, 198, 51, 100, 2, 2];
        p3.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let peers = vec![
            row(&JNX_BGP_PEER_BASE, 2, &p1, int(6)),
            row(&JNX_BGP_PEER_BASE, 9, &p1, int(64512)),
            row(&JNX_BGP_PEER_BASE, 13, &p1, int(64513)),
            row(&JNX_BGP_PEER_BASE, 14, &p1, int(7)),
            row(&JNX_BGP_PEER_BASE, 2, &p2, int(3)),
            row(&JNX_BGP_PEER_BASE, 13, &p2, int(64514)),
            row(&JNX_BGP_PEER_BASE, 14, &p2, int(8)),
            row(&JNX_BGP_PEER_BASE, 2, &p3, int(6)),
            row(&JNX_BGP_PEER_BASE, 13, &p3, int(64515)),
            row(&JNX_BGP_PEER_BASE, 14, &p3, int(9)),
        ];
        let prefixes = vec![
            row(&JNX_BGP_PREFIX_BASE, 7, &[7, 1, 1], int(12345)),
            row(&JNX_BGP_PREFIX_BASE, 10, &[7, 1, 1], int(10)),
            row(&JNX_BGP_PREFIX_BASE, 7, &[7, 2, 1], int(100)),
            row(&JNX_BGP_PREFIX_BASE, 10, &[7, 2, 1], int(5)),
            row(&JNX_BGP_PREFIX_BASE, 7, &[9, 2, 1], int(200)),
            row(&JNX_BGP_PREFIX_BASE, 10, &[9, 2, 1], int(5)),
        ];
        let (specs, notes) = juniper_bgp_specs("MX", &peers, &prefixes);
        assert_eq!(specs.len(), 2);
        assert_eq!(specs[0].title, "MX - BGP Prefixes - 192.0.2.1");
        assert_eq!(specs[0].section, "Juniper — BGP Peers");
        assert_eq!(specs[0].series.len(), 4);
        assert_eq!(specs[0].series[0].label, "Received IPv4 Unicast");
        assert!(specs[0].detail.contains("AS64513"), "{}", specs[0].detail);
        assert!(
            specs[0].detail.contains("received 12345"),
            "{}",
            specs[0].detail
        );
        assert_eq!(specs[0].port_description, "AS64513 · established");
        assert_eq!(specs[1].title, "MX - BGP Prefixes - 2001:db8::1");
        assert_eq!(notes.len(), 1);
        assert!(
            notes[0].contains("3 peer(s), 2 established"),
            "{}",
            notes[0]
        );
        assert!(
            notes[0].contains("192.0.2.2 (AS64514, active)"),
            "{}",
            notes[0]
        );

        let routes = route_count_spec("MX", Some(1_117_304.0)).unwrap();
        assert_eq!(routes.title, "MX - Routing - Total Routes");
        assert_eq!(routes.section, "Juniper — Routing");
        assert!(routes.detail.contains("1117304"), "{}", routes.detail);
        assert!(route_count_spec("MX", None).is_none());
        assert!(route_count_spec("MX", Some(-1.0)).is_none());
    }

    #[test]
    fn discovery_specs_old_json_without_min_max() {
        // Cache discovery sebelum SeriesSpec.min/max ada.
        let old = serde_json::json!([{
            "key": "iface:4",
            "section": "Interfaces",
            "title": "MX - Traffic - et-0/0/1",
            "detail": "ifIndex 4",
            "graph_template": "Interface - Traffic (bits/sec)",
            "series": [{
                "name": "traffic_in",
                "ds_type": "counter",
                "oid": ".1.3.6.1.2.1.31.1.1.1.6.4",
                "multiplier": 8.0,
                "label": "Inbound"
            }]
        }]);
        let back: Vec<GraphSpec> = serde_json::from_value(old).unwrap();
        assert_eq!(back[0].series[0].min, None);
        assert_eq!(back[0].series[0].max, None);
        // Spec baru dengan batas ikut ter-serialisasi.
        let specs = vec![spec(
            "jnx_dom:20".into(),
            "Juniper — SFP DOM (Rx/Tx dBm)",
            "MX - SFP DOM - xe-0/0/0".into(),
            "d".into(),
            "Interface - Optical DOM (dBm)",
            vec![super::dom_series(
                "rx_power",
                ".1.3.6.1.4.1.2636.3.60.1.1.1.1.5.20".into(),
                Some(0.01),
                "Rx Power dBm",
            )],
        )];
        let json = serde_json::to_value(&specs).unwrap();
        assert_eq!(json[0]["series"][0]["min"], serde_json::json!(-6000.0));
        let back: Vec<GraphSpec> = serde_json::from_value(json).unwrap();
        assert_eq!(back[0].series[0].max, Some(1500.0));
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
            metrics_source: "http".into(),
            metrics_oid: String::new(),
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
                min: None,
                max: None,
            }],
            default_checked: true,
            port_description: String::new(),
            if_index: None,
            if_name: String::new(),
            vlan_id: None,
            vlan_name: String::new(),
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
