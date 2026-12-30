//! Bidara web server: Axum dashboard paritas Cacti 0.8.8h.
//!
//! Menu/theme mengikuti tab Cacti user persis (docs/CACTI-EXPLORE.md):
//! tab atas console/graphs/monitor/Topologi, sidebar per seksi,
//! pola list page filter #B7C9D6 + header #00438C + zebra.
//! Auth argon2id + RBAC + ACL client (auth.rs), Router Backup
//! native (backup.rs), bot Telegram (telegram.rs), graph uPlot
//! (graph.rs). Semua fitur backend tampil di dashboard
//! (frontend-visibility SOP).

use axum::extract::{Extension, Form, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::{routing::get, Json, Router};
use serde::Serialize;
use sqlx::postgres::PgPool;
use sqlx::Row;
use std::collections::HashMap;
use std::fmt::Write as _;

pub mod alarm;
pub mod api;
pub mod auth;
pub mod backup;
pub mod bulk;
pub mod devices;
pub mod export_png;
pub mod graph;
pub mod ipam;
pub mod propagation;
pub mod reports;
pub mod secrets;
pub mod telegram;
pub mod titles;
pub mod topology;
pub mod trees;

use auth::CurrentUser;

/// Contoh topologi generik ter-embed. Topologi asli dibaca dari
/// file server (BIDARA_TOPOLOGY_FILE atau $BIDARA_DATA_DIR/topology.json)
/// dan tidak pernah masuk repo.
pub const TOPOLOGY_EXAMPLE_JSON: &str = include_str!("../../../assets/topology.example.json");

/// JSON topologi efektif: file asli di server bila ada, contoh bila tidak.
#[must_use]
pub fn topology_json() -> String {
    let candidates = [
        std::env::var("BIDARA_TOPOLOGY_FILE").ok(),
        std::env::var("BIDARA_DATA_DIR")
            .ok()
            .map(|d| format!("{d}/topology.json")),
        Some("/var/lib/bidara/topology.json".to_string()),
    ];
    for path in candidates.into_iter().flatten() {
        if let Ok(text) = std::fs::read_to_string(&path) {
            if serde_json::from_str::<serde_json::Value>(&text).is_ok() {
                return text;
            }
        }
    }
    TOPOLOGY_EXAMPLE_JSON.to_string()
}

#[derive(Clone, Default)]
pub struct AppState {
    pub db: Option<PgPool>,
}

#[derive(Default, Clone, Copy)]
pub struct Counts {
    pub devices: i64,
    pub devices_up: i64,
    pub devices_down: i64,
    pub data_sources: i64,
    pub series: i64,
    pub graphs: i64,
    pub graph_items: i64,
    pub poller_items: i64,
    pub users: i64,
    pub trees: i64,
}

pub fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

async fn fetch_counts(db: &PgPool, acl: &Option<Vec<i64>>) -> Counts {
    // Satu query untuk semua KPI Console (sebelumnya 10 query berurutan).
    let row = sqlx::query(
        "SELECT \
         (SELECT count(*) FROM devices WHERE ($1::bigint[] IS NULL OR id=ANY($1))) AS devices, \
         (SELECT count(*) FROM devices WHERE status=3 AND NOT disabled AND ($1::bigint[] IS NULL OR id=ANY($1))) AS devices_up, \
         (SELECT count(*) FROM devices WHERE status=1 AND NOT disabled AND ($1::bigint[] IS NULL OR id=ANY($1))) AS devices_down, \
         (SELECT count(*) FROM data_sources WHERE ($1::bigint[] IS NULL OR device_id=ANY($1))) AS data_sources, \
         (SELECT count(*) FROM series WHERE ($1::bigint[] IS NULL OR device_id=ANY($1))) AS series, \
         (SELECT count(*) FROM graphs WHERE ($1::bigint[] IS NULL OR device_id=ANY($1))) AS graphs, \
         (SELECT count(*) FROM graph_items WHERE $1::bigint[] IS NULL) AS graph_items, \
         (SELECT count(*) FROM poller_items WHERE ($1::bigint[] IS NULL OR device_id=ANY($1))) AS poller_items, \
         (SELECT count(*) FROM users WHERE $1::bigint[] IS NULL) AS users, \
         (SELECT count(*) FROM graph_trees WHERE $1::bigint[] IS NULL) AS trees",
    )
    .bind(acl)
    .fetch_one(db)
    .await;
    match row {
        Ok(r) => Counts {
            devices: r.get("devices"),
            devices_up: r.get("devices_up"),
            devices_down: r.get("devices_down"),
            data_sources: r.get("data_sources"),
            series: r.get("series"),
            graphs: r.get("graphs"),
            graph_items: r.get("graph_items"),
            poller_items: r.get("poller_items"),
            users: r.get("users"),
            trees: r.get("trees"),
        },
        Err(_) => Counts::default(),
    }
}

/// Estimasi jumlah sampel hypertable dari statistik planner
/// (reltuples per chunk). count(*) penuh memindai puluhan juta baris
/// (~0,45 dtk pada 25 juta) tiap Console/Poller dibuka; estimasi ini
/// ~20 ms dan meleset hanya beberapa persen — label UI memakai "~".
async fn samples_estimate(db: &PgPool) -> i64 {
    sqlx::query_scalar(
        "SELECT coalesce(sum(c.reltuples),0)::bigint \
         FROM timescaledb_information.chunks ch \
         JOIN pg_class c ON c.relname=ch.chunk_name \
         JOIN pg_namespace n ON n.oid=c.relnamespace AND n.nspname=ch.chunk_schema \
         WHERE ch.hypertable_name='metric_samples'",
    )
    .fetch_one(db)
    .await
    .unwrap_or(0)
}

#[derive(Serialize)]
pub struct Health {
    pub status: &'static str,
    pub app: &'static str,
    pub version: &'static str,
    pub timezone: &'static str,
    pub migrations: usize,
}

async fn health() -> Json<Health> {
    Json(Health {
        status: "ok",
        app: "bidara",
        version: env!("CARGO_PKG_VERSION"),
        timezone: "Asia/Jakarta",
        migrations: bidara_db::MIGRATIONS.len(),
    })
}

/// Status auth publik untuk halaman login statis frontend:
/// hanya memberi tahu apakah form Initial setup perlu tampil.
async fn auth_state(State(state): State<AppState>) -> Json<serde_json::Value> {
    let needs_setup = match &state.db {
        Some(db) => admin_needs_setup(db).await,
        None => false,
    };
    if needs_setup {
        auth::ensure_bootstrap_token();
    }
    Json(serde_json::json!({ "needs_setup": needs_setup }))
}

async fn menu_api(Extension(user): Extension<Option<CurrentUser>>) -> Json<Vec<serde_json::Value>> {
    let items = bidara_core::MENU
        .iter()
        .filter(|item| match (&user, auth::menu_permission(item.route)) {
            (Some(u), Some(perm)) => u.can(perm),
            _ => true,
        })
        .map(|item| {
            serde_json::json!({
                "section": item.section, "title": item.title,
                "legacy_file": item.legacy_file, "route": item.route,
            })
        })
        .collect();
    Json(items)
}

// ---------- Shell / theme persis tab Cacti ----------

const CSS: &str = include_str!("../../../assets/bidara.css");

const THEME_JS: &str = "<script>(function(){try{var t=localStorage.getItem('bidara-theme');\
if(t)document.documentElement.dataset.theme=t;}catch(e){}})();\
function bidaraTheme(){var d=document.documentElement;var t=d.dataset.theme==='dark'?'light':'dark';d.dataset.theme=t;try{localStorage.setItem('bidara-theme',t)}catch(e){}}function bidaraSideLabel(){var hidden=window.innerWidth<=860?!document.body.classList.contains('side-open'):document.body.classList.contains('side-collapsed');var label=hidden?'Show menu':'Hide menu';document.querySelectorAll('.side-toggle-label').forEach(function(el){el.textContent=label;});document.querySelectorAll('.side-toggle').forEach(function(el){el.setAttribute('aria-expanded',hidden?'false':'true');el.title=label;});}function bidaraGraphsPage(){return /^\\/graphs(\\/|$)/.test(location.pathname);}function bidaraSide(){if(window.innerWidth<=860){document.body.classList.toggle('side-open');}else{var c=document.body.classList.toggle('side-collapsed');if(!bidaraGraphsPage()){try{localStorage.setItem('bidara-side',c?'collapsed':'open')}catch(e){}}}bidaraSideLabel();}document.addEventListener('DOMContentLoaded',function(){try{if(bidaraGraphsPage()){document.body.classList.remove('side-open');if(window.innerWidth>860)document.body.classList.add('side-collapsed');}else if(window.innerWidth>860&&localStorage.getItem('bidara-side')==='collapsed')document.body.classList.add('side-collapsed');}catch(e){}bidaraSideLabel();var p=location.pathname;document.querySelectorAll('.menu a').forEach(function(a){if(a.getAttribute('href')===p)a.classList.add('active');});});window.addEventListener('resize',bidaraSideLabel);</script>";

fn shell(title: &str, tab: &str, user: Option<&CurrentUser>, body: &str) -> String {
    let mut html = String::new();
    let _ = write!(
        html,
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <title>Bidara — {}</title>\
         <link rel=\"icon\" type=\"image/png\" href=\"/assets/favicon.png\">\
         <style>{CSS}</style></head><body>\
         <header class=\"topbar\"><div class=\"topbar-in\">\
         <button type=\"button\" class=\"burger side-toggle\" onclick=\"bidaraSide()\" aria-label=\"Hide or show menu\" aria-expanded=\"true\" title=\"Hide menu\">&#9776; <span class=\"side-toggle-label\">Hide menu</span></button>\
         <a class=\"brand\" href=\"/\"><img src=\"/assets/logo.png\" alt=\"Bidara\">\
         <span><span class=\"name\">Bidara</span>\
         <div class=\"brand-tag\">Network Monitoring</div></span></a>\
         <nav class=\"tabs\">",
        esc(title)
    );
    for (name, route, perm) in [
        ("console", "/", "console.view"),
        ("graphs", "/graphs", "graphs.view"),
        ("monitor", "/admin/monitor", "monitor.view"),
        ("Topologi", "/topology", "topology.view"),
        ("Propagasi", "/propagation", "monitor.view"),
    ] {
        if let Some(u) = user {
            if !u.can(perm) {
                continue;
            }
        }
        let class = if tab == name { "tab active" } else { "tab" };
        let _ = write!(html, "<a class=\"{class}\" href=\"{route}\">{name}</a>");
    }
    html.push_str(
        "</nav><div class=\"top-right\">\
         <button class=\"pill-btn\" onclick=\"bidaraTheme()\" title=\"Toggle light/dark\">&#9790; Theme</button>\
         </div></div></header>\
         <div class=\"crumbbar\"><div class=\"crumbbar-in\"><span>",
    );
    let _ = write!(html, "Bidara &gt; <b>{}</b>", esc(title));
    html.push_str("</span><span class=\"who\">");
    match user {
        Some(u) => {
            let _ = write!(
                html,
                "Logged in as {} ({}) (<a href=\"/logout\">Logout</a>)",
                esc(&u.username),
                esc(&u.role)
            );
        }
        None => html.push_str("<a href=\"/login\">Login</a>"),
    }
    html.push_str(
        "</span></div></div><div class=\"layout\">\
         <aside class=\"sidebar\"><div class=\"side-card\">\
         <div class=\"side-head\"><span>Menu</span>\
         <button type=\"button\" class=\"side-toggle\" onclick=\"bidaraSide()\" aria-label=\"Hide menu\" aria-expanded=\"true\" title=\"Hide menu\">&#171; <span class=\"side-toggle-label\">Hide menu</span></button></div>\
         <nav class=\"menu\">",
    );
    let mut current_section = "";
    for item in bidara_core::MENU {
        if let Some(u) = user {
            if let Some(perm) = auth::menu_permission(item.route) {
                if !u.can(perm) {
                    continue;
                }
            }
        }
        if item.section != current_section {
            current_section = item.section;
            let _ = write!(html, "<h3>{current_section}</h3>");
        }
        let _ = write!(
            html,
            "<a href=\"{}\" title=\"replaces {}\"><span class=\"dot\"></span>{}</a>",
            item.route, item.legacy_file, item.title
        );
    }
    let _ = write!(
        html,
        "</nav></div></aside><main>{body}</main></div>\
         {THEME_JS}</body></html>"
    );
    html
}

pub(crate) fn page(title: &str, tab: &str, user: Option<&CurrentUser>, body: &str) -> Html<String> {
    Html(shell(
        title,
        tab,
        user,
        &format!("<h1>{}</h1>{body}", esc(title)),
    ))
}

/// Skeleton tanpa user (test / mode tanpa DB).
#[must_use]
pub fn dashboard_html() -> String {
    dashboard_html_counts(None, None)
}

#[must_use]
pub fn dashboard_html_counts(counts: Option<Counts>, user: Option<&CurrentUser>) -> String {
    let mut body = String::from("<h1>Console</h1>");
    match counts {
        Some(c) => {
            let down_class = if c.devices_down > 0 { "bad" } else { "good" };
            let _ = write!(
                body,
                "<div class=\"kpis\">\
                 <div class=\"kpi\"><div class=\"k-label\">Devices</div>\
                 <div class=\"k-value\">{}</div><div class=\"k-sub\">\
                 <a href=\"/admin/devices\">manage devices</a></div></div>\
                 <div class=\"kpi good\"><div class=\"k-label\">Up</div>\
                 <div class=\"k-value\">{}</div><div class=\"k-sub\">\
                 <a href=\"/admin/monitor\">open monitor</a></div></div>\
                 <div class=\"kpi {down_class}\"><div class=\"k-label\">Down</div>\
                 <div class=\"k-value\">{}</div><div class=\"k-sub\">\
                 <a href=\"/topology\">open topology</a></div></div>\
                 <div class=\"kpi\"><div class=\"k-label\">Graphs</div>\
                 <div class=\"k-value\">{}</div><div class=\"k-sub\">{} graph items</div></div>\
                 <div class=\"kpi\"><div class=\"k-label\">Poller Items</div>\
                 <div class=\"k-value\">{}</div><div class=\"k-sub\">60s cycle</div></div>\
                 <div class=\"kpi\"><div class=\"k-label\">Data Sources</div>\
                 <div class=\"k-value\">{}</div><div class=\"k-sub\">{} series</div></div>\
                 </div>\
                 <div class=\"panel\"><h2 style=\"margin-top:0\">Getting started</h2><ul>\
                 <li>Create graphs for your devices (<a href=\"/admin/devices\">Devices → Create Graphs</a>)</li>\
                 <li>View existing graphs (<a href=\"/graphs\">graphs tab</a>)</li>\
                 <li>Manage devices &amp; router backups (<a href=\"/admin/devices\">Devices</a>)</li>\
                 <li>Capacity reports for upstream links (<a href=\"/admin/reports\">Reports</a>)</li></ul>\
                 <table class=\"data\"><tr><th>Entity</th><th>Count</th></tr>\
                 <tr><td><a href=\"/admin/devices\">Devices</a></td><td>{} (up {}, down {})</td></tr>\
                 <tr><td>Graph Trees</td><td>{}</td></tr>\
                 <tr><td>Users</td><td>{}</td></tr></table></div>",
                c.devices, c.devices_up, c.devices_down, c.graphs, c.graph_items,
                c.poller_items, c.data_sources, c.series,
                c.devices, c.devices_up, c.devices_down, c.trees, c.users
            );
        }
        None => body.push_str(
            "<div class=\"notice\">Database not connected (DATABASE_URL empty) — skeleton, \
             Cacti 0.8.8h menu parity.</div>",
        ),
    }
    shell("Console", "console", user, &body)
}

pub(crate) fn status_label(status: i16, disabled: bool) -> &'static str {
    if disabled {
        "disabled"
    } else {
        match status {
            3 => "up",
            1 => "down",
            2 => "recovering",
            _ => "unknown",
        }
    }
}

// ---------- Auth: login/setup/logout/password + middleware ----------

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    raw.split(';').find_map(|part| {
        let (k, v) = part.trim().split_once('=')?;
        (k == name).then(|| v.to_owned())
    })
}

pub(crate) fn client_ip(headers: &HeaderMap) -> String {
    headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(',')
        .next()
        .unwrap_or("")
        .trim()
        .to_owned()
}

fn session_cookie(token: &str) -> String {
    let secure = if std::env::var("BIDARA_COOKIE_SECURE").as_deref() == Ok("1") {
        "; Secure"
    } else {
        ""
    };
    format!("bidara_session={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=604800{secure}")
}

async fn admin_needs_setup(db: &PgPool) -> bool {
    sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM users WHERE role='admin' AND password_hash IS NOT NULL",
    )
    .fetch_one(db)
    .await
    .map(|n| n == 0)
    .unwrap_or(false)
}

async fn login_page(
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> Html<String> {
    let mut card = String::from("<img class=\"logo-badge\" src=\"/assets/logo.png\" alt=\"Bidara\"><h2>Sign in</h2><p class=\"sub\">Welcome back to Bidara.</p>");
    if let Some(err) = params.get("error") {
        let _ = write!(card, "<div class=\"error\">{}</div>", esc(err));
    }
    if let Some(db) = &state.db {
        if admin_needs_setup(db).await {
            auth::ensure_bootstrap_token();
            card.push_str(
                "<div class=\"setup-box\"><h3>Initial setup</h3>\
                 <p style=\"font-size:13px;color:var(--ink-2);margin:0 0 8px\">\
                 The admin has no password yet. Read the bootstrap token from the \
                 <code>bootstrap-token.txt</code> file in the server data directory \
                 (mode 600), then set the admin password below. This form is \
                 disabled automatically once the admin has a password.</p>\
                 <form method=\"post\" action=\"/setup\">\
                 <div class=\"row\"><label>Admin username</label>\
                 <input name=\"username\" value=\"admin\" autocomplete=\"username\"></div>\
                 <div class=\"row\"><label>Bootstrap token</label>\
                 <input name=\"token\" type=\"password\" autocomplete=\"off\"></div>\
                 <div class=\"row\"><label>New password</label>\
                 <input name=\"password\" type=\"password\" autocomplete=\"new-password\"></div>\
                 <input type=\"submit\" value=\"Set Admin Password\"></form></div>",
            );
        }
    }
    card.push_str(
        "<form method=\"post\" action=\"/login\">\
         <div class=\"row\"><label>Username</label>\
         <input name=\"username\" autocomplete=\"username\" autofocus></div>\
         <div class=\"row\"><label>Password</label>\
         <input name=\"password\" type=\"password\" autocomplete=\"current-password\"></div>\
         <input type=\"submit\" value=\"Login\"></form>\
         <p class=\"fine\">Imported Cacti users must reset their password \
         (old MD5 hashes were not imported) — ask an admin to set an initial \
         password in User Management.</p>",
    );
    Html(format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <title>Bidara — Login</title>\
         <link rel=\"icon\" type=\"image/png\" href=\"/assets/favicon.png\">\
         <style>{CSS}</style></head><body>\
         <div class=\"landing\">\
         <button class=\"pill-btn\" onclick=\"bidaraTheme()\" title=\"Toggle light/dark\">&#9790; Theme</button>\
         <div class=\"landing-main\"><div class=\"login-wrap\">\
         <section class=\"login-card\">{card}</section>\
         </div></div>\
         </div>{THEME_JS}</body></html>"
    ))
}

async fn login_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let username = form.get("username").cloned().unwrap_or_default();
    let password = form.get("password").cloned().unwrap_or_default();
    let Some(db) = &state.db else {
        return Redirect::to("/login?error=Database+not+connected").into_response();
    };
    let row = sqlx::query("SELECT id, password_hash, enabled FROM users WHERE username=$1")
        .bind(&username)
        .fetch_optional(db)
        .await
        .ok()
        .flatten();
    let ok = row.as_ref().is_some_and(|r| {
        r.get::<bool, _>("enabled")
            && r.get::<Option<String>, _>("password_hash")
                .is_some_and(|h| auth::verify_password(&password, &h))
    });
    if !ok {
        auth::audit(
            db,
            None,
            &username,
            "login_failed",
            "",
            &client_ip(&headers),
        )
        .await;
        // Jeda kecil anti brute-force.
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        return Redirect::to("/login?error=Wrong+username+or+password").into_response();
    }
    let user_id: i64 = row.unwrap().get("id");
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    match auth::create_session(db, user_id, &client_ip(&headers), ua).await {
        Ok(token) => {
            auth::audit(db, None, &username, "login", "", &client_ip(&headers)).await;
            let mut resp = Redirect::to("/").into_response();
            resp.headers_mut()
                .insert(header::SET_COOKIE, session_cookie(&token).parse().unwrap());
            resp
        }
        Err(_) => Redirect::to("/login?error=Failed+to+create+session").into_response(),
    }
}

async fn setup_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let Some(db) = &state.db else {
        return Redirect::to("/login").into_response();
    };
    if !admin_needs_setup(db).await {
        return Redirect::to("/login?error=Setup+already+completed").into_response();
    }
    let expected = auth::ensure_bootstrap_token().unwrap_or_default();
    let given = form.get("token").cloned().unwrap_or_default();
    let username = form.get("username").cloned().unwrap_or_default();
    let password = form.get("password").cloned().unwrap_or_default();
    if expected.is_empty() || given.trim() != expected {
        auth::audit(
            db,
            None,
            &username,
            "setup_failed",
            "wrong token",
            &client_ip(&headers),
        )
        .await;
        return Redirect::to("/login?error=Wrong+bootstrap+token").into_response();
    }
    if password.len() < 10 {
        return Redirect::to("/login?error=Password+must+be+at+least+10+characters")
            .into_response();
    }
    let hash = match auth::hash_password(&password) {
        Ok(h) => h,
        Err(e) => return Redirect::to(&format!("/login?error={}", esc(&e))).into_response(),
    };
    let username = username.trim().to_owned();
    if username.is_empty() {
        return Redirect::to("/login?error=Username+required").into_response();
    }
    // Install bersih tidak punya user seed: buat admin bootstrap dengan
    // username pilihan user. Bila username sudah ada (impor Cacti),
    // token bootstrap yang valid membuktikan kepemilikan server, jadi
    // user itu dipromosikan menjadi admin dan password-nya diset.
    let updated = sqlx::query(
        "INSERT INTO users (username, role, password_hash, must_change_password, enabled) \
         VALUES ($2, 'admin', $1, FALSE, TRUE) \
         ON CONFLICT (username) DO UPDATE SET role='admin', \
           password_hash=EXCLUDED.password_hash, must_change_password=FALSE, enabled=TRUE",
    )
    .bind(&hash)
    .bind(&username)
    .execute(db)
    .await;
    match updated {
        Ok(r) if r.rows_affected() == 1 => {
            auth::clear_bootstrap_token();
            auth::audit(
                db,
                None,
                &username,
                "setup_admin_password",
                "",
                &client_ip(&headers),
            )
            .await;
            Redirect::to("/login").into_response()
        }
        _ => Redirect::to("/login?error=Admin+user+not+found").into_response(),
    }
}

async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
) -> Response {
    if let (Some(db), Some(token)) = (&state.db, cookie_value(&headers, "bidara_session")) {
        auth::destroy_session(db, &token).await;
        auth::audit(db, user.as_ref(), "", "logout", "", &client_ip(&headers)).await;
    }
    let mut resp = Redirect::to("/login").into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        "bidara_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"
            .parse()
            .unwrap(),
    );
    resp
}

async fn password_page(
    Extension(user): Extension<Option<CurrentUser>>,
    Query(params): Query<HashMap<String, String>>,
) -> Html<String> {
    let mut body = String::new();
    if user.as_ref().is_some_and(|u| u.must_change_password) {
        body.push_str(
            "<div class=\"notice\">You must change your password before continuing.</div>",
        );
    }
    if let Some(msg) = params.get("msg") {
        let _ = write!(body, "<div class=\"notice\">{}</div>", esc(msg));
    }
    body.push_str(
        "<form method=\"post\" action=\"/account/password\">\
         <div class=\"row\"><label>Current password</label>\
         <input name=\"old_password\" type=\"password\"></div>\
         <div class=\"row\"><label>New password (min 10)</label>\
         <input name=\"new_password\" type=\"password\"></div>\
         <div class=\"row\"><label></label>\
         <input type=\"submit\" value=\"Change Password\"></div></form>",
    );
    page("Change Password", "console", user.as_ref(), &body)
}

async fn password_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let (Some(db), Some(user)) = (&state.db, &user) else {
        return Redirect::to("/login").into_response();
    };
    let old = form.get("old_password").cloned().unwrap_or_default();
    let new = form.get("new_password").cloned().unwrap_or_default();
    if new.len() < 10 {
        return Redirect::to("/account/password?msg=New+password+must+be+at+least+10+characters")
            .into_response();
    }
    let hash: Option<String> = sqlx::query_scalar("SELECT password_hash FROM users WHERE id=$1")
        .bind(user.id)
        .fetch_one(db)
        .await
        .ok()
        .flatten();
    if !hash.is_some_and(|h| auth::verify_password(&old, &h)) {
        return Redirect::to("/account/password?msg=Current+password+is+wrong").into_response();
    }
    match auth::hash_password(&new) {
        Ok(h) => {
            let _ = sqlx::query(
                "UPDATE users SET password_hash=$1, must_change_password=FALSE WHERE id=$2",
            )
            .bind(h)
            .bind(user.id)
            .execute(db)
            .await;
            auth::audit(
                db,
                Some(user),
                "",
                "change_password",
                "",
                &client_ip(&headers),
            )
            .await;
            Redirect::to("/?msg=password+changed").into_response()
        }
        Err(_) => Redirect::to("/account/password?msg=Failed+to+hash+password").into_response(),
    }
}

/// Middleware auth+RBAC: default deny. Publik: /login, /setup,
/// /health, aset logo/favicon/uPlot. Tanpa DB = mode skeleton.
async fn auth_middleware(
    State(state): State<AppState>,
    headers: HeaderMap,
    mut req: axum::extract::Request,
    next: Next,
) -> Response {
    let path = req.uri().path().to_owned();
    let method = req.method().as_str().to_owned();
    // API eksternal /api/v1 memakai token Bearer/X-API-Key sendiri
    // (diautentikasi di handler api.rs), bukan session cookie.
    if path.starts_with("/api/v1/") {
        req.extensions_mut().insert(Option::<CurrentUser>::None);
        return next.run(req).await;
    }
    let public = matches!(
        path.as_str(),
        "/login"
            | "/setup"
            | "/api/auth/state"
            | "/health"
            | "/assets/logo.png"
            | "/assets/favicon.png"
            | "/favicon.ico"
            | "/assets/uPlot.iife.min.js"
            | "/assets/uPlot.min.css"
            | "/assets/bidara-graph.js"
    );
    let Some(db) = &state.db else {
        req.extensions_mut().insert(Option::<CurrentUser>::None);
        return next.run(req).await;
    };
    let user = match cookie_value(&headers, "bidara_session") {
        Some(token) => auth::user_from_token(db, &token).await,
        None => None,
    };
    if public {
        req.extensions_mut().insert(user);
        return next.run(req).await;
    }
    let Some(user) = user else {
        if path.starts_with("/api/") {
            return (StatusCode::UNAUTHORIZED, "login required").into_response();
        }
        return Redirect::to("/login").into_response();
    };
    if user.must_change_password && path != "/account/password" && path != "/logout" {
        return Redirect::to("/account/password").into_response();
    }
    if let Some(perm) = auth::required_permission(&method, &path) {
        if !user.can(perm) {
            auth::audit(
                db,
                Some(&user),
                "",
                "access_denied",
                &format!("{method} {path} needs {perm}"),
                &client_ip(&headers),
            )
            .await;
            if path.starts_with("/api/") {
                return (StatusCode::FORBIDDEN, "not allowed").into_response();
            }
            return (
                StatusCode::FORBIDDEN,
                page(
                    "Not Allowed",
                    "console",
                    Some(&user),
                    &format!(
                        "<div class=\"error\">Role {} does not have the <code>{perm}</code> permission \
                         for this page. Ask an admin to change the permission matrix \
                         in User Management.</div>",
                        esc(&user.role)
                    ),
                ),
            )
                .into_response();
        }
    }
    req.extensions_mut().insert(Some(user));
    next.run(req).await
}

pub(crate) fn user_of(ext: &Option<CurrentUser>) -> Option<&CurrentUser> {
    ext.as_ref()
}

pub(crate) fn acl_of(ext: &Option<CurrentUser>) -> Option<Vec<i64>> {
    ext.as_ref().and_then(|u| u.acl_ids())
}

// ---------- Console / Devices / Monitor ----------

async fn dashboard(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
) -> Html<String> {
    match &state.db {
        Some(db) => {
            let counts = fetch_counts(db, &acl_of(&user)).await;
            let mut html = dashboard_html_counts(Some(counts), user_of(&user));
            if user.as_ref().is_some_and(|u| u.can("poller.view")) {
                let summary = poller_summary_html(db).await;
                html = html.replace("</main>", &format!("{summary}</main>"));
            }
            Html(html)
        }
        None => Html(dashboard_html()),
    }
}

async fn poller_summary_html(db: &PgPool) -> String {
    let samples: i64 = samples_estimate(db).await;
    let latest = sqlx::query(
        "SELECT duration_ms, items_total, items_ok, items_failed, items_unsupported, \
                samples_written, to_char(started_at AT TIME ZONE 'Asia/Jakarta', \
                'YYYY-MM-DD HH24:MI:SS') AS started \
         FROM poller_runs ORDER BY id DESC LIMIT 1",
    )
    .fetch_optional(db)
    .await
    .ok()
    .flatten();
    match latest {
        Some(r) => format!(
            "<h2>Poller</h2><p>Last cycle {} WIB: {} ms, {} items (ok {}, failed {}, \
             unsupported {}), {} samples written. Total samples in hypertable: ~{} (estimate). \
             Details: <a href=\"/admin/poller\">Poller page</a>.</p>",
            r.get::<String, _>("started"),
            r.get::<Option<i64>, _>("duration_ms").unwrap_or(0),
            r.get::<i32, _>("items_total"),
            r.get::<i32, _>("items_ok"),
            r.get::<i32, _>("items_failed"),
            r.get::<i32, _>("items_unsupported"),
            r.get::<i32, _>("samples_written"),
            samples
        ),
        None => {
            format!("<h2>Poller</h2><p>No poller cycle recorded yet. Total samples: ~{samples} (estimate).</p>")
        }
    }
}

async fn devices_page(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Query(params): Query<HashMap<String, String>>,
) -> Html<String> {
    let q = params.get("q").cloned().unwrap_or_default();
    let status_f = params.get("status").cloned().unwrap_or_default();
    let mut body = String::new();
    if user.as_ref().is_some_and(|u| u.can("devices.create")) {
        body.push_str("<a class=\"addlink\" href=\"/admin/devices/new\">Add</a>");
    }
    let _ = write!(
        body,
        "<form method=\"get\" class=\"filterbar\">\
         <label>Status <select name=\"status\">\
         <option value=\"\">Any</option>\
         <option value=\"up\"{}>Up</option><option value=\"down\"{}>Down</option>\
         <option value=\"disabled\"{}>Disabled</option></select></label>\
         <label>Search <input name=\"q\" value=\"{}\"></label>\
         <input type=\"submit\" value=\"Go\"> <a class=\"btn-clear\" href=\"/admin/devices\">Clear</a></form>",
        if status_f == "up" { " selected" } else { "" },
        if status_f == "down" { " selected" } else { "" },
        if status_f == "disabled" {
            " selected"
        } else {
            ""
        },
        esc(&q)
    );
    match &state.db {
        None => body.push_str("<p><b>Database not connected.</b></p>"),
        Some(db) => {
            let acl = acl_of(&user);
            let pattern = format!("%{q}%");
            // Batch CTE: versi subquery berkorelasi 3,2 dtk pada
            // 368 device (graphs tanpa index device_id).
            let rows = sqlx::query(
                "WITH g AS ( \
                   SELECT device_id, count(*) AS c, \
                     min(id) FILTER (WHERE title ILIKE '%advanced ping%') AS ping_graph \
                   FROM graphs WHERE device_id IS NOT NULL GROUP BY device_id \
                 ), ds AS ( \
                   SELECT device_id, count(*) AS c FROM data_sources \
                   WHERE device_id IS NOT NULL GROUP BY device_id \
                 ), pi AS MATERIALIZED ( \
                   SELECT device_id, \
                     count(*) FILTER (WHERE last_status='ok') AS items_ok, \
                     count(*) AS items_total \
                   FROM poller_items GROUP BY device_id \
                 ) \
                 SELECT d.id, d.description, d.hostname, d.status, d.disabled, \
                        COALESCE(t.name,'') AS tpl, COALESCE(d.detected_vendor,'') AS detected_vendor, COALESCE(d.detected_model,'') AS detected_model, \
                        coalesce(g.c,0) AS graphs, \
                        coalesce(ds.c,0) AS sources, \
                        coalesce(pi.items_ok,0) AS items_ok, \
                        coalesce(pi.items_total,0) AS items_total, \
                        g.ping_graph \
                 FROM devices d \
                 LEFT JOIN host_templates t ON t.id=d.host_template_id \
                 LEFT JOIN g ON g.device_id=d.id \
                 LEFT JOIN ds ON ds.device_id=d.id \
                 LEFT JOIN pi ON pi.device_id=d.id \
                 WHERE ($1::bigint[] IS NULL OR d.id=ANY($1)) \
                   AND (d.description ILIKE $2 OR d.hostname ILIKE $2) \
                 ORDER BY d.description LIMIT 1000",
            )
            .bind(&acl)
            .bind(&pattern)
            .fetch_all(db)
            .await
            .unwrap_or_default();
            let mut shown = 0;
            let can_create_graph = user.as_ref().is_some_and(|u| u.can("new_graphs.create"));
            if let Some(msg) = params.get("msg") {
                let _ = write!(body, "<div class=\"notice\">{}</div>", esc(msg));
            }
            body.push_str("<form method=\"post\" action=\"/admin/devices/bulk\">");
            body.push_str(
                "<table class=\"data\"><tr><th>Description **</th><th>ID</th>\
                 <th>Graphs</th><th>Data Sources</th><th>Status</th><th>Hostname</th>\
                 <th>Template</th><th>Detected vendor</th><th>Availability (item ok)</th><th>Advanced Ping</th><th>Backup</th><th>Actions</th><th></th></tr>",
            );
            for r in &rows {
                let status = status_label(r.get("status"), r.get("disabled"));
                if !status_f.is_empty() && status != status_f {
                    continue;
                }
                shown += 1;
                let id: i64 = r.get("id");
                let items_ok: i64 = r.get("items_ok");
                let items_total: i64 = r.get("items_total");
                let avail = if items_total > 0 {
                    format!(
                        "{:.1}% ({items_ok}/{items_total})",
                        items_ok as f64 * 100.0 / items_total as f64
                    )
                } else {
                    "-".to_owned()
                };
                let ping_cell = match r.get::<Option<i64>, _>("ping_graph") {
                    Some(gid) => format!("<a href=\"/graphs/{gid}\">graph</a>"),
                    None if can_create_graph => format!(
                        "<button type=\"submit\" formaction=\"/admin/devices/{id}/advanced-ping\">Enable</button>"
                    ),
                    None => "—".to_string(),
                };
                let _ = write!(
                    body,
                    "<tr><td><a href=\"/graphs?device_id={id}\">{}</a></td><td>{id}</td>\
                     <td>{}</td><td>{}</td>\
                     <td class=\"status-{status}\">{status}</td><td>{}</td><td>{}</td>\
                     <td>{}</td><td>{avail}</td><td>{ping_cell}</td>\
                     <td><a href=\"/admin/devices/{id}/backup\">backup</a></td>\
                     <td><a href=\"/admin/devices/{id}/edit\">edit</a> <a href=\"/admin/devices/{id}/create-graphs\">create graphs</a></td>\
                     <td><input type=\"checkbox\" name=\"device\" value=\"{id}\"></td></tr>",
                    esc(&r.get::<String, _>("description")),
                    r.get::<i64, _>("graphs"),
                    r.get::<i64, _>("sources"),
                    esc(&r.get::<String, _>("hostname")),
                    esc(&r.get::<String, _>("tpl")),
                    esc(&{
                        let v: String = r.get("detected_vendor");
                        if v.is_empty() {
                            "not detected yet".to_owned()
                        } else {
                            format!(
                                "{} {}",
                                backup::vendor_label(&v),
                                r.get::<String, _>("detected_model")
                            )
                        }
                    })
                );
            }
            body.push_str("</table>");
            let _ = write!(
                body,
                "<div class=\"pagination\">{shown} devices shown</div>\
                 <div class=\"bulkbar\">Choose an action: \
                 <select name=\"action\"><option value=\"advanced-ping\">Enable Advanced Ping</option><option value=\"disable\">Disable</option><option value=\"enable\">Enable</option><option value=\"delete\">Delete</option></select> \
                 <input type=\"submit\" value=\"Go\"{}> \
                 (bulk action for checked devices)\
                 </div></form>",
                if can_create_graph { "" } else { " disabled" }
            );
        }
    }
    page("Devices", "console", user_of(&user), &body)
}

/// Aktifkan Advanced Ping untuk satu device: data source + 5 series
/// (min/avg/max/loss/dev) + poller item ss_fping + graph (items
/// diklon dari graph Advanced Ping existing, series di-remap by name).
/// Idempotent: device yang sudah punya graph Advanced Ping dilewati.
pub(crate) async fn enable_advanced_ping(db: &PgPool, device_id: i64) -> Result<bool, String> {
    let mut tx = db.begin().await.map_err(|e| e.to_string())?;
    let existing: Option<i64> = sqlx::query_scalar(
        "SELECT id FROM graphs WHERE device_id=$1 AND title ILIKE '%advanced ping%' LIMIT 1",
    )
    .bind(device_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| e.to_string())?;
    if existing.is_some() {
        return Ok(false);
    }
    let dev = sqlx::query("SELECT description, hostname FROM devices WHERE id=$1")
        .bind(device_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| e.to_string())?
        .ok_or("device not found")?;
    let description: String = dev.get("description");
    let hostname: String = dev.get("hostname");
    // Template dari data impor: data template 42, graph template 34,
    // data input method 13 (PING - Advanced Ping v1.3). Cari by name
    // supaya tidak hardcode ID impor.
    let data_template_id: Option<i64> = sqlx::query_scalar(
        "SELECT id FROM data_templates WHERE name ILIKE '%advanced ping%' ORDER BY id LIMIT 1",
    )
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| e.to_string())?;
    let graph_template_id: Option<i64> = sqlx::query_scalar(
        "SELECT id FROM graph_templates WHERE name ILIKE '%advanced ping%' ORDER BY id LIMIT 1",
    )
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| e.to_string())?;
    let input_method_id: Option<i64> = sqlx::query_scalar(
        "SELECT id FROM data_input_methods WHERE name ILIKE '%advanced ping%' ORDER BY id LIMIT 1",
    )
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| e.to_string())?;
    let title = format!("{description} - Advanced Ping");
    let ds_id: i64 = sqlx::query_scalar(
        "INSERT INTO data_sources (device_id, data_template_id, data_input_method_id, \
         name, name_cache, active, step_secs) VALUES ($1,$2,$3,$4,$5,true,60) RETURNING id",
    )
    .bind(device_id)
    .bind(data_template_id)
    .bind(input_method_id)
    .bind("|host_description| -  Advanced Ping")
    .bind(&title)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| e.to_string())?;
    let mut series_by_name: HashMap<String, i64> = HashMap::new();
    for (name, heartbeat, max_v) in [
        ("avg", 120, 500.0),
        ("max", 600, 500.0),
        ("dev", 600, 500.0),
        ("min", 600, 500.0),
        ("loss", 600, 100.0),
    ] {
        let sid: i64 = sqlx::query_scalar(
            "INSERT INTO series (device_id, data_template_id, data_input_method_id, \
             name, ds_type, heartbeat_secs, min_value, max_value, active, data_source_id, \
             legacy_data_source_id) \
             VALUES ($1,$2,$3,$4,'gauge',$5,0,$6,true,$7,-$7) RETURNING id",
        )
        .bind(device_id)
        .bind(data_template_id)
        .bind(input_method_id)
        .bind(name)
        .bind(heartbeat)
        .bind(max_v)
        .bind(ds_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        series_by_name.insert(name.to_string(), sid);
    }
    sqlx::query(
        "INSERT INTO poller_items (legacy_data_source_id, data_source_id, device_id, \
         action, hostname, rrd_step, arg1) VALUES (-$1,$1,$2,2,$3,60,$4)",
    )
    .bind(ds_id)
    .bind(device_id)
    .bind(&hostname)
    .bind(format!(
        "/var/www/new/scripts/ss_fping.php ss_fping {hostname} 20 ICMP"
    ))
    .execute(&mut *tx)
    .await
    .map_err(|e| e.to_string())?;
    let graph_id: i64 = sqlx::query_scalar(
        "INSERT INTO graphs (device_id, graph_template_id, title) VALUES ($1,$2,$3) RETURNING id",
    )
    .bind(device_id)
    .bind(graph_template_id)
    .bind(&title)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| e.to_string())?;
    // Klon graph items dari graph Advanced Ping existing mana pun.
    if let Ok(items) = sqlx::query(
        "SELECT gi.graph_template_id, gi.cdef_id, gi.item_type, gi.color_hex, \
                gi.text_format, gi.sequence, s.name AS series_name \
         FROM graph_items gi LEFT JOIN series s ON s.id=gi.series_id \
         WHERE gi.graph_id = (SELECT id FROM graphs \
                WHERE title ILIKE '%advanced ping%' AND id <> $1 ORDER BY id LIMIT 1) \
         ORDER BY gi.sequence, gi.id",
    )
    .bind(graph_id)
    .fetch_all(&mut *tx)
    .await
    {
        for it in items {
            let series_id = it
                .get::<Option<String>, _>("series_name")
                .and_then(|n| series_by_name.get(&n).copied());
            let _ = sqlx::query(
                "INSERT INTO graph_items (graph_id, graph_template_id, series_id, cdef_id, \
                 item_type, color_hex, text_format, sequence) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
            )
            .bind(graph_id)
            .bind(it.get::<Option<i64>, _>("graph_template_id"))
            .bind(series_id)
            .bind(it.get::<Option<i64>, _>("cdef_id"))
            .bind(it.get::<i16, _>("item_type"))
            .bind(it.get::<Option<String>, _>("color_hex"))
            .bind(it.get::<Option<String>, _>("text_format"))
            .bind(it.get::<Option<i32>, _>("sequence"))
            .execute(&mut *tx)
            .await;
        }
    }
    tx.commit().await.map_err(|e| e.to_string())?;
    Ok(true)
}

async fn advanced_ping_enable_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(id): Path<i64>,
) -> Response {
    let Some(db) = &state.db else {
        return Redirect::to("/admin/devices").into_response();
    };
    let msg = match enable_advanced_ping(db, id).await {
        Ok(true) => "Advanced Ping enabled for this device.".to_string(),
        Ok(false) => "Advanced Ping already active for this device.".to_string(),
        Err(e) => format!("Advanced Ping enable failed: {e}"),
    };
    auth::audit(
        db,
        user.as_ref(),
        "",
        "advanced_ping_enable",
        &format!("device {id}: {msg}"),
        &client_ip(&headers),
    )
    .await;
    Redirect::to(&format!("/admin/devices?msg={}", urlencode(&msg))).into_response()
}

async fn advanced_ping_bulk_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    body: String,
) -> Response {
    let Some(db) = &state.db else {
        return Redirect::to("/admin/devices").into_response();
    };
    let mut created = 0;
    let mut skipped = 0;
    for pair in body.split('&') {
        if let Some(v) = pair.strip_prefix("device=") {
            if let Ok(id) = v.parse::<i64>() {
                match enable_advanced_ping(db, id).await {
                    Ok(true) => created += 1,
                    _ => skipped += 1,
                }
            }
        }
    }
    let msg = format!(
        "Advanced Ping bulk: {created} enabled, {skipped} skipped (already active or failed)."
    );
    auth::audit(
        db,
        user.as_ref(),
        "",
        "advanced_ping_bulk",
        &msg,
        &client_ip(&headers),
    )
    .await;
    Redirect::to(&format!("/admin/devices?msg={}", urlencode(&msg))).into_response()
}

pub(crate) fn urlencode(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'A'..='Z' | 'a'..='z' | '0'..='9' | '-' | '_' | '.' => c.to_string(),
            ' ' => "+".to_string(),
            _ => format!("%{:02X}", c as u32),
        })
        .collect()
}

/// Status monitor per device dari poller + Advanced Ping terakhir.
/// Dipakai halaman Monitor, API status, dan tab Topologi.
pub(crate) async fn monitor_rows(db: &PgPool, acl: &Option<Vec<i64>>) -> Vec<serde_json::Value> {
    // Batch CTE, bukan 4 subquery berkorelasi per device: versi lama
    // 5,5 dtk pada 368 device (seq scan series tanpa index
    // data_source_id di tiap subquery), versi ini ~55 ms terukur.
    // Latest per series via LATERAL memakai PK (series_id, ts), dibatasi
    // 7 hari: tanpa batas, hypertable history panjang (768 chunk di host
    // migrasi) memaksa probe index semua chunk per series -> 40+ detik.
    // CTE MATERIALIZED: planner mengestimasi ping_ds 1 baris sehingga
    // latest dieksekusi ulang 530x530 (2 detik); materialized = 43 ms.
    let rows = sqlx::query(
        "WITH ping_ds AS MATERIALIZED ( \
           SELECT ds.device_id, s.id AS series_id, s.name AS sname \
           FROM data_sources ds JOIN series s ON s.data_source_id=ds.id \
           WHERE ds.name ILIKE '%advanced ping%' AND s.name IN ('avg','loss','min','max','dev') \
             AND ds.device_id IS NOT NULL \
         ), latest AS MATERIALIZED ( \
           SELECT p.series_id, l.rate, l.ts FROM ping_ds p \
           CROSS JOIN LATERAL (SELECT m.rate, m.ts FROM metric_samples m \
             WHERE m.series_id=p.series_id AND m.rate IS NOT NULL \
             AND m.ts > now() - interval '7 days' \
             ORDER BY m.ts DESC LIMIT 1) l \
         ), avg60 AS MATERIALIZED ( \
           SELECT m.series_id, avg(m.rate) AS a FROM metric_samples m \
           WHERE m.series_id IN (SELECT series_id FROM ping_ds WHERE sname='avg') \
             AND m.rate IS NOT NULL AND m.ts > now() - interval '60 minutes' \
           GROUP BY m.series_id \
         ), ping AS MATERIALIZED ( \
           SELECT p.device_id, \
             max(l.rate) FILTER (WHERE p.sname='avg') AS ping_cur, \
             max(a.a) AS ping_avg, \
             max(l.rate) FILTER (WHERE p.sname='loss') AS ping_loss, \
             max(l.rate) FILTER (WHERE p.sname='min') AS ping_min, \
             max(l.rate) FILTER (WHERE p.sname='max') AS ping_max, \
             max(l.rate) FILTER (WHERE p.sname='dev') AS ping_dev, \
             max(l.ts) AS ping_ts \
           FROM ping_ds p \
           LEFT JOIN latest l ON l.series_id=p.series_id \
           LEFT JOIN avg60 a ON a.series_id=p.series_id \
           GROUP BY p.device_id \
         ), pg AS MATERIALIZED ( \
           SELECT DISTINCT ON (device_id) device_id, id AS ping_graph \
           FROM graphs WHERE title ILIKE '%advanced ping%' \
             AND device_id IS NOT NULL ORDER BY device_id, id \
         ), pi AS ( \
           SELECT device_id, \
             count(*) FILTER (WHERE last_status='ok') AS items_ok, \
             count(*) AS items_total \
           FROM poller_items GROUP BY device_id \
         ) \
         SELECT d.id, d.description, d.hostname, d.status, d.disabled, \
                coalesce(pi.items_ok,0) AS items_ok, \
                coalesce(pi.items_total,0) AS items_total, \
                ping.ping_cur, ping.ping_avg, ping.ping_loss, ping.ping_min, ping.ping_max, ping.ping_dev, to_char(ping.ping_ts AT TIME ZONE 'Asia/Jakarta','YYYY-MM-DD HH24:MI:SS') AS ping_ts, pg.ping_graph \
         FROM devices d \
         LEFT JOIN pi ON pi.device_id=d.id \
         LEFT JOIN ping ON ping.device_id=d.id \
         LEFT JOIN pg ON pg.device_id=d.id \
         WHERE NOT d.disabled AND ($1::bigint[] IS NULL OR d.id=ANY($1)) \
         ORDER BY d.description LIMIT 1000",
    )
    .bind(acl)
    .fetch_all(db)
    .await
    .unwrap_or_default();
    rows.iter()
        .map(|r| {
            let items_ok: i64 = r.get("items_ok");
            let items_total: i64 = r.get("items_total");
            let legacy_status: i16 = r.get("status");
            let status = if items_total == 0 {
                "unknown"
            } else if items_ok == 0 {
                "down"
            } else if legacy_status != 3 {
                "recovering"
            } else {
                "up"
            };
            serde_json::json!({
                "id": r.get::<i64, _>("id"),
                "description": r.get::<String, _>("description"),
                "hostname": r.get::<String, _>("hostname"),
                "status": status,
                "items_ok": items_ok,
                "items_total": items_total,
                "ping_cur_ms": r.get::<Option<f64>, _>("ping_cur"),
                "ping_avg_ms": r.get::<Option<f64>, _>("ping_avg"),
                "ping_loss_pct": r.get::<Option<f64>, _>("ping_loss"),
                "ping_min_ms": r.get::<Option<f64>, _>("ping_min"),
                "ping_max_ms": r.get::<Option<f64>, _>("ping_max"),
                "ping_dev_ms": r.get::<Option<f64>, _>("ping_dev"),
                "ping_ts": r.get::<Option<String>, _>("ping_ts"),
                "ping_graph_id": r.get::<Option<i64>, _>("ping_graph"),
            })
        })
        .collect()
}

async fn monitor_status_api(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
) -> Response {
    match &state.db {
        None => Json(serde_json::json!({"devices": []})).into_response(),
        Some(db) => {
            let devices = monitor_rows(db, &acl_of(&user)).await;
            Json(serde_json::json!({"devices": devices})).into_response()
        }
    }
}

fn ap_tooltip(d: &serde_json::Value) -> String {
    let f = |k: &str| match d[k].as_f64() {
        Some(x) => format!("{x:.2}"),
        None => "-".to_string(),
    };
    format!(
        "Advanced Ping\nCurrent avg: {} ms\nMin: {} ms\nMax: {} ms\nDeviation: {} ms\nLoss: {} %\nAverage (60 min): {} ms\nLast sample: {} WIB",
        f("ping_cur_ms"), f("ping_min_ms"), f("ping_max_ms"), f("ping_dev_ms"),
        f("ping_loss_pct"), f("ping_avg_ms"),
        d["ping_ts"].as_str().unwrap_or("-")
    )
}

async fn monitor_page(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
) -> Html<String> {
    let mut body = String::from(
        "<p class=\"legend\">Legend: <span style=\"background:#e6f4e6;color:#16283c\">Normal</span>\
         <span style=\"background:#fdeeda;color:#16283c\">Recovering</span>\
         <span style=\"background:#f8d7d7;color:#16283c\">Down</span></p>",
    );
    let alarm_prefs = alarm::load_prefs(state.db.as_ref(), user.as_ref()).await;
    body.push_str(&alarm::alert_controls_html(&alarm_prefs));
    match &state.db {
        None => body.push_str("<p><b>Database not connected.</b></p>"),
        Some(db) => {
            let devices = monitor_rows(db, &acl_of(&user)).await;
            let last_refresh: String = sqlx::query_scalar(
                "SELECT COALESCE(to_char(max(started_at) AT TIME ZONE 'Asia/Jakarta', \
                        'YYYY-MM-DD HH24:MI:SS'), '-') FROM poller_runs",
            )
            .fetch_one(db)
            .await
            .unwrap_or_default();
            let fmt_ms = |v: &serde_json::Value| match v.as_f64() {
                Some(x) => format!("{x:.2}"),
                None => "-".to_string(),
            };
            let mut sorted = devices.clone();
            sorted.sort_by_key(|d| match d["status"].as_str() {
                Some("down") => 0,
                Some("recovering") => 1,
                Some("unknown") => 2,
                _ => 3,
            });
            let _ = write!(body, "<p>Last Refresh: <span id=\"monrefresh\">{last_refresh}</span> WIB (last poller cycle; page auto-refreshes every 20 s). Current/Average (ms) and Loss come from Advanced Ping (ss_fping).</p><div class=\"cardgrid\">");
            for d in sorted.iter().take(400) {
                let status = d["status"].as_str().unwrap_or("unknown");
                let (class, label) = match status {
                    "down" => ("down", "Down"),
                    "recovering" => ("recovering", "Recovering"),
                    "up" => ("", "Normal"),
                    _ => ("", "Unknown"),
                };
                let items_ok = d["items_ok"].as_i64().unwrap_or(0);
                let items_total = d["items_total"].as_i64().unwrap_or(0);
                let avail = if items_total > 0 {
                    format!("{:.1}%", items_ok as f64 * 100.0 / items_total as f64)
                } else {
                    "-".to_string()
                };
                let ping_link = match d["ping_graph_id"].as_i64() {
                    Some(gid) => format!(" <a href=\"/graphs/{gid}\">Advanced Ping graph</a>"),
                    None => String::new(),
                };
                let _ = write!(
                    body,
                    "<div class=\"hostcard {class}\" data-device-id=\"{}\" data-status=\"{status}\" data-ap=\"{}\" title=\"{}\">\
                     <b><a href=\"/graphs?device_id={}\">{}</a></b><br>{}<br>\
                     Status: <span class=\"mstatus\">{label}</span><br>\
                     Current (ms): <span class=\"mcur\">{}</span><br>\
                     Average (ms): <span class=\"mavg\">{}</span><br>\
                     Loss (%): <span class=\"mloss\">{}</span><br>\
                     Availability (item ok): {avail}{ping_link}</div>",
                    d["id"].as_i64().unwrap_or(0),
                    esc(&ap_tooltip(d)),
                    esc(&ap_tooltip(d)),
                    d["id"].as_i64().unwrap_or(0),
                    esc(d["description"].as_str().unwrap_or("")),
                    esc(d["hostname"].as_str().unwrap_or("")),
                    fmt_ms(&d["ping_cur_ms"]),
                    fmt_ms(&d["ping_avg_ms"]),
                    fmt_ms(&d["ping_loss_pct"])
                );
            }
            body.push_str("</div>");
            if sorted.len() > 400 {
                body.push_str("<p>Showing the first 400 devices (down first).</p>");
            }
            body.push_str(
                r##"<script>
let monBusy = false;
async function refreshMonitor() {
  if (monBusy) return; monBusy = true;
  try {
    const resp = await fetch("/api/monitor/status");
    if (!resp.ok) return;
    const data = await resp.json();
    let down = 0;
    const byId = {};
    data.devices.forEach(d => { byId[d.id] = d; if (d.status === "down") down++; });
    document.querySelectorAll(".hostcard[data-device-id]").forEach(card => {
      const d = byId[card.dataset.deviceId];
      if (!d) return;
      card.dataset.status = d.status;
      card.className = "hostcard" + (d.status === "down" ? " down" : d.status === "recovering" ? " recovering" : "");
      const label = {down:"Down", recovering:"Recovering", up:"Normal", unknown:"Unknown"}[d.status];
      card.querySelector(".mstatus").textContent = label;
      const f = v => (v === null || v === undefined) ? "-" : v.toFixed(2);
      card.querySelector(".mcur").textContent = f(d.ping_cur_ms);
      card.querySelector(".mavg").textContent = f(d.ping_avg_ms);
      card.querySelector(".mloss").textContent = f(d.ping_loss_pct);
      const tip = "Advanced Ping\nCurrent avg: " + f(d.ping_cur_ms) + " ms\nMin: " + f(d.ping_min_ms) +
        " ms\nMax: " + f(d.ping_max_ms) + " ms\nDeviation: " + f(d.ping_dev_ms) +
        " ms\nLoss: " + f(d.ping_loss_pct) + " %\nAverage (60 min): " + f(d.ping_avg_ms) +
        " ms\nLast sample: " + (d.ping_ts || "-") + " WIB";
      card.dataset.ap = tip; card.title = tip;
    });
    window.BidaraAlert.setDown(down, "devices");
  } catch (e) { /* keep last state */ } finally { monBusy = false; }
}
refreshMonitor();
setInterval(refreshMonitor, 20000);
</script>"##,
            );
        }
    }
    page("Monitor", "monitor", user_of(&user), &body)
}

// ---------- Graphs uPlot ----------

fn graph_chart_html(
    graph_id: i64,
    range: &str,
    realtime: bool,
    suffix: &str,
    height: u32,
) -> String {
    // Modern gradient card (stats-dev IIX model); rendering logic lives in
    // /assets/bidara-graph.js (uPlot, vendored). `suffix` kept for call-site
    // compatibility; compact thumbnails are the short-height cards.
    let _ = suffix;
    let compact = height <= 160;
    let range_buttons: String = ["1h", "6h", "24h", "7d", "30d", "1y"]
        .iter()
        .map(|r| format!(r#"<button type="button" data-range="{r}">{r}</button>"#))
        .collect();
    let realtime_link = if realtime {
        // Refresh interval picker + visible countdown; the countdown
        // logic lives in bidara-graph.js (realtime cards only).
        let options: String = [5_u32, 10, 15, 30, 60]
            .iter()
            .map(|s| {
                let selected = if *s == 10 { " selected" } else { "" };
                format!(r#"<option value="{s}"{selected}>{s}s</option>"#)
            })
            .collect();
        format!(
            r#"<label class="bg-rt">Refresh <select class="bg-rt-interval" aria-label="Refresh interval">{options}</select></label><span class="bg-countdown" role="timer">Next update in 10s</span>"#
        )
    } else {
        format!(r#"<a class="bg-btn" href="/admin/realtime?graph_id={graph_id}">Realtime</a>"#)
    };
    format!(
        r##"<link rel="stylesheet" href="/assets/uPlot.min.css">
<div class="bg-card{compact_cls}" data-graph-id="{graph_id}" data-range="{range}"
     data-height="{height}" data-compact="{compact_flag}" data-realtime="{realtime_flag}">
  <div class="bg-head">
    <div class="bg-title"><a href="/graphs/{graph_id}">Graph #{graph_id}</a></div>
    <div class="bg-actions">
      <span class="bg-range">{range_buttons}</span>
      {realtime_link}
      <a class="bg-btn bg-export" href="/api/graphs/{graph_id}/export.png?range={range}"
         title="Download PNG report">Export PNG</a>
    </div>
  </div>
  <div class="bg-hint">Drag on the graph to zoom, double-click to reset</div>
  <div class="bg-plot">
    <div class="bg-chart"></div>
    <div class="bg-peak"></div>
    <div class="bg-tooltip"></div>
  </div>
  <div class="bg-empty"><b>No data in this range yet</b><br>
    New graphs appear after the next poller cycle (within a minute);
    traffic counters need two samples for the first rate.</div>
  <div class="bg-legend"></div>
</div>
<script src="/assets/uPlot.iife.min.js"></script>
<script src="/assets/bidara-graph.js"></script>"##,
        compact_cls = if compact { " compact" } else { "" },
        compact_flag = u8::from(compact),
        realtime_flag = u8::from(realtime),
    )
}

pub(crate) async fn graph_visible(db: &PgPool, user: &Option<CurrentUser>, graph_id: i64) -> bool {
    let acl = acl_of(user);
    sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM graphs WHERE id=$1 \
         AND ($2::bigint[] IS NULL OR device_id=ANY($2))",
    )
    .bind(graph_id)
    .bind(&acl)
    .fetch_one(db)
    .await
    .map(|n| n > 0)
    .unwrap_or(false)
}

async fn graph_page(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(id): Path<i64>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let Some(db) = &state.db else {
        return page(
            "Graph",
            "graphs",
            user_of(&user),
            "<p>Database not connected.</p>",
        )
        .into_response();
    };
    if !graph_visible(db, &user, id).await {
        return (
            StatusCode::FORBIDDEN,
            page(
                "Graph",
                "graphs",
                user_of(&user),
                "<div class=\"error\">Graph not found or outside your scope.</div>",
            ),
        )
            .into_response();
    }
    let range = params.get("range").map(String::as_str).unwrap_or("");
    let mut title = format!("Graph #{id}");
    let mut device_line = String::new();
    if let Ok(Some(r)) = sqlx::query(
        "SELECT g.title, COALESCE(d.description,'') AS dev, \
                COALESCE(d.hostname,'') AS host \
         FROM graphs g LEFT JOIN devices d ON d.id=g.device_id WHERE g.id=$1",
    )
    .bind(id)
    .fetch_optional(db)
    .await
    {
        title = r.get::<String, _>("title");
        device_line = format!(
            "<p>Device: {} ({}) — <a href=\"/graphs\">all graphs</a> | \
             <a href=\"/api/graphs/{id}/series?range=24h\">CSV/JSON</a> | \
             <a href=\"/admin/realtime?graph_id={id}\">Realtime</a></p>",
            esc(&r.get::<String, _>("dev")),
            esc(&r.get::<String, _>("host"))
        );
    }
    if let Some(msg) = params.get("msg") {
        device_line = format!("<div class=\"notice\">{}</div>{device_line}", esc(msg));
    }
    // Checklist kapasitas upstream (watchlist yang sama dengan menu Reports).
    device_line.push_str(
        &reports::watch_form_html(db, &user, id, &title, false, &format!("/graphs/{id}")).await,
    );
    // Detail 5 tumpuk seperti Cacti: Hourly..Yearly. Bila range
    // dipilih eksplisit, tampilkan satu chart rentang itu.
    let body = if range.is_empty() {
        let mut b = device_line;
        for (label, rng, suffix) in [
            ("Hourly (1 hour)", "1h", "h"),
            ("Daily (24 hours)", "24h", "d"),
            ("Weekly (7 days)", "7d", "w"),
            ("Monthly (30 days)", "30d", "m"),
            ("Yearly (1 year)", "1y", "y"),
        ] {
            let _ = write!(
                b,
                "<h2>{label}</h2>{}",
                graph_chart_html(id, rng, false, suffix, 220)
            );
        }
        b
    } else {
        let spec = graph::range_spec(range);
        format!(
            "{device_line}{}",
            graph_chart_html(id, spec.name, false, "", 360)
        )
    };
    page(&title, "graphs", user_of(&user), &body).into_response()
}

/// Baris description port kecil di bawah judul graph; kosong bila
/// description kosong atau sama persis dengan judul.
fn graph_desc_html(title: &str, desc: Option<&str>) -> String {
    let Some(d) = desc.map(str::trim).filter(|d| !d.is_empty() && *d != title) else {
        return String::new();
    };
    format!(
        "<div class=\"graph-desc\" title=\"{}\">{}</div>",
        esc(d),
        esc(d)
    )
}

/// Subquery description port graph: data source pertama (via
/// graph_items -> series) yang port_description-nya terisi.
const PORT_DESC_SQL: &str = "COALESCE(NULLIF(g.manual_description,''), \
     (SELECT ds.port_description FROM graph_items gi \
     JOIN series s ON s.id=gi.series_id \
     JOIN data_sources ds ON ds.id=s.data_source_id \
     WHERE gi.graph_id=g.id AND COALESCE(ds.port_description,'')<>'' \
     ORDER BY gi.sequence, gi.id LIMIT 1))";

/// Nomor halaman dari query `page` (1-based, minimal 1).
fn page_param(params: &HashMap<String, String>) -> i64 {
    params
        .get("page")
        .and_then(|v| v.parse::<i64>().ok())
        .filter(|p| *p >= 1)
        .unwrap_or(1)
}

/// Navigasi pagination: Prev/Next + "Page X of Y — showing A-B of N".
/// `keep` = pasangan query yang dipertahankan di link (q/device_id/dll).
fn pagination_html(
    base: &str,
    keep: &[(&str, String)],
    page: i64,
    per_page: i64,
    total: i64,
) -> String {
    let pages = if total <= 0 {
        1
    } else {
        (total + per_page - 1) / per_page
    };
    let page = page.min(pages).max(1);
    let from = if total == 0 {
        0
    } else {
        (page - 1) * per_page + 1
    };
    let to = (page * per_page).min(total);
    let link = |p: i64, label: &str| -> String {
        let mut qs: Vec<String> = keep
            .iter()
            .filter(|(_, v)| !v.is_empty())
            .map(|(k, v)| format!("{k}={}", urlencode(v)))
            .collect();
        qs.push(format!("page={p}"));
        format!("<a href=\"{base}?{}\"> {label}</a>", qs.join("&amp;")).replace("> ", ">")
    };
    let prev = if page > 1 {
        link(page - 1, "&laquo; Prev")
    } else {
        "<span>&laquo; Prev</span>".to_owned()
    };
    let next = if page < pages {
        link(page + 1, "Next &raquo;")
    } else {
        "<span>Next &raquo;</span>".to_owned()
    };
    format!(
        "<div class=\"pagination\">{prev} Page {page} of {pages} — showing {from}-{to} of {total} {next}</div>"
    )
}

async fn graphs_page(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Query(params): Query<HashMap<String, String>>,
) -> Html<String> {
    let q = params.get("q").cloned().unwrap_or_default();
    let device_id: Option<i64> = params.get("device_id").and_then(|v| v.parse().ok());
    let tree_id: Option<i64> = params.get("tree_id").and_then(|v| v.parse().ok());
    let page_no = page_param(&params);
    // Item tree terpilih: untuk panel kiri + filter graph kanan.
    let mut tree_graph_ids: Option<Vec<i64>> = None;
    let mut tree_device_ids: Vec<i64> = Vec::new();
    let mut body = String::from("<div style=\"display:flex;gap:10px\">");
    // Tree kiri ~230px.
    body.push_str("<div class=\"tree\"><b>Graph Trees</b> <span class=\"tree-mode\">mode tree</span><ul class=\"gtree gtree-root\">");
    if let Some(db) = &state.db {
        let tree_acl: Option<Vec<i64>> = user
            .as_ref()
            .and_then(|u| u.tree_acl.as_ref().map(|s| s.iter().copied().collect()));
        if let Ok(trees) = sqlx::query(
            "SELECT id, name, sort_type FROM graph_trees \
             WHERE ($1::bigint[] IS NULL OR id=ANY($1)) ORDER BY name LIMIT 100",
        )
        .bind(&tree_acl)
        .fetch_all(db)
        .await
        {
            if trees.is_empty() {
                body.push_str(
                    "<li class=\"gtree-empty\"><span class=\"gtree-node\">Belum ada graph tree — buat di menu Graph Trees</span></li>",
                );
            }
            for t in &trees {
                let tid: i64 = t.get("id");
                let _ = write!(
                    body,
                    "<li class=\"gtree-item gtree-root-item\"><a class=\"gtree-node gtree-tree{}\" href=\"/graphs?tree_id={tid}\"><span class=\"gtree-ico\">&#9656;</span>{}</a>",
                    if tree_id == Some(tid) { " active" } else { "" },
                    esc(&t.get::<String, _>("name"))
                );
                if tree_id == Some(tid) {
                    let items = trees::load_items(db, tid).await;
                    let mut nodes = trees::build_tree(&items);
                    trees::sort_nodes(&mut nodes, t.get::<i16, _>("sort_type"));
                    let acl = acl_of(&user);
                    fn render_left(
                        nodes: &[trees::TreeNode],
                        acl: &Option<Vec<i64>>,
                        graph_ids: &mut Vec<i64>,
                        device_ids: &mut Vec<i64>,
                        body: &mut String,
                    ) {
                        // Mode tree: <ul> bersarang, garis putus-putus
                        // penghubung parent-child digambar CSS .gtree.
                        let visible: Vec<&trees::TreeNode> = nodes
                            .iter()
                            .filter(|node| match (acl, node.item.acl_device()) {
                                (Some(set), Some(dev)) => set.contains(&dev),
                                _ => true,
                            })
                            .collect();
                        if visible.is_empty() {
                            return;
                        }
                        body.push_str("<ul class=\"gtree\">");
                        for node in visible {
                            let item = &node.item;
                            if let Some(gid) = item.graph_id {
                                graph_ids.push(gid);
                            }
                            if let Some(did) = item.device_id {
                                device_ids.push(did);
                            }
                            body.push_str("<li class=\"gtree-item\">");
                            match (item.graph_id, item.device_id) {
                                (Some(gid), _) => {
                                    let _ = write!(
                                        body,
                                        "<a class=\"gtree-node gtree-graph\" href=\"/graphs/{gid}\"><span class=\"gtree-ico\">&#9636;</span>{}</a>",
                                        esc(&item.label)
                                    );
                                }
                                (None, Some(did)) => {
                                    let _ = write!(
                                        body,
                                        "<a class=\"gtree-node gtree-device\" href=\"/graphs?device_id={did}\"><span class=\"gtree-ico\">&#9673;</span>{}</a>",
                                        esc(&item.label)
                                    );
                                }
                                _ => {
                                    let _ = write!(
                                        body,
                                        "<span class=\"gtree-node gtree-header\"><span class=\"gtree-ico\">&#9656;</span>{}</span>",
                                        esc(&item.label)
                                    );
                                }
                            }
                            render_left(&node.children, acl, graph_ids, device_ids, body);
                            body.push_str("</li>");
                        }
                        body.push_str("</ul>");
                    }
                    let mut gids = Vec::new();
                    render_left(&nodes, &acl, &mut gids, &mut tree_device_ids, &mut body);
                    tree_graph_ids = Some(gids);
                }
                body.push_str("</li>");
            }
        }
    }
    body.push_str("</ul></div><div style=\"flex:1;min-width:0\">");
    let hidden_ctx = format!(
        "{}{}",
        device_id
            .map(|d| format!("<input type=\"hidden\" name=\"device_id\" value=\"{d}\">"))
            .unwrap_or_default(),
        tree_id
            .map(|t| format!("<input type=\"hidden\" name=\"tree_id\" value=\"{t}\">"))
            .unwrap_or_default()
    );
    let _ = write!(
        body,
        "<form method=\"get\" class=\"filterbar\">{hidden_ctx}\
         <label>Search <input name=\"q\" value=\"{}\"></label>\
         <label>Graph <select><option>Preview</option></select></label>\
         <label>Columns <select><option>2</option></select></label>\
         <label>Thumbnails <input type=\"checkbox\" checked></label>\
         <label>Refresh <select><option>Never</option></select></label>\
         <label>Timespan <select><option>Last Day</option></select></label>\
         <input type=\"submit\" value=\"Go\"> <a class=\"btn-clear\" href=\"/graphs\">Clear</a></form>",
        esc(&q)
    );
    match &state.db {
        None => body.push_str("<p><b>Database not connected.</b></p>"),
        Some(db) => {
            let acl = acl_of(&user);
            // Client yang meminta device di luar ACL: kosong.
            let device_ok = match (&acl, device_id) {
                (Some(set), Some(d)) => set.contains(&d),
                _ => true,
            };
            let pattern = format!("%{q}%");
            // Tree terpilih: hanya graph item tree + graph device
            // item tree (ACL client tetap berlaku di $1).
            let tree_filter = tree_graph_ids
                .as_ref()
                .map(|gids| (gids.clone(), tree_device_ids.clone()));
            // Pagination beneran: tanpa ini graph ber-ID besar
            // (mis. MX204 mulai ID 256) tidak pernah tampil di
            // daftar umum/tree karena LIMIT 60 pertama saja.
            const PER_PAGE: i64 = 60;
            let total: i64 = if device_ok {
                sqlx::query_scalar(
                    "SELECT count(*) FROM graphs g \
                     WHERE ($1::bigint[] IS NULL OR g.device_id=ANY($1)) \
                       AND ($2::bigint IS NULL OR g.device_id=$2) \
                       AND g.title ILIKE $3 \
                       AND ($4::bigint[] IS NULL OR g.id=ANY($4) \
                            OR g.device_id=ANY($5))",
                )
                .bind(&acl)
                .bind(device_id)
                .bind(&pattern)
                .bind(tree_filter.as_ref().map(|(g, _)| g.clone()))
                .bind(tree_filter.as_ref().map(|(_, d)| d.clone()))
                .fetch_one(db)
                .await
                .unwrap_or(0)
            } else {
                0
            };
            let pages = ((total + PER_PAGE - 1) / PER_PAGE).max(1);
            let page_no = page_no.min(pages);
            let recs = if device_ok {
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "SELECT g.id, g.title, COALESCE(d.description,'') AS dev, \
                         {PORT_DESC_SQL} AS pdesc \
                     FROM graphs g LEFT JOIN devices d ON d.id=g.device_id \
                     WHERE ($1::bigint[] IS NULL OR g.device_id=ANY($1)) \
                       AND ($2::bigint IS NULL OR g.device_id=$2) \
                       AND g.title ILIKE $3 \
                       AND ($4::bigint[] IS NULL OR g.id=ANY($4) \
                            OR g.device_id=ANY($5)) \
                     ORDER BY g.id LIMIT $6 OFFSET $7"
                )))
                .bind(&acl)
                .bind(device_id)
                .bind(&pattern)
                .bind(tree_filter.as_ref().map(|(g, _)| g.clone()))
                .bind(tree_filter.as_ref().map(|(_, d)| d.clone()))
                .bind(PER_PAGE)
                .bind((page_no - 1) * PER_PAGE)
                .fetch_all(db)
                .await
                .unwrap_or_default()
            } else {
                Vec::new()
            };
            body.push_str("<div class=\"graphgrid\">");
            for (i, r) in recs.iter().take(12).enumerate() {
                let gid: i64 = r.get("id");
                let watch = reports::watch_form_html(
                    db,
                    &user,
                    gid,
                    &r.get::<String, _>("title"),
                    true,
                    "/graphs",
                )
                .await;
                let _ = write!(
                    body,
                    "<div class=\"graphcard\">{}\
                     <div style=\"color:#64748b;font-size:11px;padding:2px 4px\">{}</div>{watch}</div>",
                    graph_chart_html(gid, "24h", false, &format!("t{i}"), 140),
                    esc(&r.get::<String, _>("dev"))
                );
            }
            body.push_str("</div>");
            body.push_str(
                "<table class=\"data\"><tr><th>ID</th><th>Graph Title</th><th>Device</th><th></th></tr>",
            );
            for r in &recs {
                let gid: i64 = r.get("id");
                let title = r.get::<String, _>("title");
                let desc = graph_desc_html(&title, r.get::<Option<String>, _>("pdesc").as_deref());
                let _ = write!(
                    body,
                    "<tr><td>{gid}</td><td><a href=\"/graphs/{gid}\">{}</a>{desc}</td><td>{}</td>\
                     <td><input type=\"checkbox\" name=\"graph\" value=\"{gid}\"></td></tr>",
                    esc(&title),
                    esc(&r.get::<String, _>("dev"))
                );
            }
            body.push_str("</table>");
            body.push_str(&pagination_html(
                "/graphs",
                &[
                    ("q", q.clone()),
                    (
                        "device_id",
                        device_id.map(|d| d.to_string()).unwrap_or_default(),
                    ),
                    (
                        "tree_id",
                        tree_id.map(|t| t.to_string()).unwrap_or_default(),
                    ),
                ],
                page_no,
                PER_PAGE,
                total,
            ));
            body.push_str(
                "<div class=\"pagination\">thumbnails for the first 12 graphs on this page</div>",
            );
        }
    }
    body.push_str("</div></div>");
    page("Graph View", "graphs", user_of(&user), &body)
}

async fn graph_series_api(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(id): Path<i64>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let spec = graph::range_spec(params.get("range").map(String::as_str).unwrap_or("1h"));
    match fetch_graph_response(&state, &user, id, spec).await {
        Ok(resp) => Json(resp).into_response(),
        Err(resp) => resp,
    }
}

/// Ambil data graph (ACL dicek pemanggil untuk export; di sini juga).
pub(crate) async fn fetch_graph_response(
    state: &AppState,
    user: &Option<CurrentUser>,
    id: i64,
    spec: graph::RangeSpec,
) -> Result<graph::GraphResponse, Response> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    fetch_graph_response_at(state, user, id, spec, now).await
}

/// Varian dengan ujung jendela eksplisit (API eksternal from/to).
pub(crate) async fn fetch_graph_response_at(
    state: &AppState,
    user: &Option<CurrentUser>,
    id: i64,
    spec: graph::RangeSpec,
    end_ts: i64,
) -> Result<graph::GraphResponse, Response> {
    let now = end_ts;
    let empty = |title: String| graph::build_response(id, title, spec, now, &[], &HashMap::new());
    let Some(db) = &state.db else {
        return Ok(empty(format!("Graph #{id}")));
    };
    if !graph_visible(db, user, id).await {
        return Err((StatusCode::FORBIDDEN, "graph out of scope").into_response());
    }
    let (title, swap_in_out, port_description): (String, bool, Option<String>) =
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT g.title, g.swap_in_out, {PORT_DESC_SQL} AS pdesc \
             FROM graphs g WHERE g.id=$1"
        )))
        .bind(id)
        .fetch_optional(db)
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| (format!("Graph #{id}"), false, None));
    let item_rows = sqlx::query(
        "SELECT gi.series_id, gi.item_type, gi.color_hex, gi.text_format, \
                s.name AS series_name, c.items AS cdef_items \
         FROM graph_items gi \
         JOIN series s ON s.id = gi.series_id \
         LEFT JOIN cdefs c ON c.id = gi.cdef_id \
         WHERE gi.graph_id=$1 AND gi.item_type IN (4,5,6,7,8) \
         ORDER BY gi.sequence, gi.id",
    )
    .bind(id)
    .fetch_all(db)
    .await
    .unwrap_or_default();
    let mut items: Vec<graph::GraphItemDef> = Vec::new();
    for r in item_rows {
        let item = graph::GraphItemDef {
            series_id: r.get("series_id"),
            series_name: r
                .get::<Option<String>, _>("series_name")
                .unwrap_or_default(),
            item_type: r.get("item_type"),
            color_hex: r.get("color_hex"),
            text_format: r.get("text_format"),
            cdef_items: r.get("cdef_items"),
        };
        let dup = items.iter().any(|i: &graph::GraphItemDef| {
            i.series_id == item.series_id
                && i.cdef_items == item.cdef_items
                && i.text_format == item.text_format
        });
        if !dup {
            items.push(item);
        }
    }
    if items.is_empty() {
        let mut resp = empty(title);
        resp.port_description = port_description;
        return Ok(resp);
    }
    let mut series_ids: Vec<i64> = Vec::new();
    for item in &items {
        if !series_ids.contains(&item.series_id) {
            series_ids.push(item.series_id);
        }
    }
    let from = now - spec.span_secs - spec.bucket_secs;
    // Selalu time_bucket ke bucket_secs yang diminta: aggregate
    // 5m/1h/1d bisa di-downsample ke step lebih besar (API eksternal),
    // dan jendela historis dibatasi ts < end+bucket.
    let sql = match spec.source {
        "raw" => {
            "SELECT series_id, \
                    extract(epoch FROM time_bucket(make_interval(secs => $3), ts))::bigint AS bucket, \
                    avg(rate) AS v \
             FROM metric_samples \
             WHERE series_id = ANY($1) AND ts >= to_timestamp($2) \
               AND ts < to_timestamp($4) AND rate IS NOT NULL \
             GROUP BY series_id, bucket"
        }
        "metric_5m" => {
            "SELECT series_id, \
                    extract(epoch FROM time_bucket(make_interval(secs => $3), bucket))::bigint AS bucket, \
                    avg(avg_rate) AS v \
             FROM metric_5m WHERE series_id = ANY($1) AND bucket >= to_timestamp($2) \
               AND bucket < to_timestamp($4) \
             GROUP BY series_id, bucket"
        }
        "metric_1h" => {
            "SELECT series_id, \
                    extract(epoch FROM time_bucket(make_interval(secs => $3), bucket))::bigint AS bucket, \
                    avg(avg_rate) AS v \
             FROM metric_1h WHERE series_id = ANY($1) AND bucket >= to_timestamp($2) \
               AND bucket < to_timestamp($4) \
             GROUP BY series_id, bucket"
        }
        _ => {
            "SELECT series_id, \
                    extract(epoch FROM time_bucket(make_interval(secs => $3), bucket))::bigint AS bucket, \
                    avg(avg_rate) AS v \
             FROM metric_1d WHERE series_id = ANY($1) AND bucket >= to_timestamp($2) \
               AND bucket < to_timestamp($4) \
             GROUP BY series_id, bucket"
        }
    };
    let query = sqlx::query(sql)
        .bind(&series_ids)
        .bind(from)
        .bind(spec.bucket_secs as f64)
        .bind(now + spec.bucket_secs);
    let rows = query.fetch_all(db).await.unwrap_or_default();
    let mut values: HashMap<i64, HashMap<i64, f64>> = HashMap::new();
    for r in rows {
        if let Some(v) = r.get::<Option<f64>, _>("v") {
            values
                .entry(r.get("series_id"))
                .or_default()
                .insert(r.get("bucket"), v);
        }
    }
    let mut resp = graph::build_response(id, title, spec, now, &items, &values);
    resp.port_description = port_description;
    if swap_in_out {
        graph::apply_swap_in_out(&mut resp);
    }
    Ok(resp)
}

/// Toggle Swap Download/Upload per graph (Graph Management).
/// Permission graph_management.edit + ACL + audit; data mentah utuh.
async fn graph_swap_submit(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(id): Path<i64>,
    headers: axum::http::HeaderMap,
    body: String,
) -> Response {
    if !user
        .as_ref()
        .is_some_and(|u| u.can("graph_management.edit"))
    {
        return (StatusCode::FORBIDDEN, "graph_management.edit required").into_response();
    }
    let Some(db) = &state.db else {
        return (StatusCode::SERVICE_UNAVAILABLE, "database not connected").into_response();
    };
    if !graph_visible(db, &user, id).await {
        return (StatusCode::FORBIDDEN, "graph out of scope").into_response();
    }
    let q = body
        .split('&')
        .find_map(|kv| kv.strip_prefix("q="))
        .map(|v| v.replace('+', " "))
        .unwrap_or_default();
    let new_val: Option<bool> = sqlx::query_scalar(
        "UPDATE graphs SET swap_in_out = NOT swap_in_out WHERE id=$1 RETURNING swap_in_out",
    )
    .bind(id)
    .fetch_optional(db)
    .await
    .ok()
    .flatten();
    let Some(new_val) = new_val else {
        return (StatusCode::NOT_FOUND, "graph not found").into_response();
    };
    auth::audit(
        db,
        user.as_ref(),
        "",
        "graph_swap_in_out",
        &format!("graph {id} swap_in_out={new_val}"),
        &client_ip(&headers),
    )
    .await;
    let msg = if new_val {
        format!("Graph {id}: Download/Upload swapped")
    } else {
        format!("Graph {id}: Download/Upload back to normal")
    };
    axum::response::Redirect::to(&format!(
        "/admin/graphs?q={}&msg={}",
        urlencoding(&q),
        urlencoding(&msg)
    ))
    .into_response()
}

fn urlencoding(v: &str) -> String {
    v.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Export PNG report server-side. Wajib login + graphs.view (middleware)
/// + ACL client via graph_visible (403 di luar scope).
async fn graph_export_png(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(id): Path<i64>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let spec = graph::range_spec(params.get("range").map(String::as_str).unwrap_or("24h"));
    let resp = match fetch_graph_response(&state, &user, id, spec).await {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let (device, exported_wib) = match &state.db {
        Some(db) => {
            let dev: String = sqlx::query_scalar(
                "SELECT COALESCE(d.description,'bidara') FROM graphs g                  LEFT JOIN devices d ON d.id=g.device_id WHERE g.id=$1",
            )
            .bind(id)
            .fetch_optional(db)
            .await
            .ok()
            .flatten()
            .unwrap_or_else(|| "bidara".to_string());
            let ts: String = sqlx::query_scalar(
                "SELECT to_char(now() AT TIME ZONE 'Asia/Jakarta', 'YYYY-MM-DD HH24:MI:SS')",
            )
            .fetch_one(db)
            .await
            .unwrap_or_default();
            (dev, ts)
        }
        None => ("bidara".to_string(), String::new()),
    };
    let range_label = match spec.name {
        "1h" => "Last 1 hour",
        "6h" => "Last 6 hours",
        "24h" => "Last 24 hours",
        "7d" => "Last 7 days",
        "30d" => "Last 30 days",
        _ => "Last 1 year",
    };
    match export_png::render_graph_png(&resp, &resp.unit.clone(), range_label, &exported_wib) {
        Ok(png) => {
            let stamp = exported_wib.replace(['-', ':', ' '], "");
            let stamp = if stamp.len() >= 12 {
                format!("{}-{}", &stamp[..8], &stamp[8..12])
            } else {
                stamp
            };
            let filename = format!(
                "{}-{}-{}-{}.png",
                slug(&device),
                slug(&resp.title),
                spec.name,
                stamp
            );
            (
                [
                    (axum::http::header::CONTENT_TYPE, "image/png".to_string()),
                    (
                        axum::http::header::CONTENT_DISPOSITION,
                        format!("attachment; filename=\"{filename}\""),
                    ),
                ],
                png,
            )
                .into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("PNG export failed: {e}"),
        )
            .into_response(),
    }
}

fn slug(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
    }
    let out = out.trim_matches('-').to_string();
    if out.is_empty() {
        "graph".to_string()
    } else {
        out.chars().take(60).collect()
    }
}

async fn realtime_page(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Query(params): Query<HashMap<String, String>>,
) -> Html<String> {
    let graph_id: i64 = params
        .get("graph_id")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let graph_id = if graph_id > 0 {
        graph_id
    } else {
        default_graph_id(&state, &user).await
    };
    let body = format!(
        "<p>Native Realtime feature (formerly the realtime plugin) — live. \
         Pick a refresh interval; the counter counts down and the graph \
         updates at zero, then repeats.</p>\
         <form method=\"get\" class=\"filterbar\"><label>Graph ID \
         <input name=\"graph_id\" value=\"{graph_id}\" size=\"8\"></label> \
         <input type=\"submit\" value=\"Go\"></form>{}",
        graph_chart_html(graph_id, "1h", true, "", 360)
    );
    page("Realtime Graphs", "graphs", user_of(&user), &body)
}

async fn default_graph_id(state: &AppState, user: &Option<CurrentUser>) -> i64 {
    if let Some(db) = &state.db {
        let acl = acl_of(user);
        if let Ok(Some(id)) = sqlx::query_scalar::<_, i64>(
            "SELECT g.id FROM graphs g JOIN graph_items gi ON gi.graph_id=g.id \
             JOIN metric_samples ms ON ms.series_id=gi.series_id \
             WHERE gi.item_type IN (4,5,7,8) \
               AND ($1::bigint[] IS NULL OR g.device_id=ANY($1)) \
             GROUP BY g.id ORDER BY g.id LIMIT 1",
        )
        .bind(&acl)
        .fetch_optional(db)
        .await
        {
            return id;
        }
    }
    1
}

// ---------- Halaman list generik pola Cacti ----------

/// Pola ILIKE aman untuk search list: escape %, _ dan backslash.
fn search_pattern(q: &str) -> String {
    let mut out = String::from("%");
    for c in q.chars() {
        if matches!(c, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('%');
    out
}

/// Bungkus SQL list dengan filter search pada seluruh kolom tampil
/// (representasi teks baris). Placeholder pola sesudah bind ACL bila
/// ada. Saat search aktif LIMIT bawaan dilepas supaya hasil tidak
/// terpotong halaman pertama, lalu dibatasi 500 baris hasil filter.
fn table_search_sql(sql: &str, acl_bind: bool, q: &str) -> String {
    let placeholder = if acl_bind { "$2" } else { "$1" };
    let base = sql.trim().trim_end_matches(';');
    let base = if q.is_empty() {
        base.to_owned()
    } else if let Some(idx) = base.to_ascii_uppercase().rfind(" LIMIT ") {
        let tail = &base[idx + 7..];
        if !tail.is_empty() && tail.chars().all(|c| c.is_ascii_digit()) {
            base[..idx].to_owned()
        } else {
            base.to_owned()
        }
    } else {
        base.to_owned()
    };
    format!(
        "SELECT * FROM ({base}) AS bidara_list \
         WHERE {placeholder}::text = '%%' OR bidara_list::text ILIKE {placeholder} ESCAPE '\' \
         LIMIT 500"
    )
}

#[allow(clippy::too_many_arguments)]
async fn table_page(
    state: &AppState,
    user: &Option<CurrentUser>,
    title: &str,
    tab: &str,
    intro: &str,
    headers: &[&str],
    sql: &str,
    acl_bind: bool,
    path: &str,
    q: &str,
    bulk_entity: Option<&str>,
    msg: Option<&str>,
) -> Html<String> {
    let q = q.trim();
    let mut body = format!(
        "<form method=\"get\" action=\"{path}\" class=\"filterbar\"><label>Search \
         <input name=\"q\" value=\"{}\"></label><input type=\"submit\" value=\"Go\"> \
         <a class=\"btn-clear\" href=\"{path}\">Clear</a></form><p>{intro}</p>",
        esc(q)
    );
    if let Some(msg) = msg {
        let _ = write!(body, "<div class=\"notice\">{}</div>", esc(msg));
    }
    match &state.db {
        None => body.push_str("<p><b>Database not connected.</b></p>"),
        Some(db) => {
            let acl = acl_of(user);
            let mut query = sqlx::query(sqlx::AssertSqlSafe(table_search_sql(sql, acl_bind, q)));
            if acl_bind {
                query = query.bind(&acl);
            }
            query = query.bind(search_pattern(q));
            match query.fetch_all(db).await {
                Ok(recs) => {
                    let spec = bulk_entity.and_then(bulk::spec);
                    let can_delete = spec
                        .as_ref()
                        .is_some_and(|sp| user.as_ref().is_some_and(|u| u.can(sp.permission)));
                    if let Some(sp) = &spec {
                        let _ = write!(
                            body,
                            "<form method=\"post\" action=\"/admin/{}/bulk\">\
                             <input type=\"hidden\" name=\"q\" value=\"{}\">",
                            sp.entity,
                            esc(q)
                        );
                    }
                    body.push_str("<table class=\"data\"><tr>");
                    for h in headers {
                        let _ = write!(body, "<th>{} **</th>", esc(h));
                    }
                    if spec.is_some() {
                        body.push_str("<th></th>");
                    }
                    body.push_str("</tr>");
                    for r in &recs {
                        body.push_str("<tr>");
                        for idx in 0..headers.len() {
                            let v: String = r
                                .try_get::<Option<String>, _>(idx)
                                .ok()
                                .flatten()
                                .or_else(|| {
                                    r.try_get::<Option<i64>, _>(idx)
                                        .ok()
                                        .flatten()
                                        .map(|x| x.to_string())
                                })
                                .unwrap_or_default();
                            let _ = write!(body, "<td>{}</td>", esc(&v));
                        }
                        if spec.is_some() {
                            // Kolom ID selalu indeks 1 pada halaman entitas.
                            let id: i64 = r.try_get(1).unwrap_or_default();
                            let _ = write!(
                                body,
                                "<td><input type=\"checkbox\" name=\"item\" value=\"{id}\"{}></td>",
                                if can_delete { "" } else { " disabled" }
                            );
                        }
                        body.push_str("</tr>");
                    }
                    body.push_str("</table>");
                    let _ = write!(
                        body,
                        "<div class=\"pagination\">{} rows{}</div>",
                        recs.len(),
                        if q.is_empty() {
                            String::new()
                        } else {
                            format!(" matching search \"{}\"", esc(q))
                        }
                    );
                    if let Some(sp) = &spec {
                        let _ = write!(
                            body,
                            "<div class=\"bulkbar\">Choose an action: \
                             <select name=\"action\"><option value=\"delete\">Delete</option></select> \
                             <input type=\"submit\" value=\"Go\"{}> {} &nbsp; Select All \
                             <input type=\"checkbox\"{} onclick=\"var c=this.checked;\
                             this.form.querySelectorAll('input[name=item]').forEach(function(b){{b.checked=c}})\">\
                             </div></form>",
                            if can_delete { "" } else { " disabled" },
                            if can_delete {
                                "(bulk action for checked items; in-use items are skipped)"
                            } else {
                                "(delete requires permission)"
                            },
                            if can_delete { "" } else { " disabled" }
                        );
                        let _ = sp;
                    }
                }
                Err(e) => {
                    let _ = write!(body, "<p>Query failed: {}</p>", esc(&e.to_string()));
                }
            }
        }
    }
    page(title, tab, user_of(user), &body)
}

async fn graph_management_page(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Query(params): Query<HashMap<String, String>>,
) -> Html<String> {
    let q = params.get("q").map_or("", String::as_str).trim().to_owned();
    let device_id: Option<i64> = params.get("device_id").and_then(|v| v.parse().ok());
    let page_no = page_param(&params);
    let can_delete = user
        .as_ref()
        .is_some_and(|u| u.can("graph_management.delete"));
    let can_edit = user
        .as_ref()
        .is_some_and(|u| u.can("graph_management.edit"));
    let mut body = format!(
        "<form method=\"get\" action=\"/admin/graphs\" class=\"filterbar\">{}\
         <label>Search \
         <input name=\"q\" value=\"{}\"></label><input type=\"submit\" value=\"Go\"> \
         <a class=\"btn-clear\" href=\"/admin/graphs\">Clear</a></form>\
         <p>Graphs stored in PostgreSQL, rendered with uPlot from TimescaleDB \
         (no RRD). <a href=\"/admin/aggregate\">Aggregate graphs</a> are native; \
         the aggregate builder comes in stage 4.</p>",
        device_id
            .map(|d| format!("<input type=\"hidden\" name=\"device_id\" value=\"{d}\">"))
            .unwrap_or_default(),
        esc(&q)
    );
    if let Some(msg) = params.get("msg") {
        let _ = write!(body, "<div class=\"notice\">{}</div>", esc(msg));
    }
    match &state.db {
        None => body.push_str("<p><b>Database not connected.</b></p>"),
        Some(db) => {
            // Pagination beneran (dulu LIMIT 200 pertama saja,
            // graph ID >200 tidak pernah tampil tanpa search).
            const PER_PAGE: i64 = 200;
            let acl = acl_of(&user);
            let pattern = search_pattern(&q);
            let total: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM graphs g \
                 LEFT JOIN graph_templates gt ON gt.id=g.graph_template_id \
                 LEFT JOIN devices d ON d.id=g.device_id \
                 WHERE ($1::bigint[] IS NULL OR g.device_id=ANY($1)) \
                   AND ($2::bigint IS NULL OR g.device_id=$2) \
                   AND ($3::text='%%' OR g.title ILIKE $3 ESCAPE '\\' \
                        OR COALESCE(gt.name,'') ILIKE $3 ESCAPE '\\' \
                        OR COALESCE(d.description,'') ILIKE $3 ESCAPE '\\' \
                        OR g.id::text ILIKE $3 ESCAPE '\\')",
            )
            .bind(&acl)
            .bind(device_id)
            .bind(&pattern)
            .fetch_one(db)
            .await
            .unwrap_or(0);
            let pages = ((total + PER_PAGE - 1) / PER_PAGE).max(1);
            let page_no = page_no.min(pages);
            let recs = sqlx::query(sqlx::AssertSqlSafe(format!(
                "SELECT g.title, g.id, g.swap_in_out, COALESCE(gt.name,'') AS tpl, \
                 {PORT_DESC_SQL} AS pdesc, \
                 COALESCE(d.description,'') AS dev \
                 FROM graphs g LEFT JOIN graph_templates gt ON gt.id=g.graph_template_id \
                 LEFT JOIN devices d ON d.id=g.device_id \
                 WHERE ($1::bigint[] IS NULL OR g.device_id=ANY($1)) \
                   AND ($2::bigint IS NULL OR g.device_id=$2) \
                   AND ($3::text='%%' OR g.title ILIKE $3 ESCAPE '\\' \
                        OR COALESCE(gt.name,'') ILIKE $3 ESCAPE '\\' \
                        OR COALESCE(d.description,'') ILIKE $3 ESCAPE '\\' \
                        OR g.id::text ILIKE $3 ESCAPE '\\') \
                 ORDER BY g.id LIMIT $4 OFFSET $5"
            )))
            .bind(&acl)
            .bind(device_id)
            .bind(&pattern)
            .bind(PER_PAGE)
            .bind((page_no - 1) * PER_PAGE)
            .fetch_all(db)
            .await
            .unwrap_or_default();
            body.push_str("<form method=\"post\" action=\"/admin/graphs/bulk\">");
            let _ = write!(
                body,
                "<input type=\"hidden\" name=\"q\" value=\"{}\">",
                esc(&q)
            );
            body.push_str(
                "<table class=\"data\"><tr><th>Graph Title **</th><th>ID **</th>\
                 <th>Template Name **</th><th>Host Description **</th>\
                 <th>Swap DL/UL</th><th></th></tr>",
            );
            for r in &recs {
                let id: i64 = r.try_get("id").unwrap_or_default();
                let swapped: bool = r.try_get("swap_in_out").unwrap_or(false);
                let title = r.try_get::<String, _>("title").unwrap_or_default();
                let desc = graph_desc_html(
                    &title,
                    r.try_get::<Option<String>, _>("pdesc")
                        .ok()
                        .flatten()
                        .as_deref(),
                );
                let _ = write!(
                    body,
                    "<tr><td>{}{desc}</td><td>{id}</td><td>{}</td><td>{}</td>\
                     <td><button type=\"submit\" form=\"swap-{id}\"{}>{}</button></td>\
                     <td><input type=\"checkbox\" name=\"graph\" value=\"{id}\"{}></td></tr>",
                    esc(&title),
                    esc(&r.try_get::<String, _>("tpl").unwrap_or_default()),
                    esc(&r.try_get::<String, _>("dev").unwrap_or_default()),
                    if can_edit { "" } else { " disabled" },
                    if swapped { "Swapped \u{21c4}" } else { "Swap" },
                    if can_delete { "" } else { " disabled" }
                );
            }
            body.push_str("</table>");
            let swap_forms: String = recs
                .iter()
                .map(|r| {
                    let gid: i64 = r.try_get("id").unwrap_or_default();
                    format!(
                        "<form id=\"swap-{gid}\" method=\"post\" \
                         action=\"/admin/graphs/{gid}/swap\">\
                         <input type=\"hidden\" name=\"q\" value=\"{}\"></form>",
                        esc(&q)
                    )
                })
                .collect();
            body.push_str(&pagination_html(
                "/admin/graphs",
                &[
                    ("q", q.clone()),
                    (
                        "device_id",
                        device_id.map(|d| d.to_string()).unwrap_or_default(),
                    ),
                ],
                page_no,
                PER_PAGE,
                total,
            ));
            let _ = write!(
                body,
                "<div class=\"pagination\">{} rows on this page{}</div>\
                 <div class=\"bulkbar\">Choose an action: \
                 <select name=\"action\"><option value=\"delete\">Delete</option></select> \
                 <input type=\"submit\" value=\"Go\"{}> \
                 {} &nbsp; Select All \
                 <input type=\"checkbox\" id=\"graph-select-all\"{}></div></form>{swap_forms}\
                 <script>(function(){{var a=document.getElementById('graph-select-all');\
                 if(a){{a.addEventListener('change',function(){{\
                 document.querySelectorAll('input[name=\"graph\"]').forEach(function(c){{c.checked=a.checked;}});\
                 }});}}}})();</script>",
                recs.len(),
                if q.is_empty() {
                    String::new()
                } else {
                    format!(" matching search \"{}\"", esc(&q))
                },
                if can_delete { "" } else { " disabled" },
                if can_delete {
                    "(bulk action for checked graphs)"
                } else {
                    "(no graph_management.delete permission)"
                },
                if can_delete { "" } else { " disabled" }
            );
        }
    }
    page("Graph Management", "console", user_of(&user), &body)
}

/// Parse body form bulk graph: action, q, confirmed, graph=<id> berulang.
/// Nilai q di-urldecode sederhana (+ dan %XX) supaya search dipertahankan.
fn parse_graph_bulk(body: &str) -> (String, String, bool, Vec<i64>) {
    fn decode(v: &str) -> String {
        let bytes = v.replace('+', " ").into_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' && i + 2 < bytes.len() {
                if let Ok(n) =
                    u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or(""), 16)
                {
                    out.push(n);
                    i += 3;
                    continue;
                }
            }
            out.push(bytes[i]);
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }
    let (mut action, mut q, mut confirmed) = (String::new(), String::new(), false);
    let mut ids: Vec<i64> = Vec::new();
    for pair in body.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        match k {
            "action" => action = decode(v),
            "q" => q = decode(v),
            "confirmed" => confirmed = v == "1",
            "graph" => {
                if let Ok(id) = v.parse::<i64>() {
                    if !ids.contains(&id) {
                        ids.push(id);
                    }
                }
            }
            _ => {}
        }
    }
    (action, q, confirmed, ids)
}

fn graphs_redirect(q: &str, msg: &str) -> Response {
    let mut url = format!("/admin/graphs?msg={}", urlencode(msg));
    if !q.is_empty() {
        let _ = write!(url, "&q={}", urlencode(q));
    }
    Redirect::to(&url).into_response()
}

/// Hapus graph terpilih (sudah difilter ACL) dalam satu transaksi:
/// tree item, graph item, graph; series yang jadi orphan (tidak dipakai
/// graph lain) ikut dihapus beserta sampelnya, lalu data source/poller
/// item yang tidak lagi punya series. Series/data source yang masih
/// dipakai graph lain dipertahankan.
async fn delete_graphs(
    db: &PgPool,
    ids: &[i64],
    acl: &Option<Vec<i64>>,
) -> Result<(Vec<(i64, String)>, i64, i64), String> {
    let mut tx = db.begin().await.map_err(|e| e.to_string())?;
    let rows = sqlx::query(
        "SELECT id, title FROM graphs \
         WHERE id=ANY($1) AND ($2::bigint[] IS NULL OR device_id=ANY($2)) \
         ORDER BY id FOR UPDATE",
    )
    .bind(ids)
    .bind(acl)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| e.to_string())?;
    let deleted: Vec<(i64, String)> = rows.iter().map(|r| (r.get("id"), r.get("title"))).collect();
    if deleted.is_empty() {
        return Ok((deleted, 0, 0));
    }
    let del_ids: Vec<i64> = deleted.iter().map(|(id, _)| *id).collect();
    // Series kandidat orphan = series yang dipakai graph terpilih.
    let cand_series: Vec<i64> = sqlx::query_scalar(
        "SELECT DISTINCT series_id FROM graph_items \
         WHERE graph_id=ANY($1) AND series_id IS NOT NULL",
    )
    .bind(&del_ids)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| e.to_string())?;
    for sql in [
        "DELETE FROM graph_tree_items WHERE graph_id=ANY($1)",
        "UPDATE topology_link_graphs SET graph_a_id=NULL WHERE graph_a_id=ANY($1)",
        "UPDATE topology_link_graphs SET graph_b_id=NULL WHERE graph_b_id=ANY($1)",
        "DELETE FROM graph_items WHERE graph_id=ANY($1)",
        "DELETE FROM graphs WHERE id=ANY($1)",
    ] {
        sqlx::query(sql)
            .bind(&del_ids)
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
    }
    // Orphan: kandidat yang sesudah penghapusan tidak dipakai graph mana pun.
    let orphan_series: Vec<i64> = sqlx::query_scalar(
        "SELECT id FROM series WHERE id=ANY($1) AND NOT EXISTS \
         (SELECT 1 FROM graph_items gi WHERE gi.series_id=series.id)",
    )
    .bind(&cand_series)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| e.to_string())?;
    let mut orphan_ds: Vec<i64> = Vec::new();
    if !orphan_series.is_empty() {
        orphan_ds = sqlx::query_scalar(
            "SELECT DISTINCT data_source_id FROM series \
             WHERE id=ANY($1) AND data_source_id IS NOT NULL",
        )
        .bind(&orphan_series)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        sqlx::query("DELETE FROM metric_samples WHERE series_id=ANY($1)")
            .bind(&orphan_series)
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
        sqlx::query("DELETE FROM series WHERE id=ANY($1)")
            .bind(&orphan_series)
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
    }
    let mut ds_deleted = 0i64;
    if !orphan_ds.is_empty() {
        // Data source hanya dibersihkan bila tidak ada series tersisa.
        let dead_ds: Vec<i64> = sqlx::query_scalar(
            "SELECT id FROM data_sources WHERE id=ANY($1) AND NOT EXISTS \
             (SELECT 1 FROM series s WHERE s.data_source_id=data_sources.id)",
        )
        .bind(&orphan_ds)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        if !dead_ds.is_empty() {
            sqlx::query(
                "DELETE FROM poller_items WHERE data_source_id=ANY($1) \
                 OR legacy_data_source_id IN \
                 (SELECT legacy_id FROM data_sources WHERE id=ANY($1) AND legacy_id IS NOT NULL)",
            )
            .bind(&dead_ds)
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
            ds_deleted = sqlx::query("DELETE FROM data_sources WHERE id=ANY($1)")
                .bind(&dead_ds)
                .execute(&mut *tx)
                .await
                .map_err(|e| e.to_string())?
                .rows_affected() as i64;
        }
    }
    let series_deleted = orphan_series.len() as i64;
    tx.commit().await.map_err(|e| e.to_string())?;
    Ok((deleted, series_deleted, ds_deleted))
}

async fn graph_bulk_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    body: String,
) -> Response {
    let (action, q, confirmed, ids) = parse_graph_bulk(&body);
    let Some(db) = &state.db else {
        return graphs_redirect(&q, "Database not connected");
    };
    if !user
        .as_ref()
        .is_some_and(|u| u.can("graph_management.delete"))
    {
        return (StatusCode::FORBIDDEN, "graph_management.delete required").into_response();
    }
    if action != "delete" {
        return graphs_redirect(&q, "Unknown bulk action");
    }
    if ids.is_empty() {
        return graphs_redirect(&q, "No graphs selected");
    }
    let acl = acl_of(&user);
    if !confirmed {
        // Halaman konfirmasi: jumlah + judul graph yang akan dihapus.
        let rows = sqlx::query(
            "SELECT id, title FROM graphs \
             WHERE id=ANY($1) AND ($2::bigint[] IS NULL OR device_id=ANY($2)) ORDER BY id",
        )
        .bind(&ids)
        .bind(&acl)
        .fetch_all(db)
        .await
        .unwrap_or_default();
        if rows.is_empty() {
            return graphs_redirect(&q, "No accessible graphs selected");
        }
        let mut body_html = format!(
            "<div class=\"error\">Delete {} graph(s)?</div><ul>",
            rows.len()
        );
        for r in &rows {
            let _ = write!(
                body_html,
                "<li>{} (ID {})</li>",
                esc(&r.get::<String, _>("title")),
                r.get::<i64, _>("id")
            );
        }
        body_html.push_str(
            "</ul><p>Graph items and graph-tree entries are removed. Data sources, \
             series and poller items that become orphaned (not used by any other \
             graph) are cleaned up with their samples; shared ones are kept. \
             This cannot be undone.</p>\
             <form method=\"post\" action=\"/admin/graphs/bulk\">\
             <input type=\"hidden\" name=\"action\" value=\"delete\">\
             <input type=\"hidden\" name=\"confirmed\" value=\"1\">",
        );
        let _ = write!(
            body_html,
            "<input type=\"hidden\" name=\"q\" value=\"{}\">",
            esc(&q)
        );
        for r in &rows {
            let _ = write!(
                body_html,
                "<input type=\"hidden\" name=\"graph\" value=\"{}\">",
                r.get::<i64, _>("id")
            );
        }
        body_html.push_str(
            "<input type=\"submit\" value=\"Delete graphs\"> \
             <a href=\"/admin/graphs\">Cancel</a></form>",
        );
        return page(
            "Graph Management (Delete)",
            "console",
            user_of(&user),
            &body_html,
        )
        .into_response();
    }
    match delete_graphs(db, &ids, &acl).await {
        Ok((deleted, series_deleted, ds_deleted)) => {
            let titles: Vec<String> = deleted.iter().map(|(id, t)| format!("{id}:{t}")).collect();
            auth::audit(
                db,
                user.as_ref(),
                "",
                "graph_bulk_delete",
                &format!(
                    "{} graphs deleted ({} orphan series, {} orphan data sources): {}",
                    deleted.len(),
                    series_deleted,
                    ds_deleted,
                    titles.join(", ")
                ),
                &client_ip(&headers),
            )
            .await;
            graphs_redirect(
                &q,
                &format!(
                    "{} graphs deleted ({} orphan series, {} orphan data sources cleaned)",
                    deleted.len(),
                    series_deleted,
                    ds_deleted
                ),
            )
        }
        Err(e) => graphs_redirect(&q, &format!("Delete failed: {e}")),
    }
}

async fn aggregate_page(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Query(params): Query<HashMap<String, String>>,
) -> Html<String> {
    table_page(
        &state,
        &user,
        "Aggregate Graphs",
        "console",
        "Native Aggregate feature (formerly the aggregate plugin). Imported color templates; \
         old aggregate graphs were imported as regular graphs. Creating new aggregates \
         (builder) comes in stage 4.",
        &["Color Template", "Items"],
        "SELECT t.name, count(i.id)::bigint FROM aggregate_color_templates t \
         LEFT JOIN aggregate_color_template_items i ON i.template_id=t.id \
         GROUP BY t.name ORDER BY t.name",
        false,
        "/admin/aggregate",
        params.get("q").map_or("", String::as_str),
        None,
        params.get("msg").map(String::as_str),
    )
    .await
}

async fn cleanup_page(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Query(params): Query<HashMap<String, String>>,
) -> Html<String> {
    table_page(
        &state,
        &user,
        "Data Cleanup",
        "console",
        "Orphaned pre-migration data candidates — <b>dry-run only, \
         nothing is deleted</b>. Deletion is manual only, after review.",
        &[
            "Legacy File (pre-migration)",
            "Data Source",
            "Size (bytes)",
            "Template",
        ],
        "SELECT name, name_cache, size_bytes, data_template_name \
         FROM legacy_cleanup_candidates ORDER BY size_bytes DESC LIMIT 200",
        false,
        "/admin/data-cleanup",
        params.get("q").map_or("", String::as_str),
        None,
        params.get("msg").map(String::as_str),
    )
    .await
}

async fn spike_settings_section(
    state: &AppState,
    user: &Option<CurrentUser>,
    saved: bool,
) -> String {
    let (mut enabled, mut max_gbps, mut mult) = (true, 400.0f64, 1.5f64);
    if let Some(db) = &state.db {
        if let Ok(rows) =
            sqlx::query("SELECT name, value FROM settings WHERE name LIKE 'spike_killer_%'")
                .fetch_all(db)
                .await
        {
            for r in rows {
                let (n, v): (String, String) = (r.get("name"), r.get("value"));
                match n.as_str() {
                    "spike_killer_enabled" => enabled = v != "0",
                    "spike_killer_max_bps" => {
                        if let Ok(x) = v.parse::<f64>() {
                            max_gbps = x / 1e9;
                        }
                    }
                    "spike_killer_speed_multiplier" => {
                        if let Ok(x) = v.parse::<f64>() {
                            mult = x;
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    let can = user.as_ref().is_some_and(|u| u.can("settings.edit"));
    format!("<h2 id=\"spike\">Spike Killer</h2>{}<p>Impossible counter rates (wrap/reset/reboot spikes) are dropped by the poller; the raw counter is kept for the next cycle.</p><form method=\"post\" action=\"/admin/settings/spike\"><label><input type=\"checkbox\" name=\"enabled\" value=\"1\"{} {}> Enabled</label><label>Max rate (Gbps) <input name=\"max_gbps\" type=\"number\" step=\"any\" min=\"1\" value=\"{max_gbps}\" {}></label><label>Interface speed multiplier <input name=\"multiplier\" type=\"number\" step=\"any\" min=\"1\" value=\"{mult}\" {}></label>{}</form>",
        if saved { "<div class=\"notice\">Spike Killer settings saved.</div>" } else { "" },
        if enabled { " checked" } else { "" }, if can { "" } else { "disabled" },
        if can { "" } else { "disabled" }, if can { "" } else { "disabled" },
        if can { "<button type=\"submit\">Save</button>" } else { "<span>settings.edit permission required</span>" })
}

async fn spike_settings_save(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    axum::Form(form): axum::Form<HashMap<String, String>>,
) -> Response {
    if !user.as_ref().is_some_and(|u| u.can("settings.edit")) {
        return (StatusCode::FORBIDDEN, "settings.edit required").into_response();
    }
    let Some(db) = &state.db else {
        return (StatusCode::SERVICE_UNAVAILABLE, "no db").into_response();
    };
    let enabled = if form.contains_key("enabled") {
        "1"
    } else {
        "0"
    };
    let max_bps = form
        .get("max_gbps")
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|x| *x >= 1.0)
        .unwrap_or(400.0)
        * 1e9;
    let mult = form
        .get("multiplier")
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|x| *x >= 1.0)
        .unwrap_or(1.5);
    for (n, v) in [
        ("spike_killer_enabled", enabled.to_string()),
        ("spike_killer_max_bps", max_bps.to_string()),
        ("spike_killer_speed_multiplier", mult.to_string()),
    ] {
        let _ = sqlx::query("INSERT INTO settings(name,value) VALUES($1,$2) ON CONFLICT(name) DO UPDATE SET value=EXCLUDED.value").bind(n).bind(&v).execute(db).await;
    }
    let _ = sqlx::query("INSERT INTO audit_log(user_id,username,action,detail) VALUES($1,$2,'spike_killer_settings',$3)")
        .bind(user.as_ref().map(|u| u.id)).bind(user.as_ref().map(|u| u.username.clone()).unwrap_or_default())
        .bind(format!("enabled={enabled} max_bps={max_bps} multiplier={mult}")).execute(db).await;
    Redirect::to("/admin/settings?spike_saved=1#spike").into_response()
}


// ---------- Judul graph dinamis + refresh metadata (0031) ----------

async fn metadata_settings_section(state: &AppState, user: &Option<CurrentUser>, saved: bool) -> String {
    let minutes = match &state.db {
        Some(db) => titles::refresh_interval_minutes(db).await,
        None => 30,
    };
    let can = user.as_ref().is_some_and(|u| u.can("settings.edit"));
    let mut opts = String::new();
    for (v, label) in [(0,"Off"),(5,"5 minutes"),(15,"15 minutes"),(30,"30 minutes"),(60,"60 minutes")] {
        let sel = if v == minutes { " selected" } else { "" };
        let _ = write!(opts, "<option value=\"{v}\"{sel}>{label}</option>");
    }
    format!("<h2 id=\"metadata\">Dynamic Graph Titles</h2>{}<p>Graph titles follow device metadata (interface name, port description, VLAN name). Metadata is refreshed separately from the 60-second poller, staggered per device, and only for ports/VLANs that have graphs — a few name OIDs per refresh, no full walk.</p><form method=\"post\" action=\"/admin/settings/metadata-refresh\"><div class=\"row\"><label>Metadata refresh interval</label><select name=\"minutes\"{}>{opts}</select></div><div class=\"row\"><label></label><input type=\"submit\" value=\"Save\"{}></div></form>",
        if saved { "<div class=\"notice\">Metadata refresh settings saved.</div>" } else { "" },
        if can { "" } else { " disabled" }, if can { "" } else { " disabled" })
}

async fn metadata_settings_save(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    axum::Form(form): axum::Form<HashMap<String, String>>,
) -> Response {
    if !user.as_ref().is_some_and(|u| u.can("settings.edit")) {
        return (StatusCode::FORBIDDEN, "settings.edit required").into_response();
    }
    let Some(db) = &state.db else {
        return (StatusCode::SERVICE_UNAVAILABLE, "no db").into_response();
    };
    let minutes: i64 = form.get("minutes").and_then(|v| v.parse().ok()).unwrap_or(30);
    let minutes = if [0, 5, 15, 30, 60].contains(&minutes) { minutes } else { 30 };
    let _ = sqlx::query("INSERT INTO settings(name,value) VALUES('metadata_refresh_minutes',$1) ON CONFLICT(name) DO UPDATE SET value=EXCLUDED.value")
        .bind(minutes.to_string()).execute(db).await;
    axum::response::Redirect::to("/admin/settings?metadata_saved=1").into_response()
}

/// Refresh metadata nama satu device sekarang (manual).
async fn device_refresh_metadata(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(id): Path<i64>,
    headers: axum::http::HeaderMap,
) -> Response {
    if !user.as_ref().is_some_and(|u| u.can("graph_management.edit")) {
        return (StatusCode::FORBIDDEN, "graph_management.edit required").into_response();
    }
    let Some(db) = &state.db else {
        return (StatusCode::SERVICE_UNAVAILABLE, "no db").into_response();
    };
    let report = titles::refresh_device_metadata(db, id).await;
    auth::audit(db, user.as_ref(), "", "metadata_refresh",
        &format!("device {id}: {}", report.note), &client_ip(&headers)).await;
    axum::response::Redirect::to(&format!(
        "/admin/devices/{id}/edit?msg={}",
        urlencoding(&format!("Metadata refresh: {} ({} ms)", report.note, report.duration_ms))
    )).into_response()
}

/// Form edit judul graph: override manual / kembali dinamis.
async fn graph_title_page(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(id): Path<i64>,
) -> Response {
    let Some(db) = &state.db else {
        return (StatusCode::SERVICE_UNAVAILABLE, "no db").into_response();
    };
    if !graph_visible(db, &user, id).await {
        return (StatusCode::FORBIDDEN, "graph out of scope").into_response();
    }
    let row = sqlx::query(
        "SELECT title, COALESCE(title_template,'') AS tpl, title_manual, \
                COALESCE(spec_key,'') AS spec_key, COALESCE(manual_description,'') AS manual_desc FROM graphs WHERE id=$1",
    ).bind(id).fetch_optional(db).await.ok().flatten();
    let Some(r) = row else {
        return (StatusCode::NOT_FOUND, "graph not found").into_response();
    };
    let title: String = r.get("title");
    let tpl: String = r.get("tpl");
    let manual: bool = r.get("title_manual");
    let manual_desc: String = r.get("manual_desc");
    let can = user.as_ref().is_some_and(|u| u.can("graph_management.edit"));
    let mode = if manual {
        "Manual title — metadata refresh will not overwrite it."
    } else if tpl.is_empty() {
        "Static title (created before dynamic titles, or pattern not recognised)."
    } else {
        "Dynamic title — follows interface/VLAN metadata on refresh."
    };
    let body = format!(
        "<p>{mode}</p>\
         <form method=\"post\" action=\"/admin/graphs/{id}/title\">\
         <div class=\"row\"><label>Graph title</label>\
         <input name=\"title\" size=\"70\" value=\"{}\"{}></div>\
         <div class=\"row\"><label>Description under title (manual)</label>\
         <input name=\"manual_description\" size=\"70\" value=\"{}\"{} \
         placeholder=\"e.g. peer name — empty uses discovered description\"></div>\
         <div class=\"row\"><label>Title pattern</label>\
         <input size=\"70\" value=\"{}\" disabled></div>\
         <div class=\"row\"><label></label>\
         <input type=\"submit\" name=\"action\" value=\"Save manual title\"{}> \
         <input type=\"submit\" name=\"action\" value=\"Reset to dynamic\"{}> \
         <a href=\"/admin/graphs\">Back to Graph Management</a></div></form>\
         <p>Placeholders: {{device}} {{ifName}} {{ifAlias}} {{vlan_id}} {{vlan_name}}. \
         Saving a manual title stops automatic updates; Reset to dynamic resumes them.</p>",
        esc(&title), if can { "" } else { " disabled" },
        esc(&manual_desc), if can { "" } else { " disabled" },
        esc(&tpl),
        if can { "" } else { " disabled" }, if can { "" } else { " disabled" },
    );
    page("Graph Title", "console", user_of(&user), &body).into_response()
}

async fn graph_title_submit(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(id): Path<i64>,
    headers: axum::http::HeaderMap,
    axum::Form(form): axum::Form<HashMap<String, String>>,
) -> Response {
    if !user.as_ref().is_some_and(|u| u.can("graph_management.edit")) {
        return (StatusCode::FORBIDDEN, "graph_management.edit required").into_response();
    }
    let Some(db) = &state.db else {
        return (StatusCode::SERVICE_UNAVAILABLE, "no db").into_response();
    };
    if !graph_visible(db, &user, id).await {
        return (StatusCode::FORBIDDEN, "graph out of scope").into_response();
    }
    let action = form.get("action").cloned().unwrap_or_default();
    if let Some(md) = form.get("manual_description") {
        let _ = sqlx::query("UPDATE graphs SET manual_description=NULLIF($2,'') WHERE id=$1")
            .bind(id).bind(md.trim()).execute(db).await;
    }
    let device_id: Option<i64> = sqlx::query_scalar("SELECT device_id FROM graphs WHERE id=$1")
        .bind(id).fetch_optional(db).await.ok().flatten().flatten();
    if action.starts_with("Reset") {
        let _ = sqlx::query("UPDATE graphs SET title_manual=false WHERE id=$1")
            .bind(id).execute(db).await;
        if let Some(d) = device_id {
            titles::rerender_device_titles(db, d).await;
        }
        auth::audit(db, user.as_ref(), "", "graph_title_dynamic",
            &format!("graph {id}"), &client_ip(&headers)).await;
        return axum::response::Redirect::to(&format!(
            "/admin/graphs?msg={}", urlencoding(&format!("Graph {id}: dynamic title restored"))
        )).into_response();
    }
    let title = form.get("title").cloned().unwrap_or_default().trim().to_string();
    if title.is_empty() {
        return axum::response::Redirect::to(&format!("/admin/graphs/{id}/title")).into_response();
    }
    let _ = sqlx::query("UPDATE graphs SET title=$2, title_manual=true WHERE id=$1")
        .bind(id).bind(&title).execute(db).await;
    auth::audit(db, user.as_ref(), "", "graph_title_manual",
        &format!("graph {id}"), &client_ip(&headers)).await;
    axum::response::Redirect::to(&format!(
        "/admin/graphs?msg={}", urlencoding(&format!("Graph {id}: manual title saved"))
    )).into_response()
}

async fn settings_page(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Query(params): Query<HashMap<String, String>>,
) -> Html<String> {
    let tabs = "<div class=\"settabs\">\
        <a class=\"active\" href=\"/admin/settings\">General</a>\
        <a href=\"/admin/settings\">Paths</a><a href=\"/admin/poller\">Poller</a>\
        <a href=\"/admin/settings\">Graph Export</a><a href=\"/admin/settings\">Visual</a>\
        <a href=\"/admin/settings\">Authentication</a><a href=\"/admin/settings\">Mail/DNS</a>\
        <a href=\"/admin/settings\">Misc</a>\
        <a href=\"/admin/settings#spike\">Spike Killer</a><a href=\"/admin/settings#alarm\">Alarm Sound</a>\
        <a href=\"/admin/telegram\">Telegram</a></div>";
    let alarm_prefs = alarm::load_prefs(state.db.as_ref(), user.as_ref()).await;
    let alarm_section = alarm::settings_section_html(
        &alarm_prefs,
        user.as_ref().is_some_and(|u| u.can("settings.edit")),
        params.contains_key("alarm_saved"),
    );
    let spike_section =
        spike_settings_section(&state, &user, params.contains_key("spike_saved")).await;
    let metadata_section =
        metadata_settings_section(&state, &user, params.contains_key("metadata_saved")).await;
    let mut html = table_page(
        &state,
        &user,
        "Settings",
        "console",
        "Imported Cacti settings (sensitive ones were not imported). \
         Editing values from the UI comes later; Telegram is configured in the Telegram tab.",
        &["Name", "Value"],
        "SELECT name, value FROM settings ORDER BY name LIMIT 500",
        false,
        "/admin/settings",
        params.get("q").map_or("", String::as_str),
        None,
        params.get("msg").map(String::as_str),
    )
    .await;
    html.0 = html.0.replace(
        "<h1>Settings</h1>",
        &format!(
            "<h1>Settings</h1>{tabs}{metadata_section}{spike_section}{alarm_section}<h2>Imported Cacti Settings</h2>"
        ),
    );
    html
}

async fn topology_status_api(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
) -> Response {
    // Status node = status Monitor (poller + Advanced Ping), ACL sama:
    // client hanya menerima device dalam ACL-nya.
    let mut nodes = serde_json::Map::new();
    if let Some(db) = &state.db {
        for d in monitor_rows(db, &acl_of(&user)).await {
            if let Some(host) = d["hostname"].as_str() {
                nodes.insert(
                    host.to_string(),
                    serde_json::json!({
                        "device_id": d["id"],
                        "description": d["description"],
                        "status": d["status"],
                        "ping_cur_ms": d["ping_cur_ms"],
                        "ping_loss_pct": d["ping_loss_pct"],
                    }),
                );
            }
        }
    }
    Json(serde_json::json!({ "nodes": nodes })).into_response()
}

async fn poller_page(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
) -> Html<String> {
    let mut body = String::from(
        "<p>Bidara's real poller (replacing poller.php + Spine): SNMP v1/v2c \
         batched per device + native script/script-server equivalents, \
         60-second cycle aligned to the minute, dual-polling alongside legacy Cacti.</p>",
    );
    if let Some(db) = &state.db {
        body.push_str(&poller_summary_html(db).await);
        if let Ok(Some(detail)) = sqlx::query_scalar::<_, serde_json::Value>(
            "SELECT detail FROM poller_runs ORDER BY id DESC LIMIT 1",
        )
        .fetch_optional(db)
        .await
        {
            if let Some(by_kind) = detail.get("by_kind").and_then(|v| v.as_object()) {
                body.push_str(
                    "<h2>Last cycle by item type</h2><table class=\"data\">\
                     <tr><th>Type</th><th>OK</th><th>Failed</th><th>Unsupported</th></tr>",
                );
                let mut kinds: Vec<(&String, &serde_json::Value)> = by_kind.iter().collect();
                kinds.sort_by_key(|(k, _)| k.as_str());
                for (kind, st) in kinds {
                    let _ = write!(
                        body,
                        "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                        esc(kind),
                        st.get("ok").and_then(|v| v.as_i64()).unwrap_or(0),
                        st.get("failed").and_then(|v| v.as_i64()).unwrap_or(0),
                        st.get("unsupported").and_then(|v| v.as_i64()).unwrap_or(0)
                    );
                }
                body.push_str("</table>");
            }
        }
        if let Ok(recs) = sqlx::query(
            "SELECT last_status, COALESCE(last_error,'') AS err, count(*) AS c \
             FROM poller_items WHERE last_status IN ('failed','unsupported') \
             GROUP BY last_status, err ORDER BY c DESC LIMIT 30",
        )
        .fetch_all(db)
        .await
        {
            body.push_str(
                "<h2>Failed/unsupported items (reason)</h2><table class=\"data\">\
                 <tr><th>Status</th><th>Reason</th><th>Items</th></tr>",
            );
            for r in &recs {
                let _ = write!(
                    body,
                    "<tr><td>{}</td><td>{}</td><td>{}</td></tr>",
                    esc(&r.get::<String, _>("last_status")),
                    esc(&r.get::<String, _>("err")),
                    r.get::<i64, _>("c")
                );
            }
            body.push_str("</table>");
        }
        if let Ok(recs) = sqlx::query(
            "SELECT to_char(started_at AT TIME ZONE 'Asia/Jakarta','HH24:MI:SS') AS started_at, \
                    duration_ms, items_total, items_ok, items_failed, \
                    items_unsupported, samples_written \
             FROM poller_runs ORDER BY id DESC LIMIT 20",
        )
        .fetch_all(db)
        .await
        {
            body.push_str(
                "<h2>Last 20 cycles (WIB)</h2><table class=\"data\">\
                 <tr><th>Started</th><th>Duration ms</th><th>Items</th><th>OK</th>\
                 <th>Failed</th><th>Unsupported</th><th>Samples</th></tr>",
            );
            for r in &recs {
                let _ = write!(
                    body,
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    r.get::<String, _>("started_at"),
                    r.get::<Option<i64>, _>("duration_ms").unwrap_or(0),
                    r.get::<i32, _>("items_total"),
                    r.get::<i32, _>("items_ok"),
                    r.get::<i32, _>("items_failed"),
                    r.get::<i32, _>("items_unsupported"),
                    r.get::<i32, _>("samples_written")
                );
            }
            body.push_str("</table>");
        }
    } else {
        body.push_str("<p><b>Database not connected.</b></p>");
    }
    page("Poller", "console", user_of(&user), &body)
}

async fn utilities_page(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
) -> Html<String> {
    let mut body = String::from(
        "<ul><li><a href=\"/admin/poller\">Poller</a> — cycle statistics & failed items</li>\
         <li><a href=\"/admin/data-cleanup\">Data Cleanup</a> — dry-run orphan candidates</li>\
         <li><a href=\"/admin/audit\">Audit Log</a> — logins, user/permission changes, \
         backup, config (native usertrack)</li>\
         <li><a href=\"/health\">Health</a></li></ul>",
    );
    if let Some(db) = &state.db {
        if let Ok(recs) = sqlx::query(
            "SELECT id, to_char(started_at AT TIME ZONE 'Asia/Jakarta', \
                    'YYYY-MM-DD HH24:MI:SS') AS started, source, counts::text AS counts \
             FROM import_runs ORDER BY id DESC LIMIT 5",
        )
        .fetch_all(db)
        .await
        {
            body.push_str("<h2>Latest imports</h2><table class=\"data\">\
                           <tr><th>ID</th><th>Started (WIB)</th><th>Source</th><th>Counts</th></tr>");
            for r in &recs {
                let _ = write!(
                    body,
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    r.get::<i64, _>("id"),
                    r.get::<String, _>("started"),
                    esc(&r.get::<String, _>("source")),
                    esc(&r.get::<String, _>("counts"))
                );
            }
            body.push_str("</table>");
        }
    }
    page("System Utilities", "console", user_of(&user), &body)
}

async fn audit_page(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Query(params): Query<HashMap<String, String>>,
) -> Html<String> {
    table_page(
        &state,
        &user,
        "Audit Log",
        "console",
        "Native usertrack: logins, user/permission changes, backup runs, \
         config changes. Latest 200 entries.",
        &["Time (WIB)", "User", "Action", "Detail", "IP"],
        "SELECT to_char(ts AT TIME ZONE 'Asia/Jakarta','YYYY-MM-DD HH24:MI:SS') AS ts_wib, \
                username, action, detail, ip \
         FROM audit_log ORDER BY id DESC LIMIT 200",
        false,
        "/admin/audit",
        params.get("q").map_or("", String::as_str),
        None,
        params.get("msg").map(String::as_str),
    )
    .await
}

#[derive(Serialize)]
struct PollerStatus {
    /// Estimasi statistik planner, bukan count(*) penuh.
    samples_total: i64,
    samples_total_estimated: bool,
    latest_run: Option<serde_json::Value>,
}

async fn poller_status_api(State(state): State<AppState>) -> Json<PollerStatus> {
    let mut status = PollerStatus {
        samples_total: 0,
        samples_total_estimated: true,
        latest_run: None,
    };
    if let Some(db) = &state.db {
        status.samples_total = samples_estimate(db).await;
        if let Ok(Some(r)) = sqlx::query(
            "SELECT id, extract(epoch FROM started_at)::bigint AS started_at, \
                    duration_ms, items_total, items_ok, items_failed, \
                    items_unsupported, samples_written, detail \
             FROM poller_runs ORDER BY id DESC LIMIT 1",
        )
        .fetch_optional(db)
        .await
        {
            status.latest_run = Some(serde_json::json!({
                "id": r.get::<i64, _>("id"),
                "started_at": r.get::<i64, _>("started_at"),
                "duration_ms": r.get::<Option<i64>, _>("duration_ms"),
                "items_total": r.get::<i32, _>("items_total"),
                "items_ok": r.get::<i32, _>("items_ok"),
                "items_failed": r.get::<i32, _>("items_failed"),
                "items_unsupported": r.get::<i32, _>("items_unsupported"),
                "samples_written": r.get::<i32, _>("samples_written"),
                "detail": r.get::<serde_json::Value, _>("detail"),
            }));
        }
    }
    Json(status)
}

// ---------- Router Backups ----------

pub(crate) async fn save_backup_config(
    db: &PgPool,
    device_id: i64,
    form: &HashMap<String, String>,
) {
    let enabled = form.contains_key("backup_enabled");
    let device_type = match form.get("backup_type").map(String::as_str) {
        Some(
            t @ ("auto" | "mikrotik" | "juniper" | "cisco-nexus" | "zte" | "huawei" | "tp-link"
            | "bsdrp" | "linux" | "freebsd"),
        ) => t.to_owned(),
        _ => "auto".to_owned(),
    };
    let method = match form.get("backup_method").map(String::as_str) {
        Some(m @ ("ssh" | "api")) => m.to_owned(),
        _ => "ssh".to_owned(),
    };
    let port: i32 = form
        .get("backup_port")
        .and_then(|v| v.parse().ok())
        .unwrap_or(22);
    let username = form.get("backup_username").cloned().unwrap_or_default();
    let schedule = form
        .get("backup_schedule")
        .cloned()
        .unwrap_or_else(|| "08:00,18:00".into());
    let secret_kind = form
        .get("backup_secret_kind")
        .cloned()
        .unwrap_or_else(|| "password".into());
    let retention_daily: i32 = form
        .get("retention_daily")
        .and_then(|v| v.parse().ok())
        .unwrap_or(14);
    let retention_weekly: i32 = form
        .get("retention_weekly")
        .and_then(|v| v.parse().ok())
        .unwrap_or(8);
    let retention_monthly: i32 = form
        .get("retention_monthly")
        .and_then(|v| v.parse().ok())
        .unwrap_or(12);
    // Secret kosong = pertahankan yang tersimpan.
    let secret_plain = form.get("backup_secret").cloned().unwrap_or_default();
    let secret_encrypted = if secret_plain.trim().is_empty() {
        None
    } else {
        secrets::encrypt(secret_plain.trim()).ok()
    };
    let _ = sqlx::query(
        "INSERT INTO backup_configs (device_id, enabled, device_type, method, port, \
                username, secret_encrypted, secret_kind, schedule, \
                retention_daily, retention_weekly, retention_monthly) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) \
         ON CONFLICT (device_id) DO UPDATE SET \
            enabled=$2, device_type=$3, method=$4, port=$5, username=$6, \
            secret_encrypted=COALESCE($7, backup_configs.secret_encrypted), \
            secret_kind=$8, schedule=$9, retention_daily=$10, \
            retention_weekly=$11, retention_monthly=$12, updated_at=now()",
    )
    .bind(device_id)
    .bind(enabled)
    .bind(&device_type)
    .bind(&method)
    .bind(port)
    .bind(&username)
    .bind(&secret_encrypted)
    .bind(&secret_kind)
    .bind(&schedule)
    .bind(retention_daily)
    .bind(retention_weekly)
    .bind(retention_monthly)
    .execute(db)
    .await;
}

fn backup_form_html(device_id: i64, cfg: Option<&backup::BackupConfig>, detected: &str) -> String {
    let (enabled, dtype, method, port, username, schedule, kind, rd, rw, rm, secret_state) =
        match cfg {
            Some(c) => (
                c.enabled,
                c.device_type.as_str(),
                c.method.as_str(),
                c.port,
                c.username.as_str(),
                c.schedule.as_str(),
                c.secret_kind.as_str(),
                c.retention_daily,
                c.retention_weekly,
                c.retention_monthly,
                secrets::masked(c.secret_encrypted.as_deref()),
            ),
            None => (
                false,
                "auto",
                "ssh",
                22,
                "",
                "08:00,18:00",
                "password",
                14,
                8,
                12,
                "(not set)",
            ),
        };
    let sel = |cur: &str, val: &str| if cur == val { " selected" } else { "" };
    format!(
        "<form method=\"post\" action=\"/admin/devices/{device_id}/backup\">\
         <h2>Backup (Router Backup native)</h2>\
         <div class=\"row\"><label>Enable backup</label>\
         <input type=\"checkbox\" name=\"backup_enabled\" value=\"1\"{}></div>\
         <p>Detected vendor: <b>{detected}</b> - type auto-detect follows it; \
         choose a type manually to override.</p>\
         <div class=\"row\"><label>Type</label><select name=\"backup_type\">\
         <option value=\"auto\"{}>auto-detect (follow detected vendor)</option>\
         <option value=\"mikrotik\"{}>MikroTik RouterOS (.rsc export)</option>\
         <option value=\"juniper\"{}>Juniper Junos (show configuration | display set)</option>\
         <option value=\"cisco-nexus\"{}>Cisco Nexus NX-OS (show running-config)</option>\
         <option value=\"zte\"{}>ZTE ZXROS (show running-config)</option>\
         <option value=\"huawei\"{}>Huawei VRP (display current-configuration)</option>\
         <option value=\"tp-link\"{}>TP-Link OLT (method not verified yet)</option>\
         <option value=\"bsdrp\"{}>BSDRP (rc.conf/bird.conf/cfg/checkpoint)</option>\
         <option value=\"linux\"{}>Linux</option>\
         <option value=\"freebsd\"{}>FreeBSD</option></select></div>\
         <div class=\"row\"><label>Method</label><select name=\"backup_method\">\
         <option value=\"ssh\"{}>SSH</option><option value=\"api\"{}>API</option></select></div>\
         <div class=\"row\"><label>Port</label>\
         <input name=\"backup_port\" value=\"{port}\" size=\"6\"></div>\
         <div class=\"row\"><label>Username</label>\
         <input name=\"backup_username\" value=\"{}\"></div>\
         <div class=\"row\"><label>Password / Private Key</label>\
         <input name=\"backup_secret\" type=\"password\" size=\"50\"> \
         stored: {secret_state}; leave blank to keep</div>\
         <div class=\"row\"><label>Credential type</label>\
         <select name=\"backup_secret_kind\">\
         <option value=\"password\"{}>password</option>\
         <option value=\"key\"{}>private key</option></select></div>\
         <div class=\"row\"><label>Schedule (WIB, comma-separated)</label>\
         <input name=\"backup_schedule\" value=\"{}\"></div>\
         <div class=\"row\"><label>Retention daily/weekly/monthly</label>\
         <input name=\"retention_daily\" value=\"{rd}\" size=\"4\"> \
         <input name=\"retention_weekly\" value=\"{rw}\" size=\"4\"> \
         <input name=\"retention_monthly\" value=\"{rm}\" size=\"4\"></div>\
         <div class=\"row\"><label></label>\
         <input type=\"submit\" value=\"Save\"></div></form>",
        if enabled { " checked" } else { "" },
        sel(dtype, "auto"),
        sel(dtype, "mikrotik"),
        sel(dtype, "juniper"),
        sel(dtype, "cisco-nexus"),
        sel(dtype, "zte"),
        sel(dtype, "huawei"),
        sel(dtype, "tp-link"),
        sel(dtype, "bsdrp"),
        sel(dtype, "linux"),
        sel(dtype, "freebsd"),
        sel(method, "ssh"),
        sel(method, "api"),
        esc(username),
        sel(kind, "password"),
        sel(kind, "key"),
        esc(schedule),
        detected = detected
    )
}

async fn device_backup_page(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(device_id): Path<i64>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let Some(db) = &state.db else {
        return page(
            "Device Backup",
            "console",
            user_of(&user),
            "<p>DB not connected.</p>",
        )
        .into_response();
    };
    if !user
        .as_ref()
        .is_some_and(|u| u.device_visible(Some(device_id)))
    {
        return (
            StatusCode::FORBIDDEN,
            page(
                "Device Backup",
                "console",
                user_of(&user),
                "<div class=\"error\">Device outside your scope.</div>",
            ),
        )
            .into_response();
    }
    let dev = sqlx::query(
        "SELECT description, hostname, status, disabled, \
                    COALESCE(detected_vendor,'') AS detected_vendor, \
                    COALESCE(detected_model,'') AS detected_model, \
                    COALESCE(detection_source,'') AS detection_source, \
                    COALESCE(sys_object_id,'') AS sys_object_id \
             FROM devices WHERE id=$1",
    )
    .bind(device_id)
    .fetch_optional(db)
    .await
    .ok()
    .flatten();
    let Some(dev) = dev else {
        return (StatusCode::NOT_FOUND, "device not found").into_response();
    };
    let cfg = backup::load_config(db, device_id).await;
    let mut body = String::new();
    if let Some(msg) = params.get("msg") {
        let _ = write!(body, "<div class=\"notice\">{}</div>", esc(msg));
    }
    let _ = write!(
        body,
        "<p><b>{}</b> ({}) — status {} — <a href=\"/graphs?device_id={device_id}\">graphs</a> | \
         <a href=\"/admin/backups\">all Router Backups</a></p>",
        esc(&dev.get::<String, _>("description")),
        esc(&dev.get::<String, _>("hostname")),
        status_label(dev.get("status"), dev.get("disabled"))
    );
    let detected_vendor: String = dev.get("detected_vendor");
    let detected_label = if detected_vendor.is_empty() {
        "not detected yet".to_owned()
    } else {
        let model: String = dev.get("detected_model");
        let source: String = dev.get("detection_source");
        format!(
            "{} {model} (via {source})",
            backup::vendor_label(&detected_vendor)
        )
    };
    let _ = write!(
        body,
        "<p>Detected vendor: <b>{}</b> · sysObjectID {}</p>",
        esc(&detected_label),
        esc(&dev.get::<String, _>("sys_object_id"))
    );
    if user.as_ref().is_some_and(|u| u.can("router_backups.edit")) {
        let _ = write!(
            body,
            "<form method=\"post\" action=\"/admin/backups/{device_id}/detect\" \
             style=\"display:inline\"><input type=\"submit\" value=\"Detect vendor now\"></form> \
             <form method=\"post\" action=\"/admin/backups/{device_id}/test\" \
             style=\"display:inline\"><input type=\"submit\" value=\"Test connection\"></form>"
        );
        body.push_str(&backup_form_html(
            device_id,
            cfg.as_ref(),
            &esc(&detected_label),
        ));
    } else {
        body.push_str(
            "<p>Backup config can only be changed by roles with the router_backups.edit permission.</p>",
        );
    }
    if user.as_ref().is_some_and(|u| u.can("router_backups.run")) {
        let _ = write!(
            body,
            "<form method=\"post\" action=\"/admin/backups/{device_id}/run\">\
             <input type=\"submit\" value=\"Back Up Now\"></form>"
        );
    }
    // Riwayat run device ini.
    if let Ok(runs) = sqlx::query(
        "SELECT id, to_char(started_at AT TIME ZONE 'Asia/Jakarta', \
                'YYYY-MM-DD HH24:MI:SS') AS started, status, trigger, device_type, \
                size_bytes, path, sha256, message \
         FROM backup_runs WHERE device_id=$1 ORDER BY id DESC LIMIT 30",
    )
    .bind(device_id)
    .fetch_all(db)
    .await
    {
        body.push_str(
            "<h2>Backup history</h2><table class=\"data\"><tr><th>ID</th>\
                       <th>Time (WIB)</th><th>Status</th><th>Trigger</th><th>Type</th>\
                       <th>Size</th><th>Message</th><th></th></tr>",
        );
        for r in &runs {
            let run_id: i64 = r.get("id");
            let path: String = r.get("path");
            let download = if !path.is_empty()
                && user
                    .as_ref()
                    .is_some_and(|u| u.can("router_backups.download"))
            {
                format!(
                    "<a href=\"/admin/backups/runs/{run_id}/download\">download</a> \
                         <a href=\"/admin/backups/runs/{run_id}\">view</a>"
                )
            } else {
                String::new()
            };
            let _ = write!(
                body,
                "<tr><td>{run_id}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td>\
                 <td>{}</td><td>{}</td><td>{download}</td></tr>",
                r.get::<String, _>("started"),
                esc(&r.get::<String, _>("status")),
                esc(&r.get::<String, _>("trigger")),
                esc(&r.get::<String, _>("device_type")),
                r.get::<i64, _>("size_bytes"),
                esc(&r.get::<String, _>("message"))
            );
        }
        body.push_str("</table>");
    }
    page(
        &format!("Device: {}", dev.get::<String, _>("description")),
        "console",
        user_of(&user),
        &body,
    )
    .into_response()
}

async fn device_backup_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(device_id): Path<i64>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let Some(db) = &state.db else {
        return Redirect::to("/admin/devices").into_response();
    };
    if !user
        .as_ref()
        .is_some_and(|u| u.device_visible(Some(device_id)))
    {
        return (StatusCode::FORBIDDEN, "device out of scope").into_response();
    }
    // Secret baru tapi kunci enkripsi belum ada: tolak jujur.
    let secret = form.get("backup_secret").cloned().unwrap_or_default();
    if !secret.trim().is_empty() && !secrets::secret_key_configured() {
        return Redirect::to(&format!(
            "/admin/devices/{device_id}/backup?msg=BIDARA_SECRET_KEY+is+not+set+in+the+server+env%3B+credentials+were+not+saved"
        ))
        .into_response();
    }
    save_backup_config(db, device_id, &form).await;
    auth::audit(
        db,
        user.as_ref(),
        "",
        "backup_config_update",
        &format!("device_id={device_id}"),
        &client_ip(&headers),
    )
    .await;
    Redirect::to(&format!(
        "/admin/devices/{device_id}/backup?msg=Backup+config+saved"
    ))
    .into_response()
}

async fn backups_page(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Query(params): Query<HashMap<String, String>>,
) -> Html<String> {
    let mut body = String::from(
        "<p>Router Backups: vendor is auto-detected per device (host template, then \
         SNMP sysObjectID/sysDescr) and the backup method follows it — MikroTik .rsc \
         export, Juniper <i>show configuration | display set</i>, Cisco Nexus / ZTE \
         <i>show running-config</i>, Huawei <i>display current-configuration</i>, \
         BSDRP file directory, Linux/FreeBSD .txt. Default schedule 08:00 &amp; 18:00 WIB, \
         daily/weekly/monthly retention. Fill SSH credentials per device, then Back Up Now.</p>",
    );
    if let Some(msg) = params.get("msg") {
        let _ = write!(body, "<div class=\"notice\">{}</div>", esc(msg));
    }
    match &state.db {
        None => body.push_str("<p><b>Database not connected.</b></p>"),
        Some(db) => {
            backup::ensure_backup_configs(db).await;
            if user.as_ref().is_some_and(|u| u.can("router_backups.edit")) {
                body.push_str(
                    "<p><form method=\"post\" action=\"/admin/backups/detect-all\" \
                     style=\"display:inline\"><input type=\"submit\" \
                     value=\"Detect vendor for all devices\"></form></p>",
                );
            }
            if user.as_ref().is_some_and(|u| u.can("router_backups.run")) {
                body.push_str(
                    "<p><form method=\"post\" action=\"/admin/backups/run-all\" \
                     style=\"display:inline\"><input type=\"submit\" \
                     value=\"Back up all devices with credentials\"></form></p>",
                );
            }
            let acl = acl_of(&user);
            let rows = sqlx::query(
                "SELECT d.id, d.description, d.hostname, d.status, \
                        COALESCE(d.detected_vendor,'') AS detected_vendor, \
                        COALESCE(d.detected_model,'') AS detected_model, \
                        bc.enabled, bc.device_type, bc.schedule, bc.username, \
                        (bc.secret_encrypted IS NOT NULL) AS has_secret, \
                        (SELECT br.status || ' ' || to_char(br.started_at AT TIME ZONE \
                                'Asia/Jakarta','YYYY-MM-DD HH24:MI') \
                         FROM backup_runs br WHERE br.device_id=d.id \
                         ORDER BY br.id DESC LIMIT 1) AS last_run, \
                        (SELECT count(*) FROM backup_runs br \
                         WHERE br.device_id=d.id AND br.status='ok') AS ok_count \
                 FROM devices d LEFT JOIN backup_configs bc ON bc.device_id=d.id \
                 WHERE ($1::bigint[] IS NULL OR d.id=ANY($1)) \
                 ORDER BY d.description LIMIT 500",
            )
            .bind(&acl)
            .fetch_all(db)
            .await
            .unwrap_or_default();
            body.push_str(
                "<table class=\"data\"><tr><th>Device</th><th>Hostname</th>\
                           <th>Detected vendor</th><th>Credentials</th><th>Enabled</th>\
                           <th>Type</th><th>Schedule (WIB)</th>\
                           <th>Last run</th><th>Successes</th><th></th></tr>",
            );
            for r in &rows {
                let id: i64 = r.get("id");
                let detected: String = r.get("detected_vendor");
                let model: String = r.get("detected_model");
                let vendor_cell = if detected.is_empty() {
                    "not detected yet".to_owned()
                } else {
                    format!("{} {model}", backup::vendor_label(&detected))
                };
                let username: Option<String> = r.get("username");
                let has_secret: Option<bool> = r.get("has_secret");
                let ready = username.as_deref().is_some_and(|u| !u.trim().is_empty())
                    && has_secret.unwrap_or(false);
                let cred_cell = if ready {
                    "ready"
                } else if detected == "unknown" {
                    "waiting for credentials (vendor unknown)"
                } else {
                    "waiting for credentials"
                };
                let run_btn = if user.as_ref().is_some_and(|u| u.can("router_backups.run")) {
                    format!(
                        "<form method=\"post\" action=\"/admin/backups/{id}/run\" \
                         style=\"display:inline\"><input type=\"submit\" \
                         value=\"Back Up Now\"></form>"
                    )
                } else {
                    String::new()
                };
                let _ = write!(
                    body,
                    "<tr><td><a href=\"/admin/devices/{id}/backup\">{}</a></td><td>{}</td>\
                     <td>{}</td><td>{cred_cell}</td><td>{}</td><td>{}</td><td>{}</td>\
                     <td>{}</td><td>{}</td><td>{run_btn}</td></tr>",
                    esc(&r.get::<String, _>("description")),
                    esc(&r.get::<String, _>("hostname")),
                    esc(&vendor_cell),
                    if r.get::<Option<bool>, _>("enabled").unwrap_or(false) {
                        "yes"
                    } else {
                        "no"
                    },
                    esc(&r
                        .get::<Option<String>, _>("device_type")
                        .unwrap_or_else(|| "auto".into())),
                    esc(&r
                        .get::<Option<String>, _>("schedule")
                        .unwrap_or_else(|| "08:00,18:00".into())),
                    esc(&r
                        .get::<Option<String>, _>("last_run")
                        .unwrap_or_else(|| "never".into())),
                    r.get::<i64, _>("ok_count")
                );
            }
            body.push_str("</table>");
            body.push_str(
                "<h2>Diff two backups</h2><form method=\"get\" action=\"/admin/backups/diff\">\
                 <label>Run A <input name=\"a\" size=\"6\"></label> \
                 <label>Run B <input name=\"b\" size=\"6\"></label> \
                 <input type=\"submit\" value=\"Diff\"></form>",
            );
        }
    }
    page("Router Backups", "console", user_of(&user), &body)
}

async fn backup_detect_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(device_id): Path<i64>,
) -> Response {
    let Some(db) = &state.db else {
        return Redirect::to("/admin/backups").into_response();
    };
    if !user
        .as_ref()
        .is_some_and(|u| u.device_visible(Some(device_id)))
    {
        return (StatusCode::FORBIDDEN, "device out of scope").into_response();
    }
    let msg = match backup::detect_device(db, device_id).await {
        Ok(d) => format!(
            "Detected: {} {} (via {})",
            backup::vendor_label(&d.vendor),
            d.model,
            d.source
        ),
        Err(e) => format!("Detect failed: {e}"),
    };
    auth::audit(
        db,
        user.as_ref(),
        "",
        "backup_detect_vendor",
        &format!("device_id={device_id} {msg}"),
        &client_ip(&headers),
    )
    .await;
    Redirect::to(&format!(
        "/admin/devices/{device_id}/backup?msg={}",
        urlencode(&msg)
    ))
    .into_response()
}

async fn backup_detect_all_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
) -> Response {
    let Some(db) = &state.db else {
        return Redirect::to("/admin/backups").into_response();
    };
    let db2 = db.clone();
    let username = user
        .as_ref()
        .map(|u| u.username.clone())
        .unwrap_or_default();
    let user_id = user.as_ref().map(|u| u.id);
    let ip = client_ip(&headers);
    tokio::spawn(async move {
        let summary = backup::detect_all(&db2).await;
        let detail = summary
            .iter()
            .map(|(v, c)| format!("{v}={c}"))
            .collect::<Vec<_>>()
            .join(" ");
        let _ = sqlx::query(
            "INSERT INTO audit_log (user_id, username, action, detail, ip) \
             VALUES ($1,$2,'backup_detect_all',$3,$4)",
        )
        .bind(user_id)
        .bind(&username)
        .bind(detail)
        .bind(&ip)
        .execute(&db2)
        .await;
    });
    Redirect::to("/admin/backups?msg=Vendor+detection+started%3B+refresh+in+a+minute")
        .into_response()
}

async fn backup_test_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(device_id): Path<i64>,
) -> Response {
    let Some(db) = &state.db else {
        return Redirect::to("/admin/backups").into_response();
    };
    if !user
        .as_ref()
        .is_some_and(|u| u.device_visible(Some(device_id)))
    {
        return (StatusCode::FORBIDDEN, "device out of scope").into_response();
    }
    let msg = match backup::test_connection(db, device_id).await {
        Ok(m) => format!("Test connection: {m}"),
        Err(e) => format!("Test connection failed: {e}"),
    };
    auth::audit(
        db,
        user.as_ref(),
        "",
        "backup_test_connection",
        &format!("device_id={device_id} {msg}"),
        &client_ip(&headers),
    )
    .await;
    Redirect::to(&format!(
        "/admin/devices/{device_id}/backup?msg={}",
        urlencode(&msg)
    ))
    .into_response()
}

async fn backup_run_all_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
) -> Response {
    let Some(db) = &state.db else {
        return Redirect::to("/admin/backups").into_response();
    };
    let acl = acl_of(&user);
    let ids: Vec<i64> = sqlx::query_scalar(
        "SELECT bc.device_id FROM backup_configs bc \
         WHERE bc.username<>'' AND bc.secret_encrypted IS NOT NULL \
           AND ($1::bigint[] IS NULL OR bc.device_id=ANY($1)) \
         ORDER BY bc.device_id",
    )
    .bind(&acl)
    .fetch_all(db)
    .await
    .unwrap_or_default();
    let db2 = db.clone();
    let username = user
        .as_ref()
        .map(|u| u.username.clone())
        .unwrap_or_default();
    let user_id = user.as_ref().map(|u| u.id);
    let ip = client_ip(&headers);
    let count = ids.len();
    tokio::spawn(async move {
        for id in ids {
            let _ = backup::run_backup(&db2, id, "manual").await;
        }
        let _ = sqlx::query(
            "INSERT INTO audit_log (user_id, username, action, detail, ip) \
             VALUES ($1,$2,'backup_run_all',$3,$4)",
        )
        .bind(user_id)
        .bind(&username)
        .bind(format!("devices={count}"))
        .bind(&ip)
        .execute(&db2)
        .await;
    });
    Redirect::to(&format!(
        "/admin/backups?msg={}",
        urlencode(&format!(
            "Backup started for {count} device(s) with credentials; refresh for results"
        ))
    ))
    .into_response()
}

async fn backup_run_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(device_id): Path<i64>,
) -> Response {
    let Some(db) = &state.db else {
        return Redirect::to("/admin/backups").into_response();
    };
    if !user
        .as_ref()
        .is_some_and(|u| u.device_visible(Some(device_id)))
    {
        return (StatusCode::FORBIDDEN, "device out of scope").into_response();
    }
    let db2 = db.clone();
    let username = user
        .as_ref()
        .map(|u| u.username.clone())
        .unwrap_or_default();
    let user_id = user.as_ref().map(|u| u.id);
    let ip = client_ip(&headers);
    tokio::spawn(async move {
        let _ = backup::run_backup(&db2, device_id, "manual").await;
        let _ = sqlx::query(
            "INSERT INTO audit_log (user_id, username, action, detail, ip) \
             VALUES ($1,$2,'backup_run',$3,$4)",
        )
        .bind(user_id)
        .bind(&username)
        .bind(format!("device_id={device_id}"))
        .bind(&ip)
        .execute(&db2)
        .await;
    });
    Redirect::to(&format!(
        "/admin/devices/{device_id}/backup?msg=Backup+started%3B+refresh+for+the+result"
    ))
    .into_response()
}

async fn backup_run_view(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(run_id): Path<i64>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let Some(db) = &state.db else {
        return (StatusCode::NOT_FOUND, "db not connected").into_response();
    };
    let row = sqlx::query(
        "SELECT br.device_id, br.path, br.status, d.description \
         FROM backup_runs br JOIN devices d ON d.id=br.device_id WHERE br.id=$1",
    )
    .bind(run_id)
    .fetch_optional(db)
    .await
    .ok()
    .flatten();
    let Some(row) = row else {
        return (StatusCode::NOT_FOUND, "run not found").into_response();
    };
    if !user
        .as_ref()
        .is_some_and(|u| u.device_visible(Some(row.get("device_id"))))
    {
        return (StatusCode::FORBIDDEN, "out of scope").into_response();
    }
    let path: String = row.get("path");
    if path.is_empty() {
        return page(
            "Backup",
            "console",
            user_of(&user),
            "<p>Backup file already removed by retention / the run failed.</p>",
        )
        .into_response();
    }
    match backup::read_backup_text(&path).await {
        Ok(text) => {
            if params.contains_key("download") {
                let filename = path.rsplit('/').next().unwrap_or("backup.txt").to_owned();
                let mut resp = text.into_response();
                resp.headers_mut().insert(
                    header::CONTENT_TYPE,
                    "text/plain; charset=utf-8".parse().unwrap(),
                );
                resp.headers_mut().insert(
                    header::CONTENT_DISPOSITION,
                    format!("attachment; filename=\"{filename}.txt\"")
                        .parse()
                        .unwrap(),
                );
                resp
            } else {
                page(
                    &format!("Backup #{run_id} {}", row.get::<String, _>("description")),
                    "console",
                    user_of(&user),
                    &format!("<pre class=\"diff\">{}</pre>", esc(&text)),
                )
                .into_response()
            }
        }
        Err(e) => page(
            "Backup",
            "console",
            user_of(&user),
            &format!("<div class=\"error\">{}</div>", esc(&e)),
        )
        .into_response(),
    }
}

async fn backup_diff_page(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let a: i64 = params.get("a").and_then(|v| v.parse().ok()).unwrap_or(0);
    let b: i64 = params.get("b").and_then(|v| v.parse().ok()).unwrap_or(0);
    let Some(db) = &state.db else {
        return (StatusCode::NOT_FOUND, "db not connected").into_response();
    };
    let mut texts = Vec::new();
    for run_id in [a, b] {
        let row = sqlx::query("SELECT device_id, path FROM backup_runs WHERE id=$1")
            .bind(run_id)
            .fetch_optional(db)
            .await
            .ok()
            .flatten();
        let Some(row) = row else {
            return page(
                "Backup Diff",
                "console",
                user_of(&user),
                &format!("<div class=\"error\">Run {run_id} not found.</div>"),
            )
            .into_response();
        };
        if !user
            .as_ref()
            .is_some_and(|u| u.device_visible(Some(row.get("device_id"))))
        {
            return (StatusCode::FORBIDDEN, "out of scope").into_response();
        }
        match backup::read_backup_text(&row.get::<String, _>("path")).await {
            Ok(t) => texts.push(t),
            Err(e) => {
                return page(
                    "Diff Backup",
                    "console",
                    user_of(&user),
                    &format!("<div class=\"error\">Run {run_id}: {}</div>", esc(&e)),
                )
                .into_response()
            }
        }
    }
    let diff = backup::diff_lines(&texts[0], &texts[1]);
    page(
        &format!("Backup Diff #{a} vs #{b}"),
        "console",
        user_of(&user),
        &format!("<pre class=\"diff\">{}</pre>", esc(&diff)),
    )
    .into_response()
}

// ---------- Settings > Telegram ----------

async fn telegram_page(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Query(params): Query<HashMap<String, String>>,
) -> Html<String> {
    let mut body = String::from(
        "<div class=\"settabs\"><a href=\"/admin/settings\">General</a>\
         <a class=\"active\" href=\"/admin/telegram\">Telegram</a></div>",
    );
    if let Some(msg) = params.get("msg") {
        let _ = write!(body, "<div class=\"notice\">{}</div>", esc(msg));
    }
    let Some(db) = &state.db else {
        body.push_str("<p><b>Database not connected.</b></p>");
        return page("Settings > Telegram", "console", user_of(&user), &body);
    };
    let settings = telegram::load_settings(db).await;
    let token_state = secrets::masked(settings.token_encrypted.as_deref());
    let bot_status = if settings.token_encrypted.is_none() {
        "<b>bot not active yet</b> (no token — the form can still be filled in/saved; \
         create a new bot dedicated to Bidara via BotFather, then enter the token here, \
         never via chat)"
            .to_owned()
    } else if !settings.enabled {
        "token stored, daemon inactive (tick Enable)".to_owned()
    } else {
        format!(
            "long-polling daemon active{}; last poll: {} WIB{}",
            if settings.bot_username.is_empty() {
                String::new()
            } else {
                format!(" (@{})", esc(&settings.bot_username))
            },
            settings.last_poll_at.as_deref().unwrap_or("-"),
            if settings.last_error.is_empty() {
                String::new()
            } else {
                format!("; last error: {}", esc(&settings.last_error))
            }
        )
    };
    let _ = write!(
        body,
        "<p>Bot/daemon status: {bot_status}</p>\
         <form method=\"post\" action=\"/admin/telegram\">\
         <div class=\"row\"><label>Enable bot</label>\
         <input type=\"checkbox\" name=\"enabled\" value=\"1\"{}></div>\
         <div class=\"row\"><label>Bot token</label>\
         <input name=\"token\" type=\"password\" size=\"50\"> stored: {token_state}; \
         leave blank to keep</div>\
         <div class=\"row\"><label>Command allowlist (chat IDs, comma-separated)</label>\
         <input name=\"chat_ids\" value=\"{}\" size=\"50\"> \
         chats allowed to use the bot menu (private and/or group); \
         separate from alert destinations</div>\
         <div class=\"row\"><label>Daily summary time (WIB)</label>\
         <input name=\"daily_summary_time\" value=\"{}\" size=\"6\"></div>\
         <div class=\"row\"><label></label><input type=\"submit\" value=\"Save\"></div></form>",
        if settings.enabled { " checked" } else { "" },
        esc(&settings.chat_ids),
        esc(&settings.daily_summary_time)
    );
    // Pilihan cepat tujuan.
    body.push_str(
        "<h2>Update destinations</h2>\
         <form method=\"post\" action=\"/admin/telegram/mode\" style=\"display:inline\">\
         Send to: <button name=\"mode\" value=\"group\">Group only</button> \
         <button name=\"mode\" value=\"private\">Chat ID only</button> \
         <button name=\"mode\" value=\"both\">Both</button></form>\
         <p>How to get a group chat ID: create a bot via BotFather, add the bot to the group, \
         send a message in the group, then open \
         <code>https://api.telegram.org/bot&lt;token&gt;/getUpdates</code> — \
         group chat IDs are usually negative (e.g. -100…). A private chat ID can be seen \
         via the @userinfobot bot. Destinations below can be added/removed; update types \
         are selected per destination.</p>",
    );
    let dests = sqlx::query(
        "SELECT id, label, kind, chat_id, enabled, alert_device, alert_backup, \
                alert_poller, daily_summary FROM telegram_destinations ORDER BY id",
    )
    .fetch_all(db)
    .await
    .unwrap_or_default();
    body.push_str(
        "<table class=\"data\"><tr><th>Label</th><th>Type</th><th>Chat ID</th>\
                   <th>Enabled</th><th>Device</th><th>Backup</th><th>Poller</th>\
                   <th>Summary</th><th></th></tr>",
    );
    for d in &dests {
        let id: i64 = d.get("id");
        let yn = |b: bool| if b { "✓" } else { "-" };
        let _ = write!(
            body,
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td>\
             <td>{}</td><td>{}</td><td>\
             <form method=\"post\" action=\"/admin/telegram/destinations/{id}/test\" \
             style=\"display:inline\"><input type=\"submit\" value=\"Send Test\"></form> \
             <form method=\"post\" action=\"/admin/telegram/destinations/{id}/toggle\" \
             style=\"display:inline\"><input type=\"submit\" value=\"{}\"></form> \
             <form method=\"post\" action=\"/admin/telegram/destinations/{id}/delete\" \
             style=\"display:inline\"><input type=\"submit\" value=\"Delete\"></form>\
             </td></tr>",
            esc(&d.get::<String, _>("label")),
            esc(&d.get::<String, _>("kind")),
            d.get::<i64, _>("chat_id"),
            yn(d.get("enabled")),
            yn(d.get("alert_device")),
            yn(d.get("alert_backup")),
            yn(d.get("alert_poller")),
            yn(d.get("daily_summary")),
            if d.get::<bool, _>("enabled") {
                "Disable"
            } else {
                "Enable"
            }
        );
    }
    body.push_str("</table>");
    body.push_str(
        "<h2>Add destination</h2>\
         <form method=\"post\" action=\"/admin/telegram/destinations\">\
         <div class=\"row\"><label>Label</label><input name=\"label\" size=\"30\"></div>\
         <div class=\"row\"><label>Destination type</label><select name=\"kind\">\
         <option value=\"group\">Group</option>\
         <option value=\"private\">Private chat ID</option></select></div>\
         <div class=\"row\"><label>Chat ID</label><input name=\"chat_id\" size=\"20\"></div>\
         <div class=\"row\"><label>Enabled</label>\
         <input type=\"checkbox\" name=\"enabled\" value=\"1\" checked></div>\
         <div class=\"row\"><label>Update types</label><span>\
         <label style=\"width:auto\"><input type=\"checkbox\" name=\"alert_device\" value=\"1\" checked> device down/recovered alerts</label> \
         <label style=\"width:auto\"><input type=\"checkbox\" name=\"alert_backup\" value=\"1\" checked> backup</label> \
         <label style=\"width:auto\"><input type=\"checkbox\" name=\"alert_poller\" value=\"1\" checked> poller</label> \
         <label style=\"width:auto\"><input type=\"checkbox\" name=\"daily_summary\" value=\"1\"> daily summary</label>\
         </span></div>\
         <div class=\"row\"><label></label><input type=\"submit\" value=\"Add Destination\"></div></form>",
    );
    page("Settings > Telegram", "console", user_of(&user), &body)
}

async fn telegram_save(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let Some(db) = &state.db else {
        return Redirect::to("/admin/telegram").into_response();
    };
    let token = form.get("token").cloned().unwrap_or_default();
    if !token.trim().is_empty() && !secrets::secret_key_configured() {
        return Redirect::to(
            "/admin/telegram?msg=BIDARA_SECRET_KEY+is+not+set%3B+token+was+not+saved",
        )
        .into_response();
    }
    let token_enc = if token.trim().is_empty() {
        None
    } else {
        secrets::encrypt(token.trim()).ok()
    };
    let _ = sqlx::query(
        "UPDATE telegram_settings SET enabled=$1, \
                token_encrypted=COALESCE($2, token_encrypted), \
                chat_ids=$3, daily_summary_time=$4, updated_at=now() WHERE id=1",
    )
    .bind(form.contains_key("enabled"))
    .bind(&token_enc)
    .bind(form.get("chat_ids").cloned().unwrap_or_default())
    .bind(
        form.get("daily_summary_time")
            .cloned()
            .unwrap_or_else(|| "07:00".into()),
    )
    .execute(db)
    .await;
    auth::audit(
        db,
        user.as_ref(),
        "",
        "telegram_settings_update",
        "",
        &client_ip(&headers),
    )
    .await;
    Redirect::to("/admin/telegram?msg=Telegram+settings+saved").into_response()
}

async fn telegram_mode(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let Some(db) = &state.db else {
        return Redirect::to("/admin/telegram").into_response();
    };
    let mode = form.get("mode").cloned().unwrap_or_default();
    let sql = match mode.as_str() {
        "group" => "UPDATE telegram_destinations SET enabled=(kind='group')",
        "private" => "UPDATE telegram_destinations SET enabled=(kind='private')",
        "both" => "UPDATE telegram_destinations SET enabled=TRUE",
        _ => return Redirect::to("/admin/telegram").into_response(),
    };
    let _ = sqlx::query(sql).execute(db).await;
    auth::audit(
        db,
        user.as_ref(),
        "",
        "telegram_mode",
        &mode,
        &client_ip(&headers),
    )
    .await;
    Redirect::to("/admin/telegram?msg=Update+destination+mode+saved").into_response()
}

async fn telegram_destination_add(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let Some(db) = &state.db else {
        return Redirect::to("/admin/telegram").into_response();
    };
    let chat_id: i64 = form
        .get("chat_id")
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0);
    if chat_id == 0 {
        return Redirect::to("/admin/telegram?msg=Invalid+chat+ID").into_response();
    }
    let _ = sqlx::query(
        "INSERT INTO telegram_destinations \
         (label, kind, chat_id, enabled, alert_device, alert_backup, \
          alert_poller, daily_summary) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
    )
    .bind(form.get("label").cloned().unwrap_or_default())
    .bind(
        form.get("kind")
            .cloned()
            .unwrap_or_else(|| "private".into()),
    )
    .bind(chat_id)
    .bind(form.contains_key("enabled"))
    .bind(form.contains_key("alert_device"))
    .bind(form.contains_key("alert_backup"))
    .bind(form.contains_key("alert_poller"))
    .bind(form.contains_key("daily_summary"))
    .execute(db)
    .await;
    auth::audit(
        db,
        user.as_ref(),
        "",
        "telegram_destination_add",
        &format!("chat_id={chat_id}"),
        &client_ip(&headers),
    )
    .await;
    Redirect::to("/admin/telegram?msg=Destination+added").into_response()
}

async fn telegram_destination_action(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    Path((id, action)): Path<(i64, String)>,
) -> Response {
    let Some(db) = &state.db else {
        return Redirect::to("/admin/telegram").into_response();
    };
    let msg = match action.as_str() {
        "delete" => {
            let _ = sqlx::query("DELETE FROM telegram_destinations WHERE id=$1")
                .bind(id)
                .execute(db)
                .await;
            "Destination+deleted".to_owned()
        }
        "toggle" => {
            let _ = sqlx::query("UPDATE telegram_destinations SET enabled=NOT enabled WHERE id=$1")
                .bind(id)
                .execute(db)
                .await;
            "Destination+updated".to_owned()
        }
        "test" => {
            let chat_id: Option<i64> =
                sqlx::query_scalar("SELECT chat_id FROM telegram_destinations WHERE id=$1")
                    .bind(id)
                    .fetch_optional(db)
                    .await
                    .ok()
                    .flatten();
            match chat_id {
                Some(chat_id) => {
                    match telegram::send_message(
                        db,
                        chat_id,
                        "✅ Bidara test: the Telegram bot is connected to this destination.",
                    )
                    .await
                    {
                        Ok(()) => "Test+sent".to_owned(),
                        Err(e) => format!("Test+failed%3A+{}", e.replace(' ', "+")),
                    }
                }
                None => "Destination+not+found".to_owned(),
            }
        }
        _ => "Unknown+action".to_owned(),
    };
    auth::audit(
        db,
        user.as_ref(),
        "",
        "telegram_destination_action",
        &format!("id={id} action={action}"),
        &client_ip(&headers),
    )
    .await;
    Redirect::to(&format!("/admin/telegram?msg={msg}")).into_response()
}

// ---------- User Management / RBAC / ACL ----------

async fn users_page(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Query(params): Query<HashMap<String, String>>,
) -> Html<String> {
    let mut body = String::from(
        "<p>Roles: <b>Admin</b> (everything), <b>Support/NOC</b> (selected operational \
         menus), <b>Client</b> (only its ACL devices/graphs). Default deny; \
         server-side enforcement on every page/API. \
         <a href=\"/admin/users/roles\">Permission matrix by role</a></p>",
    );
    if let Some(msg) = params.get("msg") {
        let _ = write!(body, "<div class=\"notice\">{}</div>", esc(msg));
    }
    match &state.db {
        None => body.push_str("<p><b>Database not connected.</b></p>"),
        Some(db) => {
            let rows = sqlx::query(
                "SELECT u.id, u.username, u.full_name, u.role, u.enabled, \
                        u.must_change_password, u.telegram_chat_id, \
                        (u.password_hash IS NOT NULL) AS has_password, \
                        (SELECT count(*) FROM user_device_acl a WHERE a.user_id=u.id) AS acl_devices \
                 FROM users u ORDER BY u.username",
            )
            .fetch_all(db)
            .await
            .unwrap_or_default();
            body.push_str(
                "<table class=\"data\"><tr><th>Username</th><th>Name</th>\
                           <th>Role</th><th>Enabled</th><th>Password</th>\
                           <th>Device ACL</th><th>Telegram Chat ID</th><th></th></tr>",
            );
            for r in &rows {
                let id: i64 = r.get("id");
                let _ = write!(
                    body,
                    "<tr><td><a href=\"/admin/users/{id}\">{}</a></td><td>{}</td><td>{}</td>\
                     <td>{}</td><td>{}</td><td>{}</td><td>{}</td>\
                     <td><input type=\"checkbox\"></td></tr>",
                    esc(&r.get::<String, _>("username")),
                    esc(&r.get::<String, _>("full_name")),
                    esc(&r.get::<String, _>("role")),
                    if r.get::<bool, _>("enabled") {
                        "yes"
                    } else {
                        "no"
                    },
                    if !r.get::<bool, _>("has_password") {
                        "not set (must-reset)"
                    } else if r.get::<bool, _>("must_change_password") {
                        "must change"
                    } else {
                        "ok"
                    },
                    r.get::<i64, _>("acl_devices"),
                    r.get::<Option<i64>, _>("telegram_chat_id")
                        .map(|v| v.to_string())
                        .unwrap_or_default()
                );
            }
            body.push_str("</table>");
            body.push_str(
                "<h2>Add user</h2><form method=\"post\" action=\"/admin/users\">\
                 <div class=\"row\"><label>Username</label><input name=\"username\"></div>\
                 <div class=\"row\"><label>Full name</label><input name=\"full_name\" size=\"40\"></div>\
                 <div class=\"row\"><label>Role</label><select name=\"role\">\
                 <option value=\"client\">Client (viewer)</option>\
                 <option value=\"support\">Support (NOC)</option>\
                 <option value=\"admin\">Admin</option></select></div>\
                 <div class=\"row\"><label>Initial password</label>\
                 <input name=\"password\" type=\"password\"> (user must change it at login)</div>\
                 <div class=\"row\"><label></label><input type=\"submit\" value=\"Create\"></div></form>",
            );
        }
    }
    page("User Management", "console", user_of(&user), &body)
}

async fn user_create(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let Some(db) = &state.db else {
        return Redirect::to("/admin/users").into_response();
    };
    let username = form.get("username").cloned().unwrap_or_default();
    let password = form.get("password").cloned().unwrap_or_default();
    if username.trim().is_empty() || password.len() < 10 {
        return Redirect::to(
            "/admin/users?msg=Username+is+required%2C+password+must+be+at+least+10+characters",
        )
        .into_response();
    }
    let hash = match auth::hash_password(&password) {
        Ok(h) => h,
        Err(_) => return Redirect::to("/admin/users?msg=Hashing+failed").into_response(),
    };
    let result = sqlx::query(
        "INSERT INTO users (username, full_name, role, password_hash, must_change_password) \
         VALUES ($1,$2,$3,$4,TRUE)",
    )
    .bind(username.trim())
    .bind(form.get("full_name").cloned().unwrap_or_default())
    .bind(form.get("role").cloned().unwrap_or_else(|| "client".into()))
    .bind(&hash)
    .execute(db)
    .await;
    match result {
        Ok(_) => {
            auth::audit(
                db,
                user.as_ref(),
                "",
                "user_create",
                username.trim(),
                &client_ip(&headers),
            )
            .await;
            Redirect::to("/admin/users?msg=User+created").into_response()
        }
        Err(_) => Redirect::to("/admin/users?msg=Username+already+exists").into_response(),
    }
}

async fn user_edit_page(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(user_id): Path<i64>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let Some(db) = &state.db else {
        return (StatusCode::NOT_FOUND, "db not connected").into_response();
    };
    let row = sqlx::query(
        "SELECT username, full_name, email, role, enabled, telegram_chat_id \
         FROM users WHERE id=$1",
    )
    .bind(user_id)
    .fetch_optional(db)
    .await
    .ok()
    .flatten();
    let Some(row) = row else {
        return (StatusCode::NOT_FOUND, "user not found").into_response();
    };
    let role: String = row.get("role");
    let sel = |v: &str| if role == v { " selected" } else { "" };
    let mut body = String::new();
    if let Some(msg) = params.get("msg") {
        let _ = write!(body, "<div class=\"notice\">{}</div>", esc(msg));
    }
    let _ = write!(
        body,
        "<form method=\"post\" action=\"/admin/users/{user_id}\">\
         <div class=\"row\"><label>Username</label><b>{}</b></div>\
         <div class=\"row\"><label>Full name</label>\
         <input name=\"full_name\" value=\"{}\" size=\"40\"></div>\
         <div class=\"row\"><label>Email</label>\
         <input name=\"email\" value=\"{}\" size=\"40\"></div>\
         <div class=\"row\"><label>Role</label><select name=\"role\">\
         <option value=\"admin\"{}>Admin</option>\
         <option value=\"support\"{}>Support (NOC)</option>\
         <option value=\"client\"{}>Client (viewer)</option></select></div>\
         <div class=\"row\"><label>Enabled</label>\
         <input type=\"checkbox\" name=\"enabled\" value=\"1\"{}></div>\
         <div class=\"row\"><label>Telegram Chat ID</label>\
         <input name=\"telegram_chat_id\" value=\"{}\"> \
         (the bot respects this user's scope)</div>\
         <div class=\"row\"><label>Reset password</label>\
         <input name=\"password\" type=\"password\"> leave blank to keep unchanged; \
         user must change it at login</div>\
         <div class=\"row\"><label></label><input type=\"submit\" value=\"Save\"></div></form>",
        esc(&row.get::<String, _>("username")),
        esc(&row.get::<String, _>("full_name")),
        esc(&row.get::<String, _>("email")),
        sel("admin"),
        sel("support"),
        sel("client"),
        if row.get::<bool, _>("enabled") {
            " checked"
        } else {
            ""
        },
        row.get::<Option<i64>, _>("telegram_chat_id")
            .map(|v| v.to_string())
            .unwrap_or_default()
    );
    // ACL device (client).
    let acl: Vec<i64> = sqlx::query_scalar(
        "SELECT device_id FROM user_device_acl WHERE user_id=$1 ORDER BY device_id",
    )
    .bind(user_id)
    .fetch_all(db)
    .await
    .unwrap_or_default();
    let acl_text = acl
        .iter()
        .map(|i| i.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let _ = write!(
        body,
        "<h2>Device ACL (client only sees these devices)</h2>\
         <form method=\"post\" action=\"/admin/users/{user_id}/acl\">\
         <div class=\"row\"><label>Device IDs (comma-separated)</label>\
         <textarea name=\"device_ids\" rows=\"3\" cols=\"70\">{acl_text}</textarea></div>\
         <div class=\"row\"><label></label><input type=\"submit\" value=\"Save ACL\"></div></form>\
         <p>Currently {} devices. See IDs in the Devices menu. Graphs/trees follow the device ACL; \
         the tree ACL is configured separately below.</p>",
        acl.len()
    );
    let tree_acl: Vec<i64> =
        sqlx::query_scalar("SELECT tree_id FROM user_tree_acl WHERE user_id=$1 ORDER BY tree_id")
            .bind(user_id)
            .fetch_all(db)
            .await
            .unwrap_or_default();
    let tree_text = tree_acl
        .iter()
        .map(|i| i.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let _ = write!(
        body,
        "<form method=\"post\" action=\"/admin/users/{user_id}/tree-acl\">\
         <div class=\"row\"><label>Graph Tree IDs (comma-separated)</label>\
         <textarea name=\"tree_ids\" rows=\"2\" cols=\"70\">{tree_text}</textarea></div>\
         <div class=\"row\"><label></label><input type=\"submit\" value=\"Save Tree ACL\"></div></form>"
    );
    // Override permission per user.
    let overrides: HashMap<String, bool> =
        sqlx::query("SELECT permission, allowed FROM user_permissions WHERE user_id=$1")
            .bind(user_id)
            .fetch_all(db)
            .await
            .unwrap_or_default()
            .iter()
            .map(|r| {
                (
                    r.get::<String, _>("permission"),
                    r.get::<bool, _>("allowed"),
                )
            })
            .collect();
    body.push_str(
        "<h2>Per-user permission overrides</h2>\
         <form method=\"post\" action=\"/admin/users/",
    );
    let _ = write!(
        body,
        "{user_id}/permissions\"><table class=\"data\">\
                        <tr><th>Permission</th><th>Role default</th><th>Override</th></tr>"
    );
    for perm in auth::PERMISSIONS {
        let cur = overrides.get(*perm);
        let _ = write!(
            body,
            "<tr><td>{perm}</td><td>{}</td><td><select name=\"perm:{perm}\">\
             <option value=\"inherit\"{}>inherit role</option>\
             <option value=\"allow\"{}>allow</option>\
             <option value=\"deny\"{}>deny</option></select></td></tr>",
            if auth::role_default(&role, perm) {
                "allow"
            } else {
                "deny"
            },
            if cur.is_none() { " selected" } else { "" },
            if cur == Some(&true) { " selected" } else { "" },
            if cur == Some(&false) { " selected" } else { "" }
        );
    }
    body.push_str("</table><input type=\"submit\" value=\"Save Override\"></form>");
    page(
        &format!("User: {}", row.get::<String, _>("username")),
        "console",
        user_of(&user),
        &body,
    )
    .into_response()
}

async fn user_edit_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(user_id): Path<i64>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let Some(db) = &state.db else {
        return Redirect::to("/admin/users").into_response();
    };
    let telegram_chat_id: Option<i64> = form
        .get("telegram_chat_id")
        .and_then(|v| v.trim().parse().ok());
    let _ = sqlx::query(
        "UPDATE users SET full_name=$1, email=$2, role=$3, enabled=$4, \
                telegram_chat_id=$5 WHERE id=$6",
    )
    .bind(form.get("full_name").cloned().unwrap_or_default())
    .bind(form.get("email").cloned().unwrap_or_default())
    .bind(form.get("role").cloned().unwrap_or_else(|| "client".into()))
    .bind(form.contains_key("enabled"))
    .bind(telegram_chat_id)
    .bind(user_id)
    .execute(db)
    .await;
    let password = form.get("password").cloned().unwrap_or_default();
    if password.len() >= 10 {
        if let Ok(hash) = auth::hash_password(&password) {
            let _ = sqlx::query(
                "UPDATE users SET password_hash=$1, must_change_password=TRUE WHERE id=$2",
            )
            .bind(hash)
            .bind(user_id)
            .execute(db)
            .await;
            // Cabut session lama user itu.
            let _ = sqlx::query("DELETE FROM sessions WHERE user_id=$1")
                .bind(user_id)
                .execute(db)
                .await;
        }
    }
    auth::audit(
        db,
        user.as_ref(),
        "",
        "user_update",
        &format!(
            "user_id={user_id} role={}",
            form.get("role").cloned().unwrap_or_default()
        ),
        &client_ip(&headers),
    )
    .await;
    Redirect::to(&format!("/admin/users/{user_id}?msg=Saved")).into_response()
}

async fn user_acl_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    Path((user_id, kind)): Path<(i64, String)>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let Some(db) = &state.db else {
        return Redirect::to("/admin/users").into_response();
    };
    let (table, column, field) = if kind == "tree-acl" {
        ("user_tree_acl", "tree_id", "tree_ids")
    } else {
        ("user_device_acl", "device_id", "device_ids")
    };
    let ids: Vec<i64> = form
        .get(field)
        .cloned()
        .unwrap_or_default()
        .split(',')
        .filter_map(|p| p.trim().parse::<i64>().ok())
        .collect();
    let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
        "DELETE FROM {table} WHERE user_id=$1"
    )))
    .bind(user_id)
    .execute(db)
    .await;
    for id in &ids {
        let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO {table} (user_id, {column}) VALUES ($1,$2) \
             ON CONFLICT DO NOTHING"
        )))
        .bind(user_id)
        .bind(id)
        .execute(db)
        .await;
    }
    auth::audit(
        db,
        user.as_ref(),
        "",
        "user_acl_update",
        &format!("user_id={user_id} {kind} {} item", ids.len()),
        &client_ip(&headers),
    )
    .await;
    Redirect::to(&format!("/admin/users/{user_id}?msg=ACL+saved")).into_response()
}

async fn user_permissions_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(user_id): Path<i64>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let Some(db) = &state.db else {
        return Redirect::to("/admin/users").into_response();
    };
    let _ = sqlx::query("DELETE FROM user_permissions WHERE user_id=$1")
        .bind(user_id)
        .execute(db)
        .await;
    for perm in auth::PERMISSIONS {
        match form.get(&format!("perm:{perm}")).map(String::as_str) {
            Some("allow") | Some("deny") => {
                let _ = sqlx::query(
                    "INSERT INTO user_permissions (user_id, permission, allowed) \
                     VALUES ($1,$2,$3)",
                )
                .bind(user_id)
                .bind(perm)
                .bind(form.get(&format!("perm:{perm}")).map(String::as_str) == Some("allow"))
                .execute(db)
                .await;
            }
            _ => {}
        }
    }
    auth::audit(
        db,
        user.as_ref(),
        "",
        "user_permissions_update",
        &format!("user_id={user_id}"),
        &client_ip(&headers),
    )
    .await;
    Redirect::to(&format!("/admin/users/{user_id}?msg=Overrides+saved")).into_response()
}

async fn roles_page(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
) -> Html<String> {
    let mut overrides: HashMap<(String, String), bool> = HashMap::new();
    if let Some(db) = &state.db {
        if let Ok(rows) = sqlx::query("SELECT role, permission, allowed FROM role_permissions")
            .fetch_all(db)
            .await
        {
            for r in rows {
                overrides.insert(
                    (r.get::<String, _>("role"), r.get::<String, _>("permission")),
                    r.get::<bool, _>("allowed"),
                );
            }
        }
    }
    let mut body = String::from(
        "<p>Permission matrix by role. Checked = allowed. Admin always has everything \
         (cannot be locked out from here). Changes are recorded in the audit log.</p>\
         <form method=\"post\" action=\"/admin/users/roles\">\
         <table class=\"data\"><tr><th>Permission</th><th>Support (NOC)</th>\
         <th>Client (viewer)</th></tr>",
    );
    for perm in auth::PERMISSIONS {
        let effective = |role: &str| {
            overrides
                .get(&(role.to_owned(), (*perm).to_owned()))
                .copied()
                .unwrap_or_else(|| auth::role_default(role, perm))
        };
        let _ = write!(
            body,
            "<tr><td>{perm}</td>\
             <td><input type=\"checkbox\" name=\"support:{perm}\" value=\"1\"{}></td>\
             <td><input type=\"checkbox\" name=\"client:{perm}\" value=\"1\"{}></td></tr>",
            if effective("support") { " checked" } else { "" },
            if effective("client") { " checked" } else { "" }
        );
    }
    body.push_str("</table><input type=\"submit\" value=\"Save Matrix\"></form>");
    page("Role Permission Matrix", "console", user_of(&user), &body)
}

async fn roles_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let Some(db) = &state.db else {
        return Redirect::to("/admin/users/roles").into_response();
    };
    for role in ["support", "client"] {
        for perm in auth::PERMISSIONS {
            let allowed = form.contains_key(&format!("{role}:{perm}"));
            if allowed == auth::role_default(role, perm) {
                let _ = sqlx::query("DELETE FROM role_permissions WHERE role=$1 AND permission=$2")
                    .bind(role)
                    .bind(perm)
                    .execute(db)
                    .await;
            } else {
                let _ = sqlx::query(
                    "INSERT INTO role_permissions (role, permission, allowed) \
                     VALUES ($1,$2,$3) ON CONFLICT (role, permission) \
                     DO UPDATE SET allowed=$3",
                )
                .bind(role)
                .bind(perm)
                .bind(allowed)
                .execute(db)
                .await;
            }
        }
    }
    auth::audit(
        db,
        user.as_ref(),
        "",
        "role_permissions_update",
        "",
        &client_ip(&headers),
    )
    .await;
    Redirect::to("/admin/users?msg=Permission+matrix+saved").into_response()
}

// ---------- Halaman menu lain (data nyata / antrean jujur) ----------

macro_rules! list_page {
    ($name:ident, $path:expr, $title:expr, $intro:expr, $headers:expr, $sql:expr, $acl:expr, $bulk:expr) => {
        async fn $name(
            State(state): State<AppState>,
            Extension(user): Extension<Option<CurrentUser>>,
            Query(params): Query<HashMap<String, String>>,
        ) -> Html<String> {
            table_page(
                &state,
                &user,
                $title,
                "console",
                $intro,
                $headers,
                $sql,
                $acl,
                $path,
                params.get("q").map_or("", String::as_str),
                $bulk,
                params.get("msg").map(String::as_str),
            )
            .await
        }
    };
}

list_page!(
    data_sources_page,
    "/admin/data-sources",
    "Data Sources",
    "Imported data sources (the real poller reads their poller_items).",
    &["Name", "ID", "Poller Interval", "Active"],
    "SELECT name_cache, id, step_secs, \
            CASE WHEN active THEN 'yes' ELSE 'no' END \
     FROM data_sources WHERE ($1::bigint[] IS NULL OR device_id=ANY($1)) \
     ORDER BY id LIMIT 300",
    true,
    Some("data-sources")
);
list_page!(
    retention_page,
    "/admin/retention",
    "Retention & Aggregates",
    "No RRD archives: raw samples live in the TimescaleDB hypertable and \
     long ranges read the 5m/1h/1d continuous aggregates below \
     (real-time, so the current minute is included). Final retention \
     lengths await the user's decision.",
    &["Continuous Aggregate", "Materialized Only", "Compression"],
    "SELECT view_name, materialized_only::text, compression_enabled::text \
     FROM timescaledb_information.continuous_aggregates ORDER BY view_name",
    false,
    None
);
list_page!(
    data_queries_page,
    "/admin/data-queries",
    "Data Queries",
    "Imported data queries (SNMP queries); XML definitions preserved.",
    &["Name", "ID", "XML Path"],
    "SELECT name, id, xml_path FROM data_queries ORDER BY name LIMIT 300",
    false,
    Some("data-queries")
);
list_page!(
    data_inputs_page,
    "/admin/data-inputs",
    "Data Input Methods",
    "Imported input methods; common script/script-server ones already have native Rust equivalents \
     in the poller (see the Poller page).",
    &["Name", "ID", "Type"],
    "SELECT name, id, type_id::bigint FROM data_input_methods ORDER BY name LIMIT 300",
    false,
    Some("data-inputs")

);
list_page!(
    graph_templates_page,
    "/admin/graph-templates",
    "Graph Templates",
    "Imported graph templates.",
    &["Title", "ID"],
    "SELECT name, id FROM graph_templates ORDER BY name LIMIT 300",
    false,
    Some("graph-templates")
);
list_page!(
    host_templates_page,
    "/admin/host-templates",
    "Host Templates",
    "Imported host templates.",
    &["Title", "ID"],
    "SELECT name, id FROM host_templates ORDER BY name LIMIT 300",
    false,
    Some("host-templates")
);
list_page!(
    data_templates_page,
    "/admin/data-templates",
    "Data Templates",
    "Imported data templates.",
    &["Title", "ID"],
    "SELECT name, id FROM data_templates ORDER BY name LIMIT 300",
    false,
    Some("data-templates")
);

// ---------- Aset & router ----------

const UPLOT_JS: &[u8] = include_bytes!("../../../assets/vendor/uPlot.iife.min.js");
const UPLOT_CSS: &[u8] = include_bytes!("../../../assets/vendor/uPlot.min.css");
const BIDARA_GRAPH_JS: &[u8] = include_bytes!("../../../assets/bidara-graph.js");
const LOGO_PNG: &[u8] = include_bytes!("../../../assets/logo.png");
const FAVICON_PNG: &[u8] = include_bytes!("../../../assets/favicon-64.png");

async fn uplot_js() -> ([(header::HeaderName, &'static str); 1], &'static [u8]) {
    ([(header::CONTENT_TYPE, "text/javascript")], UPLOT_JS)
}

async fn uplot_css() -> ([(header::HeaderName, &'static str); 1], &'static [u8]) {
    ([(header::CONTENT_TYPE, "text/css")], UPLOT_CSS)
}

async fn bidara_graph_js() -> ([(header::HeaderName, &'static str); 1], &'static [u8]) {
    ([(header::CONTENT_TYPE, "text/javascript")], BIDARA_GRAPH_JS)
}

async fn logo() -> ([(header::HeaderName, &'static str); 1], &'static [u8]) {
    ([(header::CONTENT_TYPE, "image/png")], LOGO_PNG)
}

async fn favicon() -> ([(header::HeaderName, &'static str); 1], &'static [u8]) {
    ([(header::CONTENT_TYPE, "image/png")], FAVICON_PNG)
}

/// Daemon latar: scheduler Router Backup + bot Telegram.
pub fn spawn_background(db: PgPool) {
    tokio::spawn(backup::scheduler_loop(db.clone()));
    tokio::spawn(telegram::daemon_loop(db.clone()));
    tokio::spawn(reports::evaluator_loop(db.clone()));
    tokio::spawn(titles::scheduler_loop(db));
}

pub fn router() -> Router {
    router_with_state(AppState::default())
}

pub fn router_with_state(state: AppState) -> Router {
    Router::new()
        .route("/", get(dashboard))
        .route("/login", get(login_page).post(login_submit))
        .route("/setup", axum::routing::post(setup_submit))
        .route("/logout", get(logout))
        .route(
            "/account/password",
            get(password_page).post(password_submit),
        )
        .route("/graphs", get(graphs_page))
        .route("/graphs/{id}", get(graph_page))
        .route("/topology", get(topology::topology_page))
        .route("/api/graphs/{id}/series", get(graph_series_api))
        .route("/api/graphs/{id}/export.png", get(graph_export_png))
        .route("/api/topology/status", get(topology_status_api))
        .route("/api/topology/data", get(topology::topology_data_api))
        .route(
            "/api/topology/layout",
            axum::routing::post(topology::topology_layout_save),
        )
        .route(
            "/api/topology/layout/reset",
            axum::routing::post(topology::topology_layout_reset),
        )
        .route("/api/topology/link", get(topology::topology_link_api))
        .route(
            "/api/topology/link/mapping",
            axum::routing::post(topology::topology_link_mapping_save),
        )
        .route(
            "/api/topology/graph-search",
            get(topology::topology_graph_search_api),
        )
        .route(
            "/api/topology/device-search",
            get(topology::topology_device_search_api),
        )
        .route(
            "/api/topology/link-preview",
            get(topology::topology_link_preview_api),
        )
        .route(
            "/api/topology/interfaces",
            get(topology::topology_interfaces_api),
        )
        .route(
            "/api/topology/nodes",
            axum::routing::post(topology::topology_node_create),
        )
        .route(
            "/api/topology/nodes/update",
            axum::routing::post(topology::topology_node_update),
        )
        .route(
            "/api/topology/nodes/delete",
            axum::routing::post(topology::topology_node_delete),
        )
        .route(
            "/api/topology/links",
            axum::routing::post(topology::topology_link_create),
        )
        .route(
            "/api/topology/links/update",
            axum::routing::post(topology::topology_link_update),
        )
        .route(
            "/api/topology/links/delete",
            axum::routing::post(topology::topology_link_delete),
        )
        .route("/api/monitor/status", get(monitor_status_api))
        .route("/propagation", get(propagation::propagation_page))
        .route("/api/propagation/check", get(propagation::check_api))
        .route("/api/propagation/asn/{asn}", get(propagation::asn_api))
        .route(
            "/api/propagation/traceroute",
            axum::routing::post(propagation::traceroute_api),
        )
        .route("/ipam", get(ipam::ipam_page))
        .route("/ipam/prefixes", axum::routing::post(ipam::prefix_create))
        .route(
            "/ipam/prefixes/{id}/edit",
            axum::routing::post(ipam::prefix_edit),
        )
        .route(
            "/ipam/prefixes/{id}/delete",
            axum::routing::post(ipam::prefix_delete),
        )
        .route(
            "/ipam/prefixes/{id}/split",
            axum::routing::post(ipam::prefix_split),
        )
        .route(
            "/ipam/prefixes/{id}/allocate-subnet",
            axum::routing::post(ipam::allocate_subnet),
        )
        .route(
            "/ipam/prefixes/{id}/allocate-ip",
            axum::routing::post(ipam::allocate_ip),
        )
        .route(
            "/ipam/prefixes/{id}/revoke",
            axum::routing::post(ipam::prefix_revoke),
        )
        .route(
            "/ipam/prefixes/{id}/join",
            axum::routing::post(ipam::prefix_join),
        )
        .route(
            "/ipam/addresses/{id}/revoke",
            axum::routing::post(ipam::address_revoke),
        )
        .route("/ipam/vlans", axum::routing::post(ipam::vlan_create))
        .route(
            "/ipam/vlans/{id}/edit",
            axum::routing::post(ipam::vlan_edit),
        )
        .route(
            "/ipam/vlans/{id}/delete",
            axum::routing::post(ipam::vlan_delete),
        )
        .route("/api/ipam/prefixes", get(ipam::prefixes_api))
        .route("/api/poller/status", get(poller_status_api))
        .route("/api/menu", get(menu_api))
        .route("/admin/graphs", get(graph_management_page))
        .route("/admin/graphs/bulk", axum::routing::post(graph_bulk_submit))
        .route(
            "/admin/graphs/{id}/title",
            get(graph_title_page).post(graph_title_submit),
        )
        .route(
            "/admin/devices/{id}/refresh-metadata",
            axum::routing::post(device_refresh_metadata),
        )
        .route(
            "/admin/settings/metadata-refresh",
            axum::routing::post(metadata_settings_save),
        )
        .route(
            "/admin/graphs/{id}/swap",
            axum::routing::post(graph_swap_submit),
        )
        .route(
            "/admin/trees",
            get(trees::trees_page).post(trees::tree_create),
        )
        .route("/admin/trees/{id}", get(trees::tree_edit_page))
        .route(
            "/admin/trees/{id}/save",
            axum::routing::post(trees::tree_save),
        )
        .route(
            "/admin/trees/{id}/delete",
            axum::routing::post(trees::tree_delete),
        )
        .route(
            "/admin/trees/{id}/duplicate",
            axum::routing::post(trees::tree_duplicate),
        )
        .route(
            "/admin/trees/{id}/items",
            axum::routing::post(trees::tree_item_add),
        )
        .route(
            "/admin/trees/{id}/items/reparent",
            axum::routing::post(trees::tree_item_reparent),
        )
        .route(
            "/admin/trees/{id}/items/{item_id}/delete",
            axum::routing::post(trees::tree_item_delete),
        )
        .route(
            "/admin/trees/{id}/items/{item_id}/move",
            axum::routing::post(trees::tree_item_move),
        )
        .route("/admin/data-sources", get(data_sources_page))
        .route(
            "/admin/{entity}/bulk",
            axum::routing::post(bulk::bulk_submit),
        )
        .route("/admin/retention", get(retention_page))
        .route("/admin/devices", get(devices_page))
        .route(
            "/admin/devices/new",
            get(devices::device_new_page).post(devices::device_new_submit),
        )
        .route(
            "/admin/devices/test-snmp",
            axum::routing::post(devices::test_snmp),
        )
        .route(
            "/admin/devices/snmp-query",
            axum::routing::post(devices::snmp_query),
        )
        .route(
            "/admin/devices/test-ping",
            axum::routing::post(devices::test_ping),
        )
        .route(
            "/admin/devices/test-cegatan",
            axum::routing::post(devices::test_cegatan),
        )
        .route(
            "/admin/devices/bulk",
            axum::routing::post(devices::devices_bulk),
        )
        .route(
            "/admin/devices/{id}/edit",
            get(devices::device_edit_page).post(devices::device_edit_submit),
        )
        .route(
            "/admin/devices/{id}/duplicate",
            axum::routing::post(devices::device_duplicate),
        )
        .route(
            "/admin/devices/{id}/toggle-disabled",
            axum::routing::post(devices::device_toggle_disabled),
        )
        .route(
            "/admin/devices/{id}/delete",
            get(devices::device_delete_page).post(devices::device_delete_submit),
        )
        .route(
            "/admin/devices/{id}/create-graphs",
            get(devices::create_graphs_page).post(devices::create_graphs_submit),
        )
        .route(
            "/admin/devices/{id}/create-graphs/refresh",
            axum::routing::post(devices::create_graphs_refresh),
        )
        .route(
            "/admin/devices/{id}/backup",
            get(device_backup_page).post(device_backup_submit),
        )
        .route(
            "/admin/devices/{id}/advanced-ping",
            axum::routing::post(advanced_ping_enable_submit),
        )
        .route(
            "/admin/devices/advanced-ping-bulk",
            axum::routing::post(advanced_ping_bulk_submit),
        )
        .route("/admin/data-queries", get(data_queries_page))
        .route("/admin/data-inputs", get(data_inputs_page))
        .route("/admin/graph-templates", get(graph_templates_page))
        .route("/admin/host-templates", get(host_templates_page))
        .route("/admin/data-templates", get(data_templates_page))
        .route("/admin/settings", get(settings_page))
        .route(
            "/admin/settings/spike",
            axum::routing::post(spike_settings_save),
        )
        .route(
            "/admin/settings/alarm",
            axum::routing::post(alarm::alarm_settings_save),
        )
        .route(
            "/api/alarm-settings",
            get(alarm::alarm_settings_api_get).post(alarm::alarm_settings_api_post),
        )
        .route("/admin/telegram", get(telegram_page).post(telegram_save))
        .route("/admin/telegram/mode", axum::routing::post(telegram_mode))
        .route(
            "/admin/telegram/destinations",
            axum::routing::post(telegram_destination_add),
        )
        .route(
            "/admin/telegram/destinations/{id}/{action}",
            axum::routing::post(telegram_destination_action),
        )
        .route("/admin/utilities", get(utilities_page))
        .route("/admin/audit", get(audit_page))
        .route("/admin/reports", get(reports::reports_page))
        .route(
            "/admin/reports/watchlist",
            axum::routing::post(reports::watchlist_save),
        )
        .route(
            "/admin/reports/watchlist/add",
            axum::routing::post(reports::watchlist_add_multi),
        )
        .route(
            "/admin/reports/watchlist/{id}/delete",
            axum::routing::post(reports::watchlist_delete),
        )
        .route(
            "/admin/reports/generate",
            axum::routing::post(reports::report_generate),
        )
        .route("/admin/reports/{id}", get(reports::report_view))
        .route(
            "/admin/reports/{id}/download",
            get(reports::report_download),
        )
        .route(
            "/admin/reports/{id}/send",
            axum::routing::post(reports::report_send),
        )
        .route("/admin/backups", get(backups_page))
        .route("/admin/backups/diff", get(backup_diff_page))
        .route(
            "/admin/backups/detect-all",
            axum::routing::post(backup_detect_all_submit),
        )
        .route(
            "/admin/backups/run-all",
            axum::routing::post(backup_run_all_submit),
        )
        .route(
            "/admin/backups/{device_id}/detect",
            axum::routing::post(backup_detect_submit),
        )
        .route(
            "/admin/backups/{device_id}/test",
            axum::routing::post(backup_test_submit),
        )
        .route(
            "/admin/backups/{device_id}/run",
            axum::routing::post(backup_run_submit),
        )
        .route("/admin/backups/runs/{id}", get(backup_run_view))
        .route("/admin/backups/runs/{id}/download", get(backup_download))
        .route("/admin/poller", get(poller_page))
        .route("/admin/data-cleanup", get(cleanup_page))
        .route("/admin/monitor", get(monitor_page))
        .route("/admin/aggregate", get(aggregate_page))
        .route("/admin/realtime", get(realtime_page))
        .route("/admin/users", get(users_page).post(user_create))
        .route("/admin/users/roles", get(roles_page).post(roles_submit))
        .route(
            "/admin/users/{id}",
            get(user_edit_page).post(user_edit_submit),
        )
        .route(
            "/admin/users/{id}/{kind}",
            axum::routing::post(user_acl_or_permissions),
        )
        .route(
            "/admin/api-tokens",
            get(api::api_tokens_page).post(api::api_token_create),
        )
        .route(
            "/admin/api-tokens/{id}/{action}",
            axum::routing::post(api::api_token_action),
        )
        .route("/api/v1/openapi.json", get(api::v1_openapi))
        .route("/api/v1/graphs", get(api::v1_graphs))
        .route("/api/v1/graphs/{id}", get(api::v1_graph))
        .route("/api/v1/graphs/{id}/data", get(api::v1_graph_data))
        .route("/api/v1/graphs/{id}/stats", get(api::v1_graph_stats))
        .route("/api/v1/graphs/{id}/export.png", get(api::v1_graph_png))
        .route("/api/v1/devices", get(api::v1_devices))
        .route("/api/v1/devices/{id}/graphs", get(api::v1_device_graphs))
        .route(
            "/api/v1/devices/{id}/graphs/stats",
            get(api::v1_device_graphs_stats),
        )
        .route(
            "/api/v1/devices/{id}/graphs/export.png",
            get(api::v1_device_graphs_export),
        )
        .route("/api/v1/status", get(api::v1_status))
        .route("/health", get(health))
        .route("/api/auth/state", get(auth_state))
        .route("/assets/logo.png", get(logo))
        .route("/assets/uPlot.iife.min.js", get(uplot_js))
        .route("/assets/uPlot.min.css", get(uplot_css))
        .route("/assets/bidara-graph.js", get(bidara_graph_js))
        .route("/assets/favicon.png", get(favicon))
        .route("/favicon.ico", get(favicon))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ))
        .with_state(state)
}

async fn backup_download(
    state: State<AppState>,
    user: Extension<Option<CurrentUser>>,
    Path(run_id): Path<i64>,
) -> Response {
    backup_run_view(
        state,
        user,
        Path(run_id),
        Query(HashMap::from([("download".to_owned(), "1".to_owned())])),
    )
    .await
}

async fn user_acl_or_permissions(
    state: State<AppState>,
    headers: HeaderMap,
    user: Extension<Option<CurrentUser>>,
    Path((user_id, kind)): Path<(i64, String)>,
    form: Form<HashMap<String, String>>,
) -> Response {
    if kind == "permissions" {
        user_permissions_submit(state, headers, user, Path(user_id), form).await
    } else {
        user_acl_submit(state, headers, user, Path((user_id, kind)), form).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pagination_links_keep_filters_and_clamp_page() {
        // 119 graph MX204, 60/halaman: halaman 2 harus ada link Next/Prev.
        let html = pagination_html(
            "/graphs",
            &[("q", String::new()), ("device_id", "40".to_owned())],
            2,
            60,
            119,
        );
        assert!(
            html.contains("Page 2 of 2 — showing 61-119 of 119"),
            "{html}"
        );
        assert!(html.contains("/graphs?device_id=40&amp;page=1"), "{html}");
        assert!(!html.contains("page=3"), "{html}");
        // Page di luar rentang di-clamp ke halaman terakhir.
        let html = pagination_html("/admin/graphs", &[], 99, 200, 475);
        assert!(
            html.contains("Page 3 of 3 — showing 401-475 of 475"),
            "{html}"
        );
        let mut p = HashMap::new();
        assert_eq!(page_param(&p), 1);
        p.insert("page".to_owned(), "0".to_owned());
        assert_eq!(page_param(&p), 1);
        p.insert("page".to_owned(), "3".to_owned());
        assert_eq!(page_param(&p), 3);
    }

    #[test]
    fn graph_desc_hidden_when_empty_or_same_as_title() {
        assert_eq!(graph_desc_html("MX204 - Traffic - xe-0/0/1", None), "");
        assert_eq!(graph_desc_html("T", Some("  ")), "");
        assert_eq!(graph_desc_html("T", Some("T")), "");
        let html = graph_desc_html("T", Some("Uplink <core>"));
        assert!(html.contains("graph-desc"), "{html}");
        assert!(html.contains("Uplink &lt;core&gt;"), "{html}");
    }

    #[test]
    fn table_search_pattern_escapes_wildcards() {
        assert_eq!(search_pattern("JAENURI"), "%JAENURI%");
        assert_eq!(search_pattern(""), "%%");
        assert_eq!(search_pattern("a%b_c\\d"), "%a\\%b\\_c\\\\d%");
    }

    #[test]
    fn table_search_sql_acl_placeholder_and_limit() {
        let sql = "SELECT g.title FROM graphs g \
                   WHERE ($1::bigint[] IS NULL OR g.device_id=ANY($1)) \
                   ORDER BY g.id LIMIT 200";
        let filtered = table_search_sql(sql, true, "JAENURI");
        assert!(
            filtered.contains("bidara_list::text ILIKE $2"),
            "{filtered}"
        );
        assert!(!filtered.contains("LIMIT 200"), "{filtered}");
        assert!(filtered.ends_with("LIMIT 500"), "{filtered}");
        let unfiltered = table_search_sql(sql, true, "");
        assert!(unfiltered.contains("LIMIT 200"), "{unfiltered}");
        let no_acl = table_search_sql(
            "SELECT name FROM settings ORDER BY name LIMIT 500",
            false,
            "x",
        );
        assert!(no_acl.contains("ILIKE $1"), "{no_acl}");
    }

    #[test]
    fn graph_bulk_parse_ids_action_q() {
        let (action, q, confirmed, ids) = parse_graph_bulk(
            "action=delete&q=SUGIANTO+10.90.1.3&graph=51&graph=199&graph=51&graph=x",
        );
        assert_eq!(action, "delete");
        assert_eq!(q, "SUGIANTO 10.90.1.3");
        assert!(!confirmed);
        assert_eq!(ids, vec![51, 199]);
        let (_, _, confirmed, _) = parse_graph_bulk("confirmed=1&graph=1");
        assert!(confirmed);
    }

    /// Integration: bulk delete membersihkan orphan, mempertahankan shared.
    /// Jalan manual: DATABASE_URL=... cargo test graph_bulk_delete_orphan -- --ignored
    #[tokio::test]
    #[ignore]
    async fn graph_bulk_delete_orphan_vs_shared() {
        let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
        let db = PgPool::connect(&url).await.unwrap();
        let tag = format!("bulkdel-test-{}", std::process::id());
        let ds: i64 = sqlx::query_scalar(
            "INSERT INTO data_sources (name, name_cache) VALUES ($1,$1) RETURNING id",
        )
        .bind(&tag)
        .fetch_one(&db)
        .await
        .unwrap();
        let mk_series = |name: &'static str| {
            let db = db.clone();
            async move {
                sqlx::query_scalar::<_, i64>(
                    "INSERT INTO series (name, ds_type, data_source_id) \
                     VALUES ($1,'gauge',$2) RETURNING id",
                )
                .bind(name)
                .bind(ds)
                .fetch_one(&db)
                .await
                .unwrap()
            }
        };
        let orphan = mk_series("orphan").await;
        let shared = mk_series("shared").await;
        sqlx::query(
            "INSERT INTO poller_items (legacy_data_source_id, data_source_id, action, rrd_name) \
             VALUES ($1,$2,0,'orphan')",
        )
        .bind(-ds)
        .bind(ds)
        .execute(&db)
        .await
        .unwrap();
        let mk_graph = |title: String| {
            let db = db.clone();
            async move {
                sqlx::query_scalar::<_, i64>("INSERT INTO graphs (title) VALUES ($1) RETURNING id")
                    .bind(title)
                    .fetch_one(&db)
                    .await
                    .unwrap()
            }
        };
        let ga = mk_graph(format!("{tag}-A")).await;
        let gb = mk_graph(format!("{tag}-B")).await;
        for (g, ser) in [(ga, orphan), (ga, shared), (gb, shared)] {
            sqlx::query(
                "INSERT INTO graph_items (graph_id, series_id, item_type) VALUES ($1,$2,7)",
            )
            .bind(g)
            .bind(ser)
            .execute(&db)
            .await
            .unwrap();
        }
        sqlx::query("INSERT INTO metric_samples (series_id, ts, raw_value) VALUES ($1, now(), 1)")
            .bind(orphan)
            .execute(&db)
            .await
            .unwrap();

        let (deleted, series_deleted, ds_deleted) = delete_graphs(&db, &[ga], &None).await.unwrap();
        assert_eq!(deleted.len(), 1);
        assert_eq!(series_deleted, 1, "only orphan series cleaned");
        assert_eq!(ds_deleted, 0, "shared data source kept");
        let count = |sql: &'static str, id: i64| {
            let db = db.clone();
            async move {
                sqlx::query_scalar::<_, i64>(sql)
                    .bind(id)
                    .fetch_one(&db)
                    .await
                    .unwrap()
            }
        };
        assert_eq!(
            count("SELECT count(*) FROM graphs WHERE id=$1", ga).await,
            0
        );
        assert_eq!(
            count("SELECT count(*) FROM graphs WHERE id=$1", gb).await,
            1
        );
        assert_eq!(
            count("SELECT count(*) FROM series WHERE id=$1", orphan).await,
            0
        );
        assert_eq!(
            count("SELECT count(*) FROM series WHERE id=$1", shared).await,
            1
        );
        assert_eq!(
            count(
                "SELECT count(*) FROM metric_samples WHERE series_id=$1",
                orphan
            )
            .await,
            0
        );
        assert_eq!(
            count("SELECT count(*) FROM data_sources WHERE id=$1", ds).await,
            1
        );
        assert_eq!(
            count(
                "SELECT count(*) FROM poller_items WHERE data_source_id=$1",
                ds
            )
            .await,
            1
        );
        // Cleanup fixture B + shared.
        let (deleted, series_deleted, ds_deleted) = delete_graphs(&db, &[gb], &None).await.unwrap();
        assert_eq!(deleted.len(), 1);
        assert_eq!(series_deleted, 1);
        assert_eq!(ds_deleted, 1, "now-orphan data source cleaned");
        assert_eq!(
            count(
                "SELECT count(*) FROM poller_items WHERE data_source_id=$1",
                ds
            )
            .await,
            0
        );
    }

    #[test]
    fn dashboard_lists_exact_sidebar() {
        let html = dashboard_html();
        for section in [
            "Management",
            "Collection Methods",
            "Templates",
            "Configuration",
            "Utilities",
        ] {
            assert!(html.contains(section), "missing section {section}");
        }
        for item in [
            "Retention & Aggregates",
            "Router Backups",
            "Reports",
            "Telegram",
            "Topologi",
            "console",
            "graphs",
            "monitor",
        ] {
            assert!(html.contains(item), "missing {item}");
        }
        for gone in [
            "Mikrotik Users",
            "SuperLinks Pages",
            "Map Templates",
            "Plugin Management",
            "Import Templates",
            "Export Templates",
            "New Graphs",
        ] {
            assert!(!html.contains(gone), "legacy menu still present: {gone}");
        }
    }

    #[test]
    fn client_menu_filtered() {
        let client = CurrentUser {
            id: 9,
            username: "client-uji".into(),
            role: "client".into(),
            must_change_password: false,
            permissions: auth::PERMISSIONS
                .iter()
                .filter(|p| auth::role_default("client", p))
                .map(|p| (*p).to_owned())
                .collect(),
            device_acl: Some([1].into_iter().collect()),
            tree_acl: Some(Default::default()),
        };
        let html = dashboard_html_counts(None, Some(&client));
        assert!(html.contains("Logged in as client-uji"));
        assert!(!html.contains("User Management"));
        assert!(!html.contains("Settings"));
        // Client boleh lihat Topologi (ACL-filtered), tanpa edit.
        assert!(html.contains("Topologi"));
        assert!(html.contains("Hide menu"));
        assert!(html.contains("Devices"));
    }

    #[tokio::test]
    async fn health_is_ok() {
        let Json(h) = health().await;
        assert_eq!(h.status, "ok");
        assert_eq!(h.timezone, "Asia/Jakarta");
        assert_eq!(h.migrations, 33);
    }

    #[test]
    fn graphs_page_auto_hides_sidebar_and_tree_is_dashed() {
        // Tab graphs: sidebar otomatis hide saat halaman graphs dibuka.
        assert!(THEME_JS.contains("bidaraGraphsPage"));
        assert!(THEME_JS.contains("side-collapsed"));
        // Graph tree mode tree: garis putus-putus parent-child di CSS.
        assert!(CSS.contains(".gtree-item::before"));
        assert!(CSS.contains("border-left:1px dashed"));
        assert!(CSS.contains("border-top:1px dashed"));
    }

    #[test]
    fn backend_down_error_page_is_never_cached() {
        // Regresi 2026-12-29: /ipam tampil "Backend unavailable" terus
        // sesudah update karena halaman error statis ter-cache browser
        // (heuristic caching Last-Modified, tanpa Cache-Control).
        let nginx = include_str!("../../../frontend/nginx.conf");
        for loc in ["location @backend_down", "location @api_down"] {
            let start = nginx.find(loc).expect(loc);
            let block = &nginx[start..nginx[start..].find("\n    }").unwrap() + start];
            assert!(
                block.contains("Cache-Control \"no-store\""),
                "{loc} wajib no-store"
            );
        }
        // Retry harus memuat ulang URL saat ini, bukan pulang ke "/".
        let down = include_str!("../../../frontend/backend-down.html");
        assert!(down.contains("location.reload()"));
    }

    #[test]
    fn topology_example_counts() {
        let topo: serde_json::Value = serde_json::from_str(TOPOLOGY_EXAMPLE_JSON).unwrap();
        assert_eq!(topo["nodes"].as_array().unwrap().len(), 6);
        assert_eq!(topo["edges"].as_array().unwrap().len(), 5);
    }
}
