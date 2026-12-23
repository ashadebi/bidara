//! Bot Telegram Bidara (bot baru khusus Bidara, bukan
//! @cegatandnsbot — satu token = satu polling daemon).
//!
//! Config-driven dari dashboard Settings > Telegram: token
//! terenkripsi (kosong default = bot belum aktif, form tetap bisa
//! diisi), tujuan update per baris (group / chat pribadi /
//! keduanya, jenis update per tujuan, test per tujuan), allowlist
//! command terpisah dari tujuan alert. Daemon long-polling hanya
//! menjawab chat allowlist; chat lain diabaikan. Scope mengikuti
//! user Bidara yang terhubung via telegram_chat_id (client hanya
//! device ACL-nya); chat allowlist tanpa user = read-only setara
//! support, tanpa aksi tulis.

use sqlx::postgres::PgPool;
use sqlx::Row;
use std::collections::HashSet;
use std::time::Duration;

use crate::auth::{self, CurrentUser};
use crate::{backup, secrets};

#[derive(Clone, Debug, Default)]
pub struct TelegramSettings {
    pub enabled: bool,
    pub token_encrypted: Option<String>,
    pub chat_ids: String,
    pub daily_summary_time: String,
    pub update_offset: i64,
    pub bot_username: String,
    pub last_error: String,
    pub last_poll_at: Option<String>,
}

pub async fn load_settings(db: &PgPool) -> TelegramSettings {
    let row = sqlx::query(
        "SELECT enabled, token_encrypted, chat_ids, daily_summary_time, \
                update_offset, bot_username, last_error, \
                to_char(last_poll_at AT TIME ZONE 'Asia/Jakarta', \
                        'YYYY-MM-DD HH24:MI:SS') AS last_poll \
         FROM telegram_settings WHERE id=1",
    )
    .fetch_optional(db)
    .await
    .ok()
    .flatten();
    match row {
        Some(r) => TelegramSettings {
            enabled: r.get("enabled"),
            token_encrypted: r.get("token_encrypted"),
            chat_ids: r.get("chat_ids"),
            daily_summary_time: r.get("daily_summary_time"),
            update_offset: r.get("update_offset"),
            bot_username: r.get("bot_username"),
            last_error: r.get("last_error"),
            last_poll_at: r.get("last_poll"),
        },
        None => TelegramSettings::default(),
    }
}

#[must_use]
pub fn parse_chat_ids(s: &str) -> HashSet<i64> {
    s.split(',')
        .filter_map(|p| p.trim().parse::<i64>().ok())
        .collect()
}

fn token_plain(settings: &TelegramSettings) -> Option<String> {
    settings
        .token_encrypted
        .as_deref()
        .and_then(|enc| secrets::decrypt(enc).ok())
}

async fn api(
    client: &reqwest::Client,
    token: &str,
    method: &str,
    payload: serde_json::Value,
) -> Result<serde_json::Value, String> {
    // Token hanya di URL request ke api.telegram.org; error tidak
    // pernah memuat URL/token.
    let url = format!("https://api.telegram.org/bot{token}/{method}");
    let resp = client
        .post(&url)
        .json(&payload)
        .send()
        .await
        .map_err(|_| format!("Telegram API {method} unreachable"))?;
    let body: serde_json::Value = resp
        .json()
        .await
        .map_err(|_| format!("Telegram API {method}: invalid response"))?;
    if body.get("ok").and_then(|v| v.as_bool()) == Some(true) {
        Ok(body
            .get("result")
            .cloned()
            .unwrap_or(serde_json::Value::Null))
    } else {
        let desc = body
            .get("description")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown error");
        Err(format!("Telegram API {method}: {desc}"))
    }
}

/// Kirim pesan ke satu chat (dipakai test per tujuan & alert).
pub async fn send_message(db: &PgPool, chat_id: i64, text: &str) -> Result<(), String> {
    let settings = load_settings(db).await;
    let token = token_plain(&settings)
        .ok_or_else(|| "bot not active: Telegram token not set".to_owned())?;
    let client = reqwest::Client::new();
    api(
        &client,
        &token,
        "sendMessage",
        serde_json::json!({"chat_id": chat_id, "text": text}),
    )
    .await
    .map(|_| ())
}

/// Bot siap kirim? (token terisi + enabled). Dipakai Reports untuk
/// status jujur "bot belum aktif" tanpa mencoba kirim.
pub async fn bot_active(db: &PgPool) -> bool {
    let settings = load_settings(db).await;
    settings.enabled && token_plain(&settings).is_some()
}

/// Kirim foto PNG ke satu chat (lampiran report). Multipart manual
/// supaya tidak perlu fitur multipart reqwest.
pub async fn send_photo(
    db: &PgPool,
    chat_id: i64,
    png: &[u8],
    filename: &str,
    caption: &str,
) -> Result<(), String> {
    let settings = load_settings(db).await;
    let token = token_plain(&settings)
        .ok_or_else(|| "bot not active: Telegram token not set".to_owned())?;
    let boundary = "bidara-report-boundary-7f3a9c";
    let mut body: Vec<u8> = Vec::with_capacity(png.len() + 1024);
    let mut field = |name: &str, value: &str| {
        body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
            )
            .as_bytes(),
        );
    };
    field("chat_id", &chat_id.to_string());
    if !caption.is_empty() {
        field("caption", caption);
    }
    body.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"photo\"; \
             filename=\"{filename}\"\r\nContent-Type: image/png\r\n\r\n"
        )
        .as_bytes(),
    );
    body.extend_from_slice(png);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    let url = format!("https://api.telegram.org/bot{token}/sendPhoto");
    let resp = reqwest::Client::new()
        .post(&url)
        .header(
            reqwest::header::CONTENT_TYPE,
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(body)
        .send()
        .await
        .map_err(|_| "Telegram API sendPhoto unreachable".to_string())?;
    let parsed: serde_json::Value = resp
        .json()
        .await
        .map_err(|_| "Telegram API sendPhoto: invalid response".to_string())?;
    if parsed.get("ok").and_then(|v| v.as_bool()) == Some(true) {
        Ok(())
    } else {
        let desc = parsed
            .get("description")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown error");
        Err(format!("Telegram API sendPhoto: {desc}"))
    }
}

/// Kirim alert ke tujuan aktif yang memilih jenis update ini.
/// kind: device|backup|poller|daily.
pub async fn dispatch_alert(db: &PgPool, kind: &str, text: &str) {
    let settings = load_settings(db).await;
    if !settings.enabled {
        return;
    }
    let Some(token) = token_plain(&settings) else {
        return;
    };
    let column = match kind {
        "device" => "alert_device",
        "backup" => "alert_backup",
        "poller" => "alert_poller",
        "daily" => "daily_summary",
        _ => return,
    };
    let sql = format!("SELECT chat_id FROM telegram_destinations WHERE enabled AND {column}");
    let chat_ids: Vec<i64> = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .fetch_all(db)
        .await
        .unwrap_or_default();
    let client = reqwest::Client::new();
    for chat_id in chat_ids {
        let _ = api(
            &client,
            &token,
            "sendMessage",
            serde_json::json!({"chat_id": chat_id, "text": text}),
        )
        .await;
    }
}

/// Keyboard menu utama mencerminkan menu Bidara.
#[must_use]
pub fn main_keyboard() -> serde_json::Value {
    serde_json::json!({
        "inline_keyboard": [
            [{"text":"🖥 Monitor","callback_data":"menu:monitor"},
             {"text":"📟 Devices","callback_data":"menu:devices"}],
            [{"text":"📈 Graphs","callback_data":"menu:graphs"},
             {"text":"🕸 Topology","callback_data":"menu:topology"}],
            [{"text":"💾 Router Backups","callback_data":"menu:backups"},
             {"text":"🗄 Data Sources","callback_data":"menu:datasources"}],
            [{"text":"🧩 Templates","callback_data":"menu:templates"},
             {"text":"⚙️ System Status","callback_data":"menu:status"}],
            [{"text":"❓ Help","callback_data":"menu:help"}]
        ]
    })
}

const HELP: &str = "Menu Bidara:\n\
/start or /menu — main menu\n\
/monitor — up/down summary + down list\n\
/devices [keyword] — search devices + status\n\
/graphs [keyword] — search graphs, current/avg/max summary\n\
/topologi — node/link summary\n\
/backups — latest Router Backup status\n\
/status — poller, samples, DB\n\
Write actions from Telegram are minimal + confirmed; read-only by default.";

/// Scope chat: user Bidara terhubung, atau read-only support.
async fn scope_user(db: &PgPool, chat_id: i64) -> Option<CurrentUser> {
    let row = sqlx::query(
        "SELECT id, username, role, must_change_password FROM users \
         WHERE telegram_chat_id=$1 AND enabled",
    )
    .bind(chat_id)
    .fetch_optional(db)
    .await
    .ok()
    .flatten()?;
    auth::load_user(
        db,
        row.get("id"),
        row.get("username"),
        &row.get::<String, _>("role"),
        row.get("must_change_password"),
    )
    .await
}

fn acl_filter(user: &Option<CurrentUser>) -> Option<Vec<i64>> {
    user.as_ref().and_then(|u| u.acl_ids())
}

async fn text_monitor(db: &PgPool, user: &Option<CurrentUser>) -> String {
    let acl = acl_filter(user);
    let rows = sqlx::query(
        "SELECT d.description, d.hostname, \
                count(pi.id) FILTER (WHERE pi.last_status='ok') AS ok, \
                count(pi.id) FILTER (WHERE pi.last_status='failed') AS failed \
         FROM devices d LEFT JOIN poller_items pi ON pi.device_id=d.id \
         WHERE NOT d.disabled AND ($1::bigint[] IS NULL OR d.id = ANY($1)) \
         GROUP BY d.id, d.description, d.hostname",
    )
    .bind(&acl)
    .fetch_all(db)
    .await
    .unwrap_or_default();
    let mut up = 0;
    let mut down: Vec<String> = Vec::new();
    for r in &rows {
        let ok: i64 = r.get("ok");
        let failed: i64 = r.get("failed");
        if ok > 0 {
            up += 1;
        } else if failed > 0 {
            down.push(format!(
                "• {} ({})",
                r.get::<String, _>("description"),
                r.get::<String, _>("hostname")
            ));
        }
    }
    let mut out = format!(
        "🖥 Bidara Monitor\nMonitored devices: {}\nUp: {up}\nDown: {}",
        rows.len(),
        down.len()
    );
    if !down.is_empty() {
        out.push_str("\n\nDown:\n");
        out.push_str(&down.iter().take(30).cloned().collect::<Vec<_>>().join("\n"));
        if down.len() > 30 {
            out.push_str(&format!("\n…and {} more", down.len() - 30));
        }
    }
    out
}

async fn text_devices(db: &PgPool, user: &Option<CurrentUser>, query: &str) -> String {
    let acl = acl_filter(user);
    let pattern = format!("%{query}%");
    let rows = sqlx::query(
        "SELECT d.description, d.hostname, d.disabled, \
                count(pi.id) FILTER (WHERE pi.last_status='ok') AS ok, \
                count(pi.id) FILTER (WHERE pi.last_status='failed') AS failed, \
                (SELECT count(*) FROM graphs g WHERE g.device_id=d.id) AS graphs \
         FROM devices d LEFT JOIN poller_items pi ON pi.device_id=d.id \
         WHERE ($1::bigint[] IS NULL OR d.id = ANY($1)) \
           AND (d.description ILIKE $2 OR d.hostname ILIKE $2) \
         GROUP BY d.id, d.description, d.hostname, d.disabled \
         ORDER BY d.description LIMIT 20",
    )
    .bind(&acl)
    .bind(&pattern)
    .fetch_all(db)
    .await
    .unwrap_or_default();
    if rows.is_empty() {
        return "No matching devices (or outside your scope).".to_owned();
    }
    let mut out = String::from("📟 Devices\n");
    for r in &rows {
        let ok: i64 = r.get("ok");
        let failed: i64 = r.get("failed");
        let status = if r.get::<bool, _>("disabled") {
            "disabled"
        } else if ok > 0 {
            "up"
        } else if failed > 0 {
            "down"
        } else {
            "unknown"
        };
        out.push_str(&format!(
            "• {} ({}) — {status}, {} graphs\n",
            r.get::<String, _>("description"),
            r.get::<String, _>("hostname"),
            r.get::<i64, _>("graphs")
        ));
    }
    out
}

async fn text_graphs(db: &PgPool, user: &Option<CurrentUser>, query: &str) -> String {
    let acl = acl_filter(user);
    let pattern = format!("%{query}%");
    let rows = sqlx::query(
        "SELECT g.id, g.title, COALESCE(d.description,'') AS dev \
         FROM graphs g LEFT JOIN devices d ON d.id=g.device_id \
         WHERE ($1::bigint[] IS NULL OR g.device_id = ANY($1)) \
           AND g.title ILIKE $2 ORDER BY g.id LIMIT 15",
    )
    .bind(&acl)
    .bind(&pattern)
    .fetch_all(db)
    .await
    .unwrap_or_default();
    if rows.is_empty() {
        return "No matching graphs (or outside your scope).".to_owned();
    }
    let mut out = String::from(
        "📈 Graphs — reply /graph <id> for a value summary.\n\
         (No PNG rendering yet; current/avg/max summary from real data.)\n",
    );
    for r in &rows {
        out.push_str(&format!(
            "• #{} {} — {}\n",
            r.get::<i64, _>("id"),
            r.get::<String, _>("title"),
            r.get::<String, _>("dev")
        ));
    }
    out
}

async fn text_graph_detail(db: &PgPool, user: &Option<CurrentUser>, graph_id: i64) -> String {
    let acl = acl_filter(user);
    let graph = sqlx::query(
        "SELECT g.title, g.device_id FROM graphs g WHERE g.id=$1 \
         AND ($2::bigint[] IS NULL OR g.device_id = ANY($2))",
    )
    .bind(graph_id)
    .bind(&acl)
    .fetch_optional(db)
    .await
    .ok()
    .flatten();
    let Some(graph) = graph else {
        return "Graph not found or outside your scope.".to_owned();
    };
    let rows = sqlx::query(
        "SELECT s.name, \
                (SELECT ms.rate FROM metric_samples ms WHERE ms.series_id=s.id \
                  AND ms.rate IS NOT NULL AND ms.ts > now() - interval '7 days' ORDER BY ms.ts DESC LIMIT 1) AS current, \
                (SELECT avg(ms.rate) FROM metric_samples ms WHERE ms.series_id=s.id \
                  AND ms.ts > now() - interval '1 hour' AND ms.rate IS NOT NULL) AS average, \
                (SELECT max(ms.rate) FROM metric_samples ms WHERE ms.series_id=s.id \
                  AND ms.ts > now() - interval '1 hour' AND ms.rate IS NOT NULL) AS maximum \
         FROM graph_items gi JOIN series s ON s.id=gi.series_id \
         WHERE gi.graph_id=$1 AND gi.item_type IN (4,5,6,7,8) \
         GROUP BY s.id, s.name ORDER BY s.name LIMIT 10",
    )
    .bind(graph_id)
    .fetch_all(db)
    .await
    .unwrap_or_default();
    let mut out = format!(
        "📈 Graph #{graph_id} {}\nLast 1 hour (raw rate, before graph formula):\n",
        graph.get::<String, _>("title")
    );
    if rows.is_empty() {
        out.push_str("No series/data yet.");
    }
    for r in &rows {
        let fmt = |v: Option<f64>| v.map(|x| format!("{x:.2}")).unwrap_or_else(|| "-".into());
        out.push_str(&format!(
            "• {}: current {}, avg {}, max {}\n",
            r.get::<String, _>("name"),
            fmt(r.get("current")),
            fmt(r.get("average")),
            fmt(r.get("maximum"))
        ));
    }
    out
}

fn text_topology(user: &Option<CurrentUser>) -> String {
    if let Some(u) = user {
        if !u.can("topology.view") {
            return "Topology is not available for your role.".to_owned();
        }
    }
    let topo: serde_json::Value =
        serde_json::from_str(&crate::topology_json()).unwrap_or(serde_json::Value::Null);
    let nodes = topo["nodes"].as_array().map(|a| a.len()).unwrap_or(0);
    let edges = topo["edges"].as_array().map(|a| a.len()).unwrap_or(0);
    format!(
        "🕸 Turbo Router Topology\n{nodes} routers, {edges} links.\n\
         Visual detail + live status: Topology tab in the Bidara dashboard."
    )
}

async fn text_backups(db: &PgPool, user: &Option<CurrentUser>) -> String {
    if let Some(u) = user {
        if !u.can("router_backups.view") {
            return "Router Backups is not available for your role.".to_owned();
        }
    }
    let acl = acl_filter(user);
    let rows = sqlx::query(
        "SELECT d.description, bc.enabled, \
                (SELECT br.status || ' ' || to_char(br.started_at AT TIME ZONE \
                        'Asia/Jakarta','DD Mon HH24:MI') \
                 FROM backup_runs br WHERE br.device_id=d.id \
                 ORDER BY br.id DESC LIMIT 1) AS last_run \
         FROM backup_configs bc JOIN devices d ON d.id=bc.device_id \
         WHERE ($1::bigint[] IS NULL OR d.id = ANY($1)) \
         ORDER BY d.description LIMIT 30",
    )
    .bind(&acl)
    .fetch_all(db)
    .await
    .unwrap_or_default();
    if rows.is_empty() {
        return "💾 Router Backups\nNo backup config yet. Set it up in the dashboard: Devices → Backup / Router Backups menu.".to_owned();
    }
    let mut out = String::from("💾 Router Backups (latest run)\n");
    for r in &rows {
        out.push_str(&format!(
            "• {} — {}, last: {}\n",
            r.get::<String, _>("description"),
            if r.get::<bool, _>("enabled") {
                "enabled"
            } else {
                "disabled"
            },
            r.get::<Option<String>, _>("last_run")
                .unwrap_or_else(|| "never".into())
        ));
    }
    out.push_str("Back up now: from the dashboard (with confirmation), or /backup <device_id> here with inline confirmation if your role allows it.");
    out
}

async fn text_status(db: &PgPool) -> String {
    let samples: i64 = sqlx::query_scalar("SELECT count(*) FROM metric_samples")
        .fetch_one(db)
        .await
        .unwrap_or(0);
    let per_min: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM metric_samples WHERE ts > now() - interval '1 minute'",
    )
    .fetch_one(db)
    .await
    .unwrap_or(0);
    let latest = sqlx::query(
        "SELECT duration_ms, items_ok, items_failed, items_unsupported, \
                to_char(started_at AT TIME ZONE 'Asia/Jakarta','HH24:MI:SS') AS started_at \
         FROM poller_runs ORDER BY id DESC LIMIT 1",
    )
    .fetch_optional(db)
    .await
    .ok()
    .flatten();
    match latest {
        Some(r) => format!(
            "⚙️ Bidara Status\nLast poller {} WIB: {} ms, ok {}, failed {}, unsupported {}.\n\
             Total samples: {samples} ({per_min}/last minute). DB: PostgreSQL+TimescaleDB connected.",
            r.get::<String, _>("started_at"),
            r.get::<Option<i64>, _>("duration_ms").unwrap_or(0),
            r.get::<i32, _>("items_ok"),
            r.get::<i32, _>("items_failed"),
            r.get::<i32, _>("items_unsupported")
        ),
        None => format!("⚙️ Bidara Status\nNo poller cycle recorded yet. Samples: {samples}."),
    }
}

async fn handle_command(
    db: &PgPool,
    chat_id: i64,
    text: &str,
) -> (String, Option<serde_json::Value>) {
    let user = scope_user(db, chat_id).await;
    let mut parts = text.trim().splitn(2, char::is_whitespace);
    let cmd = parts.next().unwrap_or("").to_lowercase();
    let arg = parts.next().unwrap_or("").trim();
    // Buang @namabot pada command group.
    let cmd = cmd.split('@').next().unwrap_or("").to_owned();
    match cmd.as_str() {
        "/start" | "/menu" => (
            "Bidara — Cacti replacement monitoring.\nChoose a menu:".to_owned(),
            Some(main_keyboard()),
        ),
        "/help" | "/bantuan" => (HELP.to_owned(), Some(main_keyboard())),
        "/monitor" => (text_monitor(db, &user).await, None),
        "/devices" => (text_devices(db, &user, arg).await, None),
        "/graphs" => (text_graphs(db, &user, arg).await, None),
        "/graph" => {
            let id: i64 = arg.parse().unwrap_or(0);
            (text_graph_detail(db, &user, id).await, None)
        }
        "/topologi" => (text_topology(&user), None),
        "/backups" => (text_backups(db, &user).await, None),
        "/status" => (text_status(db).await, None),
        "/backup" => {
            // Aksi tulis: hanya user terhubung dengan permission run,
            // wajib konfirmasi inline.
            let device_id: i64 = arg.parse().unwrap_or(0);
            match &user {
                Some(u) if u.can("router_backups.run") && u.device_visible(Some(device_id)) => (
                    format!("Run backup for device {device_id} now?"),
                    Some(serde_json::json!({"inline_keyboard":[[
                        {"text":"✅ Yes, back up","callback_data":format!("backup:run:{device_id}")},
                        {"text":"Cancel","callback_data":"menu:backups"}
                    ]]})),
                ),
                _ => (
                    "Telegram backups are only for linked Bidara users with the router_backups.run permission.".to_owned(),
                    None,
                ),
            }
        }
        _ => (HELP.to_owned(), Some(main_keyboard())),
    }
}

/// Daemon long-polling + alert checker. Berhenti diam-diam saat
/// token kosong/nonaktif; config dibaca ulang tiap putaran supaya
/// perubahan form langsung berlaku tanpa restart.
pub async fn daemon_loop(db: PgPool) {
    let client = reqwest::Client::new();
    let mut alert_tick = 0u64;
    loop {
        let settings = load_settings(&db).await;
        let token = if settings.enabled {
            token_plain(&settings)
        } else {
            None
        };
        let Some(token) = token else {
            tokio::time::sleep(Duration::from_secs(15)).await;
            continue;
        };
        // Alert checker ± tiap menit (long poll 25 dtk).
        alert_tick += 1;
        if alert_tick % 3 == 1 {
            check_alerts(&db).await;
        }
        let offset = settings.update_offset;
        let result = api(
            &client,
            &token,
            "getUpdates",
            serde_json::json!({"offset": offset, "timeout": 25,
                               "allowed_updates": ["message","callback_query"]}),
        )
        .await;
        match result {
            Ok(updates) => {
                let _ = sqlx::query(
                    "UPDATE telegram_settings SET last_poll_at=now(), last_error='' WHERE id=1",
                )
                .execute(&db)
                .await;
                if settings.bot_username.is_empty() {
                    if let Ok(me) = api(&client, &token, "getMe", serde_json::json!({})).await {
                        let username = me
                            .get("username")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_owned();
                        let _ =
                            sqlx::query("UPDATE telegram_settings SET bot_username=$1 WHERE id=1")
                                .bind(username)
                                .execute(&db)
                                .await;
                    }
                }
                let allowlist = parse_chat_ids(&settings.chat_ids);
                let mut new_offset = offset;
                if let Some(list) = updates.as_array() {
                    for update in list {
                        if let Some(id) = update.get("update_id").and_then(|v| v.as_i64()) {
                            new_offset = new_offset.max(id + 1);
                        }
                        handle_update(&db, &client, &token, &allowlist, update).await;
                    }
                }
                if new_offset != offset {
                    let _ = sqlx::query("UPDATE telegram_settings SET update_offset=$1 WHERE id=1")
                        .bind(new_offset)
                        .execute(&db)
                        .await;
                }
            }
            Err(e) => {
                let _ = sqlx::query("UPDATE telegram_settings SET last_error=$1 WHERE id=1")
                    .bind(e.chars().take(300).collect::<String>())
                    .execute(&db)
                    .await;
                tokio::time::sleep(Duration::from_secs(15)).await;
            }
        }
    }
}

async fn handle_update(
    db: &PgPool,
    client: &reqwest::Client,
    token: &str,
    allowlist: &HashSet<i64>,
    update: &serde_json::Value,
) {
    // Callback query (tombol inline).
    if let Some(cb) = update.get("callback_query") {
        let chat_id = cb["message"]["chat"]["id"].as_i64().unwrap_or(0);
        if !allowlist.contains(&chat_id) {
            return; // chat lain diabaikan
        }
        let data = cb["data"].as_str().unwrap_or("");
        let _ = api(
            client,
            token,
            "answerCallbackQuery",
            serde_json::json!({"callback_query_id": cb["id"]}),
        )
        .await;
        let (text, keyboard) = if let Some(rest) = data.strip_prefix("backup:run:") {
            let device_id: i64 = rest.parse().unwrap_or(0);
            let user = scope_user(db, chat_id).await;
            match &user {
                Some(u) if u.can("router_backups.run") && u.device_visible(Some(device_id)) => {
                    let db2 = db.clone();
                    tokio::spawn(async move {
                        let _ = backup::run_backup(&db2, device_id, "telegram").await;
                    });
                    (
                        format!("Backup for device {device_id} started. The result will appear in backup alerts + the Router Backups menu."),
                        None,
                    )
                }
                _ => ("Not allowed.".to_owned(), None),
            }
        } else {
            let cmd = match data {
                "menu:monitor" => "/monitor",
                "menu:devices" => "/devices",
                "menu:graphs" => "/graphs",
                "menu:topology" => "/topologi",
                "menu:backups" => "/backups",
                "menu:datasources" => "/status",
                "menu:templates" => "/status",
                "menu:status" => "/status",
                "menu:help" => "/help",
                _ => "/menu",
            };
            // Data Sources/Templates dari Telegram: ringkasan hitungan.
            if data == "menu:datasources" || data == "menu:templates" {
                let (label, sql) = if data == "menu:datasources" {
                    ("Data Sources", "SELECT count(*) FROM data_sources")
                } else {
                    (
                        "Templates",
                        "SELECT (SELECT count(*) FROM graph_templates) + \
                                (SELECT count(*) FROM host_templates) + \
                                (SELECT count(*) FROM data_templates)",
                    )
                };
                let n: i64 = sqlx::query_scalar(sql).fetch_one(db).await.unwrap_or(0);
                (
                    format!(
                        "🗄 {label}: {n} items. Manage from the Bidara dashboard ({label} menu)."
                    ),
                    Some(main_keyboard()),
                )
            } else {
                handle_command(db, chat_id, cmd).await
            }
        };
        let mut payload = serde_json::json!({"chat_id": chat_id, "text": text});
        if let Some(kb) = keyboard {
            payload["reply_markup"] = kb;
        }
        let _ = api(client, token, "sendMessage", payload).await;
        return;
    }
    // Pesan teks.
    if let Some(msg) = update.get("message") {
        let chat_id = msg["chat"]["id"].as_i64().unwrap_or(0);
        if !allowlist.contains(&chat_id) {
            return; // chat lain diabaikan
        }
        let text = msg["text"].as_str().unwrap_or("");
        if text.is_empty() {
            return;
        }
        let (reply, keyboard) = handle_command(db, chat_id, text).await;
        let mut payload = serde_json::json!({"chat_id": chat_id, "text": reply});
        if let Some(kb) = keyboard {
            payload["reply_markup"] = kb;
        }
        let _ = api(client, token, "sendMessage", payload).await;
    }
}

/// Alert transisi device (anti-flap: 2 cek berurutan), backup
/// gagal/sukses baru, poller terlambat, ringkasan harian.
async fn check_alerts(db: &PgPool) {
    // --- Device up/down dari hasil poller terakhir per device ---
    let rows = sqlx::query(
        "SELECT d.id, d.description, d.hostname, \
                count(pi.id) FILTER (WHERE pi.last_status='ok') AS ok, \
                count(pi.id) FILTER (WHERE pi.last_status='failed') AS failed \
         FROM devices d JOIN poller_items pi ON pi.device_id=d.id \
         WHERE NOT d.disabled GROUP BY d.id, d.description, d.hostname",
    )
    .fetch_all(db)
    .await
    .unwrap_or_default();
    for r in &rows {
        let ok: i64 = r.get("ok");
        let failed: i64 = r.get("failed");
        let observed = if ok > 0 {
            "up"
        } else if failed > 0 {
            "down"
        } else {
            continue;
        };
        let device_id: i64 = r.get("id");
        let state = sqlx::query(
            "SELECT state, pending_state, pending_count FROM telegram_alert_state \
             WHERE device_id=$1",
        )
        .bind(device_id)
        .fetch_optional(db)
        .await
        .ok()
        .flatten();
        let (cur, pending, count) = match &state {
            Some(s) => (
                s.get::<String, _>("state"),
                s.get::<Option<String>, _>("pending_state"),
                s.get::<i32, _>("pending_count"),
            ),
            None => ("unknown".to_owned(), None, 0),
        };
        if cur == observed {
            if pending.is_some() {
                let _ = sqlx::query(
                    "UPDATE telegram_alert_state SET pending_state=NULL, pending_count=0 \
                     WHERE device_id=$1",
                )
                .bind(device_id)
                .execute(db)
                .await;
            }
            continue;
        }
        // Anti-flap: butuh 2 observasi berurutan untuk transisi,
        // kecuali dari unknown (catat diam-diam tanpa alert).
        let new_count = if pending.as_deref() == Some(observed) {
            count + 1
        } else {
            1
        };
        if cur != "unknown" && new_count < 2 {
            let _ = sqlx::query(
                "INSERT INTO telegram_alert_state (device_id, state, pending_state, pending_count) \
                 VALUES ($1,$2,$3,$4) ON CONFLICT (device_id) DO UPDATE \
                 SET pending_state=$3, pending_count=$4",
            )
            .bind(device_id)
            .bind(&cur)
            .bind(observed)
            .bind(new_count)
            .execute(db)
            .await;
            continue;
        }
        let _ = sqlx::query(
            "INSERT INTO telegram_alert_state (device_id, state, since, last_notified) \
             VALUES ($1,$2,now(),now()) ON CONFLICT (device_id) DO UPDATE \
             SET state=$2, pending_state=NULL, pending_count=0, since=now(), \
                 last_notified=now()",
        )
        .bind(device_id)
        .bind(observed)
        .execute(db)
        .await;
        if cur != "unknown" {
            let icon = if observed == "down" { "🔴" } else { "🟢" };
            let verb = if observed == "down" {
                "DOWN"
            } else {
                "RECOVERED"
            };
            dispatch_alert(
                db,
                "device",
                &format!(
                    "{icon} Device {verb}: {} ({})",
                    r.get::<String, _>("description"),
                    r.get::<String, _>("hostname")
                ),
            )
            .await;
        }
    }

    // --- Backup run baru (sukses/gagal) ---
    let settings = load_settings(db).await;
    let last_seen: i64 =
        sqlx::query_scalar("SELECT last_backup_run_id FROM telegram_settings WHERE id=1")
            .fetch_one(db)
            .await
            .unwrap_or(0);
    let runs = sqlx::query(
        "SELECT br.id, br.status, br.message, d.description \
         FROM backup_runs br JOIN devices d ON d.id=br.device_id \
         WHERE br.id > $1 AND br.status IN ('ok','failed') ORDER BY br.id",
    )
    .bind(last_seen)
    .fetch_all(db)
    .await
    .unwrap_or_default();
    let mut max_id = last_seen;
    for r in &runs {
        max_id = max_id.max(r.get::<i64, _>("id"));
        let status: String = r.get("status");
        let icon = if status == "ok" { "✅" } else { "❌" };
        dispatch_alert(
            db,
            "backup",
            &format!(
                "{icon} Backup {}: {} — {}",
                if status == "ok" {
                    "succeeded"
                } else {
                    "FAILED"
                },
                r.get::<String, _>("description"),
                r.get::<String, _>("message")
            ),
        )
        .await;
    }
    if max_id != last_seen {
        let _ = sqlx::query("UPDATE telegram_settings SET last_backup_run_id=$1 WHERE id=1")
            .bind(max_id)
            .execute(db)
            .await;
    }

    // --- Poller terlambat / bermasalah ---
    let latest_age: Option<i64> = sqlx::query_scalar(
        "SELECT extract(epoch FROM now() - max(started_at))::bigint FROM poller_runs",
    )
    .fetch_one(db)
    .await
    .ok()
    .flatten();
    let alert_active: bool =
        sqlx::query_scalar("SELECT poller_alert_active FROM telegram_settings WHERE id=1")
            .fetch_one(db)
            .await
            .unwrap_or(false);
    let late = latest_age.map(|age| age > 180).unwrap_or(false);
    if late && !alert_active {
        dispatch_alert(
            db,
            "poller",
            &format!(
                "⚠️ Bidara poller late: last cycle {} seconds ago.",
                latest_age.unwrap_or(0)
            ),
        )
        .await;
        let _ = sqlx::query("UPDATE telegram_settings SET poller_alert_active=TRUE WHERE id=1")
            .execute(db)
            .await;
    } else if !late && alert_active {
        dispatch_alert(db, "poller", "✅ Bidara poller back to normal.").await;
        let _ = sqlx::query("UPDATE telegram_settings SET poller_alert_active=FALSE WHERE id=1")
            .execute(db)
            .await;
    }

    // --- Ringkasan harian ---
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
        + 7 * 3600;
    let hhmm = format!(
        "{:02}:{:02}",
        (t % 86_400) / 3600,
        ((t % 86_400) % 3600) / 60
    );
    if hhmm == settings.daily_summary_time {
        let already: bool = sqlx::query_scalar(
            "SELECT last_daily_summary_on = (now() AT TIME ZONE 'Asia/Jakarta')::date \
             FROM telegram_settings WHERE id=1",
        )
        .fetch_one(db)
        .await
        .unwrap_or(false);
        if !already {
            let text = format!(
                "📋 Bidara daily summary\n{}\n{}",
                text_monitor(db, &None).await,
                text_status(db).await
            );
            dispatch_alert(db, "daily", &text).await;
            let _ = sqlx::query(
                "UPDATE telegram_settings SET last_daily_summary_on = \
                 (now() AT TIME ZONE 'Asia/Jakarta')::date WHERE id=1",
            )
            .execute(db)
            .await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_allowlist() {
        let ids = parse_chat_ids("123, -100456 ,abc,");
        assert!(ids.contains(&123));
        assert!(ids.contains(&-100456));
        assert_eq!(ids.len(), 2);
    }

    #[test]
    fn keyboard_mirrors_menus() {
        let kb = main_keyboard().to_string();
        for label in [
            "Monitor",
            "Devices",
            "Graphs",
            "Topology",
            "Router Backups",
            "Status",
        ] {
            assert!(kb.contains(label), "missing {label}");
        }
    }
}
