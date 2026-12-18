//! Menu Reports + capacity watchlist upstream.
//!
//! Graph dipilih (checklist/tag, default "Upstream"), form kapasitas
//! dibeli + threshold (default 80%); evaluator berkala menghitung
//! utilisasi dari data poller, report tergenerate otomatis saat
//! menyentuh threshold (anti-spam cooldown + laporan pulih), bisa
//! diunduh HTML (PNG graph legend-bawah ter-embed) dan dikirim ke
//! management via Telegram (ringkasan teks + foto PNG per graph).
//! Kapasitas terbaca dari judul graph hanya saran prefill — tidak
//! pernah aktif sebelum user mencentang + menyimpan form.

use axum::extract::{Extension, Form, Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use base64::Engine as _;
use sqlx::postgres::PgPool;
use sqlx::Row;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::time::Duration;

use crate::auth::CurrentUser;
use crate::{
    acl_of, esc, export_png, fetch_graph_response, graph, page, telegram, user_of, AppState,
};

// ---------------------------------------------------------------- model

#[derive(Clone, Debug)]
pub struct WatchEntry {
    pub id: i64,
    pub graph_id: i64,
    pub title: String,
    pub device: String,
    pub device_id: Option<i64>,
    pub label: String,
    pub tag: String,
    pub capacity_bps: f64,
    pub threshold_pct: f64,
    pub direction: String,
    pub eval_window: String,
    pub cooldown_minutes: i64,
    pub enabled: bool,
    pub auto_send: bool,
    pub destination_ids: String,
    pub reason: String,
    pub status: String,
    pub last_util_pct: Option<f64>,
    pub last_value_bps: Option<f64>,
    pub last_evaluated_wib: Option<String>,
    pub alert_active: bool,
}

const WATCH_SELECT: &str = "SELECT w.id, w.graph_id, g.title, \
    COALESCE(d.description,'') AS device, g.device_id, w.label, w.tag, \
    w.capacity_bps, w.threshold_pct, w.direction, w.eval_window, \
    w.cooldown_minutes, w.enabled, w.auto_send, w.destination_ids, \
    w.reason, w.status, w.last_util_pct, w.last_value_bps, \
    to_char(w.last_evaluated_at AT TIME ZONE 'Asia/Jakarta', \
            'YYYY-MM-DD HH24:MI') AS last_evaluated_wib, w.alert_active \
    FROM capacity_watchlist w \
    JOIN graphs g ON g.id = w.graph_id \
    LEFT JOIN devices d ON d.id = g.device_id ";

fn entry_from_row(r: &sqlx::postgres::PgRow) -> WatchEntry {
    WatchEntry {
        id: r.get("id"),
        graph_id: r.get("graph_id"),
        title: r.get("title"),
        device: r.get("device"),
        device_id: r.get("device_id"),
        label: r.get("label"),
        tag: r.get("tag"),
        capacity_bps: r.get("capacity_bps"),
        threshold_pct: r.get("threshold_pct"),
        direction: r.get("direction"),
        eval_window: r.get("eval_window"),
        cooldown_minutes: i64::from(r.get::<i32, _>("cooldown_minutes")),
        enabled: r.get("enabled"),
        auto_send: r.get("auto_send"),
        destination_ids: r.get("destination_ids"),
        reason: r.get("reason"),
        status: r.get("status"),
        last_util_pct: r.get("last_util_pct"),
        last_value_bps: r.get("last_value_bps"),
        last_evaluated_wib: r.get("last_evaluated_wib"),
        alert_active: r.get("alert_active"),
    }
}

async fn load_entries(db: &PgPool, acl: &Option<Vec<i64>>) -> Vec<WatchEntry> {
    let sql = format!(
        "{WATCH_SELECT} WHERE ($1::bigint[] IS NULL OR g.device_id = ANY($1)) \
         ORDER BY w.tag, g.title"
    );
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(acl)
        .fetch_all(db)
        .await
        .unwrap_or_default()
        .iter()
        .map(entry_from_row)
        .collect()
}

async fn load_entry(db: &PgPool, id: i64) -> Option<WatchEntry> {
    let sql = format!("{WATCH_SELECT} WHERE w.id = $1");
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(id)
        .fetch_optional(db)
        .await
        .ok()
        .flatten()
        .map(|r| entry_from_row(&r))
}

async fn entry_for_graph(db: &PgPool, graph_id: i64) -> Option<WatchEntry> {
    let sql = format!("{WATCH_SELECT} WHERE w.graph_id = $1");
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(graph_id)
        .fetch_optional(db)
        .await
        .ok()
        .flatten()
        .map(|r| entry_from_row(&r))
}

#[derive(Clone, Debug)]
struct Destination {
    id: i64,
    label: String,
    kind: String,
    chat_id: i64,
    enabled: bool,
}

async fn load_destinations(db: &PgPool) -> Vec<Destination> {
    sqlx::query("SELECT id, label, kind, chat_id, enabled FROM telegram_destinations ORDER BY id")
        .fetch_all(db)
        .await
        .unwrap_or_default()
        .iter()
        .map(|r| Destination {
            id: r.get("id"),
            label: r.get("label"),
            kind: r.get("kind"),
            chat_id: r.get("chat_id"),
            enabled: r.get("enabled"),
        })
        .collect()
}

// ---------------------------------------------------------------- format

#[must_use]
pub fn fmt_bps(v: Option<f64>) -> String {
    let Some(v) = v.filter(|x| x.is_finite()) else {
        return "-".to_string();
    };
    let units = ["bps", "kbps", "Mbps", "Gbps", "Tbps"];
    let mut a = v.abs();
    let mut u = 0;
    while a >= 1000.0 && u < units.len() - 1 {
        a /= 1000.0;
        u += 1;
    }
    let num = if a >= 100.0 {
        format!("{a:.0}")
    } else if a >= 10.0 {
        format!("{a:.1}")
    } else {
        format!("{a:.2}")
    };
    format!("{}{} {}", if v < 0.0 { "-" } else { "" }, num, units[u])
}

fn fmt_pct(v: Option<f64>) -> String {
    v.map_or_else(|| "-".to_string(), |x| format!("{x:.1}%"))
}

/// Saran kapasitas dari judul graph, mis. "xe2.112 500M BLIP" -> 500 Mbps,
/// "xe2.113 1,5G Blip" -> 1.5 Gbps. Hanya prefill form.
#[must_use]
pub fn parse_capacity_hint(title: &str) -> Option<f64> {
    let chars: Vec<char> = title.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i].is_ascii_digit() {
            let start = i;
            let mut seen_sep = false;
            while i < chars.len()
                && (chars[i].is_ascii_digit()
                    || ((chars[i] == ',' || chars[i] == '.') && !seen_sep))
            {
                if chars[i] == ',' || chars[i] == '.' {
                    seen_sep = true;
                }
                i += 1;
            }
            let num_str: String = chars[start..i].iter().collect::<String>().replace(',', ".");
            // Satuan menempel angka ("500M", "1,5G", "500Mbps") atau
            // "500 Mbps"; "xe2 Master" bukan kapasitas.
            let mut j = i;
            let spaced = j < chars.len() && chars[j] == ' ';
            if spaced {
                j += 1;
            }
            let rest: String = chars[j..].iter().collect::<String>().to_lowercase();
            let unit_ok = if j >= chars.len() {
                false
            } else if spaced {
                rest.starts_with("mbps") || rest.starts_with("gbps") || rest.starts_with("tbps")
            } else {
                // Sesudah huruf satuan tidak boleh huruf lain kecuali "bps".
                let after: String = chars[j + 1..]
                    .iter()
                    .take(3)
                    .collect::<String>()
                    .to_lowercase();
                j + 1 >= chars.len() || !chars[j + 1].is_alphabetic() || after.starts_with("bps")
            };
            if j < chars.len() && unit_ok {
                let mult = match chars[j] {
                    'M' | 'm' => Some(1e6),
                    'G' | 'g' => Some(1e9),
                    'T' | 't' => Some(1e12),
                    _ => None,
                };
                if let (Some(m), Ok(n)) = (mult, num_str.parse::<f64>()) {
                    // Hindari nomor vlan/interface kecil tanpa konteks:
                    // kapasitas upstream realistis >= 1 Mbps.
                    if n * m >= 1e6 {
                        return Some(n * m);
                    }
                }
            }
        } else {
            i += 1;
        }
    }
    None
}

#[must_use]
pub fn status_for(util_pct: Option<f64>, threshold_pct: f64) -> &'static str {
    match util_pct {
        None => "unknown",
        Some(u) if u >= 95.0 => "critical",
        Some(u) if u >= threshold_pct => "warning",
        Some(_) => "normal",
    }
}

fn status_badge(status: &str) -> String {
    let (bg, label) = match status {
        "critical" => ("#cc0000", "Critical"),
        "warning" => ("#e67e00", "Warning"),
        "normal" => ("#1e8e3e", "Normal"),
        _ => ("#888888", "Unknown"),
    };
    format!(
        "<span style=\"background:{bg};color:#fff;padding:1px 8px;border-radius:999px;\
         font-weight:bold\">{label}</span>"
    )
}

// ---------------------------------------------------------------- evaluasi

#[derive(Clone, Debug, Default)]
pub struct EvalResult {
    pub current_bps: Option<f64>,
    pub average_bps: Option<f64>,
    pub peak_bps: Option<f64>,
    pub value_bps: Option<f64>,
    pub util_pct: Option<f64>,
    pub status: String,
}

fn pick_series<'a>(resp: &'a graph::GraphResponse, direction: &str) -> Vec<&'a graph::SeriesOut> {
    let find = |keys: &[&str]| {
        resp.series.iter().find(|s| {
            let n = s.name.to_lowercase();
            keys.iter().any(|k| n.contains(k))
        })
    };
    let inbound = find(&["inbound", "download", "traffic_in"]).or_else(|| resp.series.first());
    let outbound = find(&["outbound", "upload", "traffic_out"])
        .or_else(|| resp.series.get(1))
        .filter(|s| inbound.is_none_or(|i| !std::ptr::eq(*s, i)));
    match direction {
        "inbound" => inbound.into_iter().collect(),
        "outbound" => outbound.into_iter().collect(),
        _ => [inbound, outbound].into_iter().flatten().collect(),
    }
}

fn window_value(s: &graph::SeriesOut, eval_window: &str) -> Option<f64> {
    let vals: Vec<f64> = s.values.iter().flatten().copied().collect();
    if vals.is_empty() {
        return None;
    }
    match eval_window {
        "avg1h" => s.average,
        "sustained15" => {
            let tail = &vals[vals.len().saturating_sub(15)..];
            Some(tail.iter().sum::<f64>() / tail.len() as f64)
        }
        // peak15 (default): puncak 15 menit terakhir (bucket 60 detik).
        _ => vals[vals.len().saturating_sub(15)..]
            .iter()
            .copied()
            .fold(None, |acc: Option<f64>, v| {
                Some(acc.map_or(v, |a| a.max(v)))
            }),
    }
}

/// Evaluasi satu entri dari data 1 jam terakhir (raw 60 detik).
pub async fn evaluate(db: &PgPool, entry: &WatchEntry) -> EvalResult {
    let state = AppState {
        db: Some(db.clone()),
    };
    let resp = fetch_graph_response(&state, &None, entry.graph_id, graph::range_spec("1h")).await;
    let Ok(resp) = resp else {
        return EvalResult {
            status: "unknown".to_string(),
            ..Default::default()
        };
    };
    let series = pick_series(&resp, &entry.direction);
    let max_of = |f: &dyn Fn(&graph::SeriesOut) -> Option<f64>| {
        series
            .iter()
            .filter_map(|s| f(s))
            .fold(None, |acc: Option<f64>, v| {
                Some(acc.map_or(v, |a| a.max(v)))
            })
    };
    let value = max_of(&|s| window_value(s, &entry.eval_window));
    let util = value.map(|v| v / entry.capacity_bps * 100.0);
    EvalResult {
        current_bps: max_of(&|s| s.current),
        average_bps: max_of(&|s| s.average),
        peak_bps: max_of(&|s| s.maximum),
        value_bps: value,
        util_pct: util,
        status: status_for(util, entry.threshold_pct).to_string(),
    }
}

async fn store_eval(db: &PgPool, entry_id: i64, ev: &EvalResult) {
    let _ = sqlx::query(
        "UPDATE capacity_watchlist SET status=$2, last_util_pct=$3, \
         last_value_bps=$4, last_evaluated_at=now() WHERE id=$1",
    )
    .bind(entry_id)
    .bind(&ev.status)
    .bind(ev.util_pct)
    .bind(ev.value_bps)
    .execute(db)
    .await;
}

// ---------------------------------------------------------------- report

fn item_snapshot(entry: &WatchEntry, ev: &EvalResult) -> serde_json::Value {
    serde_json::json!({
        "watchlist_id": entry.id,
        "graph_id": entry.graph_id,
        "device_id": entry.device_id,
        "title": entry.title,
        "device": entry.device,
        "label": entry.label,
        "tag": entry.tag,
        "capacity_bps": entry.capacity_bps,
        "threshold_pct": entry.threshold_pct,
        "direction": entry.direction,
        "eval_window": entry.eval_window,
        "current_bps": ev.current_bps,
        "average_bps": ev.average_bps,
        "peak_bps": ev.peak_bps,
        "value_bps": ev.value_bps,
        "util_pct": ev.util_pct,
        "status": ev.status,
    })
}

async fn now_wib(db: &PgPool) -> String {
    sqlx::query_scalar("SELECT to_char(now() AT TIME ZONE 'Asia/Jakarta', 'YYYY-MM-DD HH24:MI:SS')")
        .fetch_one(db)
        .await
        .unwrap_or_default()
}

/// Generate report dari entri terpilih (evaluasi segar + snapshot).
/// Return id report.
pub async fn generate_report(
    db: &PgPool,
    entries: &[WatchEntry],
    trigger: &str,
    reason_override: &str,
    created_by: &str,
) -> Option<i64> {
    if entries.is_empty() {
        return None;
    }
    let mut items = Vec::new();
    for entry in entries {
        let ev = evaluate(db, entry).await;
        store_eval(db, entry.id, &ev).await;
        items.push(item_snapshot(entry, &ev));
    }
    let reason = if reason_override.trim().is_empty() {
        entries
            .iter()
            .map(|e| e.reason.trim())
            .filter(|r| !r.is_empty())
            .collect::<Vec<_>>()
            .join("; ")
    } else {
        reason_override.trim().to_string()
    };
    let tag = entries.first().map_or("Capacity", |e| e.tag.as_str());
    let title = format!(
        "{}Capacity Report — {} — {} WIB",
        match trigger {
            "auto" => "⚠ ",
            "reminder" => "⚠ Reminder — ",
            "recovery" => "✅ Recovered — ",
            _ => "",
        },
        tag,
        now_wib(db).await
    );
    sqlx::query_scalar(
        "INSERT INTO capacity_reports (title, trigger, reason, items, created_by) \
         VALUES ($1,$2,$3,$4,$5) RETURNING id",
    )
    .bind(&title)
    .bind(trigger)
    .bind(&reason)
    .bind(serde_json::Value::Array(items))
    .bind(created_by)
    .fetch_one(db)
    .await
    .ok()
}

#[derive(Clone, Debug)]
struct Report {
    #[allow(dead_code)]
    id: i64,
    title: String,
    trigger: String,
    reason: String,
    items: Vec<serde_json::Value>,
    send_status: String,
    sent_to: String,
    created_by: String,
    created_wib: String,
}

async fn load_report(db: &PgPool, id: i64) -> Option<Report> {
    let r = sqlx::query(
        "SELECT id, title, trigger, reason, items, send_status, sent_to, \
                created_by, to_char(created_at AT TIME ZONE 'Asia/Jakarta', \
                'YYYY-MM-DD HH24:MI:SS') AS created_wib \
         FROM capacity_reports WHERE id=$1",
    )
    .bind(id)
    .fetch_optional(db)
    .await
    .ok()
    .flatten()?;
    Some(Report {
        id: r.get("id"),
        title: r.get("title"),
        trigger: r.get("trigger"),
        reason: r.get("reason"),
        items: r
            .get::<serde_json::Value, _>("items")
            .as_array()
            .cloned()
            .unwrap_or_default(),
        send_status: r.get("send_status"),
        sent_to: r.get("sent_to"),
        created_by: r.get("created_by"),
        created_wib: r.get("created_wib"),
    })
}

fn item_f64(item: &serde_json::Value, key: &str) -> Option<f64> {
    item.get(key).and_then(|v| v.as_f64())
}
fn item_str<'a>(item: &'a serde_json::Value, key: &str) -> &'a str {
    item.get(key).and_then(|v| v.as_str()).unwrap_or("")
}

fn report_text(report: &Report) -> String {
    let mut out = format!("📊 {}\n", report.title);
    if !report.reason.trim().is_empty() {
        let _ = writeln!(out, "Reason: {}", report.reason.trim());
    }
    for item in &report.items {
        let _ = writeln!(
            out,
            "\n{} {} — {}\n  Capacity {} · current {} · average {} · peak {}\n  Utilization {} (threshold {:.0}%, {})",
            match item_str(item, "status") {
                "critical" => "🔴",
                "warning" => "🟠",
                "normal" => "🟢",
                _ => "⚪",
            },
            if item_str(item, "label").is_empty() {
                item_str(item, "title")
            } else {
                item_str(item, "label")
            },
            item_str(item, "device"),
            fmt_bps(item_f64(item, "capacity_bps")),
            fmt_bps(item_f64(item, "current_bps")),
            fmt_bps(item_f64(item, "average_bps")),
            fmt_bps(item_f64(item, "peak_bps")),
            fmt_pct(item_f64(item, "util_pct")),
            item_f64(item, "threshold_pct").unwrap_or(80.0),
            item_str(item, "eval_window"),
        );
    }
    let _ = write!(
        out,
        "\nGenerated {} WIB · Bidara Reports",
        report.created_wib
    );
    out
}

async fn graph_png_24h(db: &PgPool, user: &Option<CurrentUser>, graph_id: i64) -> Option<Vec<u8>> {
    let state = AppState {
        db: Some(db.clone()),
    };
    let resp = fetch_graph_response(&state, user, graph_id, graph::range_spec("24h"))
        .await
        .ok()?;
    export_png::render_graph_png(
        &resp,
        &resp.unit.clone(),
        "Last 24 hours",
        &now_wib(db).await,
    )
    .ok()
}

/// Kirim report ke tujuan terpilih (kosong = semua tujuan aktif).
/// Status jujur tersimpan di riwayat; bot belum aktif bukan sukses.
pub async fn send_report(db: &PgPool, report_id: i64, destination_ids: &[i64]) -> String {
    let Some(report) = load_report(db, report_id).await else {
        return "failed".to_string();
    };
    let all = load_destinations(db).await;
    let targets: Vec<&Destination> = if destination_ids.is_empty() {
        all.iter().filter(|d| d.enabled).collect()
    } else {
        all.iter()
            .filter(|d| destination_ids.contains(&d.id))
            .collect()
    };
    let sent_to = targets
        .iter()
        .map(|d| {
            if d.label.is_empty() {
                format!("{} {}", d.kind, d.chat_id)
            } else {
                d.label.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(", ");
    let status = if targets.is_empty() {
        "failed"
    } else if !telegram::bot_active(db).await {
        "bot_inactive"
    } else {
        let text = report_text(&report);
        let mut ok_count = 0usize;
        for dest in &targets {
            let mut ok = telegram::send_message(db, dest.chat_id, &text)
                .await
                .is_ok();
            if ok {
                for item in &report.items {
                    let gid = item.get("graph_id").and_then(|v| v.as_i64()).unwrap_or(0);
                    if let Some(png) = graph_png_24h(db, &None, gid).await {
                        let caption = format!(
                            "{} — utilization {} of {}",
                            item_str(item, "title"),
                            fmt_pct(item_f64(item, "util_pct")),
                            fmt_bps(item_f64(item, "capacity_bps"))
                        );
                        if telegram::send_photo(
                            db,
                            dest.chat_id,
                            &png,
                            &format!("bidara-graph-{gid}.png"),
                            &caption,
                        )
                        .await
                        .is_err()
                        {
                            ok = false;
                        }
                    }
                }
            }
            if ok {
                ok_count += 1;
            }
        }
        if ok_count == targets.len() {
            "sent"
        } else if ok_count > 0 {
            "partial"
        } else {
            "failed"
        }
    };
    let _ = sqlx::query("UPDATE capacity_reports SET send_status=$2, sent_to=$3 WHERE id=$1")
        .bind(report_id)
        .bind(status)
        .bind(&sent_to)
        .execute(db)
        .await;
    status.to_string()
}

fn parse_id_list(s: &str) -> Vec<i64> {
    s.split(',')
        .filter_map(|p| p.trim().parse::<i64>().ok())
        .collect()
}

/// Evaluator berkala: tiap 5 menit cek entri aktif; crossing threshold
/// -> report otomatis, reminder sesuai cooldown, pulih -> report
/// recovery. Auto-send mengikuti toggle + tujuan per entri.
pub async fn evaluator_loop(db: PgPool) {
    loop {
        tokio::time::sleep(Duration::from_secs(300)).await;
        let entries = load_entries(&db, &None).await;
        for entry in entries.into_iter().filter(|e| e.enabled) {
            let ev = evaluate(&db, &entry).await;
            store_eval(&db, entry.id, &ev).await;
            let Some(util) = ev.util_pct else { continue };
            let trigger = if !entry.alert_active && util >= entry.threshold_pct {
                Some("auto")
            } else if entry.alert_active && util < entry.threshold_pct - 5.0 {
                Some("recovery")
            } else if entry.alert_active && util >= entry.threshold_pct {
                // Reminder hanya bila cooldown lewat sejak alert terakhir.
                let due: bool = sqlx::query_scalar(
                    "SELECT last_alert_at IS NULL OR \
                            last_alert_at < now() - make_interval(mins => $2) \
                     FROM capacity_watchlist WHERE id=$1",
                )
                .bind(entry.id)
                .bind(entry.cooldown_minutes as i32)
                .fetch_one(&db)
                .await
                .unwrap_or(false);
                if due && entry.cooldown_minutes > 0 {
                    Some("reminder")
                } else {
                    None
                }
            } else {
                None
            };
            let Some(trigger) = trigger else { continue };
            let alert_active = trigger != "recovery";
            let _ = sqlx::query(
                "UPDATE capacity_watchlist SET alert_active=$2, \
                 last_alert_at=CASE WHEN $3 THEN now() ELSE last_alert_at END \
                 WHERE id=$1",
            )
            .bind(entry.id)
            .bind(alert_active)
            .bind(trigger != "recovery")
            .execute(&db)
            .await;
            if let Some(report_id) =
                generate_report(&db, std::slice::from_ref(&entry), trigger, "", "auto").await
            {
                if entry.auto_send {
                    send_report(&db, report_id, &parse_id_list(&entry.destination_ids)).await;
                }
            }
        }
    }
}

// ---------------------------------------------------------------- form

type FormPairs = Vec<(String, String)>;

fn form_get<'a>(form: &'a FormPairs, key: &str) -> Option<&'a str> {
    form.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}
fn form_all(form: &FormPairs, key: &str) -> Vec<String> {
    form.iter()
        .filter(|(k, _)| k == key)
        .map(|(_, v)| v.clone())
        .collect()
}
fn form_checked(form: &FormPairs, key: &str) -> bool {
    form_get(form, key).is_some_and(|v| v == "1" || v == "on" || v == "true")
}

fn capacity_fields(capacity_bps: Option<f64>) -> (String, &'static str) {
    match capacity_bps {
        Some(v) if v >= 1e9 => (format!("{}", v / 1e9), "Gbps"),
        Some(v) => (format!("{}", v / 1e6), "Mbps"),
        None => (String::new(), "Mbps"),
    }
}

fn parse_capacity(value: &str, unit: &str) -> Option<f64> {
    let n: f64 = value.trim().replace(',', ".").parse().ok()?;
    if n <= 0.0 {
        return None;
    }
    Some(
        n * match unit {
            "Gbps" => 1e9,
            "Tbps" => 1e12,
            "kbps" => 1e3,
            _ => 1e6,
        },
    )
}

fn select_options(name: &str, options: &[(&str, &str)], current: &str) -> String {
    let mut out = format!("<select name=\"{name}\">");
    for (value, label) in options {
        let _ = write!(
            out,
            "<option value=\"{value}\"{}>{label}</option>",
            if *value == current { " selected" } else { "" }
        );
    }
    out.push_str("</select>");
    out
}

fn destination_checkboxes(destinations: &[Destination], selected: &[i64]) -> String {
    if destinations.is_empty() {
        return "<i>No Telegram destinations yet — add them in Settings → Telegram \
                (group / private chat / both).</i>"
            .to_string();
    }
    destinations
        .iter()
        .map(|d| {
            format!(
                "<label style=\"width:auto;text-align:left\">\
                 <input type=\"checkbox\" name=\"destination_id\" value=\"{}\"{}> {} ({}{})</label> ",
                d.id,
                if selected.contains(&d.id) {
                    " checked"
                } else {
                    ""
                },
                esc(if d.label.is_empty() { "destination" } else { &d.label }),
                esc(&d.kind),
                if d.enabled { "" } else { ", disabled" }
            )
        })
        .collect()
}

/// Form checklist kapasitas per graph (detail + thumbnail + edit di
/// Reports memakai watchlist yang sama).
#[allow(clippy::too_many_arguments)]
fn watch_form_fields(
    entry: Option<&WatchEntry>,
    title: &str,
    destinations: &[Destination],
    compact: bool,
) -> String {
    let hint = parse_capacity_hint(title);
    let (cap_value, cap_unit) = capacity_fields(entry.map(|e| e.capacity_bps).or(hint));
    let hint_note = match (entry, hint) {
        (None, Some(h)) => format!(
            " <span style=\"color:#64748b\">(suggested from graph title: {})</span>",
            fmt_bps(Some(h))
        ),
        _ => String::new(),
    };
    let selected = entry.map_or_else(Vec::new, |e| parse_id_list(&e.destination_ids));
    let label_w = if compact { 110 } else { 220 };
    format!(
        "<div class=\"row\"><label style=\"width:{label_w}px\">Capacity watch</label>\
         <span><input type=\"checkbox\" name=\"enabled\" value=\"1\"{enabled_checked}> \
         <b>Watch this graph</b> (checklist — e.g. Upstream){hint_note}</span></div>\
         <div class=\"row\"><label style=\"width:{label_w}px\">Label</label>\
         <input name=\"label\" value=\"{label}\" size=\"38\" placeholder=\"optional, defaults to graph title\"></div>\
         <div class=\"row\"><label style=\"width:{label_w}px\">Tag / category</label>\
         <input name=\"tag\" value=\"{tag}\" size=\"18\"></div>\
         <div class=\"row\"><label style=\"width:{label_w}px\">Purchased capacity</label>\
         <span><input name=\"capacity_value\" value=\"{cap_value}\" size=\"10\" inputmode=\"decimal\"> \
         {unit_select}</span></div>\
         <div class=\"row\"><label style=\"width:{label_w}px\">Alert threshold</label>\
         <span><input name=\"threshold_pct\" value=\"{threshold}\" size=\"6\"> % of capacity</span></div>\
         <div class=\"row\"><label style=\"width:{label_w}px\">Direction</label>{direction_select}</div>\
         <div class=\"row\"><label style=\"width:{label_w}px\">Evaluation window</label>{window_select}</div>\
         <div class=\"row\"><label style=\"width:{label_w}px\">Reminder cooldown</label>\
         <span><input name=\"cooldown_minutes\" value=\"{cooldown}\" size=\"6\"> minutes</span></div>\
         <div class=\"row\"><label style=\"width:{label_w}px\">Telegram</label>\
         <span><input type=\"checkbox\" name=\"auto_send\" value=\"1\"{auto_checked}> \
         auto-send report to management when threshold is hit<br>{destinations}</span></div>\
         <div class=\"row\"><label style=\"width:{label_w}px\">Report reason</label>\
         <textarea name=\"reason\" rows=\"2\" cols=\"52\" \
          placeholder=\"e.g. upstream capacity nearly full, upgrade needed\">{reason}</textarea></div>",
        enabled_checked = if entry.is_some_and(|e| e.enabled) {
            " checked"
        } else {
            ""
        },
        label = esc(entry.map_or("", |e| e.label.as_str())),
        tag = esc(entry.map_or("Upstream", |e| e.tag.as_str())),
        unit_select = select_options(
            "capacity_unit",
            &[("Mbps", "Mbps"), ("Gbps", "Gbps"), ("Tbps", "Tbps")],
            cap_unit
        ),
        threshold = entry.map_or(80.0, |e| e.threshold_pct),
        direction_select = select_options(
            "direction",
            &[
                ("max", "Max of Inbound/Outbound"),
                ("inbound", "Inbound (download)"),
                ("outbound", "Outbound (upload)"),
            ],
            entry.map_or("max", |e| e.direction.as_str())
        ),
        window_select = select_options(
            "eval_window",
            &[
                ("peak15", "Peak last 15 minutes"),
                ("avg1h", "Average last 1 hour"),
                ("sustained15", "Sustained average 15 minutes"),
            ],
            entry.map_or("peak15", |e| e.eval_window.as_str())
        ),
        cooldown = entry.map_or(240, |e| e.cooldown_minutes),
        auto_checked = if entry.is_some_and(|e| e.auto_send) {
            " checked"
        } else {
            ""
        },
        destinations = destination_checkboxes(destinations, &selected),
        reason = esc(entry.map_or("", |e| e.reason.as_str())),
    )
}

/// Blok form kapasitas di graph detail / thumbnail. User tanpa
/// reports.manage hanya melihat status (bila reports.view).
pub async fn watch_form_html(
    db: &PgPool,
    user: &Option<CurrentUser>,
    graph_id: i64,
    title: &str,
    compact: bool,
    return_to: &str,
) -> String {
    let entry = entry_for_graph(db, graph_id).await;
    let can_manage = user.as_ref().is_some_and(|u| u.can("reports.manage"));
    if !can_manage {
        return match (&entry, user.as_ref().is_some_and(|u| u.can("reports.view"))) {
            (Some(e), true) => format!(
                "<div class=\"notice\">Capacity watch ({}): {} of {} = {} {}</div>",
                esc(&e.tag),
                fmt_bps(e.last_value_bps),
                fmt_bps(Some(e.capacity_bps)),
                fmt_pct(e.last_util_pct),
                status_badge(&e.status)
            ),
            _ => String::new(),
        };
    }
    let destinations = load_destinations(db).await;
    format!(
        "<details class=\"watchform\"{}><summary><b>Capacity watch / Upstream</b>{}</summary>\
         <form method=\"post\" action=\"/admin/reports/watchlist\">\
         <input type=\"hidden\" name=\"graph_id\" value=\"{graph_id}\">\
         <input type=\"hidden\" name=\"return_to\" value=\"{}\">\
         {}\
         <div class=\"row\"><label></label><input type=\"submit\" value=\"Save capacity watch\"></div>\
         </form></details>",
        if compact { "" } else { " open" },
        entry.as_ref().map_or_else(String::new, |e| format!(
            " — {} of {} ({}) {}",
            fmt_bps(e.last_value_bps),
            fmt_bps(Some(e.capacity_bps)),
            fmt_pct(e.last_util_pct),
            status_badge(&e.status)
        )),
        esc(return_to),
        watch_form_fields(entry.as_ref(), title, &destinations, compact)
    )
}

// ---------------------------------------------------------------- handlers

fn redirect_msg(to: &str, msg: &str) -> Response {
    let sep = if to.contains('?') { '&' } else { '?' };
    Redirect::to(&format!("{to}{sep}msg={}", url_encode(msg))).into_response()
}

fn url_encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

async fn graph_in_acl(db: &PgPool, acl: &Option<Vec<i64>>, graph_id: i64) -> bool {
    sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM graphs WHERE id=$1 \
         AND ($2::bigint[] IS NULL OR device_id = ANY($2))",
    )
    .bind(graph_id)
    .bind(acl)
    .fetch_one(db)
    .await
    .map(|n| n > 0)
    .unwrap_or(false)
}

struct WatchInput {
    label: String,
    tag: String,
    capacity_bps: f64,
    threshold_pct: f64,
    direction: String,
    eval_window: String,
    cooldown_minutes: i64,
    enabled: bool,
    auto_send: bool,
    destination_ids: String,
    reason: String,
}

fn parse_watch_input(form: &FormPairs, capacity_bps: f64) -> WatchInput {
    let direction = form_get(form, "direction").unwrap_or("max");
    let eval_window = form_get(form, "eval_window").unwrap_or("peak15");
    WatchInput {
        label: form_get(form, "label").unwrap_or("").trim().to_string(),
        tag: {
            let t = form_get(form, "tag").unwrap_or("Upstream").trim();
            if t.is_empty() {
                "Upstream".to_string()
            } else {
                t.to_string()
            }
        },
        capacity_bps,
        threshold_pct: form_get(form, "threshold_pct")
            .and_then(|v| v.trim().replace(',', ".").parse::<f64>().ok())
            .filter(|v| *v > 0.0 && *v <= 200.0)
            .unwrap_or(80.0),
        direction: if ["inbound", "outbound", "max"].contains(&direction) {
            direction.to_string()
        } else {
            "max".to_string()
        },
        eval_window: if ["peak15", "avg1h", "sustained15"].contains(&eval_window) {
            eval_window.to_string()
        } else {
            "peak15".to_string()
        },
        cooldown_minutes: form_get(form, "cooldown_minutes")
            .and_then(|v| v.trim().parse::<i64>().ok())
            .filter(|v| *v >= 0)
            .unwrap_or(240),
        enabled: form_checked(form, "enabled"),
        auto_send: form_checked(form, "auto_send"),
        destination_ids: form_all(form, "destination_id").join(","),
        reason: form_get(form, "reason").unwrap_or("").trim().to_string(),
    }
}

async fn upsert_entry(
    db: &PgPool,
    graph_id: i64,
    input: &WatchInput,
    created_by: &str,
) -> Result<(), String> {
    sqlx::query(
        "INSERT INTO capacity_watchlist \
         (graph_id, label, tag, capacity_bps, threshold_pct, direction, \
          eval_window, cooldown_minutes, enabled, auto_send, \
          destination_ids, reason, created_by) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) \
         ON CONFLICT (graph_id) DO UPDATE SET \
          label=EXCLUDED.label, tag=EXCLUDED.tag, \
          capacity_bps=EXCLUDED.capacity_bps, \
          threshold_pct=EXCLUDED.threshold_pct, \
          direction=EXCLUDED.direction, eval_window=EXCLUDED.eval_window, \
          cooldown_minutes=EXCLUDED.cooldown_minutes, \
          enabled=EXCLUDED.enabled, auto_send=EXCLUDED.auto_send, \
          destination_ids=EXCLUDED.destination_ids, \
          reason=EXCLUDED.reason, updated_at=now()",
    )
    .bind(graph_id)
    .bind(&input.label)
    .bind(&input.tag)
    .bind(input.capacity_bps)
    .bind(input.threshold_pct)
    .bind(&input.direction)
    .bind(&input.eval_window)
    .bind(input.cooldown_minutes)
    .bind(input.enabled)
    .bind(input.auto_send)
    .bind(&input.destination_ids)
    .bind(&input.reason)
    .bind(created_by)
    .execute(db)
    .await
    .map(|_| ())
    .map_err(|e| e.to_string())
}

/// POST /admin/reports/watchlist — simpan checklist satu graph
/// (dari graph detail / thumbnail / edit di Reports).
pub async fn watchlist_save(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Form(form): Form<FormPairs>,
) -> Response {
    let return_to = form_get(&form, "return_to")
        .unwrap_or("/admin/reports")
        .to_string();
    let Some(db) = &state.db else {
        return redirect_msg(&return_to, "Database not connected");
    };
    let Some(graph_id) = form_get(&form, "graph_id").and_then(|v| v.parse::<i64>().ok()) else {
        return redirect_msg(&return_to, "Missing graph");
    };
    if !graph_in_acl(db, &acl_of(&user), graph_id).await {
        return (StatusCode::FORBIDDEN, "graph out of scope").into_response();
    }
    let existing = entry_for_graph(db, graph_id).await;
    if !form_checked(&form, "enabled") {
        // Checklist dilepas: entri dinonaktifkan (tidak dihapus diam-diam).
        if let Some(e) = &existing {
            let _ = sqlx::query(
                "UPDATE capacity_watchlist SET enabled=FALSE, alert_active=FALSE, \
                 updated_at=now() WHERE id=$1",
            )
            .bind(e.id)
            .execute(db)
            .await;
            return redirect_msg(&return_to, "Capacity watch disabled for this graph");
        }
        return redirect_msg(&return_to, "Capacity watch not enabled");
    }
    let Some(capacity) = parse_capacity(
        form_get(&form, "capacity_value").unwrap_or(""),
        form_get(&form, "capacity_unit").unwrap_or("Mbps"),
    ) else {
        return redirect_msg(&return_to, "Purchased capacity must be a positive number");
    };
    let input = parse_watch_input(&form, capacity);
    let by = user.as_ref().map_or("", |u| u.username.as_str());
    match upsert_entry(db, graph_id, &input, by).await {
        Ok(()) => {
            if let Some(e) = entry_for_graph(db, graph_id).await {
                let ev = evaluate(db, &e).await;
                store_eval(db, e.id, &ev).await;
            }
            redirect_msg(&return_to, "Capacity watch saved")
        }
        Err(e) => redirect_msg(&return_to, &format!("Save failed: {e}")),
    }
}

/// POST /admin/reports/watchlist/add — multi-pilih graph dari pencarian.
pub async fn watchlist_add_multi(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Form(form): Form<FormPairs>,
) -> Response {
    let Some(db) = &state.db else {
        return redirect_msg("/admin/reports", "Database not connected");
    };
    let acl = acl_of(&user);
    let by = user
        .as_ref()
        .map_or("", |u| u.username.as_str())
        .to_string();
    let mut saved = 0;
    for gid_str in form_all(&form, "graph_id") {
        let Ok(graph_id) = gid_str.parse::<i64>() else {
            continue;
        };
        if !graph_in_acl(db, &acl, graph_id).await {
            continue;
        }
        let cap_key = format!("capacity_value_{graph_id}");
        let unit_key = format!("capacity_unit_{graph_id}");
        let Some(capacity) = parse_capacity(
            form_get(&form, &cap_key).unwrap_or(""),
            form_get(&form, &unit_key).unwrap_or("Mbps"),
        ) else {
            continue;
        };
        let mut input = parse_watch_input(&form, capacity);
        input.enabled = true;
        if upsert_entry(db, graph_id, &input, &by).await.is_ok() {
            saved += 1;
            if let Some(e) = entry_for_graph(db, graph_id).await {
                let ev = evaluate(db, &e).await;
                store_eval(db, e.id, &ev).await;
            }
        }
    }
    redirect_msg(
        "/admin/reports",
        &format!("{saved} graph(s) added to capacity watchlist"),
    )
}

pub async fn watchlist_delete(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(id): Path<i64>,
) -> Response {
    if let Some(db) = &state.db {
        if let Some(e) = load_entry(db, id).await {
            if graph_in_acl(db, &acl_of(&user), e.graph_id).await {
                let _ = sqlx::query("DELETE FROM capacity_watchlist WHERE id=$1")
                    .bind(id)
                    .execute(db)
                    .await;
            }
        }
    }
    redirect_msg("/admin/reports", "Watchlist entry deleted")
}

/// POST /admin/reports/generate — report manual dari entri tercentang
/// (kosong = semua entri aktif yang terlihat).
pub async fn report_generate(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Form(form): Form<FormPairs>,
) -> Response {
    let Some(db) = &state.db else {
        return redirect_msg("/admin/reports", "Database not connected");
    };
    let selected: Vec<i64> = form_all(&form, "watchlist_id")
        .iter()
        .filter_map(|v| v.parse::<i64>().ok())
        .collect();
    let entries: Vec<WatchEntry> = load_entries(db, &acl_of(&user))
        .await
        .into_iter()
        .filter(|e| {
            if selected.is_empty() {
                e.enabled
            } else {
                selected.contains(&e.id)
            }
        })
        .collect();
    if entries.is_empty() {
        return redirect_msg("/admin/reports", "No enabled watchlist entries to report");
    }
    let by = user.as_ref().map_or("", |u| u.username.as_str());
    match generate_report(
        db,
        &entries,
        "manual",
        form_get(&form, "reason").unwrap_or(""),
        by,
    )
    .await
    {
        Some(id) => Redirect::to(&format!("/admin/reports/{id}")).into_response(),
        None => redirect_msg("/admin/reports", "Report generation failed"),
    }
}

pub async fn report_send(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(id): Path<i64>,
    Form(form): Form<FormPairs>,
) -> Response {
    let Some(db) = &state.db else {
        return redirect_msg("/admin/reports", "Database not connected");
    };
    if !report_visible(db, &user, id).await {
        return (StatusCode::FORBIDDEN, "report out of scope").into_response();
    }
    let dest_ids: Vec<i64> = form_all(&form, "destination_id")
        .iter()
        .filter_map(|v| v.parse::<i64>().ok())
        .collect();
    let status = send_report(db, id, &dest_ids).await;
    let msg = match status.as_str() {
        "sent" => "Report sent to Telegram",
        "partial" => "Report partially sent (some destinations failed)",
        "bot_inactive" => {
            "Bot not active yet — set the Bidara bot token in Settings → Telegram. \
             Report stays in history."
        }
        _ => "Send failed — check Telegram destinations",
    };
    redirect_msg(&format!("/admin/reports/{id}"), msg)
}

async fn report_visible(db: &PgPool, user: &Option<CurrentUser>, id: i64) -> bool {
    let Some(report) = load_report(db, id).await else {
        return false;
    };
    match acl_of(user) {
        None => true,
        Some(acl) => report.items.iter().all(|item| {
            item.get("device_id")
                .and_then(|v| v.as_i64())
                .is_some_and(|d| acl.contains(&d))
        }),
    }
}

// ---------------------------------------------------------------- pages

fn items_table(items: &[serde_json::Value]) -> String {
    let mut out = String::from(
        "<table class=\"data\"><tr><th>Graph</th><th>Device</th><th>Tag</th>\
         <th>Capacity</th><th>Current</th><th>Average</th><th>Peak</th>\
         <th>Utilization</th><th>Status</th></tr>",
    );
    for item in items {
        let util = item_f64(item, "util_pct");
        let color = match item_str(item, "status") {
            "critical" => "#f8d7d7",
            "warning" => "#fdeeda",
            "normal" => "#e6f4e6",
            _ => "#f5f5f5",
        };
        let _ = write!(
            out,
            "<tr style=\"background:{color}\"><td><a href=\"/graphs/{}\">{}</a></td>\
             <td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td>\
             <td><b>{}</b> (threshold {:.0}%)</td><td>{}</td></tr>",
            item.get("graph_id").and_then(|v| v.as_i64()).unwrap_or(0),
            esc(if item_str(item, "label").is_empty() {
                item_str(item, "title")
            } else {
                item_str(item, "label")
            }),
            esc(item_str(item, "device")),
            esc(item_str(item, "tag")),
            fmt_bps(item_f64(item, "capacity_bps")),
            fmt_bps(item_f64(item, "current_bps")),
            fmt_bps(item_f64(item, "average_bps")),
            fmt_bps(item_f64(item, "peak_bps")),
            fmt_pct(util),
            item_f64(item, "threshold_pct").unwrap_or(80.0),
            status_badge(item_str(item, "status")),
        );
    }
    out.push_str("</table>");
    out
}

pub async fn reports_page(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Query(params): Query<HashMap<String, String>>,
) -> Html<String> {
    let mut body = String::new();
    if let Some(msg) = params.get("msg") {
        let _ = write!(body, "<div class=\"notice\">{}</div>", esc(msg));
    }
    body.push_str(
        "<p>Capacity watchlist: pick graphs (especially <b>upstream</b>), \
         set the purchased capacity and threshold (default 80%). When \
         utilization touches the threshold a report is generated \
         automatically and can be sent to management via Telegram.</p>",
    );
    let Some(db) = &state.db else {
        body.push_str("<p><b>Database not connected.</b></p>");
        return page("Reports", "console", user_of(&user), &body);
    };
    let acl = acl_of(&user);
    let can_manage = user.as_ref().is_some_and(|u| u.can("reports.manage"));
    let can_send = user.as_ref().is_some_and(|u| u.can("reports.send"));
    let destinations = load_destinations(db).await;
    let entries = load_entries(db, &acl).await;

    // ---- watchlist + generate ----
    body.push_str("<h2>Capacity Watchlist</h2>");
    if entries.is_empty() {
        body.push_str(
            "<p>No watchlist entries yet. Search graphs below, or open a \
                       graph and tick <b>Capacity watch / Upstream</b>.</p>",
        );
    } else {
        body.push_str(
            "<form method=\"post\" action=\"/admin/reports/generate\">\
             <table class=\"data\"><tr><th></th><th>Graph</th><th>Device</th><th>Tag</th>\
             <th>Capacity</th><th>Threshold</th><th>Direction / window</th>\
             <th>Utilization</th><th>Status</th><th>Last evaluated</th><th></th></tr>",
        );
        for e in &entries {
            let _ = write!(
                body,
                "<tr><td><input type=\"checkbox\" name=\"watchlist_id\" value=\"{}\"{}></td>\
                 <td><a href=\"/graphs/{}\">{}</a>{}</td><td>{}</td><td>{}</td>\
                 <td>{}</td><td>{:.0}%</td><td>{} / {}</td>\
                 <td><b>{}</b> ({})</td><td>{}</td><td>{}</td>\
                 <td>{}</td></tr>",
                e.id,
                if e.enabled { " checked" } else { "" },
                e.graph_id,
                esc(if e.label.is_empty() {
                    &e.title
                } else {
                    &e.label
                }),
                if e.enabled { "" } else { " <i>(disabled)</i>" },
                esc(&e.device),
                esc(&e.tag),
                fmt_bps(Some(e.capacity_bps)),
                e.threshold_pct,
                esc(&e.direction),
                esc(&e.eval_window),
                fmt_pct(e.last_util_pct),
                fmt_bps(e.last_value_bps),
                status_badge(&e.status),
                esc(e.last_evaluated_wib.as_deref().unwrap_or("-")),
                if can_manage {
                    format!(
                        "<button type=\"submit\" form=\"del-{}\" \
                         onclick=\"return confirm('Delete this watchlist entry?')\">Delete</button>",
                        e.id
                    )
                } else {
                    String::new()
                },
            );
        }
        body.push_str(
            "</table><div class=\"row\"><label>Report reason</label>\
             <textarea name=\"reason\" rows=\"2\" cols=\"52\" \
              placeholder=\"optional override, e.g. upstream capacity nearly full, upgrade needed\"></textarea></div>\
             <div class=\"row\"><label></label>\
             <input type=\"submit\" value=\"Generate report from checked entries\"></div></form>",
        );
        for e in &entries {
            if can_manage {
                let _ = write!(
                    body,
                    "<form id=\"del-{}\" method=\"post\" \
                     action=\"/admin/reports/watchlist/{}/delete\"></form>",
                    e.id, e.id
                );
            }
        }
        // Edit forms (same fields as graph detail).
        if can_manage {
            for e in &entries {
                let _ = write!(
                    body,
                    "<details class=\"watchform\"><summary>Edit: {} ({})</summary>\
                     <form method=\"post\" action=\"/admin/reports/watchlist\">\
                     <input type=\"hidden\" name=\"graph_id\" value=\"{}\">\
                     <input type=\"hidden\" name=\"return_to\" value=\"/admin/reports\">\
                     {}\
                     <div class=\"row\"><label></label>\
                     <input type=\"submit\" value=\"Save capacity watch\"></div>\
                     </form></details>",
                    esc(if e.label.is_empty() {
                        &e.title
                    } else {
                        &e.label
                    }),
                    esc(&e.device),
                    e.graph_id,
                    watch_form_fields(Some(e), &e.title, &destinations, false)
                );
            }
        }
    }

    // ---- add graphs (search + multi-select) ----
    if can_manage {
        let q = params.get("q").cloned().unwrap_or_default();
        let _ = write!(
            body,
            "<h2>Add Graphs to Watchlist</h2>\
             <form method=\"get\" class=\"filterbar\">\
             <label>Search device / graph <input name=\"q\" value=\"{}\" size=\"36\" \
              placeholder=\"e.g. upstream xe2.112\"></label>\
             <input type=\"submit\" value=\"Search\"></form>",
            esc(&q)
        );
        if !q.trim().is_empty() {
            // Multi-kata = AND per kata ("upstream xe2.112" cocok judul
            // "... upstream ... xe2.112 500M ...").
            let words: Vec<String> = q
                .split_whitespace()
                .take(6)
                .map(|w| format!("%{w}%"))
                .collect();
            let mut sql = String::from(
                "SELECT g.id, g.title, COALESCE(d.description,'') AS device \
                 FROM graphs g LEFT JOIN devices d ON d.id=g.device_id \
                 WHERE ($1::bigint[] IS NULL OR g.device_id = ANY($1))",
            );
            for i in 0..words.len() {
                let _ = write!(
                    sql,
                    " AND (g.title ILIKE ${} OR d.description ILIKE ${})",
                    i + 2,
                    i + 2
                );
            }
            sql.push_str(" ORDER BY g.title LIMIT 40");
            let mut query = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(&acl);
            for w in &words {
                query = query.bind(w);
            }
            let rows = query.fetch_all(db).await.unwrap_or_default();
            if rows.is_empty() {
                body.push_str("<p>No graphs match.</p>");
            } else {
                body.push_str(
                    "<form method=\"post\" action=\"/admin/reports/watchlist/add\">\
                     <table class=\"data\"><tr><th></th><th>Graph</th><th>Device</th>\
                     <th>Purchased capacity</th></tr>",
                );
                for r in &rows {
                    let gid: i64 = r.get("id");
                    let title: String = r.get("title");
                    let hint = parse_capacity_hint(&title);
                    let (cap_value, cap_unit) = capacity_fields(hint);
                    let watched = entries.iter().any(|e| e.graph_id == gid);
                    let _ = write!(
                        body,
                        "<tr><td><input type=\"checkbox\" name=\"graph_id\" value=\"{gid}\"></td>\
                         <td><a href=\"/graphs/{gid}\">{}</a>{}</td><td>{}</td>\
                         <td><input name=\"capacity_value_{gid}\" value=\"{cap_value}\" size=\"8\"> \
                         {} {}</td></tr>",
                        esc(&title),
                        if watched { " <i>(already watched)</i>" } else { "" },
                        esc(&r.get::<String, _>("device")),
                        select_options(
                            &format!("capacity_unit_{gid}"),
                            &[("Mbps", "Mbps"), ("Gbps", "Gbps"), ("Tbps", "Tbps")],
                            cap_unit
                        ),
                        hint.map_or_else(String::new, |h| format!(
                            "<span style=\"color:#64748b\">suggested {}</span>",
                            fmt_bps(Some(h))
                        )),
                    );
                }
                body.push_str("</table>");
                // Shared defaults for the checked graphs.
                let shared = WatchEntry {
                    id: 0,
                    graph_id: 0,
                    title: String::new(),
                    device: String::new(),
                    device_id: None,
                    label: String::new(),
                    tag: "Upstream".to_string(),
                    capacity_bps: 0.0,
                    threshold_pct: 80.0,
                    direction: "max".to_string(),
                    eval_window: "peak15".to_string(),
                    cooldown_minutes: 240,
                    enabled: true,
                    auto_send: false,
                    destination_ids: String::new(),
                    reason: String::new(),
                    status: "unknown".to_string(),
                    last_util_pct: None,
                    last_value_bps: None,
                    last_evaluated_wib: None,
                    alert_active: false,
                };
                // Reuse fields but drop label/capacity rows visually via note.
                body.push_str(
                    "<p>Shared settings for checked graphs (capacity is per graph above):</p>",
                );
                body.push_str(&watch_form_fields(Some(&shared), "", &destinations, false));
                body.push_str(
                    "<div class=\"row\"><label></label>\
                     <input type=\"submit\" value=\"Add checked graphs to watchlist\"></div></form>",
                );
            }
        }
    }

    // ---- history ----
    body.push_str("<h2>Report History</h2>");
    let rows = sqlx::query(
        "SELECT id, title, trigger, items, send_status, sent_to, created_by, \
                to_char(created_at AT TIME ZONE 'Asia/Jakarta', \
                        'YYYY-MM-DD HH24:MI:SS') AS created_wib \
         FROM capacity_reports ORDER BY id DESC LIMIT 50",
    )
    .fetch_all(db)
    .await
    .unwrap_or_default();
    if rows.is_empty() {
        body.push_str("<p>No reports generated yet.</p>");
    } else {
        body.push_str(
            "<table class=\"data\"><tr><th>Generated (WIB)</th><th>Report</th>\
             <th>Trigger</th><th>Graphs</th><th>Send status</th><th>Sent to</th>\
             <th>By</th><th></th></tr>",
        );
        for r in &rows {
            let items = r.get::<serde_json::Value, _>("items");
            let item_list = items.as_array().cloned().unwrap_or_default();
            if let Some(acl_ids) = &acl {
                let visible = item_list.iter().all(|item| {
                    item.get("device_id")
                        .and_then(|v| v.as_i64())
                        .is_some_and(|d| acl_ids.contains(&d))
                });
                if !visible {
                    continue;
                }
            }
            let id: i64 = r.get("id");
            let _ = write!(
                body,
                "<tr><td>{}</td><td><a href=\"/admin/reports/{id}\">{}</a></td>\
                 <td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td>\
                 <td><a href=\"/admin/reports/{id}/download\">Download HTML</a>{}</td></tr>",
                esc(&r.get::<String, _>("created_wib")),
                esc(&r.get::<String, _>("title")),
                esc(&r.get::<String, _>("trigger")),
                item_list.len(),
                esc(&r.get::<String, _>("send_status")),
                esc(&r.get::<String, _>("sent_to")),
                esc(&r.get::<String, _>("created_by")),
                if can_send {
                    format!(" · <a href=\"/admin/reports/{id}#send\">Send to Telegram</a>")
                } else {
                    String::new()
                },
            );
        }
        body.push_str("</table>");
    }
    page("Reports", "console", user_of(&user), &body)
}

pub async fn report_view(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(id): Path<i64>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let Some(db) = &state.db else {
        return page(
            "Report",
            "console",
            user_of(&user),
            "<p>Database not connected.</p>",
        )
        .into_response();
    };
    if !report_visible(db, &user, id).await {
        return (
            StatusCode::FORBIDDEN,
            page(
                "Report",
                "console",
                user_of(&user),
                "<div class=\"error\">Report not found or outside your scope.</div>",
            ),
        )
            .into_response();
    }
    let report = load_report(db, id).await.unwrap();
    let mut body = String::new();
    if let Some(msg) = params.get("msg") {
        let _ = write!(body, "<div class=\"notice\">{}</div>", esc(msg));
    }
    let _ = write!(
        body,
        "<p>Generated {} WIB · trigger {} · by {} · send status <b>{}</b>{}</p>",
        esc(&report.created_wib),
        esc(&report.trigger),
        esc(&report.created_by),
        esc(&report.send_status),
        if report.sent_to.is_empty() {
            String::new()
        } else {
            format!(" · sent to {}", esc(&report.sent_to))
        }
    );
    if !report.reason.trim().is_empty() {
        let _ = write!(
            body,
            "<div class=\"notice\"><b>Reason:</b> {}</div>",
            esc(report.reason.trim())
        );
    }
    body.push_str(&items_table(&report.items));
    for item in &report.items {
        let gid = item.get("graph_id").and_then(|v| v.as_i64()).unwrap_or(0);
        let _ = write!(
            body,
            "<h2>{} — {}</h2><p>Utilization <b>{}</b> of {} {}</p>\
             <img src=\"/api/graphs/{gid}/export.png?range=24h\" \
              style=\"max-width:100%;border:1px solid #dbe4f0;border-radius:16px\" \
              alt=\"graph PNG\">",
            esc(item_str(item, "title")),
            esc(item_str(item, "device")),
            fmt_pct(item_f64(item, "util_pct")),
            fmt_bps(item_f64(item, "capacity_bps")),
            status_badge(item_str(item, "status")),
        );
    }
    let _ = write!(
        body,
        "<p><a href=\"/admin/reports/{id}/download\">Download HTML report</a> · \
         <a href=\"/admin/reports\">Back to Reports</a></p>"
    );
    if user.as_ref().is_some_and(|u| u.can("reports.send")) {
        let destinations = load_destinations(db).await;
        let active = telegram::bot_active(db).await;
        let _ = write!(
            body,
            "<h2 id=\"send\">Send to Telegram (management)</h2>{}\
             <form method=\"post\" action=\"/admin/reports/{id}/send\">\
             <div class=\"row\"><label>Destinations</label><span>{}<br>\
             <span style=\"color:#64748b\">None checked = all enabled destinations \
             (group / private chat / both, from Settings → Telegram).</span></span></div>\
             <div class=\"row\"><label></label>\
             <input type=\"submit\" value=\"Send to Telegram\"></div></form>",
            if active {
                ""
            } else {
                "<div class=\"error\">Bot not active yet — create the Bidara bot \
                 via BotFather and set its token in Settings → Telegram. \
                 The report is generated and kept in history regardless.</div>"
            },
            destination_checkboxes(&destinations, &[])
        );
    }
    page(&report.title, "console", user_of(&user), &body).into_response()
}

/// Download standalone HTML report (table + PNG embedded base64).
pub async fn report_download(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(id): Path<i64>,
) -> Response {
    let Some(db) = &state.db else {
        return (StatusCode::SERVICE_UNAVAILABLE, "database not connected").into_response();
    };
    if !report_visible(db, &user, id).await {
        return (StatusCode::FORBIDDEN, "report out of scope").into_response();
    }
    let report = load_report(db, id).await.unwrap();
    let mut html = format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <title>{}</title><style>body{{font-family:Inter,system-ui,Arial,sans-serif;\
         color:#0f2a50;margin:24px}}table{{border-collapse:collapse;width:100%}}\
         th{{background:#00438C;color:#fff;text-align:left;padding:6px}}\
         td{{padding:5px 6px;border-bottom:1px solid #e5e5e5}}\
         img{{max-width:100%;border:1px solid #dbe4f0;border-radius:16px}}</style></head><body>\
         <h1>{}</h1><p>Generated {} WIB · trigger {} · by {}</p>{}{}",
        esc(&report.title),
        esc(&report.title),
        esc(&report.created_wib),
        esc(&report.trigger),
        esc(&report.created_by),
        if report.reason.trim().is_empty() {
            String::new()
        } else {
            format!("<p><b>Reason:</b> {}</p>", esc(report.reason.trim()))
        },
        items_table(&report.items)
    );
    for item in &report.items {
        let gid = item.get("graph_id").and_then(|v| v.as_i64()).unwrap_or(0);
        let _ = write!(
            html,
            "<h2>{} — {}</h2><p>Utilization <b>{}</b> of {}</p>",
            esc(item_str(item, "title")),
            esc(item_str(item, "device")),
            fmt_pct(item_f64(item, "util_pct")),
            fmt_bps(item_f64(item, "capacity_bps"))
        );
        if let Some(png) = graph_png_24h(db, &user, gid).await {
            let _ = write!(
                html,
                "<img src=\"data:image/png;base64,{}\" alt=\"graph PNG\">",
                base64::engine::general_purpose::STANDARD.encode(&png)
            );
        }
    }
    html.push_str(
        "<p style=\"color:#64748b\">Bidara Reports — TimescaleDB, no RRD</p></body></html>",
    );
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8".to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"bidara-report-{id}.html\""),
            ),
        ],
        html,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capacity_hint_from_title() {
        assert_eq!(
            parse_capacity_hint("core-router-1 - Traffic - xe2.112 500M Upstream A"),
            Some(500e6)
        );
        assert_eq!(parse_capacity_hint("xe2.113 1,5G Blip Lontar"), Some(1.5e9));
        assert_eq!(parse_capacity_hint("Traffic - ether3"), None);
        assert_eq!(parse_capacity_hint("vlan1010"), None);
        assert_eq!(
            parse_capacity_hint("Traffic - xe2 Master Trunk Port IDC-CYBER"),
            None
        );
        assert_eq!(parse_capacity_hint("Traffic - 500 Mbps LL"), Some(500e6));
    }

    #[test]
    fn status_thresholds() {
        assert_eq!(status_for(Some(79.9), 80.0), "normal");
        assert_eq!(status_for(Some(80.0), 80.0), "warning");
        assert_eq!(status_for(Some(95.0), 80.0), "critical");
        assert_eq!(status_for(None, 80.0), "unknown");
    }

    #[test]
    fn capacity_parse_units() {
        assert_eq!(parse_capacity("500", "Mbps"), Some(500e6));
        assert_eq!(parse_capacity("1,5", "Gbps"), Some(1.5e9));
        assert_eq!(parse_capacity("0", "Mbps"), None);
        assert_eq!(parse_capacity("abc", "Mbps"), None);
    }
}
