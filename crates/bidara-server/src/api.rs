//! API eksternal `/api/v1` + manajemen token (menu Utilities →
//! API Access). Token read-only per aplikasi: scope graphs/devices/
//! monitor, ACL device/graph opsional, expiry, rate limit per menit.
//! Auth verifikasi SHA-256 hash; plaintext juga disimpan terenkripsi
//! (secrets::encrypt) supaya admin bisa copy token penuh lagi.

use axum::extract::{Extension, Form, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::Json;
use sqlx::postgres::PgPool;
use sqlx::Row;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::io::Read as _;
use std::sync::{Mutex, OnceLock};

use crate::auth::{self, CurrentUser};
use crate::{
    client_ip, esc, export_png, fetch_graph_response_at, graph, monitor_rows, page, status_label,
    user_of, AppState,
};

pub const SCOPES: &[(&str, &str)] = &[
    ("graphs:read", "Read graphs & graph data"),
    ("devices:read", "Read devices"),
    ("monitor:read", "Read monitor status"),
];

fn err(status: StatusCode, code: &str, message: &str) -> Response {
    (
        status,
        Json(serde_json::json!({"error": {"code": code, "message": message}})),
    )
        .into_response()
}

fn now_epoch() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut buf);
    }
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

/// Token baru: `bidara_live_<prefix8>_<secret64hex>`.
fn generate_token() -> (String, String) {
    let prefix = random_hex(4);
    let token = format!("bidara_live_{prefix}_{}", random_hex(32));
    (format!("bidara_live_{prefix}"), token)
}

#[derive(Clone, Debug)]
pub struct ApiToken {
    pub id: i64,
    pub name: String,
    pub scopes: HashSet<String>,
    pub device_ids: Option<Vec<i64>>,
    pub graph_ids: Option<Vec<i64>>,
    pub rate_limit_per_min: i64,
}

impl ApiToken {
    fn has_scope(&self, scope: &str) -> bool {
        self.scopes.contains(scope)
    }
    fn device_allowed(&self, device_id: Option<i64>) -> bool {
        match (&self.device_ids, device_id) {
            (None, _) => true,
            (Some(ids), Some(d)) => ids.contains(&d),
            (Some(_), None) => false,
        }
    }
    fn graph_allowed(&self, graph_id: i64, device_id: Option<i64>) -> bool {
        self.device_allowed(device_id)
            && self
                .graph_ids
                .as_ref()
                .is_none_or(|ids| ids.contains(&graph_id))
    }
    /// CurrentUser sintetis agar fetch graph memakai ACL yang sama.
    fn synthetic_user(&self) -> Option<CurrentUser> {
        Some(CurrentUser {
            id: 0,
            username: format!("api:{}", self.name),
            role: "api".to_string(),
            must_change_password: false,
            permissions: ["graphs.view".to_string()].into_iter().collect(),
            device_acl: self
                .device_ids
                .as_ref()
                .map(|ids| ids.iter().copied().collect()),
            tree_acl: Some(HashSet::new()),
        })
    }
}

fn rate_map() -> &'static Mutex<HashMap<i64, (i64, i64)>> {
    static MAP: OnceLock<Mutex<HashMap<i64, (i64, i64)>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

fn audit_fail_map() -> &'static Mutex<HashMap<String, i64>> {
    static MAP: OnceLock<Mutex<HashMap<String, i64>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

fn presented_token(headers: &HeaderMap) -> Option<String> {
    if let Some(v) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(t) = v
            .strip_prefix("Bearer ")
            .or_else(|| v.strip_prefix("bearer "))
        {
            let t = t.trim();
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
    }
    headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_string)
}

/// Autentikasi token API. Err = respons JSON siap kirim.
async fn authenticate(
    state: &AppState,
    headers: &HeaderMap,
    scope: &str,
) -> Result<(PgPool, ApiToken), Response> {
    let Some(db) = &state.db else {
        return Err(err(
            StatusCode::SERVICE_UNAVAILABLE,
            "db_unavailable",
            "database not connected",
        ));
    };
    let Some(plain) = presented_token(headers) else {
        return Err(err(
            StatusCode::UNAUTHORIZED,
            "missing_token",
            "send Authorization: Bearer <token> or X-API-Key: <token>",
        ));
    };
    let hash = crate::secrets::sha256_hex(plain.as_bytes());
    let row = sqlx::query(
        "SELECT id, name, scopes, device_ids, graph_ids, rate_limit_per_min, \
                extract(epoch FROM expires_at)::bigint AS expires_epoch, \
                extract(epoch FROM revoked_at)::bigint AS revoked_epoch \
         FROM api_tokens WHERE token_hash=$1",
    )
    .bind(&hash)
    .fetch_optional(db)
    .await
    .ok()
    .flatten();
    let Some(row) = row else {
        // Audit kegagalan, di-throttle 1x/menit per prefix agar
        // token ngawur tidak membanjiri audit_log.
        let prefix: String = plain.chars().take(20).collect();
        let minute = now_epoch() / 60;
        let should_audit = {
            let mut map = audit_fail_map().lock().unwrap();
            if map.get(&prefix) == Some(&minute) {
                false
            } else {
                map.insert(prefix.clone(), minute);
                true
            }
        };
        if should_audit {
            auth::audit(
                db,
                None,
                "api",
                "api_token_auth_failed",
                &format!("unknown token prefix {prefix}"),
                &client_ip(headers),
            )
            .await;
        }
        return Err(err(
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "token not recognized",
        ));
    };
    let revoked: Option<i64> = row.get("revoked_epoch");
    let expires: Option<i64> = row.get("expires_epoch");
    if revoked.is_some() {
        return Err(err(
            StatusCode::UNAUTHORIZED,
            "token_revoked",
            "token has been revoked",
        ));
    }
    if expires.is_some_and(|e| e <= now_epoch()) {
        return Err(err(
            StatusCode::UNAUTHORIZED,
            "token_expired",
            "token has expired",
        ));
    }
    let token = ApiToken {
        id: row.get("id"),
        name: row.get("name"),
        scopes: row.get::<Vec<String>, _>("scopes").into_iter().collect(),
        device_ids: row.get("device_ids"),
        graph_ids: row.get("graph_ids"),
        rate_limit_per_min: i64::from(row.get::<i32, _>("rate_limit_per_min")),
    };
    if !token.has_scope(scope) {
        return Err(err(
            StatusCode::FORBIDDEN,
            "insufficient_scope",
            &format!("token does not have scope {scope}"),
        ));
    }
    // Rate limit jendela menit (in-memory; reset saat restart wajar).
    let minute = now_epoch() / 60;
    let over = {
        let mut map = rate_map().lock().unwrap();
        let entry = map.entry(token.id).or_insert((minute, 0));
        if entry.0 != minute {
            *entry = (minute, 0);
        }
        entry.1 += 1;
        entry.1 > token.rate_limit_per_min
    };
    if over {
        let mut resp = err(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "rate limit exceeded for this token",
        );
        resp.headers_mut()
            .insert(header::RETRY_AFTER, "60".parse().unwrap());
        return Err(resp);
    }
    let _ = sqlx::query(
        "UPDATE api_tokens SET last_used_at=now() WHERE id=$1 \
         AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')",
    )
    .bind(token.id)
    .execute(db)
    .await;
    Ok((db.clone(), token))
}

fn pagination(params: &HashMap<String, String>) -> (i64, i64) {
    let page = params
        .get("page")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(1)
        .max(1);
    let per_page = params
        .get("per_page")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(50)
        .clamp(1, 100);
    (page, per_page)
}

fn page_meta(page: i64, per_page: i64, total: i64) -> serde_json::Value {
    serde_json::json!({
        "page": page, "per_page": per_page, "total": total,
        "total_pages": (total + per_page - 1) / per_page,
    })
}

/// Filter ACL graph untuk SQL: device_ids + graph_ids token.
fn graph_acl_binds(token: &ApiToken) -> (Option<Vec<i64>>, Option<Vec<i64>>) {
    (token.device_ids.clone(), token.graph_ids.clone())
}

pub async fn v1_graphs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let (db, token) = match authenticate(&state, &headers, "graphs:read").await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let (page, per_page) = pagination(&params);
    let q = params.get("q").cloned().unwrap_or_default();
    let device_id: Option<i64> = params.get("device_id").and_then(|v| v.parse().ok());
    if device_id.is_some_and(|d| !token.device_allowed(Some(d))) {
        return err(
            StatusCode::FORBIDDEN,
            "out_of_scope",
            "device is outside this token's ACL",
        );
    }
    let (acl_devices, acl_graphs) = graph_acl_binds(&token);
    let pattern = format!("%{q}%");
    let total: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM graphs g \
         WHERE ($1::bigint[] IS NULL OR g.device_id=ANY($1)) \
           AND ($2::bigint[] IS NULL OR g.id=ANY($2)) \
           AND ($3::bigint IS NULL OR g.device_id=$3) AND g.title ILIKE $4",
    )
    .bind(&acl_devices)
    .bind(&acl_graphs)
    .bind(device_id)
    .bind(&pattern)
    .fetch_one(&db)
    .await
    .unwrap_or(0);
    let rows = sqlx::query(
        "SELECT g.id, g.title, g.device_id, COALESCE(d.description,'') AS device, \
                COALESCE(d.hostname,'') AS hostname \
         FROM graphs g LEFT JOIN devices d ON d.id=g.device_id \
         WHERE ($1::bigint[] IS NULL OR g.device_id=ANY($1)) \
           AND ($2::bigint[] IS NULL OR g.id=ANY($2)) \
           AND ($3::bigint IS NULL OR g.device_id=$3) AND g.title ILIKE $4 \
         ORDER BY g.id LIMIT $5 OFFSET $6",
    )
    .bind(&acl_devices)
    .bind(&acl_graphs)
    .bind(device_id)
    .bind(&pattern)
    .bind(per_page)
    .bind((page - 1) * per_page)
    .fetch_all(&db)
    .await
    .unwrap_or_default();
    let data: Vec<_> = rows
        .iter()
        .map(|r| {
            serde_json::json!({
                "id": r.get::<i64, _>("id"),
                "title": r.get::<String, _>("title"),
                "device_id": r.get::<Option<i64>, _>("device_id"),
                "device": r.get::<String, _>("device"),
                "hostname": r.get::<String, _>("hostname"),
                "data_url": format!("/api/v1/graphs/{}/data", r.get::<i64, _>("id")),
            })
        })
        .collect();
    Json(serde_json::json!({"data": data, "pagination": page_meta(page, per_page, total)}))
        .into_response()
}

async fn graph_meta(
    db: &PgPool,
    token: &ApiToken,
    id: i64,
) -> Result<(String, Option<i64>, String), Response> {
    let row = sqlx::query(
        "SELECT g.title, g.device_id, COALESCE(d.description,'') AS device \
         FROM graphs g LEFT JOIN devices d ON d.id=g.device_id WHERE g.id=$1",
    )
    .bind(id)
    .fetch_optional(db)
    .await
    .ok()
    .flatten();
    let Some(row) = row else {
        return Err(err(
            StatusCode::NOT_FOUND,
            "graph_not_found",
            "graph does not exist",
        ));
    };
    let device_id: Option<i64> = row.get("device_id");
    if !token.graph_allowed(id, device_id) {
        return Err(err(
            StatusCode::FORBIDDEN,
            "out_of_scope",
            "graph is outside this token's ACL",
        ));
    }
    Ok((row.get("title"), device_id, row.get("device")))
}

pub async fn v1_graph(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    let (db, token) = match authenticate(&state, &headers, "graphs:read").await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let (title, device_id, device) = match graph_meta(&db, &token, id).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    // Legend/series dari respons 1h tanpa nilai.
    let spec = graph::range_spec("1h");
    let resp = fetch_graph_response_at(&state, &token.synthetic_user(), id, spec, now_epoch())
        .await
        .ok();
    let series: Vec<_> = resp
        .as_ref()
        .map(|r| {
            r.series
                .iter()
                .map(|s| {
                    serde_json::json!({
                        "name": s.name, "color": s.color,
                        "current": s.current, "average": s.average, "maximum": s.maximum,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    Json(serde_json::json!({
        "id": id, "title": title, "device_id": device_id, "device": device,
        "unit": resp.map(|r| r.unit).unwrap_or_default(),
        "series": series,
        "data_url": format!("/api/v1/graphs/{id}/data"),
        "png_url": format!("/api/v1/graphs/{id}/export.png"),
    }))
    .into_response()
}

/// Tentukan RangeSpec + ujung jendela dari query range/from/to/step.
fn data_window(params: &HashMap<String, String>) -> (graph::RangeSpec, i64) {
    let now = now_epoch();
    let from: Option<i64> = params.get("from").and_then(|v| v.parse().ok());
    let to: Option<i64> = params.get("to").and_then(|v| v.parse().ok());
    if from.is_none() && to.is_none() {
        let spec = graph::range_spec(params.get("range").map(String::as_str).unwrap_or("24h"));
        return (spec, now);
    }
    let end = to.unwrap_or(now).min(now);
    let start = from.unwrap_or(end - 86_400);
    let span = (end - start).clamp(300, 366 * 86_400);
    let mut bucket: i64 = params
        .get("step")
        .and_then(|v| v.parse().ok())
        .unwrap_or(match span {
            s if s <= 6 * 3600 => 60,
            s if s <= 2 * 86_400 => 300,
            s if s <= 14 * 86_400 => 3600,
            _ => 86_400,
        })
        .clamp(60, 86_400);
    // Batas titik wajar per respons.
    while span / bucket > 2000 {
        bucket *= 2;
    }
    let source = if bucket >= 86_400 {
        "metric_1d"
    } else if bucket >= 3600 {
        "metric_1h"
    } else if bucket >= 300 {
        "metric_5m"
    } else {
        "raw"
    };
    (
        graph::RangeSpec {
            name: "custom",
            span_secs: span,
            bucket_secs: bucket,
            source,
        },
        end,
    )
}

pub async fn v1_graph_data(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let (db, token) = match authenticate(&state, &headers, "graphs:read").await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let (title, device_id, device) = match graph_meta(&db, &token, id).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let (spec, end) = data_window(&params);
    match fetch_graph_response_at(&state, &token.synthetic_user(), id, spec, end).await {
        Ok(resp) => Json(serde_json::json!({
            "graph": {"id": id, "title": title, "device_id": device_id,
                      "device": device, "unit": resp.unit},
            "range": resp.range,
            "from": resp.timestamps.first().copied(),
            "to": resp.timestamps.last().copied(),
            "step": resp.bucket_secs,
            "source": resp.source,
            "timestamps": resp.timestamps,
            "series": resp.series.iter().map(|s| serde_json::json!({
                "name": s.name, "color": s.color, "values": s.values,
                "current": s.current, "average": s.average, "maximum": s.maximum,
            })).collect::<Vec<_>>(),
        }))
        .into_response(),
        Err(_) => err(
            StatusCode::FORBIDDEN,
            "out_of_scope",
            "graph is outside this token's ACL",
        ),
    }
}

/// Statistik satu series dari titik-titik respons graph yang sama
/// dengan /data (formula CDEF + bucket agregasi yang sama), jadi
/// max di sini konsisten dengan yang terlihat di graph.
#[derive(Debug, Clone, PartialEq)]
struct SeriesStats {
    samples: usize,
    max: Option<f64>,
    max_at: Option<i64>,
    avg: Option<f64>,
    min: Option<f64>,
    p95: Option<f64>,
    current: Option<f64>,
    current_at: Option<i64>,
}

fn series_stats(timestamps: &[i64], values: &[Option<f64>]) -> SeriesStats {
    let pts: Vec<(i64, f64)> = timestamps
        .iter()
        .copied()
        .zip(values.iter().copied())
        .filter_map(|(ts, v)| v.filter(|x| x.is_finite()).map(|x| (ts, x)))
        .collect();
    if pts.is_empty() {
        return SeriesStats {
            samples: 0,
            max: None,
            max_at: None,
            avg: None,
            min: None,
            p95: None,
            current: None,
            current_at: None,
        };
    }
    let (max_at, max) = pts
        .iter()
        .copied()
        .fold(pts[0], |a, b| if b.1 > a.1 { b } else { a });
    let min = pts.iter().map(|p| p.1).fold(f64::INFINITY, f64::min);
    let avg = pts.iter().map(|p| p.1).sum::<f64>() / pts.len() as f64;
    let mut sorted: Vec<f64> = pts.iter().map(|p| p.1).collect();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    // p95 nearest-rank: nilai terkecil yang >= 95% sampel.
    let rank = ((0.95 * sorted.len() as f64).ceil() as usize).clamp(1, sorted.len());
    let (current_at, current) = pts[pts.len() - 1];
    SeriesStats {
        samples: pts.len(),
        max: Some(max),
        max_at: Some(max_at),
        avg: Some(avg),
        min: Some(min),
        p95: Some(sorted[rank - 1]),
        current: Some(current),
        current_at: Some(current_at),
    }
}

/// Format manusiawi hanya untuk unit traffic (bit/s): "2.30 Gbps".
fn human_value(v: Option<f64>, unit: &str) -> Option<String> {
    if unit.eq_ignore_ascii_case("bps") || unit.eq_ignore_ascii_case("bit/s") {
        v.map(|x| crate::reports::fmt_bps(Some(x)))
    } else {
        None
    }
}

fn series_stats_json(resp: &graph::GraphResponse) -> Vec<serde_json::Value> {
    resp.series
        .iter()
        .map(|s| {
            let st = series_stats(&resp.timestamps, &s.values);
            serde_json::json!({
                "name": s.name, "color": s.color, "unit": resp.unit,
                "samples": st.samples,
                "max": st.max, "max_human": human_value(st.max, &resp.unit),
                "max_at": st.max_at,
                "max_at_wib": st.max_at.map(fmt_ts_iso),
                "avg": st.avg, "avg_human": human_value(st.avg, &resp.unit),
                "min": st.min, "min_human": human_value(st.min, &resp.unit),
                "p95": st.p95, "p95_human": human_value(st.p95, &resp.unit),
                "current": st.current,
                "current_human": human_value(st.current, &resp.unit),
                "current_at": st.current_at,
                "current_at_wib": st.current_at.map(fmt_ts_iso),
            })
        })
        .collect()
}

/// Legend persis seperti di bawah export PNG: label + current /
/// average / peak per series. Nilainya diambil dari field
/// `current`/`average`/`maximum` SeriesOut yang sama yang dirender
/// `export_png::render_graph_png`, dari GraphResponse yang sama
/// (data_window + fetch yang sama), jadi untuk range yang sama
/// angkanya identik dengan PNG. `*_human` memakai formatter teks
/// PNG yang sama. PNG hanya menampilkan 6 series pertama
/// ("+N more"); di sini semua series dikembalikan.
fn legend_json(resp: &graph::GraphResponse) -> Vec<serde_json::Value> {
    resp.series
        .iter()
        .enumerate()
        .map(|(idx, s)| {
            let st = series_stats(&resp.timestamps, &s.values);
            let human = |v: Option<f64>| {
                v.filter(|x| x.is_finite())
                    .map(|x| export_png::format_value(Some(x), &resp.unit))
            };
            serde_json::json!({
                "label": s.name,
                "color": export_png::legend_marker_hex(idx),
                "current": s.current, "current_human": human(s.current),
                "average": s.average, "average_human": human(s.average),
                "peak": s.maximum, "peak_human": human(s.maximum),
                "peak_at": st.max_at,
                "peak_at_wib": st.max_at.map(fmt_ts_iso),
            })
        })
        .collect()
}

/// Max terbesar di antara semua series satu graph (untuk urutan).
fn graph_max(resp: &graph::GraphResponse) -> Option<f64> {
    resp.series
        .iter()
        .filter_map(|s| series_stats(&resp.timestamps, &s.values).max)
        .fold(None, |a: Option<f64>, b| {
            Some(a.map_or(b, |x| x.max(b)))
        })
}

pub async fn v1_graph_stats(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let (db, token) = match authenticate(&state, &headers, "graphs:read").await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let (title, device_id, device) = match graph_meta(&db, &token, id).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let (spec, end) = data_window(&params);
    let resp = match fetch_graph_response_at(&state, &token.synthetic_user(), id, spec, end).await
    {
        Ok(r) => r,
        Err(_) => {
            return err(
                StatusCode::FORBIDDEN,
                "out_of_scope",
                "graph is outside this token's ACL",
            )
        }
    };
    auth::audit(
        &db,
        None,
        &format!("api:{}", token.name),
        "api_graph_stats",
        &format!("graph {id} range={}", spec.name),
        &client_ip(&headers),
    )
    .await;
    Json(serde_json::json!({
        "graph": {"id": id, "title": title, "device_id": device_id,
                  "device": device, "unit": resp.unit},
        "range": resp.range,
        "from": resp.timestamps.first().copied(),
        "to": resp.timestamps.last().copied(),
        "step": resp.bucket_secs,
        "source": resp.source,
        "legend": legend_json(&resp),
        "series": series_stats_json(&resp),
    }))
    .into_response()
}

/// Statistik (max/avg/min/p95/current per series) semua graph satu
/// device, urut max terbesar dulu. Scope/ACL persis device graphs.
pub async fn v1_device_graphs_stats(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(device_id): Path<i64>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let (db, token) = match authenticate(&state, &headers, "graphs:read").await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if !token.device_allowed(Some(device_id)) {
        return err(
            StatusCode::FORBIDDEN,
            "out_of_scope",
            "device is outside this token's ACL",
        );
    }
    let device = sqlx::query("SELECT description FROM devices WHERE id=$1")
        .bind(device_id)
        .fetch_optional(&db)
        .await
        .ok()
        .flatten();
    let Some(device) = device else {
        return err(
            StatusCode::NOT_FOUND,
            "device_not_found",
            "device does not exist",
        );
    };
    let description: String = device.get("description");
    let limit_param: Option<i64> = params.get("limit").and_then(|v| v.parse().ok());
    let limit = limit_param.unwrap_or(100).clamp(1, 100);
    let rows = sqlx::query(
        "SELECT g.id, g.title FROM graphs g \
         WHERE g.device_id=$1 AND ($2::bigint[] IS NULL OR g.id=ANY($2)) \
         ORDER BY g.id",
    )
    .bind(device_id)
    .bind(&token.graph_ids)
    .fetch_all(&db)
    .await
    .unwrap_or_default();
    if rows.is_empty() {
        return err(
            StatusCode::NOT_FOUND,
            "no_graphs",
            "device has no graphs visible to this token",
        );
    }
    if rows.len() as i64 > limit && limit_param.is_none() {
        return err(
            StatusCode::BAD_REQUEST,
            "too_many_graphs",
            &format!(
                "device has {} graphs visible to this token, max {limit} per request; \
                 pass limit=N (1..100) for the first N",
                rows.len()
            ),
        );
    }
    let rows = &rows[..(limit as usize).min(rows.len())];
    let (spec, end) = data_window(&params);
    let mut graphs: Vec<(Option<f64>, serde_json::Value)> = Vec::with_capacity(rows.len());
    let mut window: Option<(Option<i64>, Option<i64>, i64, String)> = None;
    for row in rows {
        let graph_id: i64 = row.get("id");
        let title: String = row.get("title");
        let resp =
            match fetch_graph_response_at(&state, &token.synthetic_user(), graph_id, spec, end)
                .await
            {
                Ok(r) => r,
                Err(_) => continue,
            };
        if window.is_none() {
            window = Some((
                resp.timestamps.first().copied(),
                resp.timestamps.last().copied(),
                resp.bucket_secs,
                resp.source.clone(),
            ));
        }
        let max = graph_max(&resp);
        graphs.push((
            max,
            serde_json::json!({
                "id": graph_id, "title": title, "device_id": device_id,
                "device": description, "unit": resp.unit,
                "max": max, "max_human": human_value(max, &resp.unit),
                "legend": legend_json(&resp),
                "series": series_stats_json(&resp),
            }),
        ));
    }
    if graphs.is_empty() {
        return err(
            StatusCode::NOT_FOUND,
            "no_graphs",
            "device has no graphs visible to this token",
        );
    }
    graphs.sort_by(|a, b| {
        b.0.unwrap_or(f64::NEG_INFINITY)
            .partial_cmp(&a.0.unwrap_or(f64::NEG_INFINITY))
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    auth::audit(
        &db,
        None,
        &format!("api:{}", token.name),
        "api_device_graphs_stats",
        &format!(
            "device {device_id} graphs={} range={}",
            graphs.len(),
            spec.name
        ),
        &client_ip(&headers),
    )
    .await;
    let (from, to, step, source) = window.unwrap_or((None, None, spec.bucket_secs, String::new()));
    Json(serde_json::json!({
        "device": {"id": device_id, "description": description},
        "range": spec.name,
        "from": from, "to": to, "step": step, "source": source,
        "graphs": graphs.into_iter().map(|(_, g)| g).collect::<Vec<_>>(),
    }))
    .into_response()
}

pub async fn v1_graph_png(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let (db, token) = match authenticate(&state, &headers, "graphs:read").await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(r) = graph_meta(&db, &token, id).await {
        return r;
    }
    let (spec, end) = data_window(&params);
    let resp = match fetch_graph_response_at(&state, &token.synthetic_user(), id, spec, end).await {
        Ok(r) => r,
        Err(_) => {
            return err(
                StatusCode::FORBIDDEN,
                "out_of_scope",
                "graph is outside this token's ACL",
            )
        }
    };
    let exported_wib: String = sqlx::query_scalar(
        "SELECT to_char(now() AT TIME ZONE 'Asia/Jakarta', 'YYYY-MM-DD HH24:MI:SS')",
    )
    .fetch_one(&db)
    .await
    .unwrap_or_default();
    match export_png::render_graph_png(&resp, &resp.unit.clone(), spec.name, &exported_wib) {
        Ok(png) => ([(header::CONTENT_TYPE, "image/png")], png).into_response(),
        Err(e) => err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "render_failed",
            &format!("PNG export failed: {e}"),
        ),
    }
}

pub async fn v1_devices(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let (db, token) = match authenticate(&state, &headers, "devices:read").await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let (page, per_page) = pagination(&params);
    let q = params.get("q").cloned().unwrap_or_default();
    let pattern = format!("%{q}%");
    let total: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM devices d \
         WHERE ($1::bigint[] IS NULL OR d.id=ANY($1)) \
           AND (d.description ILIKE $2 OR d.hostname ILIKE $2)",
    )
    .bind(&token.device_ids)
    .bind(&pattern)
    .fetch_one(&db)
    .await
    .unwrap_or(0);
    let rows = sqlx::query(
        "SELECT d.id, d.description, d.hostname, d.status, d.disabled, \
                (SELECT count(*) FROM graphs g WHERE g.device_id=d.id) AS graphs \
         FROM devices d \
         WHERE ($1::bigint[] IS NULL OR d.id=ANY($1)) \
           AND (d.description ILIKE $2 OR d.hostname ILIKE $2) \
         ORDER BY d.description LIMIT $3 OFFSET $4",
    )
    .bind(&token.device_ids)
    .bind(&pattern)
    .bind(per_page)
    .bind((page - 1) * per_page)
    .fetch_all(&db)
    .await
    .unwrap_or_default();
    let data: Vec<_> = rows
        .iter()
        .map(|r| {
            serde_json::json!({
                "id": r.get::<i64, _>("id"),
                "description": r.get::<String, _>("description"),
                "hostname": r.get::<String, _>("hostname"),
                "status": status_label(r.get("status"), r.get("disabled")),
                "disabled": r.get::<bool, _>("disabled"),
                "graphs": r.get::<i64, _>("graphs"),
            })
        })
        .collect();
    Json(serde_json::json!({"data": data, "pagination": page_meta(page, per_page, total)}))
        .into_response()
}

pub async fn v1_device_graphs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(device_id): Path<i64>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    // Daftar graph device butuh scope graphs; device di luar ACL = 403.
    let (db, token) = match authenticate(&state, &headers, "graphs:read").await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if !token.device_allowed(Some(device_id)) {
        return err(
            StatusCode::FORBIDDEN,
            "out_of_scope",
            "device is outside this token's ACL",
        );
    }
    let exists: i64 = sqlx::query_scalar("SELECT count(*) FROM devices WHERE id=$1")
        .bind(device_id)
        .fetch_one(&db)
        .await
        .unwrap_or(0);
    if exists == 0 {
        return err(
            StatusCode::NOT_FOUND,
            "device_not_found",
            "device does not exist",
        );
    }
    let mut p = params.clone();
    p.insert("device_id".to_string(), device_id.to_string());
    // Reuse logika daftar graph dengan token yang sama.
    graphs_list(&db, &token, &p).await
}

/// Semua graph satu device sudah ter-export sebagai satu PNG
/// contact-sheet (grid). Scope graphs:read; ACL persis device graphs.
pub async fn v1_device_graphs_export(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(device_id): Path<i64>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let (db, token) = match authenticate(&state, &headers, "graphs:read").await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if !token.device_allowed(Some(device_id)) {
        return err(
            StatusCode::FORBIDDEN,
            "out_of_scope",
            "device is outside this token's ACL",
        );
    }
    let device = sqlx::query("SELECT description FROM devices WHERE id=$1")
        .bind(device_id)
        .fetch_optional(&db)
        .await
        .ok()
        .flatten();
    let Some(device) = device else {
        return err(
            StatusCode::NOT_FOUND,
            "device_not_found",
            "device does not exist",
        );
    };
    let description: String = device.get("description");
    let limit_param: Option<i64> = params.get("limit").and_then(|v| v.parse().ok());
    let limit = limit_param.unwrap_or(100).clamp(1, 100);
    // Graph device yang terlihat token (ACL graph dihormati).
    let rows = sqlx::query(
        "SELECT g.id, g.title FROM graphs g \
         WHERE g.device_id=$1 AND ($2::bigint[] IS NULL OR g.id=ANY($2)) \
         ORDER BY g.id",
    )
    .bind(device_id)
    .bind(&token.graph_ids)
    .fetch_all(&db)
    .await
    .unwrap_or_default();
    if rows.is_empty() {
        return err(
            StatusCode::NOT_FOUND,
            "no_graphs",
            "device has no graphs visible to this token",
        );
    }
    if rows.len() as i64 > limit && limit_param.is_none() {
        return err(
            StatusCode::BAD_REQUEST,
            "too_many_graphs",
            &format!(
                "device has {} graphs visible to this token, max {limit} per export; \
                 pass limit=N (1..100) to export the first N",
                rows.len()
            ),
        );
    }
    let rows = &rows[..(limit as usize).min(rows.len())];
    let (spec, end) = data_window(&params);
    let exported_wib: String = sqlx::query_scalar(
        "SELECT to_char(now() AT TIME ZONE 'Asia/Jakarta', 'YYYY-MM-DD HH24:MI:SS')",
    )
    .fetch_one(&db)
    .await
    .unwrap_or_default();
    let mut pngs: Vec<Vec<u8>> = Vec::with_capacity(rows.len());
    for row in rows {
        let graph_id: i64 = row.get("id");
        let resp =
            match fetch_graph_response_at(&state, &token.synthetic_user(), graph_id, spec, end)
                .await
            {
                Ok(r) => r,
                Err(_) => continue, // di luar ACL user sintetis; lewati
            };
        match export_png::render_graph_png(&resp, &resp.unit.clone(), spec.name, &exported_wib) {
            Ok(png) => pngs.push(png),
            Err(e) => {
                return err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "render_failed",
                    &format!("PNG export failed for graph {graph_id}: {e}"),
                )
            }
        }
    }
    if pngs.is_empty() {
        return err(
            StatusCode::NOT_FOUND,
            "no_graphs",
            "device has no graphs visible to this token",
        );
    }
    auth::audit(
        &db,
        None,
        &format!("api:{}", token.name),
        "api_device_graphs_export",
        &format!(
            "device {device_id} graphs={} range={}",
            pngs.len(),
            spec.name
        ),
        &client_ip(&headers),
    )
    .await;
    let range_label = if spec.name == "custom" {
        format!("custom window ending {end}")
    } else {
        spec.name.to_string()
    };
    let title = if description.trim().is_empty() {
        format!("Device {device_id} — all graphs")
    } else {
        format!("{description} — all graphs")
    };
    let subtitle = format!(
        "{range_label} · {} graphs · exported {exported_wib} WIB",
        pngs.len()
    );
    match export_png::render_contact_sheet(&title, &subtitle, &pngs) {
        Ok(png) => ([(header::CONTENT_TYPE, "image/png")], png).into_response(),
        Err(e) => err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "render_failed",
            &format!("PNG export failed: {e}"),
        ),
    }
}

async fn graphs_list(db: &PgPool, token: &ApiToken, params: &HashMap<String, String>) -> Response {
    let (page, per_page) = pagination(params);
    let q = params.get("q").cloned().unwrap_or_default();
    let device_id: Option<i64> = params.get("device_id").and_then(|v| v.parse().ok());
    let (acl_devices, acl_graphs) = graph_acl_binds(token);
    let pattern = format!("%{q}%");
    let total: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM graphs g \
         WHERE ($1::bigint[] IS NULL OR g.device_id=ANY($1)) \
           AND ($2::bigint[] IS NULL OR g.id=ANY($2)) \
           AND ($3::bigint IS NULL OR g.device_id=$3) AND g.title ILIKE $4",
    )
    .bind(&acl_devices)
    .bind(&acl_graphs)
    .bind(device_id)
    .bind(&pattern)
    .fetch_one(db)
    .await
    .unwrap_or(0);
    let rows = sqlx::query(
        "SELECT g.id, g.title, g.device_id FROM graphs g \
         WHERE ($1::bigint[] IS NULL OR g.device_id=ANY($1)) \
           AND ($2::bigint[] IS NULL OR g.id=ANY($2)) \
           AND ($3::bigint IS NULL OR g.device_id=$3) AND g.title ILIKE $4 \
         ORDER BY g.id LIMIT $5 OFFSET $6",
    )
    .bind(&acl_devices)
    .bind(&acl_graphs)
    .bind(device_id)
    .bind(&pattern)
    .bind(per_page)
    .bind((page - 1) * per_page)
    .fetch_all(db)
    .await
    .unwrap_or_default();
    let data: Vec<_> = rows
        .iter()
        .map(|r| {
            serde_json::json!({
                "id": r.get::<i64, _>("id"),
                "title": r.get::<String, _>("title"),
                "device_id": r.get::<Option<i64>, _>("device_id"),
                "data_url": format!("/api/v1/graphs/{}/data", r.get::<i64, _>("id")),
            })
        })
        .collect();
    Json(serde_json::json!({"data": data, "pagination": page_meta(page, per_page, total)}))
        .into_response()
}

pub async fn v1_status(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let (db, token) = match authenticate(&state, &headers, "monitor:read").await {
        Ok(v) => v,
        Err(r) => return r,
    };
    // ACL status mengikuti device_ids; bila hanya graph_ids yang
    // dibatasi, device pemilik graph itu yang terlihat.
    let acl: Option<Vec<i64>> = match (&token.device_ids, &token.graph_ids) {
        (Some(ids), _) => Some(ids.clone()),
        (None, Some(gids)) => Some(
            sqlx::query_scalar::<_, i64>(
                "SELECT DISTINCT device_id FROM graphs \
                 WHERE id=ANY($1) AND device_id IS NOT NULL",
            )
            .bind(gids)
            .fetch_all(&db)
            .await
            .unwrap_or_default(),
        ),
        (None, None) => None,
    };
    let devices = monitor_rows(&db, &acl).await;
    let count = |s: &str| {
        devices
            .iter()
            .filter(|d| d["status"].as_str() == Some(s))
            .count()
    };
    let down: Vec<_> = devices
        .iter()
        .filter(|d| d["status"].as_str() == Some("down"))
        .take(100)
        .cloned()
        .collect();
    Json(serde_json::json!({
        "summary": {
            "total": devices.len(),
            "up": count("up"),
            "down": count("down"),
            "recovering": count("recovering"),
            "unknown": count("unknown"),
        },
        "down_devices": down,
    }))
    .into_response()
}

pub async fn v1_openapi() -> Response {
    Json(serde_json::json!({
        "openapi": "3.0.3",
        "info": {"title": "Bidara API", "version": "1.0.0",
                 "description": "Read-only graph/device/monitor access for external applications. Authenticate with Authorization: Bearer <token> or X-API-Key: <token>. Tokens are managed in Utilities > API Access."},
        "servers": [{"url": "/api/v1"}],
        "components": {"securitySchemes": {
            "bearerAuth": {"type": "http", "scheme": "bearer"},
            "apiKey": {"type": "apiKey", "in": "header", "name": "X-API-Key"}
        }},
        "security": [{"bearerAuth": []}, {"apiKey": []}],
        "paths": {
            "/graphs": {"get": {"summary": "List graphs visible to the token (scope graphs:read)",
                "parameters": [
                    {"name": "q", "in": "query", "schema": {"type": "string"}},
                    {"name": "device_id", "in": "query", "schema": {"type": "integer"}},
                    {"name": "page", "in": "query", "schema": {"type": "integer", "default": 1}},
                    {"name": "per_page", "in": "query", "schema": {"type": "integer", "default": 50, "maximum": 100}}],
                "responses": {"200": {"description": "Paginated graph list"}}}},
            "/graphs/{id}": {"get": {"summary": "Graph metadata + series legend (scope graphs:read)",
                "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "integer"}}],
                "responses": {"200": {"description": "Graph metadata"}, "403": {"description": "Outside token ACL"}, "404": {"description": "Not found"}}}},
            "/graphs/{id}/data": {"get": {"summary": "Graph time-series data (scope graphs:read)",
                "parameters": [
                    {"name": "id", "in": "path", "required": true, "schema": {"type": "integer"}},
                    {"name": "range", "in": "query", "schema": {"type": "string", "enum": ["1h", "6h", "24h", "7d", "30d", "1y"], "default": "24h"}},
                    {"name": "from", "in": "query", "schema": {"type": "integer"}, "description": "Epoch seconds; overrides range with to/step"},
                    {"name": "to", "in": "query", "schema": {"type": "integer"}, "description": "Epoch seconds"},
                    {"name": "step", "in": "query", "schema": {"type": "integer"}, "description": "Bucket seconds (60..86400), auto-downsampled to max 2000 points"}],
                "responses": {"200": {"description": "timestamps + per-series values (null = gap)"}}}},
            "/graphs/{id}/stats": {"get": {"summary": "Graph statistics per series: max (with time), avg, min, p95, current (scope graphs:read)",
                "description": "Computed from the same points as /graphs/{id}/data (same CDEF formula and bucket aggregation), so max matches the graph. Larger buckets smooth peaks: range=7d uses 1h buckets, range=24h 5m, range=1h/6h 60s raw. Use from/to with a smaller step for a sharper peak. Traffic series (unit bit/s) also get *_human fields like \"2.30 Gbps\". The legend array mirrors the export PNG legend for the same range: per series label, marker color, current, average and peak (= series max) with *_human text formatted exactly as in the PNG, plus peak_at/peak_at_wib. The PNG displays only the first 6 legend rows; legend returns every series.",
                "parameters": [
                    {"name": "id", "in": "path", "required": true, "schema": {"type": "integer"}},
                    {"name": "range", "in": "query", "schema": {"type": "string", "enum": ["1h", "6h", "24h", "7d", "30d", "1y"], "default": "24h"}},
                    {"name": "from", "in": "query", "schema": {"type": "integer"}, "description": "Epoch seconds; overrides range with to/step"},
                    {"name": "to", "in": "query", "schema": {"type": "integer"}, "description": "Epoch seconds"},
                    {"name": "step", "in": "query", "schema": {"type": "integer"}, "description": "Bucket seconds (60..86400), auto-downsampled to max 2000 points"}],
                "responses": {"200": {"description": "legend[] (label/color/current/average/peak + *_human + peak_at_wib, same values as the export PNG legend) and per-series max/max_at/max_at_wib/avg/min/p95/current/samples"},
                              "403": {"description": "Outside token ACL"}, "404": {"description": "Not found"}}}},
            "/graphs/{id}/export.png": {"get": {"summary": "Graph PNG export (scope graphs:read)",
                "parameters": [
                    {"name": "id", "in": "path", "required": true, "schema": {"type": "integer"}},
                    {"name": "range", "in": "query", "schema": {"type": "string", "default": "24h"}}],
                "responses": {"200": {"description": "PNG image"}}}},
            "/devices": {"get": {"summary": "List devices visible to the token (scope devices:read)",
                "parameters": [
                    {"name": "q", "in": "query", "schema": {"type": "string"}},
                    {"name": "page", "in": "query", "schema": {"type": "integer", "default": 1}},
                    {"name": "per_page", "in": "query", "schema": {"type": "integer", "default": 50, "maximum": 100}}],
                "responses": {"200": {"description": "Paginated device list"}}}},
            "/devices/{id}/graphs": {"get": {"summary": "Graphs of one device (scope graphs:read)",
                "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "integer"}}],
                "responses": {"200": {"description": "Paginated graph list"}}}},
            "/devices/{id}/graphs/export.png": {"get": {"summary": "All graphs of one device exported as one PNG contact sheet (scope graphs:read)",
                "parameters": [
                    {"name": "id", "in": "path", "required": true, "schema": {"type": "integer"}},
                    {"name": "range", "in": "query", "schema": {"type": "string", "enum": ["1h", "6h", "24h", "7d", "30d", "1y"], "default": "24h"}},
                    {"name": "from", "in": "query", "schema": {"type": "integer"}, "description": "Epoch seconds; overrides range with to/step"},
                    {"name": "to", "in": "query", "schema": {"type": "integer"}, "description": "Epoch seconds"},
                    {"name": "step", "in": "query", "schema": {"type": "integer"}, "description": "Bucket seconds (60..86400)"},
                    {"name": "limit", "in": "query", "schema": {"type": "integer", "minimum": 1, "maximum": 100}, "description": "Max graphs per export (default 100). A device with more visible graphs than the default returns 400 too_many_graphs unless limit is passed to export the first N."}],
                "responses": {"200": {"description": "PNG contact sheet image"},
                              "400": {"description": "too_many_graphs"},
                              "403": {"description": "Device outside token ACL"},
                              "404": {"description": "Device not found, or no graphs visible to the token"}}}},
            "/devices/{id}/graphs/stats": {"get": {"summary": "Statistics of all graphs of one device, sorted by max descending (scope graphs:read)",
                "description": "Same statistics as /graphs/{id}/stats for every graph of the device visible to the token, sorted by the largest series max first. Each graph entry also carries the legend array mirroring its export PNG legend (current/average/peak per series).",
                "parameters": [
                    {"name": "id", "in": "path", "required": true, "schema": {"type": "integer"}},
                    {"name": "range", "in": "query", "schema": {"type": "string", "enum": ["1h", "6h", "24h", "7d", "30d", "1y"], "default": "24h"}},
                    {"name": "from", "in": "query", "schema": {"type": "integer"}, "description": "Epoch seconds; overrides range with to/step"},
                    {"name": "to", "in": "query", "schema": {"type": "integer"}, "description": "Epoch seconds"},
                    {"name": "step", "in": "query", "schema": {"type": "integer"}, "description": "Bucket seconds (60..86400)"},
                    {"name": "limit", "in": "query", "schema": {"type": "integer", "minimum": 1, "maximum": 100}, "description": "Max graphs per request (default 100); more visible graphs than the default returns 400 too_many_graphs unless limit is passed"}],
                "responses": {"200": {"description": "Graphs with legend[] and per-series statistics, max first"},
                              "400": {"description": "too_many_graphs"},
                              "403": {"description": "Device outside token ACL"},
                              "404": {"description": "Device not found, or no graphs visible to the token"}}}},
            "/status": {"get": {"summary": "Monitor summary + down devices (scope monitor:read)",
                "responses": {"200": {"description": "Status summary"}}}}
        }
    }))
    .into_response()
}

// ---------- UI manajemen token (Utilities → API Access) ----------

fn parse_ids(raw: &str) -> Vec<i64> {
    raw.split([',', ' ', ';'])
        .filter_map(|s| s.trim().parse::<i64>().ok())
        .collect()
}

fn form_get<'a>(form: &'a [(String, String)], key: &str) -> &'a str {
    form.iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
        .unwrap_or("")
}

/// Epoch detik -> komponen kalender WIB (y, m, d, hh, mm, ss).
fn civil_wib(epoch: i64) -> (i64, i64, i64, i64, i64, i64) {
    let t = epoch + 7 * 3600;
    let days = t.div_euclid(86_400);
    let secs = t.rem_euclid(86_400);
    // Algoritma civil-from-days (Howard Hinnant).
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
    (y, m, d, secs / 3600, (secs % 3600) / 60, secs % 60)
}

/// Epoch detik -> "YYYY-MM-DD HH:MM WIB" tanpa dependensi chrono.
fn fmt_ts(v: Option<i64>) -> String {
    let Some(epoch) = v else {
        return "-".to_string();
    };
    let (y, m, d, hh, mm, _) = civil_wib(epoch);
    format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02} WIB")
}

/// Epoch detik -> ISO 8601 WIB, mis. "2026-12-20T14:00:00+07:00".
fn fmt_ts_iso(epoch: i64) -> String {
    let (y, m, d, hh, mm, ss) = civil_wib(epoch);
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}+07:00")
}

pub async fn api_tokens_page(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Query(params): Query<HashMap<String, String>>,
) -> Html<String> {
    api_tokens_render(&state, &user, params.get("msg").map(String::as_str), None).await
}

async fn api_tokens_render(
    state: &AppState,
    user: &Option<CurrentUser>,
    msg: Option<&str>,
    new_token: Option<(&str, &str)>,
) -> Html<String> {
    let mut body = String::new();
    if let Some(m) = msg {
        let _ = write!(body, "<div class=\"notice\">{}</div>", esc(m));
    }
    if let Some((name, plain)) = new_token {
        let _ = write!(
            body,
            "<div class=\"panel\" style=\"border:2px solid #b45309\">\
             <h2 style=\"margin-top:0\">New API token for {}</h2>\
             <p>Copy it now. It is stored encrypted, so an admin can copy \
             the full token again from the Tokens table below. \
             Anyone with this token can read the scoped data.</p>\
             <p><code style=\"font-size:15px;word-break:break-all\">{}</code></p>\
             <pre>curl -H \"Authorization: Bearer {}\" \\\n  http://HOST:8383/api/v1/graphs?per_page=5</pre></div>",
            esc(name),
            esc(plain),
            esc(plain)
        );
    }
    body.push_str(
        "<p>API tokens let other applications read Bidara graph, device and \
         monitor data over <code>/api/v1</code> (read-only). Create one token \
         per application, limit its scope and ACL, and revoke it here when \
         the application is retired.</p>",
    );
    // Form buat token.
    body.push_str(
        "<div class=\"panel\"><h2 style=\"margin-top:0\">Create token</h2>\
        <form method=\"post\" action=\"/admin/api-tokens\">\
        <div class=\"row\"><label>Application name</label>\
        <input name=\"name\" required placeholder=\"e.g. billing-app\"></div>\
        <div class=\"row\"><label>Scopes</label><span>",
    );
    for (scope, label) in SCOPES {
        let checked = if *scope == "graphs:read" {
            " checked"
        } else {
            ""
        };
        let _ = write!(
            body,
            "<label style=\"display:inline-block;margin-right:14px\">\
             <input type=\"checkbox\" name=\"scope\" value=\"{scope}\"{checked}> {label} \
             <code>{scope}</code></label>"
        );
    }
    body.push_str(
        "</span></div>\
        <div class=\"row\"><label>ACL</label><select name=\"acl_mode\">\
        <option value=\"all\">All devices &amp; graphs</option>\
        <option value=\"devices\">Only these device IDs</option>\
        <option value=\"graphs\">Only these graph IDs</option>\
        <option value=\"both\">Device IDs and graph IDs</option></select></div>\
        <div class=\"row\"><label>Device IDs</label>\
        <input name=\"device_ids\" placeholder=\"e.g. 12, 45, 78 (see Devices page)\"></div>\
        <div class=\"row\"><label>Graph IDs</label>\
        <input name=\"graph_ids\" placeholder=\"e.g. 6114, 6115 (see graph URL)\"></div>\
        <div class=\"row\"><label>Expiry</label><select name=\"expiry\">\
        <option value=\"never\">Never</option><option value=\"30\">30 days</option>\
        <option value=\"90\">90 days</option><option value=\"365\">365 days</option>\
        <option value=\"custom\">Custom date</option></select> \
        <input type=\"date\" name=\"expiry_date\"></div>\
        <div class=\"row\"><label>Rate limit / minute</label>\
        <input name=\"rate_limit\" type=\"number\" value=\"120\" min=\"10\" max=\"6000\"></div>\
        <input type=\"submit\" value=\"Create token\"></form></div>",
    );
    // Daftar token.
    body.push_str(
        "<h2>Tokens</h2><p class=\"lq-hint\">Copy copies the <b>full token</b> \
         (stored encrypted; every copy is audit-logged). Tokens created before \
         encrypted storage show <b>Copy prefix</b> only — rotate once to enable \
         full copy.</p>",
    );
    match &state.db {
        None => body.push_str("<p><b>Database not connected.</b></p>"),
        Some(db) => {
            let rows = sqlx::query(
                "SELECT id, name, token_prefix, scopes, device_ids, graph_ids, \
                        rate_limit_per_min, \
                        extract(epoch FROM expires_at)::bigint AS expires_epoch, \
                        extract(epoch FROM revoked_at)::bigint AS revoked_epoch, \
                        extract(epoch FROM last_used_at)::bigint AS last_used_epoch, \
                        created_by_name, \
                        (token_encrypted IS NOT NULL) AS has_encrypted, \
                        extract(epoch FROM created_at)::bigint AS created_epoch \
                 FROM api_tokens ORDER BY id DESC LIMIT 200",
            )
            .fetch_all(db)
            .await
            .unwrap_or_default();
            if rows.is_empty() {
                body.push_str("<p>No API tokens yet.</p>");
            } else {
                body.push_str(
                    "<table class=\"data\"><tr><th>Name</th><th>Prefix</th><th>Scopes</th>\
                     <th>ACL</th><th>Rate/min</th><th>Created</th><th>By</th>\
                     <th>Last used</th><th>Expires</th><th>Status</th><th>Actions</th></tr>",
                );
                for r in &rows {
                    let id: i64 = r.get("id");
                    let revoked: Option<i64> = r.get("revoked_epoch");
                    let expires: Option<i64> = r.get("expires_epoch");
                    let status = if revoked.is_some() {
                        "<span class=\"bad\">revoked</span>"
                    } else if expires.is_some_and(|e| e <= now_epoch()) {
                        "<span class=\"bad\">expired</span>"
                    } else {
                        "<span class=\"good\">active</span>"
                    };
                    let acl = match (
                        r.get::<Option<Vec<i64>>, _>("device_ids"),
                        r.get::<Option<Vec<i64>>, _>("graph_ids"),
                    ) {
                        (None, None) => "all".to_string(),
                        (Some(d), None) => format!("devices {d:?}"),
                        (None, Some(g)) => format!("graphs {g:?}"),
                        (Some(d), Some(g)) => format!("devices {d:?} + graphs {g:?}"),
                    };
                    let actions = if revoked.is_some() {
                        "-".to_string()
                    } else {
                        format!(
                            "<form method=\"post\" action=\"/admin/api-tokens/{id}/rotate\" \
                             style=\"display:inline\"><input type=\"submit\" value=\"Rotate\"></form> \
                             <form method=\"post\" action=\"/admin/api-tokens/{id}/revoke\" \
                             style=\"display:inline\" onsubmit=\"return confirm('Revoke this token? Applications using it will stop working.')\">\
                             <input type=\"submit\" value=\"Revoke\"></form>"
                        )
                    };
                    let copy_btn = if r.get::<bool, _>("has_encrypted") && revoked.is_none() {
                        format!(
                            "<button type=\"button\" class=\"lq-copy-full\" \
                             data-token-id=\"{id}\" title=\"Copy full token\">Copy</button>"
                        )
                    } else {
                        format!(
                            "<button type=\"button\" class=\"lq-copy\" \
                             data-copy=\"{}…\" title=\"Copy prefix only — rotate once \
                             to enable full copy\">Copy prefix</button>",
                            esc(&r.get::<String, _>("token_prefix"))
                        )
                    };
                    let _ = write!(
                        body,
                        "<tr><td>{}</td><td><code>{}…</code> {copy_btn}</td><td>{}</td><td>{}</td>\
                         <td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td>\
                         <td>{status}</td><td>{actions}</td></tr>",
                        esc(&r.get::<String, _>("name")),
                        esc(&r.get::<String, _>("token_prefix")),
                        esc(&r.get::<Vec<String>, _>("scopes").join(", ")),
                        esc(&acl),
                        r.get::<i32, _>("rate_limit_per_min"),
                        fmt_ts(r.get("created_epoch")),
                        esc(&r.get::<String, _>("created_by_name")),
                        fmt_ts(r.get("last_used_epoch")),
                        expires
                            .map(|e| fmt_ts(Some(e)))
                            .unwrap_or_else(|| "never".into()),
                    );
                }
                body.push_str("</table>");
            }
        }
    }
    // Dokumentasi ringkas di UI.
    body.push_str(
        "<div class=\"panel\"><h2 style=\"margin-top:0\">Using the API</h2>\
         <p>Authenticate every request with the token (either header works):</p>\
         <pre>curl -H \"Authorization: Bearer bidara_live_...\" http://HOST:8383/api/v1/graphs?q=traffic&amp;per_page=5\n\
         curl -H \"X-API-Key: bidara_live_...\" \"http://HOST:8383/api/v1/graphs/6114/data?range=24h\"\n\
         curl -H \"Authorization: Bearer bidara_live_...\" \"http://HOST:8383/api/v1/graphs/6114/data?from=1766000000&amp;to=1766086400&amp;step=300\"\n\
         curl -H \"Authorization: Bearer bidara_live_...\" http://HOST:8383/api/v1/devices\n\
         curl -H \"Authorization: Bearer bidara_live_...\" http://HOST:8383/api/v1/status\n\
         curl -H \"Authorization: Bearer bidara_live_...\" -o graph.png \"http://HOST:8383/api/v1/graphs/6114/export.png?range=24h\"\n\
         curl -H \"Authorization: Bearer bidara_live_...\" -o device-graphs.png \"http://HOST:8383/api/v1/devices/45/graphs/export.png?range=24h\"\n\
         curl -H \"Authorization: Bearer bidara_live_...\" \"http://HOST:8383/api/v1/graphs/6114/stats?range=7d\"\n\
         curl -H \"Authorization: Bearer bidara_live_...\" \"http://HOST:8383/api/v1/devices/45/graphs/stats?range=7d\"</pre>\
         <p>Graph data returns <code>timestamps</code> (epoch seconds) plus one \
         <code>series</code> entry per legend line with <code>values</code> aligned \
         to the timestamps (<code>null</code> = gap), the graph <code>unit</code> \
         (e.g. bps), and current/average/maximum per series. Ranges: \
         <code>1h 6h 24h 7d 30d 1y</code>, or <code>from</code>/<code>to</code>/\
         <code>step</code> epoch seconds (max 2000 points, auto-downsampled). \
         Errors are JSON <code>{\"error\":{\"code\":...,\"message\":...}}</code>: \
         401 missing/invalid/revoked/expired token, 403 scope or ACL, \
         429 rate limit. Full spec: <a href=\"/api/v1/openapi.json\">/api/v1/openapi.json</a>. \
         To stop an application, <b>Revoke</b> its token above — it fails \
         immediately. <b>Rotate</b> issues a new secret for the same token \
         settings and invalidates the old one.</p></div>",
    );
    // Form contoh query LIVE: token hanya hidup di form ini, dikirim
    // sebagai header Authorization pada fetch same-origin, tidak
    // disimpan (localStorage/cookie) dan dimask pada contoh curl.
    body.push_str(
        r##"<div class="panel" id="live-query"><h2 style="margin-top:0">Live query example</h2>
<p>Paste an API token, pick an endpoint and press <b>Run query</b> — the
request runs live against <code>/api/v1</code> on this server and the JSON
result appears below. The token stays in this form only: it is sent solely
as the <code>Authorization</code> header of that request, is never stored,
and is masked in the curl example.</p>
<form id="lq-form" autocomplete="off">
<div class="row"><label for="lq-token">API token</label>
<input id="lq-token" type="password" autocomplete="off" spellcheck="false"
 placeholder="bidara_live_..." style="min-width:340px;flex:1"></div>
<div class="row"><label for="lq-endpoint">Endpoint</label>
<select id="lq-endpoint">
<option value="graphs">GET /api/v1/graphs — list graphs</option>
<option value="graph">GET /api/v1/graphs/{id} — graph metadata</option>
<option value="graph_data">GET /api/v1/graphs/{id}/data — graph data</option>
<option value="devices">GET /api/v1/devices — list devices</option>
<option value="device_graphs">GET /api/v1/devices/{id}/graphs — graphs of a device</option>
<option value="export_png">GET /api/v1/graphs/{id}/export.png — graph PNG</option>
<option value="device_graphs_png">GET /api/v1/devices/{id}/graphs/export.png — all graphs of a device, one PNG</option>
<option value="graph_stats">GET /api/v1/graphs/{id}/stats — graph max/avg/p95</option>
<option value="device_graphs_stats">GET /api/v1/devices/{id}/graphs/stats — all graphs of a device, stats</option>
<option value="status">GET /api/v1/status — monitor status</option>
</select></div>
<div class="row" data-lq="graphs devices device_graphs"><label for="lq-q">q (search)</label>
<input id="lq-q" placeholder="e.g. traffic" style="min-width:220px">
<label for="lq-per-page" style="width:auto">per_page</label>
<input id="lq-per-page" type="number" value="5" min="1" max="100" style="width:90px">
<label for="lq-page" style="width:auto">page</label>
<input id="lq-page" type="number" value="1" min="1" style="width:90px"></div>
<div class="row" data-lq="graphs"><label for="lq-device-id-filter">device_id (optional)</label>
<input id="lq-device-id-filter" type="number" min="1" placeholder="any" style="width:140px"></div>
<div class="row" data-lq="graph graph_data export_png graph_stats"><label for="lq-graph-id">graph_id</label>
<input id="lq-graph-id" type="number" min="1" list="lq-graph-ids" placeholder="e.g. 6114" style="width:180px">
<datalist id="lq-graph-ids"></datalist>
<span class="lq-hint">Tip: run the graphs list first — returned graph IDs become suggestions here.</span></div>
<div class="row" data-lq="device_graphs device_graphs_png device_graphs_stats"><label for="lq-device-id">device_id</label>
<input id="lq-device-id" type="number" min="1" list="lq-device-ids" placeholder="e.g. 12" style="width:180px">
<datalist id="lq-device-ids"></datalist>
<span class="lq-hint">Tip: run the devices list first — returned device IDs become suggestions here.</span></div>
<div class="row" data-lq="graph_data export_png device_graphs_png graph_stats device_graphs_stats"><label for="lq-range">range</label>
<select id="lq-range"><option>1h</option><option>6h</option>
<option selected>24h</option><option>7d</option><option>30d</option><option>1y</option></select>
<span class="lq-hint">or custom window:</span>
<label for="lq-from" style="width:auto">from</label>
<input id="lq-from" type="number" placeholder="epoch s" style="width:150px">
<label for="lq-to" style="width:auto">to</label>
<input id="lq-to" type="number" placeholder="epoch s" style="width:150px">
<label for="lq-step" style="width:auto">step</label>
<input id="lq-step" type="number" min="60" max="86400" placeholder="auto" style="width:110px"></div>
<div class="row"><label></label>
<button type="submit" id="lq-run">Run query</button>
<span id="lq-meta" class="lq-hint" aria-live="polite"></span></div>
</form>
<div id="lq-out" hidden>
<p style="margin:12px 0 4px"><b>Request</b></p>
<pre class="lq-pre" id="lq-url"></pre>
<p style="margin:12px 0 4px"><b>Equivalent curl</b> (token masked)</p>
<pre class="lq-pre" id="lq-curl"></pre>
<p style="margin:12px 0 4px"><b>Response</b> <span id="lq-status"></span></p>
<pre class="lq-pre lq-result" id="lq-result"></pre>
<p class="lq-hint" id="lq-note"></p>
</div>
<script>
(function(){
var $=function(id){return document.getElementById(id)};
var ep=$('lq-endpoint');
function sync(){
  document.querySelectorAll('[data-lq]').forEach(function(el){
    el.style.display=el.getAttribute('data-lq').split(' ').indexOf(ep.value)>=0?'':'none';
  });
}
ep.addEventListener('change',sync);sync();
function val(id){var v=$(id).value.trim();return v}
function buildUrl(){
  var p=new URLSearchParams();
  function listParams(){
    if(val('lq-q'))p.set('q',val('lq-q'));
    if(val('lq-per-page'))p.set('per_page',val('lq-per-page'));
    if(val('lq-page')&&val('lq-page')!=='1')p.set('page',val('lq-page'));
  }
  var path;
  if(ep.value==='graphs'){path='/api/v1/graphs';listParams();
    if(val('lq-device-id-filter'))p.set('device_id',val('lq-device-id-filter'));}
  else if(ep.value==='graph'){path='/api/v1/graphs/'+encodeURIComponent(val('lq-graph-id')||'{id}');}
  else if(ep.value==='graph_data'){path='/api/v1/graphs/'+encodeURIComponent(val('lq-graph-id')||'{id}')+'/data';
    if(val('lq-from')||val('lq-to')){
      if(val('lq-from'))p.set('from',val('lq-from'));
      if(val('lq-to'))p.set('to',val('lq-to'));
      if(val('lq-step'))p.set('step',val('lq-step'));
    }else{p.set('range',$('lq-range').value);}}
  else if(ep.value==='export_png'){path='/api/v1/graphs/'+encodeURIComponent(val('lq-graph-id')||'{id}')+'/export.png';
    if(val('lq-from')||val('lq-to')){
      if(val('lq-from'))p.set('from',val('lq-from'));
      if(val('lq-to'))p.set('to',val('lq-to'));
      if(val('lq-step'))p.set('step',val('lq-step'));
    }else{p.set('range',$('lq-range').value);}}
  else if(ep.value==='devices'){path='/api/v1/devices';listParams();}
  else if(ep.value==='device_graphs'){path='/api/v1/devices/'+encodeURIComponent(val('lq-device-id')||'{id}')+'/graphs';listParams();}
  else if(ep.value==='device_graphs_png'){path='/api/v1/devices/'+encodeURIComponent(val('lq-device-id')||'{id}')+'/graphs/export.png';
    if(val('lq-from')||val('lq-to')){
      if(val('lq-from'))p.set('from',val('lq-from'));
      if(val('lq-to'))p.set('to',val('lq-to'));
      if(val('lq-step'))p.set('step',val('lq-step'));
    }else{p.set('range',$('lq-range').value);}}
  else if(ep.value==='graph_stats'){path='/api/v1/graphs/'+encodeURIComponent(val('lq-graph-id')||'{id}')+'/stats';
    if(val('lq-from')||val('lq-to')){
      if(val('lq-from'))p.set('from',val('lq-from'));
      if(val('lq-to'))p.set('to',val('lq-to'));
      if(val('lq-step'))p.set('step',val('lq-step'));
    }else{p.set('range',$('lq-range').value);}}
  else if(ep.value==='device_graphs_stats'){path='/api/v1/devices/'+encodeURIComponent(val('lq-device-id')||'{id}')+'/graphs/stats';
    if(val('lq-from')||val('lq-to')){
      if(val('lq-from'))p.set('from',val('lq-from'));
      if(val('lq-to'))p.set('to',val('lq-to'));
      if(val('lq-step'))p.set('step',val('lq-step'));
    }else{p.set('range',$('lq-range').value);}}
  else{path='/api/v1/status';}
  var qs=p.toString();
  return path+(qs?'?'+qs:'');
}
function fillSuggestions(data){
  if(!data||!Array.isArray(data.data))return;
  var g=$('lq-graph-ids'),d=$('lq-device-ids');
  data.data.forEach(function(item){
    if(item&&item.id!=null&&item.title){
      var o=document.createElement('option');o.value=item.id;o.label=item.title;g.appendChild(o);
    }
    if(item&&item.id!=null&&item.description){
      var o2=document.createElement('option');o2.value=item.id;o2.label=item.description;d.appendChild(o2);
    }
  });
}
$('lq-form').addEventListener('submit',function(ev){
  ev.preventDefault();
  var token=$('lq-token').value.trim();
  var url=buildUrl();
  var out=$('lq-out'),meta=$('lq-meta'),btn=$('lq-run');
  out.hidden=false;
  $('lq-url').textContent='GET '+url;
  $('lq-curl').textContent='curl -H "Authorization: Bearer bidara_live_..." '+(ep.value==='export_png'?'-o graph.png ':ep.value==='device_graphs_png'?'-o device-graphs.png ':'')+'"'+location.origin+url+'"';
  $('lq-note').textContent='';
  if(!token){
    $('lq-status').textContent='';
    $('lq-result').textContent='Paste an API token first — create one above if you do not have one yet.';
    meta.textContent='';
    return;
  }
  btn.disabled=true;meta.textContent='Running...';
  var t0=performance.now();
  fetch(url,{headers:{'Authorization':'Bearer '+token,'Accept':'application/json'}})
  .then(function(resp){
    var ct=resp.headers.get('content-type')||'';
    if(resp.ok&&ct.indexOf('image/png')>=0){
      return resp.blob().then(function(blob){
        var ms=Math.round(performance.now()-t0);
        $('lq-status').textContent='— HTTP '+resp.status+' '+resp.statusText+' · '+ms+' ms · PNG '+blob.size+' bytes';
        $('lq-result').textContent='';
        var img=document.createElement('img');
        img.src=URL.createObjectURL(blob);img.alt='Graph PNG';
        img.style.maxWidth='100%';
        $('lq-result').appendChild(img);
        meta.textContent='';
      });
    }
    return resp.text().then(function(text){
      var ms=Math.round(performance.now()-t0);
      $('lq-status').textContent='— HTTP '+resp.status+' '+resp.statusText+' · '+ms+' ms';
      var pretty=text;
      try{var data=JSON.parse(text);pretty=JSON.stringify(data,null,2);fillSuggestions(data);}catch(e){}
      var MAX=200000;
      if(pretty.length>MAX){
        $('lq-result').textContent=pretty.slice(0,MAX);
        $('lq-note').textContent='Response truncated for display ('+pretty.length+' characters total). Narrow the query (smaller per_page / shorter range) to see it all.';
      }else{
        $('lq-result').textContent=pretty;
      }
      meta.textContent='';
    });
  })
  .catch(function(err){
    $('lq-status').textContent='— request failed';
    $('lq-result').textContent=String(err);
    meta.textContent='';
  })
  .then(function(){btn.disabled=false;});
});
document.querySelectorAll('.lq-copy').forEach(function(b){
  b.addEventListener('click',function(){
    var text=b.getAttribute('data-copy');
    function done(){var old=b.textContent;b.textContent='Copied';
      setTimeout(function(){b.textContent=old;},1500);}
    if(navigator.clipboard&&window.isSecureContext){
      navigator.clipboard.writeText(text).then(done).catch(function(){fallback();});
    }else{fallback();}
    function fallback(){
      var ta=document.createElement('textarea');
      ta.value=text;ta.style.position='fixed';ta.style.opacity='0';
      document.body.appendChild(ta);ta.select();
      try{document.execCommand('copy');done();}catch(e){}
      document.body.removeChild(ta);
    }
  });
});
document.querySelectorAll('.lq-copy-full').forEach(function(b){
  b.addEventListener('click',function(){
    var old=b.textContent;b.disabled=true;b.textContent='Copying...';
    fetch('/admin/api-tokens/'+b.getAttribute('data-token-id')+'/copy',
          {method:'POST',headers:{'Accept':'application/json'}})
    .then(function(resp){return resp.json().then(function(data){
      if(!resp.ok||!data.token)throw new Error((data.error&&data.error.message)||('HTTP '+resp.status));
      return data.token;});})
    .then(function(text){
      function done(){b.textContent='Copied';
        setTimeout(function(){b.textContent=old;b.disabled=false;},1500);}
      if(navigator.clipboard&&window.isSecureContext){
        navigator.clipboard.writeText(text).then(done).catch(function(){fallback();});
      }else{fallback();}
      function fallback(){
        var ta=document.createElement('textarea');
        ta.value=text;ta.style.position='fixed';ta.style.opacity='0';
        document.body.appendChild(ta);ta.select();
        try{document.execCommand('copy');done();}catch(e){b.textContent=old;b.disabled=false;}
        document.body.removeChild(ta);
      }
    })
    .catch(function(err){b.textContent=old;b.disabled=false;alert('Copy failed: '+err.message);});
  });
});
document.querySelectorAll('.lq-try').forEach(function(b){
  b.addEventListener('click',function(){
    ep.value=b.getAttribute('data-ep');sync();
    var map={'data-q':'lq-q','data-per-page':'lq-per-page','data-graph-id':'lq-graph-id',
             'data-device-id':'lq-device-id','data-range':'lq-range'};
    Object.keys(map).forEach(function(k){
      var v=b.getAttribute(k);
      if(v!=null)$(map[k]).value=v;
    });
    $('live-query').scrollIntoView({behavior:'smooth'});
    ($('lq-token').value.trim()?$('lq-run'):$('lq-token')).focus();
  });
});
})();
</script></div>"##,
    );
    // Panduan query lengkap di bawah form live; tombol Try memuat
    // contoh ke form di atas. Contoh data generik (repo publik).
    body.push_str(
        r##"<div class="panel" id="api-guide"><h2 style="margin-top:0">API query guide</h2>
<p>Base URL is this server, e.g. <code>http://HOST:8383/api/v1</code>.
Every endpoint is <b>read-only GET</b> and needs a token created above,
sent as either header (both work the same):</p>
<pre class="lq-pre">Authorization: Bearer bidara_live_...
X-API-Key: bidara_live_...</pre>
<p><b>Scopes</b> decide which endpoint groups a token may call:
<code>graphs:read</code> (graphs, graph detail/data/stats/PNG, device graphs, device graphs PNG/stats),
<code>devices:read</code> (device list), <code>monitor:read</code> (status).
Calling an endpoint without its scope returns <code>403</code>.
<b>ACL</b> further limits <i>which</i> devices/graphs are visible: list
endpoints only return in-ACL rows, and asking for a graph/device outside
the ACL returns <code>403 out_of_scope</code> (a graph that does not exist
at all returns <code>404</code>). Expired/revoked tokens fail immediately
with <code>401</code>. Each token also has a per-minute rate limit;
exceeding it returns <code>429</code> with <code>Retry-After: 60</code>.</p>
<table class="data"><tr><th>HTTP</th><th>error.code</th><th>Meaning</th></tr>
<tr><td>401</td><td><code>missing_token</code></td><td>No Authorization / X-API-Key header sent.</td></tr>
<tr><td>401</td><td><code>invalid_token</code></td><td>Token not recognized (typo, or rotated away).</td></tr>
<tr><td>401</td><td><code>token_revoked</code> / <code>token_expired</code></td><td>Token was revoked above, or past its expiry.</td></tr>
<tr><td>403</td><td><code>insufficient_scope</code></td><td>Token lacks the scope this endpoint needs.</td></tr>
<tr><td>403</td><td><code>out_of_scope</code></td><td>Device/graph is outside the token ACL.</td></tr>
<tr><td>404</td><td><code>graph_not_found</code> / <code>device_not_found</code></td><td>No such graph/device ID.</td></tr>
<tr><td>429</td><td><code>rate_limited</code></td><td>Per-minute rate limit exceeded; wait and retry.</td></tr>
<tr><td>503</td><td><code>db_unavailable</code></td><td>Server database not connected.</td></tr></table>
<p>Error body shape:</p>
<pre class="lq-pre">{"error": {"code": "invalid_token", "message": "token not recognized"}}</pre>

<h3>1. List graphs — <code>GET /api/v1/graphs</code> <button type="button" class="lq-try" data-ep="graphs" data-q="traffic" data-per-page="5">Try</button></h3>
<p>Find graph IDs to query. Scope: <code>graphs:read</code>.</p>
<table class="data"><tr><th>Parameter</th><th>Type</th><th>Default</th><th>Example</th></tr>
<tr><td><code>q</code></td><td>string, title search (case-insensitive)</td><td>empty = all</td><td><code>q=traffic</code></td></tr>
<tr><td><code>device_id</code></td><td>integer, only graphs of this device</td><td>any</td><td><code>device_id=45</code></td></tr>
<tr><td><code>page</code></td><td>integer &ge; 1</td><td>1</td><td><code>page=2</code></td></tr>
<tr><td><code>per_page</code></td><td>integer 1..100</td><td>50</td><td><code>per_page=5</code></td></tr></table>
<pre class="lq-pre">curl -H "Authorization: Bearer bidara_live_..." \
  "http://HOST:8383/api/v1/graphs?q=traffic&amp;per_page=5"</pre>
<pre class="lq-pre">{
  "data": [
    {"id": 123, "title": "ROUTER-A - Traffic - ether1",
     "device_id": 45, "device": "ROUTER-A", "hostname": "192.0.2.10",
     "data_url": "/api/v1/graphs/123/data"}
  ],
  "pagination": {"page": 1, "per_page": 5, "total": 1, "total_pages": 1}
}</pre>

<h3>2. Graph detail — <code>GET /api/v1/graphs/{id}</code> <button type="button" class="lq-try" data-ep="graph" data-graph-id="123">Try</button></h3>
<p>Metadata + series legend with current/average/maximum. Scope:
<code>graphs:read</code>. No query parameters.</p>
<pre class="lq-pre">curl -H "Authorization: Bearer bidara_live_..." \
  http://HOST:8383/api/v1/graphs/123</pre>
<pre class="lq-pre">{
  "id": 123, "title": "ROUTER-A - Traffic - ether1",
  "device_id": 45, "device": "ROUTER-A", "unit": "bit/s",
  "series": [
    {"name": "Inbound", "color": "#00CF00",
     "current": 12500000.0, "average": 9800000.0, "maximum": 21000000.0},
    {"name": "Outbound", "color": "#0000FF",
     "current": 3400000.0, "average": 2900000.0, "maximum": 6100000.0}
  ],
  "data_url": "/api/v1/graphs/123/data",
  "png_url": "/api/v1/graphs/123/export.png"
}</pre>

<h3>3. Graph data — <code>GET /api/v1/graphs/{id}/data</code> <button type="button" class="lq-try" data-ep="graph_data" data-graph-id="123" data-range="24h">Try</button></h3>
<p>Time series for drawing your own chart. Scope: <code>graphs:read</code>.
Use either a preset <code>range</code>, or a custom
<code>from</code>/<code>to</code>/<code>step</code> window (custom wins
when <code>from</code> or <code>to</code> is present).</p>
<table class="data"><tr><th>Parameter</th><th>Type</th><th>Default</th><th>Example</th></tr>
<tr><td><code>range</code></td><td>one of <code>1h 6h 24h 7d 30d 1y</code></td><td><code>24h</code></td><td><code>range=7d</code></td></tr>
<tr><td><code>from</code></td><td>epoch seconds, window start</td><td><code>to</code> - 86400</td><td><code>from=1766000000</code></td></tr>
<tr><td><code>to</code></td><td>epoch seconds, window end (clamped to now)</td><td>now</td><td><code>to=1766086400</code></td></tr>
<tr><td><code>step</code></td><td>bucket seconds 60..86400</td><td>auto by span</td><td><code>step=300</code></td></tr></table>
<p>Responses are capped at 2000 points: a too-fine <code>step</code> is
auto-downsampled (the effective bucket is returned as <code>step</code>,
and <code>source</code> tells which aggregate served it:
<code>raw</code>, <code>metric_5m</code>, <code>metric_1h</code> or
<code>metric_1d</code>).</p>
<pre class="lq-pre">curl -H "Authorization: Bearer bidara_live_..." \
  "http://HOST:8383/api/v1/graphs/123/data?range=24h"
curl -H "X-API-Key: bidara_live_..." \
  "http://HOST:8383/api/v1/graphs/123/data?from=1766000000&amp;to=1766086400&amp;step=300"</pre>
<pre class="lq-pre">{
  "graph": {"id": 123, "title": "ROUTER-A - Traffic - ether1",
            "device_id": 45, "device": "ROUTER-A", "unit": "bit/s"},
  "range": "24h", "from": 1766000100, "to": 1766086400,
  "step": 300, "source": "metric_5m",
  "timestamps": [1766000100, 1766000400, 1766000700],
  "series": [
    {"name": "Inbound", "color": "#00CF00",
     "values": [12500000.0, null, 13100000.0],
     "current": 13100000.0, "average": 12800000.0, "maximum": 13100000.0}
  ]
}</pre>
<p><code>values[i]</code> aligns with <code>timestamps[i]</code>;
<code>null</code> means no sample in that bucket (gap). Values are in the
graph <code>unit</code> (traffic = bits per second).</p>

<h3>4. Graph PNG — <code>GET /api/v1/graphs/{id}/export.png</code> <button type="button" class="lq-try" data-ep="export_png" data-graph-id="123" data-range="24h">Try</button></h3>
<p>Rendered graph image (1200x560 PNG) for reports/chat. Scope:
<code>graphs:read</code>. Accepts the same <code>range</code> /
<code>from</code> / <code>to</code> / <code>step</code> parameters as
graph data. The live form shows the returned image.</p>
<pre class="lq-pre">curl -H "Authorization: Bearer bidara_live_..." \
  -o graph.png "http://HOST:8383/api/v1/graphs/123/export.png?range=24h"</pre>
<p>Response: <code>200 image/png</code> (binary). Errors are the usual
JSON error body.</p>

<h3>5. List devices — <code>GET /api/v1/devices</code> <button type="button" class="lq-try" data-ep="devices" data-per-page="5">Try</button></h3>
<p>Find device IDs. Scope: <code>devices:read</code>. Parameters:
<code>q</code> (searches description and hostname), <code>page</code>,
<code>per_page</code> — same pagination as graphs.</p>
<pre class="lq-pre">curl -H "Authorization: Bearer bidara_live_..." \
  "http://HOST:8383/api/v1/devices?q=router&amp;per_page=5"</pre>
<pre class="lq-pre">{
  "data": [
    {"id": 45, "description": "ROUTER-A", "hostname": "192.0.2.10",
     "status": "up", "disabled": false, "graphs": 3}
  ],
  "pagination": {"page": 1, "per_page": 5, "total": 1, "total_pages": 1}
}</pre>

<h3>6. Graphs of a device — <code>GET /api/v1/devices/{id}/graphs</code> <button type="button" class="lq-try" data-ep="device_graphs" data-device-id="45" data-per-page="5">Try</button></h3>
<p>All graphs belonging to one device. Scope: <code>graphs:read</code>
(not devices). Parameters: <code>q</code>, <code>page</code>,
<code>per_page</code>. Unknown device = <code>404 device_not_found</code>;
device outside ACL = <code>403</code>. Response shape matches the graphs
list (without device/hostname fields).</p>
<pre class="lq-pre">curl -H "Authorization: Bearer bidara_live_..." \
  "http://HOST:8383/api/v1/devices/45/graphs?per_page=5"</pre>
<pre class="lq-pre">{
  "data": [
    {"id": 123, "title": "ROUTER-A - Traffic - ether1", "device_id": 45,
     "data_url": "/api/v1/graphs/123/data"}
  ],
  "pagination": {"page": 1, "per_page": 5, "total": 1, "total_pages": 1}
}</pre>

<h3>7. All graphs of a device as one PNG — <code>GET /api/v1/devices/{id}/graphs/export.png</code> <button type="button" class="lq-try" data-ep="device_graphs_png" data-device-id="45" data-range="24h">Try</button></h3>
<p>Every graph of the device rendered into <b>one PNG contact sheet</b>
(grid of graph cards under a device title header) — handy for reports or
sending a whole host picture to chat. Scope: <code>graphs:read</code>.
Only graphs inside the token ACL are included; a device outside the ACL
returns <code>403</code>, an unknown device or a device with no visible
graphs returns <code>404</code>. Accepts the same <code>range</code> /
<code>from</code> / <code>to</code> / <code>step</code> parameters as
graph data, plus <code>limit</code> (1..100, default 100): a device with
more than 100 visible graphs returns <code>400 too_many_graphs</code>
unless you pass <code>limit=N</code> to export the first N. The live form
shows the returned image.</p>
<pre class="lq-pre">curl -H "Authorization: Bearer bidara_live_..." \
  -o device-graphs.png "http://HOST:8383/api/v1/devices/45/graphs/export.png?range=24h"
curl -H "X-API-Key: bidara_live_..." \
  -o device-graphs.png "http://HOST:8383/api/v1/devices/45/graphs/export.png?from=1766000000&amp;to=1766086400&amp;step=300"</pre>
<p>Response: <code>200 image/png</code> (binary contact sheet). Errors are
the usual JSON error body.</p>

<h3>8. Graph statistics (max traffic) — <code>GET /api/v1/graphs/{id}/stats</code> <button type="button" class="lq-try" data-ep="graph_stats" data-graph-id="123" data-range="7d">Try</button></h3>
<p>Just the summary numbers per series — <b>max</b> (and when it happened),
average, min, p95 and current — without downloading every point. Scope:
<code>graphs:read</code>. Same <code>range</code> / <code>from</code> /
<code>to</code> / <code>step</code> parameters as graph data. Statistics
are computed from the exact same points as <code>/data</code> (same
formula and bucket aggregation), so the max matches the graph. Note that
larger buckets smooth peaks: <code>range=7d</code> uses 1-hour buckets,
<code>range=24h</code> 5-minute, <code>range=1h</code>/<code>6h</code>
60-second raw samples. For a sharper peak over a custom window pass a
smaller <code>step</code> with <code>from</code>/<code>to</code> (still
capped at 2000 points). Traffic series (<code>unit</code> bit/s) also get
<code>*_human</code> fields. The response also carries a
<code>legend</code> array that mirrors the legend printed under the
export PNG for the same range — per series <code>label</code>, marker
<code>color</code>, <code>current</code>, <code>average</code> and
<code>peak</code> (peak = the series <code>max</code>, average = its
<code>avg</code>), each with a <code>*_human</code> string formatted
exactly as in the PNG (e.g. <code>"181 Mbps"</code>), plus
<code>peak_at_wib</code> for when the peak happened. Same data window
and formula as the PNG, so the numbers are identical; the PNG only
prints the first 6 legend rows, <code>legend</code> returns every
series.</p>
<pre class="lq-pre">curl -H "Authorization: Bearer bidara_live_..." \
  "http://HOST:8383/api/v1/graphs/123/stats?range=7d"
curl -H "X-API-Key: bidara_live_..." \
  "http://HOST:8383/api/v1/graphs/123/stats?from=1766000000&amp;to=1766604800&amp;step=300"</pre>
<pre class="lq-pre">{
  "graph": {"id": 123, "title": "ROUTER-A - Traffic - ether1",
            "device_id": 45, "device": "ROUTER-A", "unit": "bit/s"},
  "range": "7d", "from": 1766002800, "to": 1766606400,
  "step": 3600, "source": "metric_1h",
  "legend": [
    {"label": "Inbound", "color": "#16a34a",
     "current": 1040000000.0, "current_human": "1.04 Gbps",
     "average": 812000000.0, "average_human": "812 Mbps",
     "peak": 2300000000.0, "peak_human": "2.3 Gbps",
     "peak_at": 1766332800, "peak_at_wib": "2025-12-21T23:00:00+07:00"},
    {"label": "Outbound", "color": "#2563eb",
     "current": 260000000.0, "current_human": "260 Mbps",
     "average": 210000000.0, "average_human": "210 Mbps",
     "peak": 640000000.0, "peak_human": "640 Mbps",
     "peak_at": 1766332800, "peak_at_wib": "2025-12-21T23:00:00+07:00"}
  ],
  "series": [
    {"name": "Inbound", "color": "#00CF00", "unit": "bit/s", "samples": 168,
     "max": 2300000000.0, "max_human": "2.30 Gbps",
     "max_at": 1766332800, "max_at_wib": "2025-12-21T23:00:00+07:00",
     "avg": 812000000.0, "avg_human": "812 Mbps",
     "min": 95000000.0, "min_human": "95.0 Mbps",
     "p95": 1980000000.0, "p95_human": "1.98 Gbps",
     "current": 1040000000.0, "current_human": "1.04 Gbps",
     "current_at": 1766606400, "current_at_wib": "2025-12-25T03:00:00+07:00"},
    {"name": "Outbound", "color": "#0000FF", "unit": "bit/s", "samples": 168,
     "max": 640000000.0, "max_human": "640 Mbps",
     "max_at": 1766332800, "max_at_wib": "2025-12-21T23:00:00+07:00",
     "avg": 210000000.0, "avg_human": "210 Mbps",
     "min": 30000000.0, "min_human": "30.0 Mbps",
     "p95": 520000000.0, "p95_human": "520 Mbps",
     "current": 260000000.0, "current_human": "260 Mbps",
     "current_at": 1766606400, "current_at_wib": "2025-12-25T03:00:00+07:00"}
  ]
}</pre>
<p><code>samples</code> counts non-gap buckets in the window;
<code>max_at</code> is epoch seconds and <code>max_at_wib</code> the same
moment in Asia/Jakarta time. A series with no data returns
<code>samples: 0</code> and null statistics.</p>

<h3>9. Statistics of all graphs of a device — <code>GET /api/v1/devices/{id}/graphs/stats</code> <button type="button" class="lq-try" data-ep="device_graphs_stats" data-device-id="45" data-range="7d">Try</button></h3>
<p>The same statistics for <b>every graph of the device</b> visible to the
token, sorted by the largest series <code>max</code> first — e.g. "which
interface of this host peaked highest this week". Scope:
<code>graphs:read</code>. Same window parameters as graph stats, plus
<code>limit</code> (1..100, default 100) with the same
<code>400 too_many_graphs</code> behaviour as the device PNG export.
Device outside ACL = <code>403</code>; unknown device or no visible
graphs = <code>404</code>.</p>
<pre class="lq-pre">curl -H "Authorization: Bearer bidara_live_..." \
  "http://HOST:8383/api/v1/devices/45/graphs/stats?range=7d"</pre>
<pre class="lq-pre">{
  "device": {"id": 45, "description": "ROUTER-A"},
  "range": "7d", "from": 1766002800, "to": 1766606400,
  "step": 3600, "source": "metric_1h",
  "graphs": [
    {"id": 123, "title": "ROUTER-A - Traffic - ether1", "device_id": 45,
     "device": "ROUTER-A", "unit": "bit/s",
     "max": 2300000000.0, "max_human": "2.30 Gbps",
     "series": [ {"name": "Inbound", "max": 2300000000.0,
                  "max_human": "2.30 Gbps", "samples": 168} ]},
    {"id": 124, "title": "ROUTER-A - Advanced Ping", "device_id": 45,
     "device": "ROUTER-A", "unit": "ms",
     "max": 48.2, "max_human": null,
     "series": [ {"name": "avg", "max": 48.2, "samples": 168} ]}
  ]
}</pre>
<p>Each graph entry carries the <code>legend</code> array (the export PNG
legend values: current/average/peak per series) and the full per-series
statistics exactly as in section 8 (abbreviated above).</p>

<h3>10. Monitor status — <code>GET /api/v1/status</code> <button type="button" class="lq-try" data-ep="status">Try</button></h3>
<p>Up/down summary plus the down devices (max 100), including Advanced
Ping current/average/loss where available. Scope:
<code>monitor:read</code>. No parameters. ACL: a device-ACL token sees
only its devices; a graph-ACL-only token sees the devices owning those
graphs.</p>
<pre class="lq-pre">curl -H "Authorization: Bearer bidara_live_..." \
  http://HOST:8383/api/v1/status</pre>
<pre class="lq-pre">{
  "summary": {"total": 95, "up": 93, "down": 1, "recovering": 1, "unknown": 0},
  "down_devices": [
    {"id": 67, "description": "ROUTER-B", "hostname": "192.0.2.11",
     "status": "down", "items_ok": 0, "items_total": 4,
     "ping_cur_ms": null, "ping_avg_ms": 12.4, "ping_loss_pct": 100.0,
     "ping_graph_id": 210}
  ]
}</pre>

<h3>11. OpenAPI spec — <code>GET /api/v1/openapi.json</code></h3>
<p>Machine-readable spec of all endpoints above (no token needed), for
generating clients: <a href="/api/v1/openapi.json">/api/v1/openapi.json</a>.</p>
<pre class="lq-pre">curl http://HOST:8383/api/v1/openapi.json</pre>
<p>There is no single-device detail endpoint; use the devices list with
<code>q</code>, then <code>/devices/{id}/graphs</code>. To stop an
application, <b>Revoke</b> its token above — it fails immediately.
<b>Rotate</b> issues a new secret for the same settings and invalidates
the old one.</p>
</div>"##,
    );
    page("API Access", "console", user_of(user), &body)
}

pub async fn api_token_create(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let Some(db) = &state.db else {
        return Redirect::to("/admin/api-tokens?msg=Database+not+connected").into_response();
    };
    let name = form_get(&form, "name").trim().to_string();
    if name.is_empty() {
        return Redirect::to("/admin/api-tokens?msg=Application+name+is+required").into_response();
    }
    let scopes: Vec<String> = form
        .iter()
        .filter(|(k, _)| k == "scope")
        .map(|(_, v)| v.clone())
        .filter(|s| SCOPES.iter().any(|(known, _)| known == s))
        .collect();
    if scopes.is_empty() {
        return Redirect::to("/admin/api-tokens?msg=Pick+at+least+one+scope").into_response();
    }
    let acl_mode = form_get(&form, "acl_mode");
    let device_ids = match acl_mode {
        "devices" | "both" => Some(parse_ids(form_get(&form, "device_ids"))),
        _ => None,
    };
    let graph_ids = match acl_mode {
        "graphs" | "both" => Some(parse_ids(form_get(&form, "graph_ids"))),
        _ => None,
    };
    if device_ids.as_ref().is_some_and(Vec::is_empty)
        || graph_ids.as_ref().is_some_and(Vec::is_empty)
    {
        return Redirect::to("/admin/api-tokens?msg=ACL+mode+selected+but+no+IDs+given")
            .into_response();
    }
    let expires_sql: Option<String> = match form_get(&form, "expiry") {
        "30" => Some("now() + interval '30 days'".into()),
        "90" => Some("now() + interval '90 days'".into()),
        "365" => Some("now() + interval '365 days'".into()),
        "custom" => {
            let d = form_get(&form, "expiry_date").trim();
            if d.is_empty() {
                return Redirect::to("/admin/api-tokens?msg=Custom+expiry+date+is+required")
                    .into_response();
            }
            // Tanggal divalidasi formatnya sebelum masuk SQL literal.
            let ok = d.len() == 10
                && d.chars().enumerate().all(|(i, c)| {
                    if i == 4 || i == 7 {
                        c == '-'
                    } else {
                        c.is_ascii_digit()
                    }
                });
            if !ok {
                return Redirect::to("/admin/api-tokens?msg=Invalid+expiry+date").into_response();
            }
            Some(format!("'{d} 23:59:59+07'::timestamptz"))
        }
        _ => None,
    };
    let rate_limit: i64 = form_get(&form, "rate_limit")
        .parse()
        .unwrap_or(120)
        .clamp(10, 6000);
    let (prefix, plain) = generate_token();
    let hash = crate::secrets::sha256_hex(plain.as_bytes());
    // Enkripsi untuk copy penuh oleh admin; tanpa BIDARA_SECRET_KEY
    // token tetap jalan via hash, copy penuh tidak tersedia.
    let encrypted = crate::secrets::encrypt(&plain).ok();
    let sql = format!(
        "INSERT INTO api_tokens (name, token_prefix, token_hash, scopes, \
         device_ids, graph_ids, rate_limit_per_min, expires_at, \
         created_by, created_by_name, token_encrypted) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,{},$8,$9,$10)",
        expires_sql.as_deref().unwrap_or("NULL")
    );
    let result = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(&name)
        .bind(&prefix)
        .bind(&hash)
        .bind(&scopes)
        .bind(&device_ids)
        .bind(&graph_ids)
        .bind(rate_limit as i32)
        .bind(user.as_ref().map(|u| u.id))
        .bind(
            user.as_ref()
                .map(|u| u.username.clone())
                .unwrap_or_default(),
        )
        .bind(&encrypted)
        .execute(db)
        .await;
    match result {
        Ok(_) => {
            auth::audit(
                db,
                user.as_ref(),
                "",
                "api_token_created",
                &format!("name={name} prefix={prefix} scopes={}", scopes.join(",")),
                &client_ip(&headers),
            )
            .await;
            api_tokens_render(&state, &user, None, Some((&name, &plain)))
                .await
                .into_response()
        }
        Err(e) => Redirect::to(&format!(
            "/admin/api-tokens?msg={}",
            urlencoding(&format!("Failed to create token: {e}"))
        ))
        .into_response(),
    }
}

fn urlencoding(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'A'..='Z' | 'a'..='z' | '0'..='9' | '-' | '_' | '.' => c.to_string(),
            ' ' => "+".to_string(),
            _ => format!("%{:02X}", c as u32),
        })
        .collect()
}

pub async fn api_token_action(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    Path((id, action)): Path<(i64, String)>,
) -> Response {
    let Some(db) = &state.db else {
        return Redirect::to("/admin/api-tokens?msg=Database+not+connected").into_response();
    };
    match action.as_str() {
        "revoke" => {
            let _ = sqlx::query(
                "UPDATE api_tokens SET revoked_at=now(), token_encrypted=NULL \
                 WHERE id=$1 AND revoked_at IS NULL",
            )
            .bind(id)
            .execute(db)
            .await;
            auth::audit(
                db,
                user.as_ref(),
                "",
                "api_token_revoked",
                &format!("token_id={id}"),
                &client_ip(&headers),
            )
            .await;
            Redirect::to("/admin/api-tokens?msg=Token+revoked").into_response()
        }
        "rotate" => {
            let name: Option<String> = sqlx::query_scalar(
                "SELECT name FROM api_tokens WHERE id=$1 AND revoked_at IS NULL",
            )
            .bind(id)
            .fetch_optional(db)
            .await
            .ok()
            .flatten();
            let Some(name) = name else {
                return Redirect::to("/admin/api-tokens?msg=Token+not+found+or+revoked")
                    .into_response();
            };
            let (prefix, plain) = generate_token();
            let hash = crate::secrets::sha256_hex(plain.as_bytes());
            let encrypted = crate::secrets::encrypt(&plain).ok();
            let _ = sqlx::query(
                "UPDATE api_tokens SET token_prefix=$2, token_hash=$3, \
                 token_encrypted=$4, last_used_at=NULL WHERE id=$1",
            )
            .bind(id)
            .bind(&prefix)
            .bind(&hash)
            .bind(&encrypted)
            .execute(db)
            .await;
            auth::audit(
                db,
                user.as_ref(),
                "",
                "api_token_rotated",
                &format!("token_id={id} name={name} prefix={prefix}"),
                &client_ip(&headers),
            )
            .await;
            api_tokens_render(&state, &user, None, Some((&name, &plain)))
                .await
                .into_response()
        }
        "copy" => {
            // Token penuh hanya lewat endpoint ini (permission
            // api_tokens.manage via auth middleware), tidak dirender
            // di HTML tabel. Setiap copy masuk audit log.
            let row = sqlx::query(
                "SELECT name, token_encrypted FROM api_tokens \
                 WHERE id=$1 AND revoked_at IS NULL",
            )
            .bind(id)
            .fetch_optional(db)
            .await
            .ok()
            .flatten();
            let Some(row) = row else {
                return err(StatusCode::NOT_FOUND, "token_not_found", "Token not found or revoked");
            };
            let name: String = row.get("name");
            let Some(encrypted) = row.get::<Option<String>, _>("token_encrypted") else {
                return err(
                    StatusCode::CONFLICT,
                    "full_copy_unavailable",
                    "This token predates encrypted storage (or no secret key is configured). Rotate it once to enable full copy.",
                );
            };
            match crate::secrets::decrypt(&encrypted) {
                Ok(plain) => {
                    auth::audit(
                        db,
                        user.as_ref(),
                        "",
                        "api_token_copied",
                        &format!("token_id={id} name={name}"),
                        &client_ip(&headers),
                    )
                    .await;
                    (
                        [(header::CACHE_CONTROL, "no-store")],
                        Json(serde_json::json!({"token": plain})),
                    )
                        .into_response()
                }
                Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, "decrypt_failed", &e),
            }
        }
        _ => Redirect::to("/admin/api-tokens").into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token(device_ids: Option<Vec<i64>>, graph_ids: Option<Vec<i64>>) -> ApiToken {
        ApiToken {
            id: 1,
            name: "uji".into(),
            scopes: ["graphs:read".to_string()].into_iter().collect(),
            device_ids,
            graph_ids,
            rate_limit_per_min: 120,
        }
    }

    #[test]
    fn token_format_and_hash_only() {
        let (prefix, plain) = generate_token();
        assert!(plain.starts_with("bidara_live_"));
        assert!(plain.starts_with(&prefix));
        assert_eq!(plain.len(), "bidara_live_".len() + 8 + 1 + 64);
        assert_ne!(crate::secrets::sha256_hex(plain.as_bytes()), plain);
    }

    #[test]
    fn acl_logic() {
        let all = token(None, None);
        assert!(all.graph_allowed(9, Some(3)));
        assert!(all.graph_allowed(9, None));
        let dev = token(Some(vec![3]), None);
        assert!(dev.graph_allowed(9, Some(3)));
        assert!(!dev.graph_allowed(9, Some(4)));
        assert!(!dev.graph_allowed(9, None));
        let both = token(Some(vec![3]), Some(vec![9]));
        assert!(both.graph_allowed(9, Some(3)));
        assert!(!both.graph_allowed(10, Some(3)));
        assert!(!both.graph_allowed(9, Some(4)));
    }

    #[test]
    fn data_window_downsamples() {
        let mut p = HashMap::new();
        p.insert("from".to_string(), "0".to_string());
        p.insert("to".to_string(), (30 * 86_400).to_string());
        p.insert("step".to_string(), "60".to_string());
        let (spec, _) = data_window(&p);
        assert!(spec.span_secs / spec.bucket_secs <= 2000);
        let (spec, _) = data_window(&HashMap::new());
        assert_eq!(spec.name, "24h");
    }

    #[test]
    fn series_stats_max_p95_human() {
        // 20 titik: nilai 1..=20 (x1e8), satu gap; max 2.0e9 di ts terakhir-1.
        let ts: Vec<i64> = (0..21).map(|i| 1_766_000_000 + i * 3600).collect();
        let mut vals: Vec<Option<f64>> = (1..=20).map(|i| Some(i as f64 * 1e8)).collect();
        vals.push(None);
        let st = series_stats(&ts, &vals);
        assert_eq!(st.samples, 20);
        assert_eq!(st.max, Some(2.0e9));
        assert_eq!(st.max_at, Some(ts[19]));
        assert_eq!(st.min, Some(1e8));
        assert_eq!(st.avg, Some(10.5e8));
        // p95 nearest-rank dari 20 sampel = nilai ke-19 = 1.9e9.
        assert_eq!(st.p95, Some(1.9e9));
        assert_eq!(st.current, Some(2.0e9));
        assert_eq!(st.current_at, Some(ts[19]));
        assert_eq!(
            human_value(Some(2.3e9), "bps").as_deref(),
            Some("2.30 Gbps")
        );
        assert_eq!(human_value(Some(48.2), "ms"), None);
        assert_eq!(human_value(None, "bps"), None);
        // Series kosong/gap semua -> nol sampel, statistik null.
        let empty = series_stats(&[1, 2], &[None, None]);
        assert_eq!(empty.samples, 0);
        assert_eq!(empty.max, None);
        assert_eq!(empty.p95, None);
    }


    #[test]
    fn legend_mirrors_png_values() {
        // Nilai legend = current/average/maximum SeriesOut yang sama
        // yang dirender export PNG; peak_at dari titik max.
        let resp = graph::GraphResponse {
            graph_id: 1,
            title: "ROUTER-A - Traffic".into(),
            unit: "bit/s".into(),
            range: "7d".into(),
            source: "metric_1h".into(),
            bucket_secs: 3600,
            timestamps: vec![1_766_000_000, 1_766_003_600, 1_766_007_200],
            swap_in_out: false,
            port_description: None,
            series: vec![
                graph::SeriesOut {
                    name: "Inbound".into(),
                    color: "#00CF00".into(),
                    item_type: 7,
                    values: vec![Some(100e6), Some(233e6), Some(181e6)],
                    current: Some(181e6),
                    average: Some(137e6),
                    maximum: Some(233e6),
                },
                graph::SeriesOut {
                    name: "Outbound".into(),
                    color: "#0000FF".into(),
                    item_type: 7,
                    values: vec![Some(10e6), Some(20.4e6), Some(13.9e6)],
                    current: Some(13.9e6),
                    average: Some(11.5e6),
                    maximum: Some(20.4e6),
                },
            ],
        };
        let legend = legend_json(&resp);
        assert_eq!(legend.len(), 2);
        assert_eq!(legend[0]["label"], "Inbound");
        assert_eq!(legend[0]["color"], "#16a34a");
        assert_eq!(legend[0]["current"], 181e6);
        assert_eq!(legend[0]["current_human"], "181 Mbps");
        assert_eq!(legend[0]["average_human"], "137 Mbps");
        assert_eq!(legend[0]["peak"], 233e6);
        assert_eq!(legend[0]["peak_human"], "233 Mbps");
        assert_eq!(legend[0]["peak_at"], 1_766_003_600);
        assert_eq!(legend[1]["color"], "#2563eb");
        assert_eq!(legend[1]["current_human"], "13.9 Mbps");
        assert_eq!(legend[1]["peak_human"], "20.4 Mbps");
        // human_value menerima unit bit/s yang sebenarnya dipakai graph.
        assert_eq!(human_value(Some(2.3e9), "bit/s").as_deref(), Some("2.30 Gbps"));
    }

    #[test]
    fn fmt_ts_iso_wib() {
        // 2026-12-22 17:53:40 WIB = epoch 1766400820.
        assert_eq!(fmt_ts_iso(1_797_936_820), "2026-12-22T17:53:40+07:00");
        assert_eq!(fmt_ts(Some(1_797_936_820)), "2026-12-22 17:53 WIB");
    }

    #[test]
    fn parse_ids_tolerant() {
        assert_eq!(parse_ids("1, 2;3 x"), vec![1, 2, 3]);
        assert!(parse_ids("").is_empty());
    }
}
