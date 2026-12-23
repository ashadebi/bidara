//! Tab Topologi interaktif: drag node (posisi persisten DB + tulis
//! balik JSON kanonik server), zoom/pan/fit/minimap, klik link ->
//! pop-up graph interface berhadapan (sisi A dan sisi B) dengan
//! auto-suggest pemetaan link->graph + assign manual admin.
//!
//! Data link JSON kanonik tidak punya nama interface, jadi pemetaan
//! dibangun dari graph traffic Bidara: node dicocokkan ke device
//! (hostname/IP), graph device itu dinilai dari judulnya terhadap
//! hostname/IP/token peer. Kandidat + skor ditampilkan jujur;
//! mapping tersimpan di `topology_link_graphs`.

use axum::extract::{Extension, Query, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use sqlx::postgres::PgPool;
use sqlx::Row;
use std::collections::HashMap;
use std::fmt::Write as _;

use crate::alarm;
use crate::auth::CurrentUser;
use crate::{acl_of, esc, monitor_rows, page, topology_json, user_of, AppState};

#[derive(Clone, Debug)]
struct Node {
    id: String,
    hostname: String,
    ip: String,
    color: String,
    region: String,
    /// Status verifikasi data Space: verified/manual/unverified.
    verify: String,
    /// Device Bidara terkait (opsional, dari form editor).
    device_id: Option<i64>,
    x: f64,
    y: f64,
}

#[derive(Clone, Debug)]
struct Edge {
    id: i64,
    a: String,
    b: String,
    kind: String,
    confidence: String,
    note: String,
    interface_a: String,
    interface_b: String,
    ifindex_a: Option<i64>,
    ifindex_b: Option<i64>,
}

fn parse_topology() -> (Vec<Node>, Vec<Edge>) {
    let topo: serde_json::Value =
        serde_json::from_str(&topology_json()).unwrap_or(serde_json::Value::Null);
    let nodes = topo["nodes"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .map(|n| Node {
                    id: n["id"].as_str().unwrap_or("").to_owned(),
                    hostname: n["hostname"].as_str().unwrap_or("").to_owned(),
                    ip: n["ip"].as_str().unwrap_or("").to_owned(),
                    color: n["color"].as_str().unwrap_or("blue").to_owned(),
                    region: n["region"].as_str().unwrap_or("").to_owned(),
                    verify: n["status"].as_str().unwrap_or("verified").to_owned(),
                    device_id: n["device_id"].as_i64(),
                    x: n["x"].as_f64().unwrap_or(0.0),
                    y: n["y"].as_f64().unwrap_or(0.0),
                })
                .filter(|n| !n.id.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let edges = topo["edges"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .enumerate()
                .map(|(i, e)| Edge {
                    id: e["id"].as_i64().unwrap_or(i as i64 + 1),
                    a: e["a"].as_str().unwrap_or("").to_owned(),
                    b: e["b"].as_str().unwrap_or("").to_owned(),
                    kind: e["type"].as_str().unwrap_or("physical").to_owned(),
                    confidence: e["confidence"].as_str().unwrap_or("ok").to_owned(),
                    note: e["note"].as_str().unwrap_or("").to_owned(),
                    interface_a: e["interface_a"].as_str().unwrap_or("").to_owned(),
                    interface_b: e["interface_b"].as_str().unwrap_or("").to_owned(),
                    ifindex_a: e["ifindex_a"].as_i64(),
                    ifindex_b: e["ifindex_b"].as_i64(),
                })
                .filter(|e| !e.a.is_empty() && !e.b.is_empty())
                .collect()
        })
        .unwrap_or_default();
    (nodes, edges)
}

/// Path file topology asli di server (bukan contoh ter-embed).
fn topology_file_path() -> Option<std::path::PathBuf> {
    let candidates = [
        std::env::var("BIDARA_TOPOLOGY_FILE").ok(),
        std::env::var("BIDARA_DATA_DIR")
            .ok()
            .map(|d| format!("{d}/topology.json")),
        Some("/var/lib/bidara/topology.json".to_string()),
    ];
    candidates
        .into_iter()
        .flatten()
        .map(std::path::PathBuf::from)
        .find(|p| p.exists())
}

/// Tulis balik x/y ke JSON kanonik server supaya Space (yang membaca
/// JSON yang sama lewat chat) ikut posisi hasil drag. Backup posisi
/// kanonik asli disimpan sekali sebagai `.bak-canonical` untuk Reset.
fn write_back_positions(positions: &HashMap<String, (f64, f64)>) -> bool {
    let Some(path) = topology_file_path() else {
        return false;
    };
    let Ok(text) = std::fs::read_to_string(&path) else {
        return false;
    };
    let Ok(mut value) = serde_json::from_str::<serde_json::Value>(&text) else {
        return false;
    };
    let backup = path.with_extension("json.bak-canonical");
    if !backup.exists() {
        let _ = std::fs::copy(&path, &backup);
    }
    if let Some(nodes) = value["nodes"].as_array_mut() {
        for n in nodes.iter_mut() {
            if let Some(id) = n["id"].as_str() {
                if let Some((x, y)) = positions.get(id) {
                    n["x"] = serde_json::json!(x);
                    n["y"] = serde_json::json!(y);
                }
            }
        }
    }
    // Timestamp WIB kasar dari epoch (UTC+7) tanpa dependensi baru.
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64 + 7 * 3600)
        .unwrap_or(0);
    value["updated_at_epoch_wib"] = serde_json::json!(secs);
    serde_json::to_string_pretty(&value)
        .map(|out| std::fs::write(&path, out).is_ok())
        .unwrap_or(false)
}

fn restore_canonical_file() -> bool {
    let Some(path) = topology_file_path() else {
        return false;
    };
    let backup = path.with_extension("json.bak-canonical");
    if backup.exists() {
        std::fs::copy(&backup, &path).is_ok()
    } else {
        false
    }
}

async fn saved_positions(db: &PgPool) -> HashMap<String, (f64, f64)> {
    sqlx::query("SELECT node_id, x, y FROM topology_node_positions")
        .fetch_all(db)
        .await
        .unwrap_or_default()
        .iter()
        .map(|r| {
            (
                r.get::<String, _>("node_id"),
                (r.get::<f64, _>("x"), r.get::<f64, _>("y")),
            )
        })
        .collect()
}

/// Cocokkan node topologi ke device Bidara (hostname = IP node,
/// atau deskripsi mengandung hostname node).
async fn device_for_node(db: &PgPool, node: &Node) -> Option<(i64, String, String)> {
    sqlx::query(
        "SELECT id, description, hostname FROM devices \
         WHERE hostname=$1 OR hostname=$2 \
            OR description ILIKE '%' || $2 || '%' \
         ORDER BY (hostname=$1) DESC, id LIMIT 1",
    )
    .bind(&node.ip)
    .bind(&node.hostname)
    .fetch_optional(db)
    .await
    .ok()
    .flatten()
    .map(|r| {
        (
            r.get::<i64, _>("id"),
            r.get::<String, _>("description"),
            r.get::<String, _>("hostname"),
        )
    })
}

fn tokens(s: &str) -> Vec<String> {
    const STOP: &[&str] = &[
        "router", "switch", "bts", "artorius", "colo", "traffic", "the", "dan", "via",
    ];
    s.to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| t.len() >= 3 && !STOP.contains(t))
        .map(str::to_owned)
        .collect()
}

/// Label interface dari judul graph: sesudah "Traffic -" bila ada.
#[must_use]
pub fn interface_label(title: &str) -> String {
    if let Some(idx) = title.to_lowercase().find("traffic -") {
        let rest = title[idx + "traffic -".len()..].trim();
        if !rest.is_empty() {
            return rest.to_owned();
        }
    }
    title
        .rsplit(" - ")
        .next()
        .unwrap_or(title)
        .trim()
        .to_owned()
}

/// Skor kandidat graph untuk satu ujung link. Murni, teruji unit.
#[must_use]
pub fn candidate_score(
    title: &str,
    peer_hostname: &str,
    peer_ip: &str,
    peer_desc: &str,
) -> (i32, Vec<String>) {
    let t = title.to_lowercase();
    let mut score = 0;
    let mut reasons = Vec::new();
    if t.contains("traffic") {
        score += 10;
        reasons.push("traffic graph".to_string());
    }
    let iface = interface_label(title).to_lowercase();
    if [
        "ether", "xe", "vlan", "sfp", "ge-", "te-", "bond", "bridge", "wlan", "pppoe",
    ]
    .iter()
    .any(|p| iface.contains(p))
    {
        score += 8;
        reasons.push(format!("interface {}", interface_label(title)));
    }
    if !peer_hostname.is_empty() && t.contains(&peer_hostname.to_lowercase()) {
        score += 50;
        reasons.push(format!("title names peer {peer_hostname}"));
    }
    if !peer_ip.is_empty() && t.contains(peer_ip) {
        score += 40;
        reasons.push(format!("title names peer IP {peer_ip}"));
    }
    for tok in tokens(peer_hostname) {
        if t.contains(&tok) {
            score += 12;
            reasons.push(format!("peer token '{tok}'"));
        }
    }
    for tok in tokens(peer_desc) {
        if tok.len() >= 4 && t.contains(&tok) {
            score += 6;
            reasons.push(format!("peer device token '{tok}'"));
        }
    }
    (score, reasons)
}

async fn candidates_for_side(
    db: &PgPool,
    acl: &Option<Vec<i64>>,
    device_id: Option<i64>,
    peer: &Node,
    peer_desc: &str,
) -> Vec<serde_json::Value> {
    let Some(device_id) = device_id else {
        return Vec::new();
    };
    if let Some(ids) = acl {
        if !ids.contains(&device_id) {
            return Vec::new();
        }
    }
    // has_data via LATERAL latest-per-series (PK series_id,ts):
    // JOIN ts-range lama memindai chunk 2 hari, ~680 ms per sisi.
    let rows = sqlx::query(
        "SELECT g.id, g.title, EXISTS (SELECT 1 FROM graph_items gi \
            CROSS JOIN LATERAL (SELECT m.ts FROM metric_samples m \
              WHERE m.series_id=gi.series_id AND m.ts > now() - interval '2 days' ORDER BY m.ts DESC LIMIT 1) l \
            WHERE gi.graph_id=g.id) AS has_data \
         FROM graphs g WHERE g.device_id=$1 \
         AND g.title ILIKE '%traffic%' ORDER BY g.title, g.id LIMIT 400",
    )
    .bind(device_id)
    .fetch_all(db)
    .await
    .unwrap_or_default();
    let mut scored: Vec<(i32, serde_json::Value)> = rows
        .iter()
        .map(|r| {
            let title: String = r.get("title");
            let (score, reasons) = candidate_score(&title, &peer.hostname, &peer.ip, peer_desc);
            (
                score,
                serde_json::json!({
                    "graph_id": r.get::<i64, _>("id"),
                    "title": title,
                    "interface": interface_label(&title),
                    "score": score,
                    "reasons": reasons,
                    "has_data": r.get::<bool, _>("has_data"),
                }),
            )
        })
        .collect();
    // Judul duplikat (warisan impor) didedup: satu judul satu kandidat,
    // utamakan graph yang punya data sampel terbaru.
    scored.sort_by(|a, b| {
        b.0.cmp(&a.0).then(
            b.1["has_data"]
                .as_bool()
                .unwrap_or(false)
                .cmp(&a.1["has_data"].as_bool().unwrap_or(false)),
        )
    });
    let mut seen = std::collections::HashSet::new();
    scored
        .into_iter()
        .filter(|(_, v)| seen.insert(v["title"].as_str().unwrap_or("").to_lowercase()))
        .take(8)
        .map(|(_, v)| v)
        .collect()
}

fn confident(candidates: &[serde_json::Value]) -> Option<i64> {
    let top = candidates.first()?;
    let score = top["score"].as_i64().unwrap_or(0);
    let second = candidates
        .get(1)
        .and_then(|c| c["score"].as_i64())
        .unwrap_or(0);
    if score >= 36 && score > second + 10 {
        top["graph_id"].as_i64()
    } else {
        None
    }
}

fn link_key(a: &str, b: &str) -> (String, bool) {
    // (key, swapped) — key urut node id, graph_a milik node pertama key.
    if a <= b {
        (format!("{a}|{b}"), false)
    } else {
        (format!("{b}|{a}"), true)
    }
}

async fn topology_data(
    db: Option<&PgPool>,
    user: &Option<CurrentUser>,
    simulate_down: &str,
) -> serde_json::Value {
    let (mut nodes, edges) = parse_topology();
    let acl = acl_of(user);
    let mut live: HashMap<String, serde_json::Value> = HashMap::new();
    let mut live_by_id: HashMap<i64, serde_json::Value> = HashMap::new();
    if let Some(db) = db {
        let saved = saved_positions(db).await;
        for n in nodes.iter_mut() {
            if let Some((x, y)) = saved.get(&n.id) {
                n.x = *x;
                n.y = *y;
            }
        }
        for d in monitor_rows(db, &acl).await {
            if let Some(id) = d["id"].as_i64() {
                live_by_id.insert(id, d.clone());
            }
            if let Some(host) = d["hostname"].as_str() {
                live.insert(host.to_owned(), d);
            }
        }
    }
    let mut degree: HashMap<&str, i64> = HashMap::new();
    for e in &edges {
        *degree.entry(e.a.as_str()).or_default() += 1;
        *degree.entry(e.b.as_str()).or_default() += 1;
    }
    let node_json: Vec<serde_json::Value> = nodes
        .iter()
        .map(|n| {
            let info = n
                .device_id
                .and_then(|id| live_by_id.get(&id))
                .or_else(|| live.get(&n.ip));
            let simulated =
                !simulate_down.is_empty() && (simulate_down == n.hostname || simulate_down == n.ip);
            serde_json::json!({
                "id": n.id, "hostname": n.hostname, "ip": n.ip,
                "color": n.color, "region": n.region, "verify": n.verify,
                "degree": degree.get(n.id.as_str()).copied().unwrap_or(0),
                "x": n.x, "y": n.y,
                "status": if simulated { "down" } else {
                    info.and_then(|d| d["status"].as_str()).unwrap_or("unknown")
                },
                "device_id": n.device_id.or_else(|| info.and_then(|d| d["id"].as_i64())),
                "description": info.and_then(|d| d["description"].as_str()),
                "ping_cur_ms": info.and_then(|d| d["ping_cur_ms"].as_f64()),
                "ping_loss_pct": info.and_then(|d| d["ping_loss_pct"].as_f64()),
            })
        })
        .collect();
    let edge_json: Vec<serde_json::Value> = edges
        .iter()
        .map(|e| {
            serde_json::json!({
                "id": e.id, "a": e.a, "b": e.b,
                "type": e.kind, "confidence": e.confidence, "note": e.note,
                "interface_a": e.interface_a, "interface_b": e.interface_b,
                "ifindex_a": e.ifindex_a, "ifindex_b": e.ifindex_b,
            })
        })
        .collect();
    serde_json::json!({
        "nodes": node_json,
        "edges": edge_json,
        "simulate_down": simulate_down,
        "can_edit": user.as_ref().is_some_and(|u| u.can("topology.edit")),
    })
}

pub async fn topology_data_api(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
) -> Response {
    Json(topology_data(state.db.as_ref(), &user, "").await).into_response()
}

#[derive(Deserialize)]
pub struct LayoutSave {
    pub positions: Vec<PositionIn>,
}

#[derive(Deserialize)]
pub struct PositionIn {
    pub id: String,
    pub x: f64,
    pub y: f64,
}

pub async fn topology_layout_save(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Json(body): Json<LayoutSave>,
) -> Response {
    let Some(db) = &state.db else {
        return (StatusCode::SERVICE_UNAVAILABLE, "database not connected").into_response();
    };
    let (nodes, _) = parse_topology();
    let known: std::collections::HashSet<&str> = nodes.iter().map(|n| n.id.as_str()).collect();
    let mut positions: HashMap<String, (f64, f64)> = saved_positions(db).await;
    for p in &body.positions {
        if !known.contains(p.id.as_str()) || !p.x.is_finite() || !p.y.is_finite() {
            continue;
        }
        let x = p.x.clamp(-2000.0, 4000.0);
        let y = p.y.clamp(-2000.0, 4000.0);
        let _ = sqlx::query(
            "INSERT INTO topology_node_positions (node_id, x, y, updated_by) \
             VALUES ($1,$2,$3,$4) ON CONFLICT (node_id) DO UPDATE \
             SET x=EXCLUDED.x, y=EXCLUDED.y, updated_by=EXCLUDED.updated_by, updated_at=now()",
        )
        .bind(&p.id)
        .bind(x)
        .bind(y)
        .bind(user.as_ref().map(|u| u.id))
        .execute(db)
        .await;
        positions.insert(p.id.clone(), (x, y));
    }
    let written = write_back_positions(&positions);
    if let Some(u) = &user {
        crate::auth::audit(
            db,
            Some(u),
            "",
            "topology.layout_save",
            &format!("{} node positions", body.positions.len()),
            "",
        )
        .await;
    }
    Json(serde_json::json!({ "ok": true, "canonical_json_written": written })).into_response()
}

pub async fn topology_layout_reset(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
) -> Response {
    let Some(db) = &state.db else {
        return (StatusCode::SERVICE_UNAVAILABLE, "database not connected").into_response();
    };
    let _ = sqlx::query("DELETE FROM topology_node_positions")
        .execute(db)
        .await;
    let restored = restore_canonical_file();
    if let Some(u) = &user {
        crate::auth::audit(db, Some(u), "", "topology.layout_reset", "", "").await;
    }
    Json(serde_json::json!({ "ok": true, "canonical_json_restored": restored })).into_response()
}

#[derive(Deserialize)]
pub struct LinkQuery {
    pub a: String,
    pub b: String,
}

pub async fn topology_link_api(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Query(q): Query<LinkQuery>,
) -> Response {
    let (nodes, _) = parse_topology();
    let find = |id: &str| nodes.iter().find(|n| n.id == id).cloned();
    let (Some(na), Some(nb)) = (find(&q.a), find(&q.b)) else {
        return (StatusCode::NOT_FOUND, "link node not found").into_response();
    };
    let acl = acl_of(&user);
    let mut out = serde_json::json!({
        "a": {"id": na.id, "hostname": na.hostname, "ip": na.ip},
        "b": {"id": nb.id, "hostname": nb.hostname, "ip": nb.ip},
        "can_edit": user.as_ref().is_some_and(|u| u.can("topology.edit")),
        "mapping": null,
        "sides": [],
    });
    if let Some(db) = &state.db {
        let dev_a = device_for_node(db, &na).await;
        let dev_b = device_for_node(db, &nb).await;
        let (key, swapped) = link_key(&na.id, &nb.id);
        let mapping = sqlx::query(
            "SELECT graph_a_id, graph_b_id FROM topology_link_graphs WHERE link_key=$1",
        )
        .bind(&key)
        .fetch_optional(db)
        .await
        .ok()
        .flatten();
        let (mut graph_a, mut graph_b) = (None::<i64>, None::<i64>);
        if let Some(m) = &mapping {
            let ga: Option<i64> = m.get("graph_a_id");
            let gb: Option<i64> = m.get("graph_b_id");
            if swapped {
                graph_a = gb;
                graph_b = ga;
            } else {
                graph_a = ga;
                graph_b = gb;
            }
        }
        // ACL client: graph di luar ACL tidak ditampilkan.
        let visible = |gid: Option<i64>, dev: &Option<(i64, String, String)>| -> Option<i64> {
            match (&acl, dev) {
                (None, _) => gid,
                (Some(ids), Some((did, _, _))) if ids.contains(did) => gid,
                _ => None,
            }
        };
        graph_a = visible(graph_a, &dev_a);
        graph_b = visible(graph_b, &dev_b);
        let title_of = |gid: Option<i64>| async move {
            match gid {
                Some(id) => sqlx::query_scalar::<_, String>("SELECT title FROM graphs WHERE id=$1")
                    .bind(id)
                    .fetch_optional(db)
                    .await
                    .ok()
                    .flatten(),
                None => None,
            }
        };
        let title_a = title_of(graph_a).await;
        let title_b = title_of(graph_b).await;
        let cand_a = candidates_for_side(
            db,
            &acl,
            dev_a.as_ref().map(|d| d.0),
            &nb,
            dev_b.as_ref().map(|d| d.1.as_str()).unwrap_or(""),
        )
        .await;
        let cand_b = candidates_for_side(
            db,
            &acl,
            dev_b.as_ref().map(|d| d.0),
            &na,
            dev_a.as_ref().map(|d| d.1.as_str()).unwrap_or(""),
        )
        .await;
        out["mapping"] = serde_json::json!({
            "graph_a_id": graph_a, "graph_b_id": graph_b,
            "graph_a_title": title_a, "graph_b_title": title_b,
            "graph_a_interface": title_a.as_deref().map(interface_label),
            "graph_b_interface": title_b.as_deref().map(interface_label),
        });
        out["sides"] = serde_json::json!([
            {
                "side": "a", "node": na.hostname, "peer": nb.hostname,
                "device_id": dev_a.as_ref().map(|d| d.0),
                "device_description": dev_a.as_ref().map(|d| d.1.clone()),
                "candidates": cand_a,
                "suggested_graph_id": confident(&cand_a),
            },
            {
                "side": "b", "node": nb.hostname, "peer": na.hostname,
                "device_id": dev_b.as_ref().map(|d| d.0),
                "device_description": dev_b.as_ref().map(|d| d.1.clone()),
                "candidates": cand_b,
                "suggested_graph_id": confident(&cand_b),
            },
        ]);
    }
    Json(out).into_response()
}

#[derive(Deserialize)]
pub struct MappingSave {
    pub a: String,
    pub b: String,
    pub graph_a_id: Option<i64>,
    pub graph_b_id: Option<i64>,
}

pub async fn topology_link_mapping_save(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Json(body): Json<MappingSave>,
) -> Response {
    let Some(db) = &state.db else {
        return (StatusCode::SERVICE_UNAVAILABLE, "database not connected").into_response();
    };
    for gid in [body.graph_a_id, body.graph_b_id].into_iter().flatten() {
        let exists: i64 = sqlx::query_scalar("SELECT count(*) FROM graphs WHERE id=$1")
            .bind(gid)
            .fetch_one(db)
            .await
            .unwrap_or(0);
        if exists == 0 {
            return (StatusCode::BAD_REQUEST, format!("graph {gid} not found")).into_response();
        }
    }
    let (key, swapped) = link_key(&body.a, &body.b);
    let (ga, gb) = if swapped {
        (body.graph_b_id, body.graph_a_id)
    } else {
        (body.graph_a_id, body.graph_b_id)
    };
    let (ca, cb) = if swapped {
        (body.b.clone(), body.a.clone())
    } else {
        (body.a.clone(), body.b.clone())
    };
    let _ = sqlx::query(
        "INSERT INTO topology_link_graphs \
            (link_key, a_node, b_node, graph_a_id, graph_b_id, updated_by) \
         VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (link_key) DO UPDATE SET \
            graph_a_id=EXCLUDED.graph_a_id, graph_b_id=EXCLUDED.graph_b_id, \
            updated_by=EXCLUDED.updated_by, updated_at=now()",
    )
    .bind(&key)
    .bind(&ca)
    .bind(&cb)
    .bind(ga)
    .bind(gb)
    .bind(user.as_ref().map(|u| u.id))
    .execute(db)
    .await;
    if let Some(u) = &user {
        crate::auth::audit(
            db,
            Some(u),
            "",
            "topology.link_mapping",
            &format!("{key} graph_a={ga:?} graph_b={gb:?}"),
            "",
        )
        .await;
    }
    Json(serde_json::json!({ "ok": true })).into_response()
}

#[derive(Deserialize)]
pub struct GraphSearchQuery {
    pub q: Option<String>,
    pub device_id: Option<i64>,
}

pub async fn topology_graph_search_api(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Query(q): Query<GraphSearchQuery>,
) -> Response {
    let Some(db) = &state.db else {
        return Json(serde_json::json!({ "graphs": [] })).into_response();
    };
    let acl = acl_of(&user);
    let pattern = format!("%{}%", q.q.unwrap_or_default());
    let rows = sqlx::query(
        "SELECT g.id, g.title, g.device_id, COALESCE(d.description,'') AS dev \
         FROM graphs g LEFT JOIN devices d ON d.id=g.device_id \
         WHERE g.title ILIKE $1 \
           AND ($2::bigint IS NULL OR g.device_id=$2) \
           AND ($3::bigint[] IS NULL OR g.device_id=ANY($3)) \
         ORDER BY g.title LIMIT 30",
    )
    .bind(&pattern)
    .bind(q.device_id)
    .bind(&acl)
    .fetch_all(db)
    .await
    .unwrap_or_default();
    let graphs: Vec<serde_json::Value> = rows
        .iter()
        .map(|r| {
            let title: String = r.get("title");
            serde_json::json!({
                "graph_id": r.get::<i64, _>("id"),
                "title": title,
                "interface": interface_label(&title),
                "device_id": r.get::<Option<i64>, _>("device_id"),
                "device_description": r.get::<String, _>("dev"),
            })
        })
        .collect();
    Json(serde_json::json!({ "graphs": graphs })).into_response()
}

// ---------- Editor topologi: CRUD node/link ----------
//
// Sumber kebenaran struktur = JSON kanonik server (sama dengan yang
// dibaca Space lewat sinkron chat). Editor mengubah file itu secara
// atomik (tmp+rename, backup .bak-canonical sekali), membersihkan
// overlay DB terkait (posisi + mapping graph), dan mencatat audit.
// RBAC: middleware mewajibkan topology.edit untuk semua POST
// /api/topology/*; handler tidak perlu cek ulang.

fn err_json(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(serde_json::json!({ "error": msg.into() }))).into_response()
}

fn load_canonical() -> serde_json::Value {
    serde_json::from_str(&topology_json())
        .unwrap_or_else(|_| serde_json::json!({ "version": 1, "nodes": [], "edges": [] }))
}

fn canonical_write_path() -> std::path::PathBuf {
    if let Ok(p) = std::env::var("BIDARA_TOPOLOGY_FILE") {
        if !p.is_empty() {
            return std::path::PathBuf::from(p);
        }
    }
    if let Ok(d) = std::env::var("BIDARA_DATA_DIR") {
        if !d.is_empty() {
            return std::path::PathBuf::from(d).join("topology.json");
        }
    }
    std::path::PathBuf::from("/var/lib/bidara/topology.json")
}

/// Simpan JSON kanonik: hitung ulang degree, cap waktu WIB, tulis
/// atomik. Err berisi pesan untuk ditampilkan ke user.
fn save_canonical(value: &mut serde_json::Value) -> Result<(), String> {
    let mut degree: HashMap<String, i64> = HashMap::new();
    if let Some(edges) = value["edges"].as_array() {
        for e in edges {
            if let Some(a) = e["a"].as_str() {
                *degree.entry(a.to_owned()).or_default() += 1;
            }
            if let Some(b) = e["b"].as_str() {
                *degree.entry(b.to_owned()).or_default() += 1;
            }
        }
    }
    if let Some(nodes) = value["nodes"].as_array_mut() {
        for n in nodes.iter_mut() {
            let d = n["id"]
                .as_str()
                .and_then(|id| degree.get(id).copied())
                .unwrap_or(0);
            n["degree"] = serde_json::json!(d);
        }
    }
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64 + 7 * 3600)
        .unwrap_or(0);
    value["updated_at_epoch_wib"] = serde_json::json!(secs);
    let path = canonical_write_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    let backup = path.with_extension("json.bak-canonical");
    if path.exists() && !backup.exists() {
        let _ = std::fs::copy(&path, &backup);
    }
    let text = serde_json::to_string_pretty(value)
        .map_err(|e| format!("cannot serialize topology: {e}"))?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, text).map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, &path).map_err(|e| format!("cannot replace {}: {e}", path.display()))?;
    Ok(())
}

#[must_use]
pub fn valid_ip(ip: &str) -> bool {
    ip.parse::<std::net::IpAddr>().is_ok()
}

/// Pasangan link yang sama (urutan bebas) sudah ada? Murni, teruji.
#[must_use]
pub fn duplicate_link(edges: &[(String, String)], a: &str, b: &str, except: Option<usize>) -> bool {
    edges
        .iter()
        .enumerate()
        .any(|(i, (x, y))| Some(i) != except && ((x == a && y == b) || (x == b && y == a)))
}

fn clean(s: &str, max: usize) -> String {
    s.trim().chars().take(max).collect()
}

#[derive(Deserialize)]
pub struct NodeIn {
    /// Id node lama (khusus update/delete).
    pub id: Option<String>,
    pub hostname: Option<String>,
    pub ip: Option<String>,
    pub region: Option<String>,
    pub color: Option<String>,
    pub verify: Option<String>,
    pub device_id: Option<i64>,
    /// Daftarkan node manual sekalian sebagai device Bidara.
    pub register_device: Option<bool>,
    pub x: Option<f64>,
    pub y: Option<f64>,
}

fn validate_node_fields(
    hostname: &str,
    ip: &str,
    color: &str,
    verify: &str,
) -> Result<(), Response> {
    if hostname.is_empty() || hostname.len() > 120 {
        return Err(err_json(
            StatusCode::BAD_REQUEST,
            "Hostname is required (max 120 characters).",
        ));
    }
    if !valid_ip(ip) {
        return Err(err_json(
            StatusCode::BAD_REQUEST,
            format!("IP address '{ip}' is not a valid IPv4/IPv6 address."),
        ));
    }
    if !["orange", "red", "blue"].contains(&color) {
        return Err(err_json(
            StatusCode::BAD_REQUEST,
            "Category must be special (orange), Jakarta (red) or auto (blue).",
        ));
    }
    if !["verified", "unverified", "manual"].contains(&verify) {
        return Err(err_json(
            StatusCode::BAD_REQUEST,
            "Verification status must be verified, unverified or manual.",
        ));
    }
    Ok(())
}

async fn audit_edit(db: Option<&PgPool>, user: &Option<CurrentUser>, action: &str, detail: &str) {
    if let (Some(db), Some(u)) = (db, user) {
        crate::auth::audit(db, Some(u), "", action, detail, "").await;
    }
}

pub async fn topology_node_create(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Json(body): Json<NodeIn>,
) -> Response {
    let mut hostname = clean(body.hostname.as_deref().unwrap_or(""), 120);
    let mut ip = clean(body.ip.as_deref().unwrap_or(""), 64);
    let region = clean(body.region.as_deref().unwrap_or(""), 80);
    let color = clean(body.color.as_deref().unwrap_or("blue"), 16);
    let verify = clean(body.verify.as_deref().unwrap_or("manual"), 16);
    // Device-first: node dari device terdaftar mengisi hostname/IP
    // otomatis dari device itu bila form mengosongkannya.
    let mut device_id = body.device_id;
    if let Some(did) = device_id {
        let Some(db) = &state.db else {
            return err_json(StatusCode::SERVICE_UNAVAILABLE, "database not connected");
        };
        let dev = sqlx::query("SELECT description, hostname FROM devices WHERE id=$1")
            .bind(did)
            .fetch_optional(db)
            .await
            .ok()
            .flatten();
        let Some(dev) = dev else {
            return err_json(StatusCode::BAD_REQUEST, format!("Device #{did} not found."));
        };
        if hostname.is_empty() {
            hostname = clean(&dev.get::<String, _>("description"), 120);
        }
        if ip.is_empty() {
            ip = clean(&dev.get::<String, _>("hostname"), 64);
        }
    }
    if let Err(resp) = validate_node_fields(&hostname, &ip, &color, &verify) {
        return resp;
    }
    let mut value = load_canonical();
    let nodes = value["nodes"].as_array().cloned().unwrap_or_default();
    if nodes.iter().any(|n| n["id"].as_str() == Some(ip.as_str())) {
        return err_json(
            StatusCode::CONFLICT,
            format!("A router with IP/id {ip} already exists in the topology."),
        );
    }
    if nodes.iter().any(|n| {
        n["hostname"]
            .as_str()
            .is_some_and(|h| h.eq_ignore_ascii_case(&hostname))
    }) {
        return err_json(
            StatusCode::CONFLICT,
            format!("A router named {hostname} already exists in the topology."),
        );
    }
    // Node manual boleh sekalian didaftarkan sebagai device
    // (tanpa poller item; SNMP/graph dilengkapi di menu Devices).
    if device_id.is_none() && body.register_device.unwrap_or(false) {
        let Some(db) = &state.db else {
            return err_json(StatusCode::SERVICE_UNAVAILABLE, "database not connected");
        };
        match sqlx::query_scalar::<_, i64>(
            "INSERT INTO devices (description, hostname) VALUES ($1,$2) RETURNING id",
        )
        .bind(&hostname)
        .bind(&ip)
        .fetch_one(db)
        .await
        {
            Ok(id) => {
                device_id = Some(id);
                audit_edit(
                    state.db.as_ref(),
                    &user,
                    "device_create",
                    &format!("{hostname} ({ip}) id={id} via topology editor"),
                )
                .await;
            }
            Err(e) => {
                return err_json(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("cannot register device: {e}"),
                );
            }
        }
    }
    // Posisi awal: form, atau tengah peta bergeser per jumlah node.
    let (x, y) = match (body.x, body.y) {
        (Some(x), Some(y)) if x.is_finite() && y.is_finite() => {
            (x.clamp(-2000.0, 4000.0), y.clamp(-2000.0, 4000.0))
        }
        _ => {
            let n = nodes.len() as f64;
            (500.0 + (n % 5.0) * 60.0, 300.0 + (n % 3.0) * 60.0)
        }
    };
    let mut node = serde_json::json!({
        "id": ip, "hostname": hostname, "ip": ip, "region": region,
        "color": color, "status": verify, "degree": 0, "x": x, "y": y,
    });
    if let Some(did) = device_id {
        node["device_id"] = serde_json::json!(did);
    }
    if !value["nodes"].is_array() {
        value["nodes"] = serde_json::json!([]);
    }
    value["nodes"].as_array_mut().expect("array").push(node);
    if let Err(msg) = save_canonical(&mut value) {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, msg);
    }
    audit_edit(
        state.db.as_ref(),
        &user,
        "topology.node_create",
        &format!("{hostname} ({ip})"),
    )
    .await;
    Json(serde_json::json!({ "ok": true, "id": ip, "device_id": device_id })).into_response()
}

pub async fn topology_node_update(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Json(body): Json<NodeIn>,
) -> Response {
    let Some(old_id) = body.id.clone().filter(|s| !s.is_empty()) else {
        return err_json(StatusCode::BAD_REQUEST, "Node id is required.");
    };
    let hostname = clean(body.hostname.as_deref().unwrap_or(""), 120);
    let ip = clean(body.ip.as_deref().unwrap_or(""), 64);
    let region = clean(body.region.as_deref().unwrap_or(""), 80);
    let color = clean(body.color.as_deref().unwrap_or("blue"), 16);
    let verify = clean(body.verify.as_deref().unwrap_or("manual"), 16);
    let mut value = load_canonical();
    let nodes = value["nodes"].as_array().cloned().unwrap_or_default();
    let Some(idx) = nodes
        .iter()
        .position(|n| n["id"].as_str() == Some(old_id.as_str()))
    else {
        return err_json(StatusCode::NOT_FOUND, format!("Router {old_id} not found."));
    };
    // Id node = IP: IP berubah berarti id ikut berubah, semua
    // referensi (link, posisi, mapping) dipindah.
    let new_id = ip.clone();
    if new_id != old_id
        && nodes
            .iter()
            .any(|n| n["id"].as_str() == Some(new_id.as_str()))
    {
        return err_json(
            StatusCode::CONFLICT,
            format!("A router with IP/id {new_id} already exists in the topology."),
        );
    }
    if nodes.iter().enumerate().any(|(i, n)| {
        i != idx
            && n["hostname"]
                .as_str()
                .is_some_and(|h| h.eq_ignore_ascii_case(&hostname))
    }) {
        return err_json(
            StatusCode::CONFLICT,
            format!("A router named {hostname} already exists in the topology."),
        );
    }
    {
        let node = &mut value["nodes"].as_array_mut().expect("array")[idx];
        node["id"] = serde_json::json!(new_id);
        node["hostname"] = serde_json::json!(hostname);
        node["ip"] = serde_json::json!(ip);
        node["region"] = serde_json::json!(region);
        node["color"] = serde_json::json!(color);
        node["status"] = serde_json::json!(verify);
        match body.device_id {
            Some(did) => node["device_id"] = serde_json::json!(did),
            None => {
                if let Some(obj) = node.as_object_mut() {
                    obj.remove("device_id");
                }
            }
        }
        if let (Some(x), Some(y)) = (body.x, body.y) {
            if x.is_finite() && y.is_finite() {
                node["x"] = serde_json::json!(x.clamp(-2000.0, 4000.0));
                node["y"] = serde_json::json!(y.clamp(-2000.0, 4000.0));
            }
        }
    }
    if new_id != old_id {
        if let Some(edges) = value["edges"].as_array_mut() {
            for e in edges.iter_mut() {
                if e["a"].as_str() == Some(old_id.as_str()) {
                    e["a"] = serde_json::json!(new_id);
                }
                if e["b"].as_str() == Some(old_id.as_str()) {
                    e["b"] = serde_json::json!(new_id);
                }
            }
        }
    }
    if let Err(msg) = save_canonical(&mut value) {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, msg);
    }
    if new_id != old_id {
        if let Some(db) = &state.db {
            rekey_node_db(db, &old_id, &new_id).await;
        }
    }
    audit_edit(
        state.db.as_ref(),
        &user,
        "topology.node_update",
        &format!("{old_id} -> {hostname} ({new_id})"),
    )
    .await;
    Json(serde_json::json!({ "ok": true, "id": new_id })).into_response()
}

/// Pindah overlay DB (posisi + mapping) saat id node berubah.
async fn rekey_node_db(db: &PgPool, old_id: &str, new_id: &str) {
    let _ = sqlx::query("UPDATE topology_node_positions SET node_id=$2 WHERE node_id=$1")
        .bind(old_id)
        .bind(new_id)
        .execute(db)
        .await;
    let rows = sqlx::query(
        "SELECT link_key, a_node, b_node, graph_a_id, graph_b_id, updated_by \
         FROM topology_link_graphs WHERE a_node=$1 OR b_node=$1",
    )
    .bind(old_id)
    .fetch_all(db)
    .await
    .unwrap_or_default();
    for r in rows {
        let old_key: String = r.get("link_key");
        let a: String = r.get("a_node");
        let b: String = r.get("b_node");
        let ga: Option<i64> = r.get("graph_a_id");
        let gb: Option<i64> = r.get("graph_b_id");
        let by: Option<i64> = r.get("updated_by");
        let na = if a == old_id { new_id.to_owned() } else { a };
        let nb = if b == old_id { new_id.to_owned() } else { b };
        // graph_a milik a_node lama; urutan key baru bisa membaliknya.
        let (key, swapped) = link_key(&na, &nb);
        let (ca, cb, cga, cgb) = if swapped {
            (nb.clone(), na.clone(), gb, ga)
        } else {
            (na.clone(), nb.clone(), ga, gb)
        };
        let _ = sqlx::query("DELETE FROM topology_link_graphs WHERE link_key=$1")
            .bind(&old_key)
            .execute(db)
            .await;
        let _ = sqlx::query(
            "INSERT INTO topology_link_graphs \
                (link_key, a_node, b_node, graph_a_id, graph_b_id, updated_by) \
             VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (link_key) DO NOTHING",
        )
        .bind(&key)
        .bind(&ca)
        .bind(&cb)
        .bind(cga)
        .bind(cgb)
        .bind(by)
        .execute(db)
        .await;
    }
}

pub async fn topology_node_delete(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Json(body): Json<NodeIn>,
) -> Response {
    let Some(id) = body.id.clone().filter(|s| !s.is_empty()) else {
        return err_json(StatusCode::BAD_REQUEST, "Node id is required.");
    };
    let mut value = load_canonical();
    let nodes = value["nodes"].as_array().cloned().unwrap_or_default();
    let Some(node) = nodes.iter().find(|n| n["id"].as_str() == Some(id.as_str())) else {
        return err_json(StatusCode::NOT_FOUND, format!("Router {id} not found."));
    };
    let hostname = node["hostname"].as_str().unwrap_or("").to_owned();
    let edges_before = value["edges"].as_array().map_or(0, Vec::len);
    if let Some(arr) = value["nodes"].as_array_mut() {
        arr.retain(|n| n["id"].as_str() != Some(id.as_str()));
    }
    if let Some(arr) = value["edges"].as_array_mut() {
        arr.retain(|e| {
            e["a"].as_str() != Some(id.as_str()) && e["b"].as_str() != Some(id.as_str())
        });
    }
    let links_removed = edges_before - value["edges"].as_array().map_or(0, Vec::len);
    if let Err(msg) = save_canonical(&mut value) {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, msg);
    }
    let mut mappings_removed = 0i64;
    if let Some(db) = &state.db {
        let _ = sqlx::query("DELETE FROM topology_node_positions WHERE node_id=$1")
            .bind(&id)
            .execute(db)
            .await;
        if let Ok(res) =
            sqlx::query("DELETE FROM topology_link_graphs WHERE a_node=$1 OR b_node=$1")
                .bind(&id)
                .execute(db)
                .await
        {
            mappings_removed = res.rows_affected() as i64;
        }
    }
    audit_edit(
        state.db.as_ref(),
        &user,
        "topology.node_delete",
        &format!("{hostname} ({id}), {links_removed} links, {mappings_removed} mappings removed"),
    )
    .await;
    Json(serde_json::json!({
        "ok": true, "links_removed": links_removed, "mappings_removed": mappings_removed,
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct LinkIn {
    pub id: Option<i64>,
    pub a: Option<String>,
    pub b: Option<String>,
    #[serde(rename = "type")]
    pub kind: Option<String>,
    pub confidence: Option<String>,
    pub note: Option<String>,
    pub interface_a: Option<String>,
    pub interface_b: Option<String>,
    pub ifindex_a: Option<i64>,
    pub ifindex_b: Option<i64>,
}

fn validate_link_fields(
    value: &serde_json::Value,
    a: &str,
    b: &str,
    kind: &str,
    confidence: &str,
    except_edge_id: Option<i64>,
) -> Result<(), Response> {
    if a.is_empty() || b.is_empty() {
        return Err(err_json(
            StatusCode::BAD_REQUEST,
            "Choose both routers for the link.",
        ));
    }
    if a == b {
        return Err(err_json(
            StatusCode::BAD_REQUEST,
            "A link cannot connect a router to itself.",
        ));
    }
    let nodes = value["nodes"].as_array().cloned().unwrap_or_default();
    for id in [a, b] {
        if !nodes.iter().any(|n| n["id"].as_str() == Some(id)) {
            return Err(err_json(
                StatusCode::BAD_REQUEST,
                format!("Router {id} is not in the topology."),
            ));
        }
    }
    if !["physical", "vlan"].contains(&kind) {
        return Err(err_json(
            StatusCode::BAD_REQUEST,
            "Link type must be physical or vlan.",
        ));
    }
    if !["ok", "low"].contains(&confidence) {
        return Err(err_json(
            StatusCode::BAD_REQUEST,
            "Confidence must be ok or low.",
        ));
    }
    let edges = value["edges"].as_array().cloned().unwrap_or_default();
    let pairs: Vec<(String, String)> = edges
        .iter()
        .map(|e| {
            (
                e["a"].as_str().unwrap_or("").to_owned(),
                e["b"].as_str().unwrap_or("").to_owned(),
            )
        })
        .collect();
    let except_idx =
        except_edge_id.and_then(|eid| edges.iter().position(|e| e["id"].as_i64() == Some(eid)));
    if duplicate_link(&pairs, a, b, except_idx) {
        return Err(err_json(
            StatusCode::CONFLICT,
            "A link between these two routers already exists.",
        ));
    }
    Ok(())
}

pub async fn topology_link_create(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Json(body): Json<LinkIn>,
) -> Response {
    let a = clean(body.a.as_deref().unwrap_or(""), 64);
    let b = clean(body.b.as_deref().unwrap_or(""), 64);
    let kind = clean(body.kind.as_deref().unwrap_or("physical"), 16);
    let confidence = clean(body.confidence.as_deref().unwrap_or("ok"), 16);
    let note = clean(body.note.as_deref().unwrap_or(""), 200);
    let mut value = load_canonical();
    if let Err(resp) = validate_link_fields(&value, &a, &b, &kind, &confidence, None) {
        return resp;
    }
    let interface_a = clean(body.interface_a.as_deref().unwrap_or(""), 80);
    let interface_b = clean(body.interface_b.as_deref().unwrap_or(""), 80);
    let next_id = value["edges"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|e| e["id"].as_i64())
                .max()
                .unwrap_or(0)
                + 1
        })
        .unwrap_or(1);
    if !value["edges"].is_array() {
        value["edges"] = serde_json::json!([]);
    }
    value["edges"]
        .as_array_mut()
        .expect("array")
        .push(serde_json::json!({
            "id": next_id, "a": a, "b": b, "type": kind,
            "confidence": confidence, "status": "active", "note": note,
            "interface_a": interface_a, "interface_b": interface_b,
            "ifindex_a": body.ifindex_a, "ifindex_b": body.ifindex_b,
        }));
    if let Err(msg) = save_canonical(&mut value) {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, msg);
    }
    let (nodes_now, _) = parse_topology();
    let (map_a, map_b) = match &state.db {
        Some(db) => {
            auto_map_link_interfaces(db, &nodes_now, &a, &b, &interface_a, &interface_b, &user)
                .await
        }
        None => (None, None),
    };
    audit_edit(
        state.db.as_ref(),
        &user,
        "topology.link_create",
        &format!("#{next_id} {a} [{interface_a}] <-> {b} [{interface_b}] ({kind})"),
    )
    .await;
    Json(serde_json::json!({
        "ok": true, "id": next_id, "graph_a_id": map_a, "graph_b_id": map_b,
    }))
    .into_response()
}

pub async fn topology_link_update(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Json(body): Json<LinkIn>,
) -> Response {
    let Some(eid) = body.id else {
        return err_json(StatusCode::BAD_REQUEST, "Link id is required.");
    };
    let a = clean(body.a.as_deref().unwrap_or(""), 64);
    let b = clean(body.b.as_deref().unwrap_or(""), 64);
    let kind = clean(body.kind.as_deref().unwrap_or("physical"), 16);
    let confidence = clean(body.confidence.as_deref().unwrap_or("ok"), 16);
    let note = clean(body.note.as_deref().unwrap_or(""), 200);
    let mut value = load_canonical();
    let edges = value["edges"].as_array().cloned().unwrap_or_default();
    let Some(idx) = edges.iter().position(|e| e["id"].as_i64() == Some(eid)) else {
        return err_json(StatusCode::NOT_FOUND, format!("Link #{eid} not found."));
    };
    if let Err(resp) = validate_link_fields(&value, &a, &b, &kind, &confidence, Some(eid)) {
        return resp;
    }
    let interface_a = clean(body.interface_a.as_deref().unwrap_or(""), 80);
    let interface_b = clean(body.interface_b.as_deref().unwrap_or(""), 80);
    let old_a = edges[idx]["a"].as_str().unwrap_or("").to_owned();
    let old_b = edges[idx]["b"].as_str().unwrap_or("").to_owned();
    let endpoints_changed = !((old_a == a && old_b == b) || (old_a == b && old_b == a));
    {
        let edge = &mut value["edges"].as_array_mut().expect("array")[idx];
        edge["a"] = serde_json::json!(a);
        edge["b"] = serde_json::json!(b);
        edge["type"] = serde_json::json!(kind);
        edge["confidence"] = serde_json::json!(confidence);
        edge["note"] = serde_json::json!(note);
        edge["interface_a"] = serde_json::json!(interface_a);
        edge["interface_b"] = serde_json::json!(interface_b);
        edge["ifindex_a"] = serde_json::json!(body.ifindex_a);
        edge["ifindex_b"] = serde_json::json!(body.ifindex_b);
    }
    if let Err(msg) = save_canonical(&mut value) {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, msg);
    }
    // Ujung berubah: mapping graph pasangan lama tidak berlaku lagi.
    let mut mapping_cleared = false;
    if endpoints_changed {
        if let Some(db) = &state.db {
            let (key, _) = link_key(&old_a, &old_b);
            if let Ok(res) = sqlx::query("DELETE FROM topology_link_graphs WHERE link_key=$1")
                .bind(&key)
                .execute(db)
                .await
            {
                mapping_cleared = res.rows_affected() > 0;
            }
        }
    }
    let (nodes_now, _) = parse_topology();
    let (map_a, map_b) = match &state.db {
        Some(db) => {
            auto_map_link_interfaces(db, &nodes_now, &a, &b, &interface_a, &interface_b, &user)
                .await
        }
        None => (None, None),
    };
    audit_edit(
        state.db.as_ref(),
        &user,
        "topology.link_update",
        &format!("#{eid} {old_a}<->{old_b} -> {a} [{interface_a}]<->{b} [{interface_b}] ({kind})"),
    )
    .await;
    Json(serde_json::json!({
        "ok": true, "mapping_cleared": mapping_cleared,
        "graph_a_id": map_a, "graph_b_id": map_b,
    }))
    .into_response()
}

pub async fn topology_link_delete(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Json(body): Json<LinkIn>,
) -> Response {
    let Some(eid) = body.id else {
        return err_json(StatusCode::BAD_REQUEST, "Link id is required.");
    };
    let mut value = load_canonical();
    let edges = value["edges"].as_array().cloned().unwrap_or_default();
    let Some(edge) = edges.iter().find(|e| e["id"].as_i64() == Some(eid)) else {
        return err_json(StatusCode::NOT_FOUND, format!("Link #{eid} not found."));
    };
    let a = edge["a"].as_str().unwrap_or("").to_owned();
    let b = edge["b"].as_str().unwrap_or("").to_owned();
    if let Some(arr) = value["edges"].as_array_mut() {
        arr.retain(|e| e["id"].as_i64() != Some(eid));
    }
    if let Err(msg) = save_canonical(&mut value) {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, msg);
    }
    let mut mapping_cleared = false;
    if let Some(db) = &state.db {
        let (key, _) = link_key(&a, &b);
        if let Ok(res) = sqlx::query("DELETE FROM topology_link_graphs WHERE link_key=$1")
            .bind(&key)
            .execute(db)
            .await
        {
            mapping_cleared = res.rows_affected() > 0;
        }
    }
    audit_edit(
        state.db.as_ref(),
        &user,
        "topology.link_delete",
        &format!("#{eid} {a} <-> {b}"),
    )
    .await;
    Json(serde_json::json!({ "ok": true, "mapping_cleared": mapping_cleared })).into_response()
}

#[derive(Deserialize)]
pub struct DeviceSearchQuery {
    pub q: Option<String>,
}

/// Cari device Bidara untuk form node (ACL client tetap berlaku).
pub async fn topology_device_search_api(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Query(q): Query<DeviceSearchQuery>,
) -> Response {
    let Some(db) = &state.db else {
        return Json(serde_json::json!({ "devices": [] })).into_response();
    };
    let acl = acl_of(&user);
    let pattern = format!("%{}%", q.q.unwrap_or_default());
    let rows = sqlx::query(
        "SELECT id, description, hostname, status, disabled FROM devices \
         WHERE (description ILIKE $1 OR hostname ILIKE $1) \
           AND ($2::bigint[] IS NULL OR id=ANY($2)) \
         ORDER BY description LIMIT 20",
    )
    .bind(&pattern)
    .bind(&acl)
    .fetch_all(db)
    .await
    .unwrap_or_default();
    let devices: Vec<serde_json::Value> = rows
        .iter()
        .map(|r| {
            serde_json::json!({
                "id": r.get::<i64, _>("id"),
                "description": r.get::<String, _>("description"),
                "hostname": r.get::<String, _>("hostname"),
                "status": match r.get::<i16, _>("status") {
                    3 => "up", 1 => "down", 2 => "recovering", _ => "unknown",
                },
                "disabled": r.get::<bool, _>("disabled"),
            })
        })
        .collect();
    Json(serde_json::json!({ "devices": devices })).into_response()
}

// ---------- Hover link: preview traffic mini ----------

/// Preview hover: satu graph traffic utama 1 jam dari interface
/// terpilih (default sisi A, klien bisa toggle A/B) + nilai current
/// kedua ujung. Belum termapping: graph kandidat auto-suggest
/// teratas ditampilkan dengan label suggested. Klien meng-cache
/// 60 dtk per link supaya hover tidak membebani DB.
pub async fn topology_link_preview_api(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Query(q): Query<LinkQuery>,
) -> Response {
    let (nodes, _) = parse_topology();
    let find = |id: &str| nodes.iter().find(|n| n.id == id).cloned();
    let (Some(na), Some(nb)) = (find(&q.a), find(&q.b)) else {
        return err_json(StatusCode::NOT_FOUND, "link node not found");
    };
    let acl = acl_of(&user);
    let mut sides = Vec::new();
    if let Some(db) = &state.db {
        let dev_a = device_for_node(db, &na).await;
        let dev_b = device_for_node(db, &nb).await;
        let (key, swapped) = link_key(&na.id, &nb.id);
        let mapping = sqlx::query(
            "SELECT graph_a_id, graph_b_id FROM topology_link_graphs WHERE link_key=$1",
        )
        .bind(&key)
        .fetch_optional(db)
        .await
        .ok()
        .flatten();
        let (mut graph_a, mut graph_b) = (None::<i64>, None::<i64>);
        if let Some(m) = &mapping {
            let ga: Option<i64> = m.get("graph_a_id");
            let gb: Option<i64> = m.get("graph_b_id");
            if swapped {
                graph_a = gb;
                graph_b = ga;
            } else {
                graph_a = ga;
                graph_b = gb;
            }
        }
        for (node, peer, dev, peer_dev, gid) in [
            (&na, &nb, &dev_a, &dev_b, graph_a),
            (&nb, &na, &dev_b, &dev_a, graph_b),
        ] {
            sides.push(preview_side(&state, &user, db, &acl, node, peer, dev, peer_dev, gid).await);
        }
    }
    Json(serde_json::json!({
        "a": { "hostname": na.hostname, "ip": na.ip },
        "b": { "hostname": nb.hostname, "ip": nb.ip },
        "can_edit": user.as_ref().is_some_and(|u| u.can("topology.edit")),
        "sides": sides,
    }))
    .into_response()
}

#[allow(clippy::too_many_arguments)]
async fn preview_side(
    state: &AppState,
    user: &Option<CurrentUser>,
    db: &PgPool,
    acl: &Option<Vec<i64>>,
    node: &Node,
    peer: &Node,
    dev: &Option<(i64, String, String)>,
    peer_dev: &Option<(i64, String, String)>,
    gid: Option<i64>,
) -> serde_json::Value {
    // ACL client: graph di luar ACL tidak ditampilkan.
    let visible = match (acl, dev) {
        (None, _) => gid,
        (Some(ids), Some((did, _, _))) if ids.contains(did) => gid,
        _ => None,
    };
    if let Some(graph_id) = visible {
        if let Some(v) = preview_graph(state, user, node, peer, graph_id, true).await {
            return v;
        }
    }
    // Belum termapping (atau di luar ACL): kandidat teratas jujur.
    let cand = candidates_for_side(
        db,
        acl,
        dev.as_ref().map(|d| d.0),
        peer,
        peer_dev.as_ref().map(|d| d.1.as_str()).unwrap_or(""),
    )
    .await;
    let top = cand.first().cloned();
    // Kandidat teratas ikut digambar sebagai graph utama hover,
    // berlabel suggested supaya tidak dikira mapping resmi.
    if let Some(c) = &top {
        if let Some(gid) = c["graph_id"].as_i64() {
            if let Some(mut v) = preview_graph(state, user, node, peer, gid, false).await {
                v["candidate"] = serde_json::json!({
                    "graph_id": c["graph_id"], "title": c["title"],
                    "interface": c["interface"], "score": c["score"],
                    "confident": confident(&cand).is_some(),
                });
                return v;
            }
        }
    }
    serde_json::json!({
        "node": node.hostname, "peer": peer.hostname,
        "mapped": false, "graph_id": null,
        "candidate": top.map(|c| serde_json::json!({
            "graph_id": c["graph_id"], "title": c["title"],
            "interface": c["interface"], "score": c["score"],
            "confident": confident(&cand).is_some(),
        })),
    })
}

/// Satu sisi preview: graph 1 jam (timestamps + 2 series pertama)
/// untuk digambar sebagai graph utama hover.
async fn preview_graph(
    state: &AppState,
    user: &Option<CurrentUser>,
    node: &Node,
    peer: &Node,
    graph_id: i64,
    mapped: bool,
) -> Option<serde_json::Value> {
    let resp = crate::fetch_graph_response(state, user, graph_id, crate::graph::range_spec("1h"))
        .await
        .ok()?;
    let series: Vec<serde_json::Value> = resp
        .series
        .iter()
        .filter(|s| s.current.is_some())
        .take(2)
        .map(|s| {
            serde_json::json!({
                "name": s.name, "current": s.current,
                "average": s.average, "maximum": s.maximum,
                "points": s.values,
            })
        })
        .collect();
    Some(serde_json::json!({
        "node": node.hostname, "peer": peer.hostname,
        "mapped": mapped, "suggested": !mapped,
        "graph_id": if mapped { Some(graph_id) } else { None },
        "title": resp.title,
        "interface": interface_label(&resp.title),
        "unit": resp.unit, "timestamps": resp.timestamps,
        "series": series,
    }))
}

// ---------- Interface router dari SNMP + data poller ----------
//
// Form link memilih interface kedua ujung dari daftar nyata router:
// walk SNMP ifTable/ifXTable memakai community device tersimpan
// (tidak pernah dikirim ke frontend), digabung graph traffic yang
// sudah dipoll Bidara (graph_id + traffic current). SNMP tidak
// terjangkau -> daftar dari data poller terakhir + keterangan jujur.
// Hasil di-cache 5 menit per device; ?refresh=1 memaksa walk ulang.

#[derive(Deserialize)]
pub struct InterfacesQuery {
    pub node: String,
    pub refresh: Option<String>,
}

fn iface_cache() -> &'static std::sync::Mutex<HashMap<i64, (std::time::Instant, serde_json::Value)>>
{
    static CACHE: std::sync::OnceLock<
        std::sync::Mutex<HashMap<i64, (std::time::Instant, serde_json::Value)>>,
    > = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

struct PollerIface {
    label: String,
    graph_id: i64,
    title: String,
    current: Vec<Option<f64>>,
}

/// Interface dari graph traffic device yang sudah dipoll + nilai
/// current dua series pertama (in/out).
async fn poller_interfaces(db: &PgPool, device_id: i64) -> Vec<PollerIface> {
    let rows = sqlx::query(
        "SELECT g.id, g.title FROM graphs g WHERE g.device_id=$1 \
         AND g.title ILIKE '%traffic%' ORDER BY g.title, g.id LIMIT 400",
    )
    .bind(device_id)
    .fetch_all(db)
    .await
    .unwrap_or_default();
    let mut out: Vec<PollerIface> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for r in rows {
        let title: String = r.get("title");
        if !seen.insert(title.to_lowercase()) {
            continue;
        }
        out.push(PollerIface {
            label: interface_label(&title),
            graph_id: r.get("id"),
            title,
            current: Vec::new(),
        });
    }
    // Nilai current: latest rate per series graph-graph itu, satu query.
    let graph_ids: Vec<i64> = out.iter().map(|p| p.graph_id).collect();
    if !graph_ids.is_empty() {
        let vals = sqlx::query(
            "SELECT gi.graph_id, l.rate FROM graph_items gi \
             CROSS JOIN LATERAL (SELECT m.rate FROM metric_samples m \
               WHERE m.series_id=gi.series_id AND m.rate IS NOT NULL \
               AND m.ts > now() - interval '7 days' \
               ORDER BY m.ts DESC LIMIT 1) l \
             WHERE gi.graph_id=ANY($1) AND gi.item_type IN (4,5,6,7,8) \
             ORDER BY gi.graph_id, gi.sequence, gi.id",
        )
        .bind(&graph_ids)
        .fetch_all(db)
        .await
        .unwrap_or_default();
        let mut by_graph: HashMap<i64, Vec<Option<f64>>> = HashMap::new();
        for v in vals {
            let entry = by_graph.entry(v.get::<i64, _>("graph_id")).or_default();
            if entry.len() < 2 {
                entry.push(v.get::<Option<f64>, _>("rate"));
            }
        }
        for p in out.iter_mut() {
            if let Some(c) = by_graph.remove(&p.graph_id) {
                p.current = c;
            }
        }
    }
    out
}

struct SnmpIface {
    if_index: i64,
    name: String,
    alias: String,
    descr: String,
    oper: Option<i64>,
    admin: Option<i64>,
    speed_mbps: Option<i64>,
}

/// Walk ifXTable/ifTable langsung ke router. Err = alasan jujur
/// (timeout/error SNMP), community tidak pernah masuk pesan/log.
async fn snmp_interfaces(db: &PgPool, device_id: i64) -> Result<Vec<SnmpIface>, String> {
    let row = sqlx::query(
        "SELECT hostname, snmp_version, snmp_port, snmp_timeout_ms FROM devices WHERE id=$1",
    )
    .bind(device_id)
    .fetch_optional(db)
    .await
    .ok()
    .flatten()
    .ok_or_else(|| "device not found".to_string())?;
    let version: i16 = row.get("snmp_version");
    if version == 0 {
        return Err("SNMP is disabled on this device".to_string());
    }

    let hostname: String = row.get("hostname");
    let port: i32 = row.get("snmp_port");
    let timeout_ms: i32 = row.get("snmp_timeout_ms");
    let addr: std::net::SocketAddr = format!("{hostname}:{port}")
        .parse()
        .map_err(|_| format!("device hostname {hostname} is not an IP address"))?;
    let target = bidara_poller::snmp::SnmpTarget {
        addr,
        version: version as u8,
        community: crate::devices::device_community(db, device_id).await,
        v3: if version == 3 {
            crate::devices::device_v3_config(db, device_id).await
        } else {
            None
        },
        timeout: std::time::Duration::from_millis(timeout_ms.clamp(500, 3000) as u64),
        retries: 1,
    };
    let walk = |base: &'static [u32]| {
        let target = target.clone();
        async move { target.walk(base).await }
    };
    let collect = async {
        let names = walk(&[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 1]).await?;
        let aliases = walk(&[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 18])
            .await
            .unwrap_or_default();
        let descrs = walk(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 2])
            .await
            .unwrap_or_default();
        let oper = walk(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 8])
            .await
            .unwrap_or_default();
        let admin = walk(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 7])
            .await
            .unwrap_or_default();
        let speed = walk(&[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 15])
            .await
            .unwrap_or_default();
        Ok::<_, String>((names, aliases, descrs, oper, admin, speed))
    };
    let (names, aliases, descrs, oper, admin, speed) =
        tokio::time::timeout(std::time::Duration::from_secs(8), collect)
            .await
            .map_err(|_| "SNMP walk timed out after 8s".to_string())??;
    let text_of = |rows: &[(Vec<u32>, bidara_poller::snmp::SnmpValue)]| {
        rows.iter()
            .filter_map(|(oid, v)| match v {
                bidara_poller::snmp::SnmpValue::OctetString(s) => {
                    oid.last().map(|idx| (*idx as i64, s.trim().to_owned()))
                }
                _ => None,
            })
            .collect::<HashMap<i64, String>>()
    };
    let int_of = |rows: &[(Vec<u32>, bidara_poller::snmp::SnmpValue)]| {
        rows.iter()
            .filter_map(|(oid, v)| {
                oid.last()
                    .and_then(|idx| v.as_f64().map(|n| (*idx as i64, n as i64)))
            })
            .collect::<HashMap<i64, i64>>()
    };
    let alias_map = text_of(&aliases);
    let descr_map = text_of(&descrs);
    let oper_map = int_of(&oper);
    let admin_map = int_of(&admin);
    let speed_map = int_of(&speed);
    let mut out: Vec<SnmpIface> = text_of(&names)
        .into_iter()
        .map(|(idx, name)| SnmpIface {
            if_index: idx,
            alias: alias_map.get(&idx).cloned().unwrap_or_default(),
            descr: descr_map.get(&idx).cloned().unwrap_or_default(),
            oper: oper_map.get(&idx).copied(),
            admin: admin_map.get(&idx).copied(),
            speed_mbps: speed_map.get(&idx).copied().filter(|s| *s > 0),
            name,
        })
        .collect();
    if out.is_empty() {
        // ifName kosong (device tua): pakai ifDescr sebagai nama.
        out = descr_map
            .into_iter()
            .map(|(idx, name)| SnmpIface {
                if_index: idx,
                alias: alias_map.get(&idx).cloned().unwrap_or_default(),
                descr: name.clone(),
                oper: oper_map.get(&idx).copied(),
                admin: admin_map.get(&idx).copied(),
                speed_mbps: speed_map.get(&idx).copied().filter(|s| *s > 0),
                name,
            })
            .collect();
    }
    out.sort_by_key(|i| i.if_index);
    Ok(out)
}

/// Cocokkan label graph poller ke nama interface SNMP: label diawali
/// nama interface (mis. "ether3.PEER" ~ "ether3") atau sama persis.
#[must_use]
pub fn iface_label_matches(label: &str, if_name: &str) -> bool {
    let l = label.trim().to_lowercase();
    let n = if_name.trim().to_lowercase();
    if n.is_empty() {
        return false;
    }
    // MikroTik ifName sering membawa alias ("ether3.PEER.ROCKET-Lite")
    // sementara label graph berhenti di nama interface-nya, jadi
    // prefix dua arah dengan pemisah diterima.
    l == n
        || l.strip_prefix(&n)
            .is_some_and(|rest| rest.starts_with(['.', '-', '_', ' ', '/']))
        || n.strip_prefix(&l)
            .is_some_and(|rest| rest.starts_with(['.', '-', '_', ' ', '/']))
}

pub async fn topology_interfaces_api(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Query(q): Query<InterfacesQuery>,
) -> Response {
    let Some(db) = &state.db else {
        return err_json(StatusCode::SERVICE_UNAVAILABLE, "database not connected");
    };
    let (nodes, edges) = parse_topology();
    let Some(node) = nodes.iter().find(|n| n.id == q.node) else {
        return err_json(
            StatusCode::NOT_FOUND,
            format!("Router {} not found.", q.node),
        );
    };
    let device = match node.device_id {
        Some(did) => {
            let row = sqlx::query("SELECT id, description, hostname FROM devices WHERE id=$1")
                .bind(did)
                .fetch_optional(db)
                .await
                .ok()
                .flatten();
            row.map(|r| {
                (
                    r.get::<i64, _>("id"),
                    r.get::<String, _>("description"),
                    r.get::<String, _>("hostname"),
                )
            })
        }
        None => device_for_node(db, node).await,
    };
    let Some((device_id, device_desc, _)) = device else {
        return Json(serde_json::json!({
            "node": node.hostname, "device_id": null, "interfaces": [],
            "source_note": "This router is not linked to a registered Device yet — \
                            link it in Edit router first, then its SNMP interfaces appear here.",
        }))
        .into_response();
    };
    if let Some(ids) = acl_of(&user) {
        if !ids.contains(&device_id) {
            return err_json(StatusCode::FORBIDDEN, "device out of scope");
        }
    }
    let refresh = q.refresh.as_deref() == Some("1");
    if !refresh {
        if let Ok(cache) = iface_cache().lock() {
            if let Some((at, value)) = cache.get(&device_id) {
                if at.elapsed() < std::time::Duration::from_secs(300) {
                    let mut value = value.clone();
                    value["cached"] = serde_json::json!(true);
                    return Json(value).into_response();
                }
            }
        }
    }
    let poller = poller_interfaces(db, device_id).await;
    let snmp = snmp_interfaces(db, device_id).await;
    // Interface yang sudah dipakai link lain dari node ini.
    let mut used: HashMap<String, i64> = HashMap::new();
    for e in &edges {
        if e.a == node.id && !e.interface_a.is_empty() {
            used.insert(e.interface_a.to_lowercase(), e.id);
        }
        if e.b == node.id && !e.interface_b.is_empty() {
            used.insert(e.interface_b.to_lowercase(), e.id);
        }
    }
    let (interfaces, source_note) = match &snmp {
        Ok(list) if !list.is_empty() => {
            let items: Vec<serde_json::Value> = list
                .iter()
                .map(|i| {
                    let graph = poller
                        .iter()
                        .find(|p| iface_label_matches(&p.label, &i.name));
                    serde_json::json!({
                        "if_index": i.if_index, "name": i.name,
                        "alias": i.alias, "descr": i.descr,
                        "oper_status": match i.oper { Some(1) => "up", Some(2) => "down", _ => "unknown" },
                        "admin_status": match i.admin { Some(1) => "up", Some(2) => "down", _ => "unknown" },
                        "speed_mbps": i.speed_mbps,
                        "graph_id": graph.map(|g| g.graph_id),
                        "graph_title": graph.map(|g| g.title.clone()),
                        "current": graph.map(|g| g.current.clone()).unwrap_or_default(),
                        "used_by_link": used.get(&i.name.to_lowercase()),
                        "source": if graph.is_some() { "snmp+poller" } else { "snmp" },
                    })
                })
                .collect();
            (
                items,
                format!(
                    "Interfaces from live SNMP walk of device #{device_id} ({device_desc}), \
                     matched to Bidara traffic graphs where available."
                ),
            )
        }
        Ok(_) => (
            poller.iter().map(|p| poller_iface_json(p, &used)).collect(),
            "SNMP answered but returned no interfaces — showing interfaces from poller data."
                .to_string(),
        ),
        Err(reason) => (
            poller.iter().map(|p| poller_iface_json(p, &used)).collect(),
            format!("SNMP unreachable ({reason}) — showing interfaces from the last poller data."),
        ),
    };
    let value = serde_json::json!({
        "node": node.hostname, "device_id": device_id,
        "device_description": device_desc,
        "interfaces": interfaces, "source_note": source_note,
        "cached": false,
    });
    if let Ok(mut cache) = iface_cache().lock() {
        cache.insert(device_id, (std::time::Instant::now(), value.clone()));
    }
    Json(value).into_response()
}

fn poller_iface_json(p: &PollerIface, used: &HashMap<String, i64>) -> serde_json::Value {
    // Nama interface = token pertama label ("ether3.PEER" -> "ether3"
    // hanya bila label memang berpola itu; selain itu label utuh).
    let name = p
        .label
        .split([' ', '\t'])
        .next()
        .unwrap_or(&p.label)
        .to_owned();
    serde_json::json!({
        "if_index": null, "name": name, "alias": p.label, "descr": "",
        "oper_status": "unknown", "admin_status": "unknown",
        "speed_mbps": null,
        "graph_id": p.graph_id, "graph_title": p.title,
        "current": p.current,
        "used_by_link": used.get(&name.to_lowercase())
            .or_else(|| used.get(&p.label.to_lowercase())),
        "source": "poller",
    })
}

/// Graph traffic device yang cocok dengan interface terpilih.
async fn graph_for_interface(db: &PgPool, device_id: i64, iface: &str) -> Option<i64> {
    if iface.is_empty() {
        return None;
    }
    poller_interfaces(db, device_id)
        .await
        .into_iter()
        .find(|p| iface_label_matches(&p.label, iface) || p.label.eq_ignore_ascii_case(iface))
        .map(|p| p.graph_id)
}

/// Sesudah link disimpan dengan interface terpilih: mapping graph
/// pop-up/hover otomatis mengikuti interface itu.
async fn auto_map_link_interfaces(
    db: &PgPool,
    nodes: &[Node],
    a: &str,
    b: &str,
    interface_a: &str,
    interface_b: &str,
    user: &Option<CurrentUser>,
) -> (Option<i64>, Option<i64>) {
    let mut graph_a = None;
    let mut graph_b = None;
    for (id, iface, slot) in [
        (a, interface_a, &mut graph_a),
        (b, interface_b, &mut graph_b),
    ] {
        if let Some(node) = nodes.iter().find(|n| n.id == id) {
            let did = match node.device_id {
                Some(did) => Some(did),
                None => device_for_node(db, node).await.map(|d| d.0),
            };
            if let Some(did) = did {
                *slot = graph_for_interface(db, did, iface).await;
            }
        }
    }
    if graph_a.is_none() && graph_b.is_none() {
        return (None, None);
    }
    let (key, swapped) = link_key(a, b);
    let (ca, cb, ga, gb) = if swapped {
        (b, a, graph_b, graph_a)
    } else {
        (a, b, graph_a, graph_b)
    };
    let _ = sqlx::query(
        "INSERT INTO topology_link_graphs \
            (link_key, a_node, b_node, graph_a_id, graph_b_id, updated_by) \
         VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (link_key) DO UPDATE SET \
            graph_a_id=COALESCE(EXCLUDED.graph_a_id, topology_link_graphs.graph_a_id), \
            graph_b_id=COALESCE(EXCLUDED.graph_b_id, topology_link_graphs.graph_b_id), \
            updated_by=EXCLUDED.updated_by, updated_at=now()",
    )
    .bind(&key)
    .bind(ca)
    .bind(cb)
    .bind(ga)
    .bind(gb)
    .bind(user.as_ref().map(|u| u.id))
    .execute(db)
    .await;
    (graph_a, graph_b)
}

pub async fn topology_page(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Query(params): Query<HashMap<String, String>>,
) -> Html<String> {
    let simulate_down = if std::env::var("BIDARA_ALLOW_SIMULATE").is_ok_and(|v| v == "1") {
        params.get("simulate_down").cloned().unwrap_or_default()
    } else {
        String::new()
    };
    let data = topology_data(state.db.as_ref(), &user, &simulate_down).await;
    let node_count = data["nodes"].as_array().map_or(0, Vec::len);
    let edge_count = data["edges"].as_array().map_or(0, Vec::len);
    let can_edit = data["can_edit"].as_bool().unwrap_or(false);
    let sim_note = if simulate_down.is_empty() {
        String::new()
    } else {
        format!(
            "<div class=\"error\">Simulation: node {} forced DOWN for alert testing.</div>",
            esc(&simulate_down)
        )
    };
    let edit_note = if can_edit {
        "Drag routers to rearrange — positions auto-save. Use <b>Edit topology</b> to add, change or remove routers and links as the network changes. "
    } else {
        "View only for your role. "
    };
    let alarm_prefs = alarm::load_prefs(state.db.as_ref(), user.as_ref()).await;
    let mut body = String::new();
    let _ = write!(
        body,
        "<p>Network topology — {node_count} routers, {edge_count} links,          styled like the Topologi Router Turbo Space: circle size and the          number inside follow link degree, name + IP sit below each router,          every link has its own colour and number pill. Source: one canonical          JSON on the server (shared with the Space via chat sync). Status is          live from Monitor/poller, refreshed every 20 s — a <b>pulsing red          halo + DOWN badge</b> means down (fill colour itself is the Space          category). {edit_note}Scroll or pinch to zoom, drag the background          to pan, click a router for its graphs,          <b>hover a link for a traffic preview, click it for the facing-interface traffic graphs</b>.</p>\
         {sim_note}{alert}\
         <div class=\"topo-toolbar\">\
           <button type=\"button\" id=\"topo-zoom-out\" aria-label=\"Zoom out\">−</button>\
           <button type=\"button\" id=\"topo-reset-view\">Reset view</button>\
           <button type=\"button\" id=\"topo-zoom-in\" aria-label=\"Zoom in\">+</button>\
           <button type=\"button\" id=\"topo-fit\">Fit</button>\
           {reset_btn}{edit_btn}\
           <span id=\"topo-save-state\" class=\"topo-save-state\"></span>\
           <span class=\"topo-hint\">Drag router = move · drag background = pan · wheel/pinch = zoom · hover link = traffic preview · click link = interface graphs</span>\
         </div>\
         {editor_panel}\
         <div class=\"topo-wrap\" id=\"topo-wrap\">\
           <svg id=\"topo-svg\" role=\"img\" aria-label=\"Network topology\"></svg>\
           <svg id=\"topo-minimap\" aria-hidden=\"true\"></svg>\
           <div id=\"topo-tip\" class=\"topo-tip\" style=\"display:none\"></div>\
           <div id=\"topo-hover\" class=\"topo-hover\" style=\"display:none\"></div>\
         </div>\
         <div class=\"topo-legend\" aria-label=\"Topology legend\">\
           <span><i class=\"dot\" style=\"background:#f97316\"></i>Special node</span>\
           <span><i class=\"dot\" style=\"background:#dc2626\"></i>Jakarta (Cyber / IDC3D)</span>\
           <span><i class=\"dot\" style=\"background:#0f766e\"></i>Hub (degree ≥ 5)</span>\
           <span><i class=\"dot\" style=\"background:#0e7490\"></i>Router (degree 2–4)</span>\
           <span><i class=\"dot\" style=\"background:#64748b\"></i>Leaf (degree 1)</span>\
           <span><i class=\"ring-unverified\"></i>Unverified</span>\
           <span><i class=\"dot dot-down\"></i>Down (pulsing halo + DOWN badge)</span>\
           <span>Number in circle = link degree · pill on link = link number</span>\
         </div>\
         <div id=\"topo-modal\" class=\"topo-modal\" style=\"display:none\">\
           <div class=\"topo-modal-card\">\
             <div class=\"topo-modal-head\"><b id=\"topo-modal-title\">Link</b>\
             <button type=\"button\" id=\"topo-modal-close\" aria-label=\"Close\">✕ Close</button></div>\
             <div id=\"topo-modal-body\"></div>\
           </div>\
         </div>\
         <link rel=\"stylesheet\" href=\"/assets/uPlot.min.css\">\
         <script src=\"/assets/uPlot.iife.min.js\"></script>\
         <script src=\"/assets/bidara-graph.js\"></script>\
         <script>window.BIDARA_TOPOLOGY = {data_json};</script>\
         <script>{TOPOLOGY_JS}</script>",
        alert = alarm::alert_controls_html(&alarm_prefs),
        edit_btn = if can_edit {
            "<button type=\"button\" id=\"topo-edit-toggle\" aria-pressed=\"false\">✎ Edit topology</button>"
        } else {
            ""
        },
        editor_panel = if can_edit {
            "<section id=\"topo-editor\" class=\"topo-editor\" style=\"display:none\" aria-label=\"Topology editor\">\
               <div class=\"topo-editor-head\"><b>Topology editor</b>\
               <span class=\"topo-hint\">Routers come from registered Devices first; manual entry is the fallback. Changes save to the canonical topology JSON and are audit-logged. In edit mode, clicking a router or link opens its form.</span></div>\
               <div id=\"topo-editor-msg\"></div>\
               <div class=\"topo-editor-grid\">\
                 <div class=\"topo-editor-col\">\
                   <div class=\"topo-editor-bar\"><b>Routers</b>\
                   <input type=\"search\" id=\"topo-node-search\" placeholder=\"Search router / IP…\">\
                   <button type=\"button\" id=\"topo-add-node\">+ Add router</button></div>\
                   <div id=\"topo-node-list\" class=\"topo-editor-list\"></div>\
                 </div>\
                 <div class=\"topo-editor-col\">\
                   <div class=\"topo-editor-bar\"><b>Links</b>\
                   <input type=\"search\" id=\"topo-link-search\" placeholder=\"Search link…\">\
                   <button type=\"button\" id=\"topo-add-link\">+ Add link</button></div>\
                   <div id=\"topo-link-list\" class=\"topo-editor-list\"></div>\
                 </div>\
                 <div class=\"topo-editor-col topo-editor-formcol\">\
                   <div id=\"topo-editor-form\"><p class=\"topo-hint\">Pick <b>Add router</b>, <b>Add link</b>, or Edit on a row — the form appears here.</p></div>\
                 </div>\
               </div>\
             </section>"
        } else {
            ""
        },
        reset_btn = if can_edit {
            "<button type=\"button\" id=\"topo-reset\">Reset layout</button>"
        } else {
            ""
        },
        data_json = data.to_string().replace("</", "<\\/"),
    );
    page("Topologi", "Topologi", user_of(&user), &body)
}

const TOPOLOGY_JS: &str = include_str!("../../../assets/bidara-topology.js");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interface_label_extracts_after_traffic() {
        assert_eq!(
            interface_label("Core Router - Traffic - xe2.112 500M BLIP"),
            "xe2.112 500M BLIP"
        );
        assert_eq!(interface_label("Host - ether3"), "ether3");
    }

    #[test]
    fn candidate_score_prefers_peer_named_graph() {
        let (hit, _) = candidate_score(
            "Cyber Router - Traffic - xe2.113 1,5G Blip Lontar",
            "lontar",
            "192.0.2.9",
            "Artorius Lontar Router",
        );
        let (miss, _) = candidate_score(
            "Cyber Router - Traffic - ether3",
            "lontar",
            "192.0.2.9",
            "Artorius Lontar Router",
        );
        assert!(hit > miss + 20, "hit={hit} miss={miss}");
    }

    #[test]
    fn valid_ip_accepts_v4_v6_rejects_junk() {
        assert!(valid_ip("192.0.2.1"));
        assert!(valid_ip("2001:db8::1"));
        assert!(!valid_ip("router-1"));
        assert!(!valid_ip("999.1.1.1"));
        assert!(!valid_ip(""));
    }

    #[test]
    fn duplicate_link_is_order_free_and_except_self() {
        let edges = vec![
            ("a".to_string(), "b".to_string()),
            ("b".to_string(), "c".to_string()),
        ];
        assert!(duplicate_link(&edges, "b", "a", None));
        assert!(!duplicate_link(&edges, "a", "b", Some(0)));
        assert!(!duplicate_link(&edges, "a", "c", None));
    }

    #[test]
    fn iface_label_matches_interface_names() {
        assert!(iface_label_matches("ether3.PEER", "ether3"));
        assert!(iface_label_matches("xe2.112 500M", "xe2.112"));
        assert!(iface_label_matches("ether3", "Ether3"));
        assert!(!iface_label_matches("ether30.PEER", "ether3"));
        assert!(iface_label_matches(
            "ether3.PEER.ROCKET",
            "ether3.PEER.ROCKET-Lite"
        ));
        assert!(!iface_label_matches("vlan24-LIDAH", "ether5"));
        assert!(!iface_label_matches("ether3", ""));
    }

    #[test]
    fn link_key_is_order_independent() {
        assert_eq!(link_key("b", "a"), ("a|b".to_string(), true));
        assert_eq!(link_key("a", "b"), ("a|b".to_string(), false));
    }
}
