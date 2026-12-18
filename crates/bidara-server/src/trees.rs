//! Graph Trees full customize seperti Cacti 0.8.8h: CRUD tree
//! (add/rename/sort type/duplicate/delete), kelola item
//! header/host/graph bersarang, reorder naik/turun, pindah parent.
//!
//! Hierarki impor Cacti terkode di `position` (order_key: grup
//! 3-digit per level, sisa nol) dan `parent_id` kosong. Modul ini
//! menurunkan parent dari position, lalu setiap mutasi menulis
//! ulang parent_id + position dari struktur pohon sehingga urutan
//! dan hierarki impor dipertahankan persis.

use axum::extract::{Extension, Form, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use sqlx::postgres::PgPool;
use sqlx::Row;
use std::collections::HashMap;
use std::fmt::Write as _;

use crate::auth::{self, CurrentUser};
use crate::{acl_of, client_ip, esc, page, user_of, AppState};

#[derive(Clone, Debug)]
pub struct TreeItem {
    pub id: i64,
    pub parent_id: Option<i64>,
    pub title: Option<String>,
    pub graph_id: Option<i64>,
    pub device_id: Option<i64>,
    pub position: String,
    pub label: String,
    /// Device pemilik graph (untuk ACL item graph).
    pub graph_device_id: Option<i64>,
}

impl TreeItem {
    #[must_use]
    pub fn kind(&self) -> &'static str {
        if self.graph_id.is_some() {
            "Graph"
        } else if self.device_id.is_some() {
            "Host"
        } else {
            "Header"
        }
    }

    /// Device yang menentukan visibilitas ACL item ini.
    #[must_use]
    pub fn acl_device(&self) -> Option<i64> {
        self.device_id.or(self.graph_device_id)
    }
}

#[derive(Clone, Debug)]
pub struct TreeNode {
    pub item: TreeItem,
    pub children: Vec<TreeNode>,
}

#[must_use]
pub fn sort_label(sort_type: i16) -> &'static str {
    match sort_type {
        2 => "Alphabetic",
        3 => "Natural",
        _ => "Manual",
    }
}

/// Kedalaman dari order_key Cacti: grup 3-digit terakhir yang
/// bukan "000" menentukan level (1 = root).
fn position_depth(position: &str) -> usize {
    let bytes = position.as_bytes();
    let mut depth = 1;
    let mut i = 0;
    while i + 3 <= bytes.len() {
        if &bytes[i..i + 3] != b"000" {
            depth = i / 3 + 1;
        }
        i += 3;
    }
    depth
}

pub async fn load_items(db: &PgPool, tree_id: i64) -> Vec<TreeItem> {
    let rows = sqlx::query(
        "SELECT ti.id, ti.parent_id, ti.title, ti.graph_id, ti.device_id, \
                ti.position, \
                COALESCE(NULLIF(ti.title,''), g.title, d.description, \
                         '(untitled)') AS label, \
                g.device_id AS graph_device_id \
         FROM graph_tree_items ti \
         LEFT JOIN graphs g ON g.id = ti.graph_id \
         LEFT JOIN devices d ON d.id = ti.device_id \
         WHERE ti.tree_id = $1 ORDER BY ti.position, ti.id",
    )
    .bind(tree_id)
    .fetch_all(db)
    .await
    .unwrap_or_default();
    rows.iter()
        .map(|r| TreeItem {
            id: r.get("id"),
            parent_id: r.get("parent_id"),
            title: r.get("title"),
            graph_id: r.get("graph_id"),
            device_id: r.get("device_id"),
            position: r.get("position"),
            label: r.get("label"),
            graph_device_id: r.get("graph_device_id"),
        })
        .collect()
}

/// Bangun pohon dari item datar. Parent eksplisit menang; item
/// impor tanpa parent diturunkan dari order_key position.
#[must_use]
pub fn build_tree(items: &[TreeItem]) -> Vec<TreeNode> {
    // Parent efektif per item.
    let mut parent_of: HashMap<i64, Option<i64>> = HashMap::new();
    let mut stack: Vec<(usize, i64)> = Vec::new(); // (depth, id)
    for item in items {
        if let Some(pid) = item.parent_id {
            parent_of.insert(item.id, Some(pid));
            // Kedalaman untuk item berikutnya yang mengandalkan
            // position: hitung dari rantai parent yang sudah dikenal.
            let mut depth = 1;
            let mut cur = Some(pid);
            let mut guard = 0;
            while let Some(c) = cur {
                depth += 1;
                guard += 1;
                if guard > 64 {
                    break;
                }
                cur = parent_of.get(&c).copied().flatten();
            }
            stack.retain(|(d, _)| *d < depth);
            stack.push((depth, item.id));
        } else {
            let depth = position_depth(&item.position);
            stack.retain(|(d, _)| *d < depth);
            let parent = if depth > 1 {
                stack.last().map(|(_, id)| *id)
            } else {
                None
            };
            parent_of.insert(item.id, parent);
            stack.push((depth, item.id));
        }
    }
    fn attach(
        nodes: &mut Vec<TreeNode>,
        parent: Option<i64>,
        items: &[TreeItem],
        parent_of: &HashMap<i64, Option<i64>>,
        depth: usize,
    ) {
        if depth > 64 {
            return;
        }
        for item in items {
            if parent_of.get(&item.id).copied().flatten() == parent {
                let mut node = TreeNode {
                    item: item.clone(),
                    children: Vec::new(),
                };
                attach(
                    &mut node.children,
                    Some(item.id),
                    items,
                    parent_of,
                    depth + 1,
                );
                nodes.push(node);
            }
        }
    }
    let mut roots = Vec::new();
    attach(&mut roots, None, items, &parent_of, 0);
    // Item yatim (parent tidak ada di tree ini) tampil di root
    // supaya tidak hilang dari editor.
    let placed: std::collections::HashSet<i64> = {
        fn collect(nodes: &[TreeNode], out: &mut std::collections::HashSet<i64>) {
            for n in nodes {
                out.insert(n.item.id);
                collect(&n.children, out);
            }
        }
        let mut s = std::collections::HashSet::new();
        collect(&roots, &mut s);
        s
    };
    for item in items {
        if !placed.contains(&item.id) {
            roots.push(TreeNode {
                item: item.clone(),
                children: Vec::new(),
            });
        }
    }
    roots
}

/// Urutkan anak-anak sesuai sort type tree (tampilan Graphs).
pub fn sort_nodes(nodes: &mut [TreeNode], sort_type: i16) {
    if sort_type == 2 || sort_type == 3 {
        nodes.sort_by(|a, b| {
            if sort_type == 3 {
                natural_cmp(&a.item.label, &b.item.label)
            } else {
                a.item
                    .label
                    .to_lowercase()
                    .cmp(&b.item.label.to_lowercase())
            }
        });
    }
    for n in nodes {
        sort_nodes(&mut n.children, sort_type);
    }
}

/// Perbandingan natural: deretan digit dibandingkan numerik.
#[must_use]
pub fn natural_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        if a[i].is_ascii_digit() && b[j].is_ascii_digit() {
            let (mut na, mut nb) = (0u64, 0u64);
            while i < a.len() && a[i].is_ascii_digit() {
                na = na.saturating_mul(10) + u64::from(a[i] - b'0');
                i += 1;
            }
            while j < b.len() && b[j].is_ascii_digit() {
                nb = nb.saturating_mul(10) + u64::from(b[j] - b'0');
                j += 1;
            }
            match na.cmp(&nb) {
                Ordering::Equal => {}
                other => return other,
            }
        } else {
            match a[i].to_ascii_lowercase().cmp(&b[j].to_ascii_lowercase()) {
                Ordering::Equal => {
                    i += 1;
                    j += 1;
                }
                other => return other,
            }
        }
    }
    (a.len() - i).cmp(&(b.len() - j))
}

/// Tulis ulang parent_id + position dari struktur pohon.
async fn rewrite_positions(db: &PgPool, nodes: &[TreeNode]) {
    fn walk(
        nodes: &[TreeNode],
        parent: Option<i64>,
        prefix: &str,
        out: &mut Vec<(i64, Option<i64>, String)>,
    ) {
        for (idx, node) in nodes.iter().enumerate() {
            let group = format!("{:03}", idx + 1);
            let mut position = format!("{prefix}{group}");
            while position.len() < 90 {
                position.push_str("000");
            }
            out.push((node.item.id, parent, position.clone()));
            walk(
                &node.children,
                Some(node.item.id),
                &format!("{prefix}{group}"),
                out,
            );
        }
    }
    let mut updates = Vec::new();
    walk(nodes, None, "", &mut updates);
    for (id, parent, position) in updates {
        let _ = sqlx::query("UPDATE graph_tree_items SET parent_id=$2, position=$3 WHERE id=$1")
            .bind(id)
            .bind(parent)
            .bind(&position)
            .execute(db)
            .await;
    }
}

fn find_siblings_mut(
    nodes: &mut Vec<TreeNode>,
    item_id: i64,
) -> Option<(&mut Vec<TreeNode>, usize)> {
    if let Some(pos) = nodes.iter().position(|n| n.item.id == item_id) {
        return Some((nodes, pos));
    }
    for node in nodes.iter_mut() {
        if let Some(found) = find_siblings_mut(&mut node.children, item_id) {
            return Some(found);
        }
    }
    None
}

fn detach(nodes: &mut Vec<TreeNode>, item_id: i64) -> Option<TreeNode> {
    let (siblings, pos) = find_siblings_mut(nodes, item_id)?;
    Some(siblings.remove(pos))
}

fn contains_id(node: &TreeNode, item_id: i64) -> bool {
    node.item.id == item_id || node.children.iter().any(|c| contains_id(c, item_id))
}

fn insert_under(nodes: &mut Vec<TreeNode>, parent: Option<i64>, node: TreeNode) -> bool {
    match parent {
        None => {
            nodes.push(node);
            true
        }
        Some(pid) => {
            for n in nodes.iter_mut() {
                if n.item.id == pid {
                    n.children.push(node);
                    return true;
                }
                if insert_under(&mut n.children, parent, node.clone()) {
                    return true;
                }
            }
            false
        }
    }
}

fn can_manage(user: &Option<CurrentUser>) -> bool {
    user.as_ref().is_some_and(|u| u.can("graph_trees.edit"))
}

/// Tree terlihat user? Client dibatasi tree_acl; role lain semua.
fn tree_visible(user: &Option<CurrentUser>, tree_id: i64) -> bool {
    match user {
        Some(u) => match &u.tree_acl {
            None => true,
            Some(set) => set.contains(&tree_id),
        },
        None => false,
    }
}

fn forbidden(user: &Option<CurrentUser>) -> Response {
    (
        StatusCode::FORBIDDEN,
        page(
            "Graph Trees",
            "console",
            user_of(user),
            "<div class=\"error\">Graph tree not found or outside your scope.</div>",
        ),
    )
        .into_response()
}

fn redirect_msg(path: &str, msg: &str) -> Response {
    let encoded: String = msg
        .chars()
        .map(|c| match c {
            ' ' => "+".to_string(),
            c if c.is_ascii_alphanumeric() || "-_.".contains(c) => c.to_string(),
            c => format!("%{:02X}", c as u32),
        })
        .collect();
    Redirect::to(&format!("{path}?msg={encoded}")).into_response()
}

fn sort_options(selected: i16) -> String {
    let mut out = String::new();
    for (value, label) in [(1, "Manual"), (2, "Alphabetic"), (3, "Natural")] {
        let _ = write!(
            out,
            "<option value=\"{value}\"{}>{label}</option>",
            if value == selected { " selected" } else { "" }
        );
    }
    out
}

/// GET /admin/trees — daftar tree + Add (seperti Cacti).
pub async fn trees_page(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Query(params): Query<HashMap<String, String>>,
) -> Html<String> {
    let manage = can_manage(&user);
    let mut body = String::new();
    if let Some(msg) = params.get("msg") {
        let _ = write!(body, "<div class=\"notice\">{}</div>", esc(msg));
    }
    body.push_str(
        "<p>Graph trees organize graphs in the <b>graphs</b> tab. \
         Add, rename, duplicate or delete trees, and edit their \
         header / host / graph items like Cacti.</p>",
    );
    if manage {
        let _ = write!(
            body,
            "<form method=\"post\" action=\"/admin/trees\" class=\"filterbar\">\
             <label>Name <input name=\"name\" required size=\"32\"></label> \
             <label>Sort type <select name=\"sort_type\">{}</select></label> \
             <input type=\"submit\" value=\"Add Tree\"></form>",
            sort_options(1)
        );
    }
    let Some(db) = &state.db else {
        body.push_str("<p><b>Database not connected.</b></p>");
        return page("Graph Trees", "console", user_of(&user), &body);
    };
    let tree_acl: Option<Vec<i64>> = user
        .as_ref()
        .and_then(|u| u.tree_acl.as_ref().map(|s| s.iter().copied().collect()));
    let rows = sqlx::query(
        "SELECT t.id, t.name, t.sort_type, \
                (SELECT count(*) FROM graph_tree_items i WHERE i.tree_id=t.id) AS items \
         FROM graph_trees t \
         WHERE ($1::bigint[] IS NULL OR t.id=ANY($1)) \
         ORDER BY t.name LIMIT 300",
    )
    .bind(&tree_acl)
    .fetch_all(db)
    .await
    .unwrap_or_default();
    body.push_str(
        "<table class=\"data\"><tr><th>Name</th><th>ID</th><th>Items</th>\
         <th>Sort Type</th><th>Actions</th></tr>",
    );
    for r in &rows {
        let id: i64 = r.get("id");
        let _ = write!(
            body,
            "<tr><td><a href=\"/admin/trees/{id}\"><b>{}</b></a></td>\
             <td>{id}</td><td>{}</td><td>{}</td><td>",
            esc(&r.get::<String, _>("name")),
            r.get::<i64, _>("items"),
            sort_label(r.get::<i16, _>("sort_type"))
        );
        if manage {
            let _ = write!(
                body,
                "<a href=\"/admin/trees/{id}\">Edit Items</a> \
                 <form method=\"post\" action=\"/admin/trees/{id}/duplicate\" \
                  style=\"display:inline\"><input type=\"submit\" value=\"Duplicate\"></form> \
                 <form method=\"post\" action=\"/admin/trees/{id}/delete\" \
                  style=\"display:inline\" \
                  onsubmit=\"return confirm('Delete this graph tree and its items? Graphs and devices are NOT deleted.')\">\
                  <input type=\"submit\" value=\"Delete\"></form>"
            );
        } else {
            let _ = write!(body, "<a href=\"/admin/trees/{id}\">View Items</a>");
        }
        body.push_str("</td></tr>");
    }
    body.push_str("</table>");
    if rows.is_empty() {
        body.push_str("<p>No graph trees in your scope.</p>");
    }
    page("Graph Trees", "console", user_of(&user), &body)
}

/// POST /admin/trees — buat tree baru.
pub async fn tree_create(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    if !can_manage(&user) {
        return forbidden(&user);
    }
    let Some(db) = &state.db else {
        return redirect_msg("/admin/trees", "Database not connected");
    };
    let name = form
        .get("name")
        .map(|s| s.trim().to_owned())
        .unwrap_or_default();
    if name.is_empty() {
        return redirect_msg("/admin/trees", "Tree name is required");
    }
    let sort_type: i16 = form
        .get("sort_type")
        .and_then(|v| v.parse().ok())
        .filter(|v| (1..=3).contains(v))
        .unwrap_or(1);
    let id: Option<i64> =
        sqlx::query_scalar("INSERT INTO graph_trees (name, sort_type) VALUES ($1,$2) RETURNING id")
            .bind(&name)
            .bind(sort_type)
            .fetch_optional(db)
            .await
            .ok()
            .flatten();
    auth::audit(
        db,
        user.as_ref(),
        "",
        "graph_tree_create",
        &name,
        &client_ip(&headers),
    )
    .await;
    match id {
        Some(id) => redirect_msg(&format!("/admin/trees/{id}"), "Graph tree created"),
        None => redirect_msg("/admin/trees", "Could not create graph tree"),
    }
}

/// POST /admin/trees/{id}/save — rename + sort type.
pub async fn tree_save(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(id): Path<i64>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    if !can_manage(&user) {
        return forbidden(&user);
    }
    let Some(db) = &state.db else {
        return redirect_msg("/admin/trees", "Database not connected");
    };
    let name = form
        .get("name")
        .map(|s| s.trim().to_owned())
        .unwrap_or_default();
    if name.is_empty() {
        return redirect_msg(&format!("/admin/trees/{id}"), "Tree name is required");
    }
    let sort_type: i16 = form
        .get("sort_type")
        .and_then(|v| v.parse().ok())
        .filter(|v| (1..=3).contains(v))
        .unwrap_or(1);
    let _ = sqlx::query("UPDATE graph_trees SET name=$2, sort_type=$3 WHERE id=$1")
        .bind(id)
        .bind(&name)
        .bind(sort_type)
        .execute(db)
        .await;
    auth::audit(
        db,
        user.as_ref(),
        "",
        "graph_tree_save",
        &name,
        &client_ip(&headers),
    )
    .await;
    redirect_msg(&format!("/admin/trees/{id}"), "Graph tree saved")
}

/// POST /admin/trees/{id}/delete — item ikut, graph/device tidak.
pub async fn tree_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(id): Path<i64>,
) -> Response {
    if !can_manage(&user) {
        return forbidden(&user);
    }
    let Some(db) = &state.db else {
        return redirect_msg("/admin/trees", "Database not connected");
    };
    let name: String = sqlx::query_scalar("SELECT name FROM graph_trees WHERE id=$1")
        .bind(id)
        .fetch_optional(db)
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
    let _ = sqlx::query("DELETE FROM user_tree_acl WHERE tree_id=$1")
        .bind(id)
        .execute(db)
        .await;
    let _ = sqlx::query("DELETE FROM graph_tree_items WHERE tree_id=$1")
        .bind(id)
        .execute(db)
        .await;
    let _ = sqlx::query("DELETE FROM graph_trees WHERE id=$1")
        .bind(id)
        .execute(db)
        .await;
    auth::audit(
        db,
        user.as_ref(),
        "",
        "graph_tree_delete",
        &name,
        &client_ip(&headers),
    )
    .await;
    redirect_msg(
        "/admin/trees",
        "Graph tree deleted (graphs and devices kept)",
    )
}

/// POST /admin/trees/{id}/duplicate — salin tree + item.
pub async fn tree_duplicate(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(id): Path<i64>,
) -> Response {
    if !can_manage(&user) {
        return forbidden(&user);
    }
    let Some(db) = &state.db else {
        return redirect_msg("/admin/trees", "Database not connected");
    };
    let Some(row) = sqlx::query("SELECT name, sort_type FROM graph_trees WHERE id=$1")
        .bind(id)
        .fetch_optional(db)
        .await
        .ok()
        .flatten()
    else {
        return redirect_msg("/admin/trees", "Graph tree not found");
    };
    let name = format!("{} (copy)", row.get::<String, _>("name"));
    let new_id: Option<i64> =
        sqlx::query_scalar("INSERT INTO graph_trees (name, sort_type) VALUES ($1,$2) RETURNING id")
            .bind(&name)
            .bind(row.get::<i16, _>("sort_type"))
            .fetch_optional(db)
            .await
            .ok()
            .flatten();
    let Some(new_id) = new_id else {
        return redirect_msg("/admin/trees", "Could not duplicate graph tree");
    };
    let items = load_items(db, id).await;
    let nodes = build_tree(&items);
    let mut id_map: HashMap<i64, i64> = HashMap::new();
    // Sisipkan datar dulu (parent menyusul via rewrite posisi).
    for item in &items {
        let copied: Option<i64> = sqlx::query_scalar(
            "INSERT INTO graph_tree_items (tree_id, title, graph_id, device_id, position) \
             VALUES ($1,$2,$3,$4,$5) RETURNING id",
        )
        .bind(new_id)
        .bind(&item.title)
        .bind(item.graph_id)
        .bind(item.device_id)
        .bind(&item.position)
        .fetch_optional(db)
        .await
        .ok()
        .flatten();
        if let Some(copied) = copied {
            id_map.insert(item.id, copied);
        }
    }
    fn remap(nodes: &[TreeNode], id_map: &HashMap<i64, i64>) -> Vec<TreeNode> {
        nodes
            .iter()
            .filter_map(|n| {
                id_map.get(&n.item.id).map(|new| {
                    let mut item = n.item.clone();
                    item.id = *new;
                    item.parent_id = None;
                    TreeNode {
                        item,
                        children: remap(&n.children, id_map),
                    }
                })
            })
            .collect()
    }
    rewrite_positions(db, &remap(&nodes, &id_map)).await;
    auth::audit(
        db,
        user.as_ref(),
        "",
        "graph_tree_duplicate",
        &name,
        &client_ip(&headers),
    )
    .await;
    redirect_msg(&format!("/admin/trees/{new_id}"), "Graph tree duplicated")
}

fn item_options(nodes: &[TreeNode], depth: usize, selected: Option<i64>, out: &mut String) {
    for node in nodes {
        let indent = "&nbsp;".repeat(depth * 4);
        let _ = write!(
            out,
            "<option value=\"{}\"{}>{indent}{} ({})</option>",
            node.item.id,
            if selected == Some(node.item.id) {
                " selected"
            } else {
                ""
            },
            esc(&node.item.label),
            node.item.kind()
        );
        item_options(&node.children, depth + 1, selected, out);
    }
}

fn render_items(
    nodes: &[TreeNode],
    depth: usize,
    tree_id: i64,
    manage: bool,
    acl: &Option<Vec<i64>>,
    body: &mut String,
) {
    for node in nodes {
        let item = &node.item;
        // Client: item device/graph di luar ACL disembunyikan
        // beserta anaknya.
        if let (Some(set), Some(dev)) = (acl, item.acl_device()) {
            if !set.contains(&dev) {
                continue;
            }
        }
        let indent = depth * 24;
        let label = match (item.graph_id, item.device_id) {
            (Some(gid), _) => format!("<a href=\"/graphs/{gid}\">{}</a>", esc(&item.label)),
            (None, Some(did)) => {
                format!(
                    "<a href=\"/graphs?device_id={did}\">{}</a>",
                    esc(&item.label)
                )
            }
            _ => format!("<b>{}</b>", esc(&item.label)),
        };
        let _ = write!(
            body,
            "<tr><td style=\"padding-left:{}px\">{label}</td><td>{}</td><td>",
            indent + 6,
            item.kind()
        );
        if manage {
            let _ = write!(
                body,
                "<form method=\"post\" action=\"/admin/trees/{tree_id}/items/{}/move\" \
                  style=\"display:inline\"><input type=\"hidden\" name=\"dir\" value=\"up\">\
                  <input type=\"submit\" value=\"↑\" title=\"Move up\"></form> \
                 <form method=\"post\" action=\"/admin/trees/{tree_id}/items/{}/move\" \
                  style=\"display:inline\"><input type=\"hidden\" name=\"dir\" value=\"down\">\
                  <input type=\"submit\" value=\"↓\" title=\"Move down\"></form> \
                 <a href=\"/admin/trees/{tree_id}?parent_id={}#add-item\">Add child</a> \
                 <form method=\"post\" action=\"/admin/trees/{tree_id}/items/{}/delete\" \
                  style=\"display:inline\" \
                  onsubmit=\"return confirm('Remove this item (and its children) from the tree? The graph/device itself is NOT deleted.')\">\
                  <input type=\"submit\" value=\"Delete\"></form>",
                item.id, item.id, item.id, item.id
            );
        }
        body.push_str("</td></tr>");
        render_items(&node.children, depth + 1, tree_id, manage, acl, body);
    }
}

/// GET /admin/trees/{id} — editor item tree.
pub async fn tree_edit_page(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(id): Path<i64>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    if !tree_visible(&user, id) {
        return forbidden(&user);
    }
    let manage = can_manage(&user);
    let Some(db) = &state.db else {
        return page(
            "Graph Tree",
            "console",
            user_of(&user),
            "<p>Database not connected.</p>",
        )
        .into_response();
    };
    let Some(row) = sqlx::query("SELECT name, sort_type FROM graph_trees WHERE id=$1")
        .bind(id)
        .fetch_optional(db)
        .await
        .ok()
        .flatten()
    else {
        return forbidden(&user);
    };
    let name: String = row.get("name");
    let sort_type: i16 = row.get("sort_type");
    let items = load_items(db, id).await;
    let nodes = build_tree(&items);
    let acl = acl_of(&user);

    let mut body = String::new();
    if let Some(msg) = params.get("msg") {
        let _ = write!(body, "<div class=\"notice\">{}</div>", esc(msg));
    }
    let _ = write!(
        body,
        "<p><a href=\"/admin/trees\">← All Graph Trees</a> | \
         <a href=\"/graphs?tree_id={id}\">Open in graphs tab</a></p>"
    );
    if manage {
        let _ = write!(
            body,
            "<form method=\"post\" action=\"/admin/trees/{id}/save\" class=\"filterbar\">\
             <label>Name <input name=\"name\" value=\"{}\" required size=\"40\"></label> \
             <label>Sort type <select name=\"sort_type\">{}</select></label> \
             <input type=\"submit\" value=\"Save Tree\"></form>\
             <p>Sort type applies to the graphs tab display; the editor \
             below always shows the manual structure.</p>",
            esc(&name),
            sort_options(sort_type)
        );
    } else {
        let _ = write!(
            body,
            "<p>Sort type: <b>{}</b> (view only)</p>",
            sort_label(sort_type)
        );
    }

    body.push_str("<table class=\"data\"><tr><th>Tree Item</th><th>Type</th><th>Actions</th></tr>");
    render_items(&nodes, 0, id, manage, &acl, &mut body);
    body.push_str("</table>");
    if items.is_empty() {
        body.push_str("<p>This tree has no items yet.</p>");
    }

    if manage {
        // Form tambah item: parent, tipe, judul, device, graph.
        let parent_sel: Option<i64> = params.get("parent_id").and_then(|v| v.parse().ok());
        let add_device: Option<i64> = params.get("add_device_id").and_then(|v| v.parse().ok());
        let graph_q = params.get("graph_q").cloned().unwrap_or_default();
        let mut parent_options = String::from("<option value=\"\">(root)</option>");
        item_options(&nodes, 0, parent_sel, &mut parent_options);

        let devices =
            sqlx::query("SELECT id, description FROM devices ORDER BY description LIMIT 500")
                .fetch_all(db)
                .await
                .unwrap_or_default();
        let mut device_options = String::from("<option value=\"\">— select host —</option>");
        for d in &devices {
            let did: i64 = d.get("id");
            let _ = write!(
                device_options,
                "<option value=\"{did}\"{}>{}</option>",
                if add_device == Some(did) {
                    " selected"
                } else {
                    ""
                },
                esc(&d.get::<String, _>("description"))
            );
        }
        // Graph: dari device terpilih, atau pencarian judul.
        let pattern = format!("%{graph_q}%");
        let graphs = sqlx::query(
            "SELECT g.id, g.title FROM graphs g \
             WHERE ($1::bigint IS NULL OR g.device_id=$1) \
               AND ($2 = '' OR g.title ILIKE $3) \
             ORDER BY g.title LIMIT 200",
        )
        .bind(add_device)
        .bind(&graph_q)
        .bind(&pattern)
        .fetch_all(db)
        .await
        .unwrap_or_default();
        let mut graph_options = String::from("<option value=\"\">— select graph —</option>");
        for g in &graphs {
            let _ = write!(
                graph_options,
                "<option value=\"{}\">{}</option>",
                g.get::<i64, _>("id"),
                esc(&g.get::<String, _>("title"))
            );
        }
        let _ = write!(
            body,
            "<h2 id=\"add-item\">Add Tree Item</h2>\
             <form method=\"get\" action=\"/admin/trees/{id}\" class=\"filterbar\">\
              <label>Host for graph list <select name=\"add_device_id\">{device_options}</select></label> \
              <label>or graph search <input name=\"graph_q\" value=\"{}\"></label> \
              <input type=\"submit\" value=\"Load Graphs\"></form>\
             <form method=\"post\" action=\"/admin/trees/{id}/items\">\
              <div class=\"row\"><label>Parent</label>\
               <select name=\"parent_id\">{parent_options}</select></div>\
              <div class=\"row\"><label>Item type</label>\
               <select name=\"item_type\">\
                <option value=\"header\">Header</option>\
                <option value=\"host\">Host</option>\
                <option value=\"graph\">Graph</option></select></div>\
              <div class=\"row\"><label>Header title</label>\
               <input name=\"title\" size=\"48\" placeholder=\"for Header items\"></div>\
              <div class=\"row\"><label>Host</label>\
               <select name=\"device_id\">{device_options}</select></div>\
              <div class=\"row\"><label>Graph</label>\
               <select name=\"graph_id\">{graph_options}</select></div>\
              <input type=\"submit\" value=\"Add Item\"></form>\
             <h2>Move Item to Another Parent</h2>\
             <form method=\"post\" action=\"/admin/trees/{id}/items/reparent\">\
              <div class=\"row\"><label>Item</label>\
               <select name=\"item_id\">{}</select></div>\
              <div class=\"row\"><label>New parent</label>\
               <select name=\"parent_id\">{parent_options}</select></div>\
              <input type=\"submit\" value=\"Move Item\"></form>",
            esc(&graph_q),
            {
                let mut opts = String::new();
                item_options(&nodes, 0, None, &mut opts);
                opts
            }
        );
    }
    page(
        &format!("Graph Tree: {name}"),
        "console",
        user_of(&user),
        &body,
    )
    .into_response()
}

/// POST /admin/trees/{id}/items — tambah header/host/graph.
pub async fn tree_item_add(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(id): Path<i64>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    if !can_manage(&user) {
        return forbidden(&user);
    }
    let Some(db) = &state.db else {
        return redirect_msg("/admin/trees", "Database not connected");
    };
    let back = format!("/admin/trees/{id}");
    let item_type = form
        .get("item_type")
        .map(String::as_str)
        .unwrap_or("header");
    let title = form
        .get("title")
        .map(|s| s.trim().to_owned())
        .unwrap_or_default();
    let device_id: Option<i64> = form.get("device_id").and_then(|v| v.parse().ok());
    let graph_id: Option<i64> = form.get("graph_id").and_then(|v| v.parse().ok());
    let parent_id: Option<i64> = form
        .get("parent_id")
        .and_then(|v| v.parse().ok())
        .filter(|p| *p > 0);
    let (title, graph_id, device_id) = match item_type {
        "host" => {
            if device_id.is_none() {
                return redirect_msg(&back, "Select a host for the Host item");
            }
            (None, None, device_id)
        }
        "graph" => {
            if graph_id.is_none() {
                return redirect_msg(&back, "Select a graph for the Graph item");
            }
            (None, graph_id, None)
        }
        _ => {
            if title.is_empty() {
                return redirect_msg(&back, "Header title is required");
            }
            (Some(title), None, None)
        }
    };
    let new_id: Option<i64> = sqlx::query_scalar(
        "INSERT INTO graph_tree_items (tree_id, parent_id, title, graph_id, device_id, position) \
         VALUES ($1,$2,$3,$4,$5,'999') RETURNING id",
    )
    .bind(id)
    .bind(parent_id)
    .bind(&title)
    .bind(graph_id)
    .bind(device_id)
    .fetch_optional(db)
    .await
    .ok()
    .flatten();
    let Some(new_id) = new_id else {
        return redirect_msg(&back, "Could not add tree item");
    };
    // Sisipkan sebagai anak terakhir parent (atau root), lalu
    // tulis ulang posisi seluruh tree.
    let items = load_items(db, id).await;
    let mut nodes = build_tree(&items);
    if let Some(node) = detach(&mut nodes, new_id) {
        if !insert_under(&mut nodes, parent_id, node.clone()) {
            nodes.push(node);
        }
    }
    rewrite_positions(db, &nodes).await;
    auth::audit(
        db,
        user.as_ref(),
        "",
        "graph_tree_item_add",
        &format!("tree {id} {item_type}"),
        &client_ip(&headers),
    )
    .await;
    redirect_msg(&back, "Tree item added")
}

/// POST /admin/trees/{id}/items/{item_id}/delete
pub async fn tree_item_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    Path((id, item_id)): Path<(i64, i64)>,
) -> Response {
    if !can_manage(&user) {
        return forbidden(&user);
    }
    let Some(db) = &state.db else {
        return redirect_msg("/admin/trees", "Database not connected");
    };
    let items = load_items(db, id).await;
    let mut nodes = build_tree(&items);
    if let Some(removed) = detach(&mut nodes, item_id) {
        fn collect(node: &TreeNode, out: &mut Vec<i64>) {
            out.push(node.item.id);
            for c in &node.children {
                collect(c, out);
            }
        }
        let mut ids = Vec::new();
        collect(&removed, &mut ids);
        let _ = sqlx::query("DELETE FROM graph_tree_items WHERE id=ANY($1)")
            .bind(&ids)
            .execute(db)
            .await;
        rewrite_positions(db, &nodes).await;
    }
    auth::audit(
        db,
        user.as_ref(),
        "",
        "graph_tree_item_delete",
        &format!("tree {id} item {item_id}"),
        &client_ip(&headers),
    )
    .await;
    redirect_msg(
        &format!("/admin/trees/{id}"),
        "Tree item removed (graph/device kept)",
    )
}

/// POST /admin/trees/{id}/items/{item_id}/move (dir=up|down)
pub async fn tree_item_move(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Path((id, item_id)): Path<(i64, i64)>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    if !can_manage(&user) {
        return forbidden(&user);
    }
    let Some(db) = &state.db else {
        return redirect_msg("/admin/trees", "Database not connected");
    };
    let items = load_items(db, id).await;
    let mut nodes = build_tree(&items);
    if let Some((siblings, pos)) = find_siblings_mut(&mut nodes, item_id) {
        match form.get("dir").map(String::as_str) {
            Some("up") if pos > 0 => siblings.swap(pos, pos - 1),
            Some("down") if pos + 1 < siblings.len() => siblings.swap(pos, pos + 1),
            _ => {}
        }
    }
    rewrite_positions(db, &nodes).await;
    redirect_msg(&format!("/admin/trees/{id}"), "Tree item moved")
}

/// POST /admin/trees/{id}/items/reparent
pub async fn tree_item_reparent(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(id): Path<i64>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    if !can_manage(&user) {
        return forbidden(&user);
    }
    let Some(db) = &state.db else {
        return redirect_msg("/admin/trees", "Database not connected");
    };
    let back = format!("/admin/trees/{id}");
    let Some(item_id) = form.get("item_id").and_then(|v| v.parse::<i64>().ok()) else {
        return redirect_msg(&back, "Select an item to move");
    };
    let parent_id: Option<i64> = form
        .get("parent_id")
        .and_then(|v| v.parse().ok())
        .filter(|p| *p > 0);
    let items = load_items(db, id).await;
    let mut nodes = build_tree(&items);
    let Some(node) = detach(&mut nodes, item_id) else {
        return redirect_msg(&back, "Tree item not found");
    };
    if let Some(pid) = parent_id {
        if contains_id(&node, pid) {
            return redirect_msg(&back, "Cannot move an item under itself or its children");
        }
    }
    if !insert_under(&mut nodes, parent_id, node.clone()) {
        nodes.push(node);
        return redirect_msg(&back, "New parent not found; item moved to root");
    }
    rewrite_positions(db, &nodes).await;
    auth::audit(
        db,
        user.as_ref(),
        "",
        "graph_tree_item_reparent",
        &format!("tree {id} item {item_id}"),
        &client_ip(&headers),
    )
    .await;
    redirect_msg(&back, "Tree item moved to new parent")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(id: i64, position: &str, title: &str) -> TreeItem {
        TreeItem {
            id,
            parent_id: None,
            title: Some(title.to_owned()),
            graph_id: None,
            device_id: None,
            position: position.to_owned(),
            label: title.to_owned(),
            graph_device_id: None,
        }
    }

    #[test]
    fn hierarchy_from_cacti_order_key() {
        // Pola impor nyata: header 035, anak 035004/035005, header 036.
        let items = vec![
            item(1, "035000000", "IForte"),
            item(2, "035004000", "graph-a"),
            item(3, "035005000", "graph-b"),
            item(4, "036000000", "IM2"),
        ];
        let nodes = build_tree(&items);
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].children.len(), 2);
        assert_eq!(nodes[0].children[1].item.id, 3);
        assert_eq!(nodes[1].children.len(), 0);
    }

    #[test]
    fn natural_sort_numeric() {
        assert_eq!(natural_cmp("vlan112", "vlan113"), std::cmp::Ordering::Less);
        assert_eq!(natural_cmp("xe2.9", "xe2.10"), std::cmp::Ordering::Less);
        assert_eq!(natural_cmp("BTS A", "bts a"), std::cmp::Ordering::Equal);
    }

    #[test]
    fn detach_and_reparent() {
        let items = vec![
            item(1, "001000000", "H1"),
            item(2, "001001000", "a"),
            item(3, "002000000", "H2"),
        ];
        let mut nodes = build_tree(&items);
        let node = detach(&mut nodes, 2).unwrap();
        assert!(insert_under(&mut nodes, Some(3), node));
        assert_eq!(nodes[1].children[0].item.id, 2);
        assert!(contains_id(&nodes[1], 2));
    }
}
