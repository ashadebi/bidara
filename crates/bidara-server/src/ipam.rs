//! IPAM lengkap: prefix/pool IPv4+IPv6 hierarchy, alokasi subnet/IP
//! ke customer/site/device/lokasi, VLAN allocation, split network
//! jadi child pool, join/merge subnet kosong kembali ke pool parent,
//! revoke alokasi -> pool kosong + auto-merge sibling kosong.
//! Tree view, utilization, search IP, RBAC ipam.view/ipam.edit, audit.

use axum::extract::{Extension, Form, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::Json;
use sqlx::postgres::PgPool;
use sqlx::Row;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::IpAddr;

use crate::auth::{self, CurrentUser};
use crate::{client_ip, esc, page, user_of, AppState};

// ---------- Net math (IPv4+IPv6, u128) ----------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Net {
    pub family: u8,
    pub addr: u128, // network address (masked); IPv4 in low 32 bits
    pub len: u8,
}

impl Net {
    fn bits(&self) -> u8 {
        if self.family == 4 { 32 } else { 128 }
    }
    fn mask(&self) -> u128 {
        let host = self.bits() - self.len;
        if host >= 128 {
            0
        } else if self.family == 4 {
            (u32::MAX << host.min(31)) as u128 & if host == 32 { 0 } else { u32::MAX as u128 }
        } else {
            u128::MAX << host
        }
    }
    pub fn parse(s: &str) -> Result<Net, String> {
        let s = s.trim();
        let (ip_s, len_s) = s
            .split_once('/')
            .ok_or_else(|| format!("CIDR harus format alamat/prefix, mis. 10.0.0.0/24: {s}"))?;
        let ip: IpAddr = ip_s.trim().parse().map_err(|_| format!("Alamat IP tidak valid: {ip_s}"))?;
        let len: u8 = len_s.trim().parse().map_err(|_| format!("Prefix length tidak valid: {len_s}"))?;
        let (family, addr) = match ip {
            IpAddr::V4(v4) => (4u8, u32::from(v4) as u128),
            IpAddr::V6(v6) => (6u8, u128::from(v6)),
        };
        let bits = if family == 4 { 32 } else { 128 };
        if len > bits {
            return Err(format!("Prefix /{len} melebihi /{bits}"));
        }
        let mut net = Net { family, addr, len };
        net.addr &= net.mask();
        Ok(net)
    }
    pub fn ip_string(addr: u128, family: u8) -> String {
        if family == 4 {
            std::net::Ipv4Addr::from(addr as u32).to_string()
        } else {
            std::net::Ipv6Addr::from(addr).to_string()
        }
    }
    pub fn cidr(&self) -> String {
        format!("{}/{}", Self::ip_string(self.addr, self.family), self.len)
    }
    fn last(&self) -> u128 {
        self.addr | !self.mask() & if self.family == 4 { u32::MAX as u128 } else { u128::MAX }
    }
    pub fn contains_net(&self, other: &Net) -> bool {
        self.family == other.family
            && self.len <= other.len
            && other.addr & self.mask() == self.addr
    }
    pub fn contains_ip(&self, ip: &IpAddr) -> bool {
        let (fam, addr) = match ip {
            IpAddr::V4(v4) => (4u8, u32::from(*v4) as u128),
            IpAddr::V6(v6) => (6u8, u128::from(*v6)),
        };
        fam == self.family && addr & self.mask() == self.addr
    }
    pub fn overlaps(&self, other: &Net) -> bool {
        self.family == other.family && self.addr <= other.last() && other.addr <= self.last()
    }
    /// Fraksi ukuran `other` terhadap self (0..1), aman IPv6.
    pub fn fraction_of(&self, other: &Net) -> f64 {
        if other.len < self.len {
            1.0
        } else {
            2f64.powi(-(i32::from(other.len) - i32::from(self.len)))
        }
    }
    pub fn size_label(&self) -> String {
        let host = self.bits() - self.len;
        if host >= 64 {
            format!("2^{host} alamat")
        } else {
            let n = 1u128 << host;
            let s = n.to_string();
            let mut out = String::new();
            for (i, c) in s.chars().enumerate() {
                if i > 0 && (s.len() - i) % 3 == 0 {
                    out.push('.');
                }
                out.push(c);
            }
            format!("{out} alamat")
        }
    }
    /// Subnet ke-`idx` hasil split ke `new_len`.
    pub fn subnet_at(&self, new_len: u8, idx: u128) -> Option<Net> {
        if new_len <= self.len || new_len > self.bits() {
            return None;
        }
        let shift = self.bits() - new_len;
        Some(Net {
            family: self.family,
            addr: self.addr + (idx << shift),
            len: new_len,
        })
    }
    pub fn split(&self, new_len: u8) -> Result<Vec<Net>, String> {
        if new_len <= self.len {
            return Err(format!("Split harus lebih kecil dari /{} (mis. /{})", self.len, self.len + 1));
        }
        if new_len > self.bits() {
            return Err(format!("Prefix maksimum /{}", self.bits()));
        }
        let count = 1u128 << (new_len - self.len);
        if count > 256 {
            return Err(format!("Split jadi {count} subnet terlalu banyak (maks 256 sekali split)"));
        }
        Ok((0..count).filter_map(|i| self.subnet_at(new_len, i)).collect())
    }
    /// Sibling bersebelahan yang bersama-sama membentuk parent /len-1.
    pub fn sibling(&self) -> Option<Net> {
        if self.len == 0 {
            return None;
        }
        let size = 1u128 << (self.bits() - self.len);
        Some(Net { addr: self.addr ^ size, ..*self })
    }
    pub fn parent_net(&self) -> Option<Net> {
        if self.len == 0 {
            return None;
        }
        let mut p = Net { len: self.len - 1, ..*self };
        p.addr &= p.mask();
        Some(p)
    }
}

// ---------- DB rows ----------

#[derive(Clone, Debug)]
pub struct Prefix {
    pub id: i64,
    pub parent_id: Option<i64>,
    pub net: Net,
    pub name: String,
    pub description: String,
    pub location: String,
    pub assigned_to: String,
    pub site: String,
    pub device_id: Option<i64>,
    pub device_name: String,
    pub vlan_id: Option<i32>,
    pub status: String,
}

#[derive(Clone, Debug)]
pub struct Address {
    pub id: i64,
    pub prefix_id: i64,
    pub ip: String,
    pub hostname: String,
    pub assigned_to: String,
    pub location: String,
    pub site: String,
    pub device_name: String,
    pub vlan_id: Option<i32>,
    pub status: String,
    pub description: String,
}

#[derive(Clone, Debug)]
pub struct Vlan {
    pub id: i64,
    pub vlan_id: i32,
    pub name: String,
    pub location: String,
    pub assigned_to: String,
    pub site: String,
    pub device_name: String,
    pub status: String,
    pub description: String,
}

async fn fetch_prefixes(db: &PgPool) -> Vec<Prefix> {
    let rows = sqlx::query(
        "SELECT p.*, coalesce(d.description,'') AS device_name FROM ipam_prefixes p \
         LEFT JOIN devices d ON d.id=p.device_id ORDER BY p.family, p.cidr",
    )
    .fetch_all(db)
    .await
    .unwrap_or_default();
    let mut out: Vec<Prefix> = rows
        .iter()
        .filter_map(|r| {
            let cidr: String = r.get("cidr");
            Some(Prefix {
                id: r.get("id"),
                parent_id: r.get("parent_id"),
                net: Net::parse(&cidr).ok()?,
                name: r.get("name"),
                description: r.get("description"),
                location: r.get("location"),
                assigned_to: r.get("assigned_to"),
                site: r.get("site"),
                device_id: r.get("device_id"),
                device_name: r.get("device_name"),
                vlan_id: r.get("vlan_id"),
                status: r.get("status"),
            })
        })
        .collect();
    out.sort_by(|a, b| {
        (a.net.family, a.net.addr, a.net.len).cmp(&(b.net.family, b.net.addr, b.net.len))
    });
    out
}

async fn fetch_addresses(db: &PgPool) -> Vec<Address> {
    let rows = sqlx::query(
        "SELECT a.*, coalesce(d.description,'') AS device_name FROM ipam_addresses a \
         LEFT JOIN devices d ON d.id=a.device_id ORDER BY a.ip",
    )
    .fetch_all(db)
    .await
    .unwrap_or_default();
    rows.iter()
        .map(|r| Address {
            id: r.get("id"),
            prefix_id: r.get("prefix_id"),
            ip: r.get("ip"),
            hostname: r.get("hostname"),
            assigned_to: r.get("assigned_to"),
            location: r.get("location"),
            site: r.get("site"),
            device_name: r.get("device_name"),
            vlan_id: r.get("vlan_id"),
            status: r.get("status"),
            description: r.get("description"),
        })
        .collect()
}

async fn fetch_vlans(db: &PgPool) -> Vec<Vlan> {
    let rows = sqlx::query(
        "SELECT v.*, coalesce(d.description,'') AS device_name FROM ipam_vlans v \
         LEFT JOIN devices d ON d.id=v.device_id ORDER BY v.vlan_id, v.site",
    )
    .fetch_all(db)
    .await
    .unwrap_or_default();
    rows.iter()
        .map(|r| Vlan {
            id: r.get("id"),
            vlan_id: r.get("vlan_id"),
            name: r.get("name"),
            location: r.get("location"),
            assigned_to: r.get("assigned_to"),
            site: r.get("site"),
            device_name: r.get("device_name"),
            status: r.get("status"),
            description: r.get("description"),
        })
        .collect()
}

fn children_of<'a>(all: &'a [Prefix], id: i64) -> Vec<&'a Prefix> {
    all.iter().filter(|p| p.parent_id == Some(id)).collect()
}

/// Utilization: fraksi terpakai (child allocated/reserved + IP teralokasi
/// langsung), fraksi tersubdivisi pool, jumlah IP teralokasi di subtree.
fn utilization(all: &[Prefix], addrs: &[Address], p: &Prefix) -> (f64, f64, usize) {
    let mut used = 0.0f64;
    let mut subdivided = 0.0f64;
    for c in children_of(all, p.id) {
        let f = p.net.fraction_of(&c.net);
        subdivided += f;
        if c.status != "pool" {
            used += f;
        } else {
            let (cu, _, _) = utilization(all, addrs, c);
            used += f * cu;
        }
    }
    let direct: Vec<&Address> = addrs.iter().filter(|a| a.prefix_id == p.id).collect();
    let addr_frac = p.net.fraction_of(&Net { len: p.net.bits(), ..p.net });
    used += direct.len() as f64 * addr_frac;
    let subtree_addrs = addrs
        .iter()
        .filter(|a| a.ip.parse::<IpAddr>().map(|ip| p.net.contains_ip(&ip)).unwrap_or(false))
        .count();
    (used.min(1.0), subdivided.min(1.0), subtree_addrs)
}

fn can_view(user: &Option<CurrentUser>) -> bool {
    user.as_ref().is_some_and(|u| u.can("ipam.view"))
}
fn can_edit(user: &Option<CurrentUser>) -> bool {
    user.as_ref().is_some_and(|u| u.can("ipam.edit"))
}
fn forbidden(user: &Option<CurrentUser>) -> Response {
    (
        StatusCode::FORBIDDEN,
        page("IPAM", "console", user_of(user), "<div class=\"error\">Role ini tidak punya permission IPAM.</div>"),
    )
        .into_response()
}
fn redirect_msg(msg: &str) -> Response {
    let enc: String = msg
        .chars()
        .map(|c| match c {
            'A'..='Z' | 'a'..='z' | '0'..='9' | '-' | '_' | '.' | '/' => c.to_string(),
            ' ' => "+".to_string(),
            _ => format!("%{:02X}", c as u32),
        })
        .collect();
    Redirect::to(&format!("/ipam?msg={enc}")).into_response()
}
fn f(form: &HashMap<String, String>, key: &str) -> String {
    form.get(key).map(|s| s.trim().to_owned()).unwrap_or_default()
}
fn f_opt_i64(form: &HashMap<String, String>, key: &str) -> Option<i64> {
    f(form, key).parse().ok()
}
fn f_opt_i32(form: &HashMap<String, String>, key: &str) -> Option<i32> {
    f(form, key).parse::<i32>().ok().filter(|v| (1..=4094).contains(v))
}
fn status_of(form: &HashMap<String, String>, default: &str) -> String {
    let s = f(form, "status");
    if ["pool", "allocated", "reserved", "free"].contains(&s.as_str()) {
        s
    } else {
        default.to_owned()
    }
}

async fn audit_ipam(db: &PgPool, user: &Option<CurrentUser>, headers: &HeaderMap, action: &str, detail: &str) {
    auth::audit(db, user.as_ref(), "", action, detail, &client_ip(headers)).await;
}

// ---------- Page ----------

fn status_badge(status: &str) -> String {
    let (bg, label) = match status {
        "allocated" => ("#dc2626", "Allocated"),
        "reserved" => ("#d97706", "Reserved"),
        "free" => ("#16a34a", "Free"),
        _ => ("#16a34a", "Pool / Free"),
    };
    format!("<span style=\"background:{bg};color:#fff;border-radius:999px;padding:2px 9px;font-size:11.5px;font-weight:700\">{label}</span>")
}

fn util_bar(used: f64) -> String {
    let pct = used * 100.0;
    let color = if pct >= 90.0 { "#dc2626" } else if pct >= 70.0 { "#d97706" } else { "#16a34a" };
    format!(
        "<div style=\"background:var(--card-2);border:1px solid var(--line);border-radius:999px;height:12px;min-width:110px;overflow:hidden\">\
         <div style=\"width:{pct:.1}%;height:100%;background:{color}\"></div></div>\
         <span style=\"font-size:12px;color:var(--ink-2)\">{pct:.1}% used</span>"
    )
}

fn who(p: &Prefix) -> String {
    let mut parts: Vec<String> = Vec::new();
    if !p.assigned_to.is_empty() {
        parts.push(format!("<b>{}</b>", esc(&p.assigned_to)));
    }
    if !p.location.is_empty() {
        parts.push(format!("📍 {}", esc(&p.location)));
    }
    if !p.site.is_empty() {
        parts.push(format!("Site {}", esc(&p.site)));
    }
    if !p.device_name.is_empty() {
        parts.push(format!("🖧 {}", esc(&p.device_name)));
    }
    if let Some(v) = p.vlan_id {
        parts.push(format!("VLAN {v}"));
    }
    if parts.is_empty() {
        "<span style=\"color:var(--ink-3)\">—</span>".to_owned()
    } else {
        parts.join(" · ")
    }
}

fn tree_html(all: &[Prefix], addrs: &[Address], parent: Option<i64>, root: bool) -> String {
    let mut kids: Vec<&Prefix> = all.iter().filter(|p| p.parent_id == parent).collect();
    kids.sort_by_key(|p| (p.net.family, p.net.addr, p.net.len));
    if kids.is_empty() {
        return String::new();
    }
    let mut html = format!("<ul class=\"gtree{}\">", if root { " gtree-root" } else { "" });
    for p in kids {
        let (used, _, naddr) = utilization(all, addrs, p);
        let _ = write!(
            html,
            "<li class=\"gtree-item\"><span class=\"gtree-node\"><span class=\"gtree-ico\">▸</span>\
             <a href=\"#prefix-{}\"><b>{}</b></a> {} <span style=\"color:var(--ink-2)\">{} · {:.1}% used · {} IP</span> {}</span>{}</li>",
            p.id,
            esc(&p.net.cidr()),
            status_badge(&p.status),
            esc(&p.name),
            used * 100.0,
            naddr,
            who(p),
            tree_html(all, addrs, Some(p.id), false)
        );
    }
    html.push_str("</ul>");
    html
}

pub async fn ipam_page(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Query(q): Query<HashMap<String, String>>,
) -> Html<String> {
    if !can_view(&user) {
        return page("IPAM", "console", user_of(&user), "<div class=\"error\">Role ini tidak punya permission ipam.view.</div>");
    }
    let edit = can_edit(&user);
    let mut body = String::new();
    if let Some(msg) = q.get("msg") {
        let _ = write!(body, "<div class=\"notice\">{}</div>", esc(msg));
    }
    let Some(db) = &state.db else {
        body.push_str("<div class=\"error\">Database not connected</div>");
        return page("IPAM", "console", user_of(&user), &body);
    };
    let prefixes = fetch_prefixes(db).await;
    let addresses = fetch_addresses(db).await;
    let vlans = fetch_vlans(db).await;
    let devices: Vec<(i64, String)> = sqlx::query("SELECT id, description FROM devices ORDER BY description LIMIT 500")
        .fetch_all(db)
        .await
        .unwrap_or_default()
        .iter()
        .map(|r| (r.get::<i64, _>("id"), r.get::<String, _>("description")))
        .collect();
    let device_opts = |selected: Option<i64>| -> String {
        let mut s = String::from("<option value=\"\">— device (opsional) —</option>");
        for (id, name) in &devices {
            let _ = write!(s, "<option value=\"{id}\"{}>{}</option>", if selected == Some(*id) { " selected" } else { "" }, esc(name));
        }
        s
    };

    // Search IP / teks
    let query = q.get("q").cloned().unwrap_or_default();
    body.push_str(
        "<form method=\"get\" action=\"/ipam\" class=\"filterbar\">\
         <b>Cari IP / prefix / customer / lokasi:</b>\
         <input name=\"q\" placeholder=\"mis. 10.10.5.23 atau nama customer\" style=\"min-width:280px\">\
         <button type=\"submit\">Search</button></form>",
    );
    if !query.is_empty() {
        let _ = write!(body, "<div class=\"panel\"><h2 style=\"margin-top:0\">Hasil cari: {}</h2>", esc(&query));
        if let Ok(ip) = query.parse::<IpAddr>() {
            let mut hits: Vec<&Prefix> = prefixes.iter().filter(|p| p.net.contains_ip(&ip)).collect();
            hits.sort_by_key(|p| std::cmp::Reverse(p.net.len));
            if hits.is_empty() {
                body.push_str("<p>IP tidak masuk prefix mana pun di IPAM (free / belum tercatat).</p>");
            }
            for p in hits {
                let _ = write!(body, "<p>↳ <b>{}</b> {} {} — {}</p>", esc(&p.net.cidr()), status_badge(&p.status), esc(&p.name), who(p));
            }
            for a in addresses.iter().filter(|a| a.ip == query) {
                let _ = write!(body, "<p>📌 IP <b>{}</b> {} untuk <b>{}</b> 📍 {} {}</p>", esc(&a.ip), status_badge(&a.status), esc(&a.assigned_to), esc(&a.location), esc(&a.hostname));
            }
        } else {
            let ql = query.to_lowercase();
            let mut n = 0;
            for p in &prefixes {
                let hay = format!("{} {} {} {} {}", p.net.cidr(), p.name, p.assigned_to, p.location, p.site).to_lowercase();
                if hay.contains(&ql) {
                    n += 1;
                    let _ = write!(body, "<p>↳ <b>{}</b> {} {} — {}</p>", esc(&p.net.cidr()), status_badge(&p.status), esc(&p.name), who(p));
                }
            }
            for a in &addresses {
                let hay = format!("{} {} {} {}", a.ip, a.assigned_to, a.location, a.hostname).to_lowercase();
                if hay.contains(&ql) {
                    n += 1;
                    let _ = write!(body, "<p>📌 IP <b>{}</b> untuk <b>{}</b> 📍 {}</p>", esc(&a.ip), esc(&a.assigned_to), esc(&a.location));
                }
            }
            if n == 0 {
                body.push_str("<p>Tidak ada hasil.</p>");
            }
        }
        body.push_str("</div>");
    }

    // KPI
    let pools = prefixes.iter().filter(|p| p.status == "pool").count();
    let alloc = prefixes.iter().filter(|p| p.status == "allocated").count();
    let _ = write!(
        body,
        "<div class=\"kpis\">\
         <div class=\"kpi\"><div class=\"k-label\">Prefix / Pool</div><div class=\"k-value\">{}</div><div class=\"k-sub\">{pools} pool/free · {alloc} allocated</div></div>\
         <div class=\"kpi\"><div class=\"k-label\">IP Teralokasi</div><div class=\"k-value\">{}</div><div class=\"k-sub\">alamat individual</div></div>\
         <div class=\"kpi\"><div class=\"k-label\">VLAN</div><div class=\"k-value\">{}</div><div class=\"k-sub\">alokasi VLAN</div></div></div>",
        prefixes.len(),
        addresses.len(),
        vlans.len()
    );

    // Split preview
    if let (Some(sid), Some(nl)) = (q.get("split_id"), q.get("new_len")) {
        if let (Ok(sid), Ok(nl)) = (sid.parse::<i64>(), nl.parse::<u8>()) {
            if let Some(p) = prefixes.iter().find(|p| p.id == sid) {
                body.push_str("<div class=\"panel\"><h2 style=\"margin-top:0\">Preview Split</h2>");
                match p.net.split(nl) {
                    Ok(children) => {
                        let _ = write!(body, "<p><b>{}</b> → {} subnet /{nl}:</p><p>", esc(&p.net.cidr()), children.len());
                        for c in children.iter().take(64) {
                            let _ = write!(body, "<code>{}</code> ", esc(&c.cidr()));
                        }
                        if children.len() > 64 {
                            let _ = write!(body, "… +{} lagi", children.len() - 64);
                        }
                        body.push_str("</p>");
                        if edit {
                            let _ = write!(
                                body,
                                "<form method=\"post\" action=\"/ipam/prefixes/{}/split\">\
                                 <input type=\"hidden\" name=\"new_len\" value=\"{nl}\">\
                                 <button type=\"submit\">Simpan Split ({} child pool)</button></form>",
                                p.id,
                                children.len()
                            );
                        }
                    }
                    Err(e) => {
                        let _ = write!(body, "<div class=\"error\">{}</div>", esc(&e));
                    }
                }
                body.push_str("</div>");
            }
        }
    }

    // Tree
    body.push_str("<div class=\"panel\"><h2 style=\"margin-top:0\">Prefix Tree <span class=\"tree-mode\">mode tree</span></h2>");
    if prefixes.is_empty() {
        body.push_str("<p>Belum ada prefix. Buat pool pertama di bawah, mis. <code>10.0.0.0/8</code> atau prefix publikmu.</p>");
    } else {
        body.push_str(&tree_html(&prefixes, &addresses, None, true));
    }
    body.push_str("</div>");

    // Create pool
    if edit {
        let _ = write!(
            body,
            "<div class=\"panel\"><h2 style=\"margin-top:0\">Tambah Prefix / Pool</h2>\
             <form method=\"post\" action=\"/ipam/prefixes\">\
             <div class=\"row\"><label>CIDR IPv4/IPv6 *</label><input name=\"cidr\" required placeholder=\"10.10.0.0/16 atau 2400:xxxx::/32\" style=\"min-width:260px\">\
             <input name=\"name\" placeholder=\"Nama pool\"></div>\
             <div class=\"row\"><label>Untuk siapa / lokasi</label><input name=\"assigned_to\" placeholder=\"Customer / owner\">\
             <input name=\"location\" placeholder=\"Lokasi\"><input name=\"site\" placeholder=\"Site\"></div>\
             <div class=\"row\"><label>Device / VLAN / status</label><select name=\"device_id\">{}</select>\
             <input name=\"vlan_id\" type=\"number\" min=\"1\" max=\"4094\" placeholder=\"VLAN id\" style=\"width:110px\">\
             <select name=\"status\"><option value=\"pool\">Pool / Free</option><option value=\"allocated\">Allocated</option><option value=\"reserved\">Reserved</option></select></div>\
             <div class=\"row\"><label>Keterangan</label><input name=\"description\" style=\"min-width:420px\" placeholder=\"Keterangan alokasi\">\
             <button type=\"submit\">Tambah Prefix</button></div></form></div>",
            device_opts(None)
        );
    }

    // Prefix table + actions
    body.push_str("<h2>Semua Prefix</h2><div style=\"overflow-x:auto\"><table class=\"data\"><tr><th>Prefix</th><th>Status</th><th>Untuk siapa · Lokasi</th><th>Utilization</th><th>Aksi</th></tr>");
    for p in &prefixes {
        let (used, subdivided, naddr) = utilization(&prefixes, &addresses, p);
        let kids = children_of(&prefixes, p.id).len();
        let _ = write!(
            body,
            "<tr id=\"prefix-{}\"><td><b>{}</b><br><span style=\"color:var(--ink-2)\">{} · {} · {} child · {} IP</span>{}</td>\
             <td>{}</td><td>{}</td><td>{}<br><span style=\"font-size:12px;color:var(--ink-2)\">{:.1}% subdivided · {:.1}% free</span></td><td>",
            p.id,
            esc(&p.net.cidr()),
            esc(&p.name),
            p.net.size_label(),
            kids,
            naddr,
            if p.description.is_empty() { String::new() } else { format!("<br><span style=\"color:var(--ink-2)\">{}</span>", esc(&p.description)) },
            status_badge(&p.status),
            who(p),
            util_bar(used),
            subdivided * 100.0,
            (1.0 - used) * 100.0
        );
        if edit {
            // Split
            let _ = write!(
                body,
                "<details><summary>✂ Split</summary><form method=\"get\" action=\"/ipam\">\
                 <input type=\"hidden\" name=\"split_id\" value=\"{}\">\
                 <input name=\"new_len\" type=\"number\" placeholder=\"ke /n\" style=\"width:80px\" required>\
                 <button type=\"submit\">Preview</button></form>\
                 <form method=\"post\" action=\"/ipam/prefixes/{}/split\">\
                 <input name=\"count\" type=\"number\" placeholder=\"atau jumlah (2/4/8…)\" style=\"width:150px\">\
                 <button type=\"submit\">Split by count</button></form></details>",
                p.id, p.id
            );
            // Allocate subnet
            let _ = write!(
                body,
                "<details><summary>➕ Allocate subnet</summary><form method=\"post\" action=\"/ipam/prefixes/{}/allocate-subnet\">\
                 <input name=\"new_len\" type=\"number\" placeholder=\"ukuran /n\" style=\"width:90px\">\
                 <input name=\"cidr\" placeholder=\"atau CIDR spesifik\" style=\"width:170px\"><br>\
                 <input name=\"assigned_to\" placeholder=\"Untuk siapa *\" required>\
                 <input name=\"location\" placeholder=\"Lokasi\"><input name=\"site\" placeholder=\"Site\"><br>\
                 <select name=\"device_id\">{}</select>\
                 <input name=\"vlan_id\" type=\"number\" min=\"1\" max=\"4094\" placeholder=\"VLAN\" style=\"width:80px\">\
                 <input name=\"description\" placeholder=\"Keterangan\">\
                 <button type=\"submit\">Allocate</button></form></details>",
                p.id,
                device_opts(p.device_id)
            );
            // Allocate IP
            let _ = write!(
                body,
                "<details><summary>📌 Allocate IP</summary><form method=\"post\" action=\"/ipam/prefixes/{}/allocate-ip\">\
                 <input name=\"ip\" placeholder=\"IP spesifik (kosong=first free)\" style=\"width:210px\">\
                 <input name=\"hostname\" placeholder=\"Hostname\"><br>\
                 <input name=\"assigned_to\" placeholder=\"Untuk siapa *\" required>\
                 <input name=\"location\" placeholder=\"Lokasi\"><input name=\"site\" placeholder=\"Site\"><br>\
                 <select name=\"device_id\">{}</select>\
                 <input name=\"vlan_id\" type=\"number\" min=\"1\" max=\"4094\" placeholder=\"VLAN\" style=\"width:80px\">\
                 <input name=\"description\" placeholder=\"Keterangan\">\
                 <button type=\"submit\">Allocate IP</button></form></details>",
                p.id,
                device_opts(p.device_id)
            );
            // Edit
            let _ = write!(
                body,
                "<details><summary>✎ Edit</summary><form method=\"post\" action=\"/ipam/prefixes/{}/edit\">\
                 <input name=\"name\" value=\"{}\" placeholder=\"Nama\">\
                 <input name=\"assigned_to\" value=\"{}\" placeholder=\"Untuk siapa\">\
                 <input name=\"location\" value=\"{}\" placeholder=\"Lokasi\">\
                 <input name=\"site\" value=\"{}\" placeholder=\"Site\"><br>\
                 <select name=\"device_id\">{}</select>\
                 <input name=\"vlan_id\" type=\"number\" min=\"1\" max=\"4094\" value=\"{}\" style=\"width:80px\">\
                 <select name=\"status\"><option value=\"pool\"{}>Pool / Free</option><option value=\"allocated\"{}>Allocated</option><option value=\"reserved\"{}>Reserved</option></select>\
                 <input name=\"description\" value=\"{}\" placeholder=\"Keterangan\">\
                 <button type=\"submit\">Save</button></form></details>",
                p.id,
                esc(&p.name),
                esc(&p.assigned_to),
                esc(&p.location),
                esc(&p.site),
                device_opts(p.device_id),
                p.vlan_id.map(|v| v.to_string()).unwrap_or_default(),
                if p.status == "pool" { " selected" } else { "" },
                if p.status == "allocated" { " selected" } else { "" },
                if p.status == "reserved" { " selected" } else { "" },
                esc(&p.description)
            );
            if p.status != "pool" {
                let _ = write!(
                    body,
                    "<form method=\"post\" action=\"/ipam/prefixes/{}/revoke\" style=\"display:inline\" \
                     onsubmit=\"return confirm('Revoke alokasi {}? Subnet kembali ke pool kosong.')\">\
                     <button type=\"submit\">↩ Revoke</button></form> ",
                    p.id,
                    esc(&p.net.cidr())
                );
            }
            let _ = write!(
                body,
                "<form method=\"post\" action=\"/ipam/prefixes/{}/join\" style=\"display:inline\" \
                 onsubmit=\"return confirm('Join/merge subnet kosong ini kembali ke pool?')\">\
                 <button type=\"submit\">⛓ Join</button></form> \
                 <form method=\"post\" action=\"/ipam/prefixes/{}/delete\" style=\"display:inline\" \
                 onsubmit=\"return confirm('Hapus prefix {}?')\"><button type=\"submit\">🗑</button></form>",
                p.id,
                p.id,
                esc(&p.net.cidr())
            );
        }
        body.push_str("</td></tr>");
    }
    body.push_str("</table></div>");

    // Addresses
    body.push_str("<h2>Alokasi IP Individual</h2><div style=\"overflow-x:auto\"><table class=\"data\"><tr><th>IP</th><th>Status</th><th>Untuk siapa · Lokasi</th><th>Keterangan</th><th>Aksi</th></tr>");
    if addresses.is_empty() {
        body.push_str("<tr><td colspan=\"5\">Belum ada alokasi IP individual.</td></tr>");
    }
    for a in &addresses {
        let mut who_parts = vec![format!("<b>{}</b>", esc(&a.assigned_to))];
        if !a.location.is_empty() { who_parts.push(format!("📍 {}", esc(&a.location))); }
        if !a.site.is_empty() { who_parts.push(format!("Site {}", esc(&a.site))); }
        if !a.device_name.is_empty() { who_parts.push(format!("🖧 {}", esc(&a.device_name))); }
        if let Some(v) = a.vlan_id { who_parts.push(format!("VLAN {v}")); }
        let _ = write!(
            body,
            "<tr><td><b>{}</b>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(&a.ip),
            if a.hostname.is_empty() { String::new() } else { format!("<br>{}", esc(&a.hostname)) },
            status_badge(&a.status),
            who_parts.join(" · "),
            esc(&a.description),
            if edit {
                format!("<form method=\"post\" action=\"/ipam/addresses/{}/revoke\" onsubmit=\"return confirm('Revoke IP {} kembali ke pool kosong?')\"><button type=\"submit\">↩ Revoke</button></form>", a.id, esc(&a.ip))
            } else {
                String::new()
            }
        );
    }
    body.push_str("</table></div>");

    // VLANs
    body.push_str("<h2>VLAN Allocation</h2>");
    if edit {
        let _ = write!(
            body,
            "<div class=\"panel\"><form method=\"post\" action=\"/ipam/vlans\">\
             <div class=\"row\"><label>VLAN id *</label><input name=\"vlan_id\" type=\"number\" min=\"1\" max=\"4094\" required style=\"width:110px\">\
             <input name=\"name\" placeholder=\"Nama VLAN\"></div>\
             <div class=\"row\"><label>Untuk siapa / lokasi</label><input name=\"assigned_to\" placeholder=\"Customer / owner\">\
             <input name=\"location\" placeholder=\"Lokasi\"><input name=\"site\" placeholder=\"Site\"></div>\
             <div class=\"row\"><label>Device / status</label><select name=\"device_id\">{}</select>\
             <select name=\"status\"><option value=\"allocated\">Allocated</option><option value=\"reserved\">Reserved</option><option value=\"free\">Free</option></select>\
             <input name=\"description\" placeholder=\"Keterangan\"><button type=\"submit\">Tambah VLAN</button></div></form></div>",
            device_opts(None)
        );
    }
    body.push_str("<div style=\"overflow-x:auto\"><table class=\"data\"><tr><th>VLAN</th><th>Status</th><th>Untuk siapa · Lokasi</th><th>Keterangan</th><th>Aksi</th></tr>");
    if vlans.is_empty() {
        body.push_str("<tr><td colspan=\"5\">Belum ada alokasi VLAN.</td></tr>");
    }
    for v in &vlans {
        let mut parts = Vec::new();
        if !v.assigned_to.is_empty() { parts.push(format!("<b>{}</b>", esc(&v.assigned_to))); }
        if !v.location.is_empty() { parts.push(format!("📍 {}", esc(&v.location))); }
        if !v.site.is_empty() { parts.push(format!("Site {}", esc(&v.site))); }
        if !v.device_name.is_empty() { parts.push(format!("🖧 {}", esc(&v.device_name))); }
        let _ = write!(
            body,
            "<tr><td><b>VLAN {}</b><br>{}</td><td>{}</td><td>{}</td><td>{}</td><td>",
            v.vlan_id,
            esc(&v.name),
            status_badge(&v.status),
            if parts.is_empty() { "—".to_owned() } else { parts.join(" · ") },
            esc(&v.description)
        );
        if edit {
            let _ = write!(
                body,
                "<details><summary>✎ Edit</summary><form method=\"post\" action=\"/ipam/vlans/{}/edit\">\
                 <input name=\"name\" value=\"{}\" placeholder=\"Nama\">\
                 <input name=\"assigned_to\" value=\"{}\" placeholder=\"Untuk siapa\">\
                 <input name=\"location\" value=\"{}\" placeholder=\"Lokasi\">\
                 <input name=\"site\" value=\"{}\" placeholder=\"Site\"><br>\
                 <select name=\"device_id\">{}</select>\
                 <select name=\"status\"><option value=\"allocated\"{}>Allocated</option><option value=\"reserved\"{}>Reserved</option><option value=\"free\"{}>Free</option></select>\
                 <input name=\"description\" value=\"{}\" placeholder=\"Keterangan\">\
                 <button type=\"submit\">Save</button></form></details>\
                 <form method=\"post\" action=\"/ipam/vlans/{}/delete\" onsubmit=\"return confirm('Hapus VLAN {}?')\"><button type=\"submit\">🗑</button></form>",
                v.id,
                esc(&v.name),
                esc(&v.assigned_to),
                esc(&v.location),
                esc(&v.site),
                device_opts(None),
                if v.status == "allocated" { " selected" } else { "" },
                if v.status == "reserved" { " selected" } else { "" },
                if v.status == "free" { " selected" } else { "" },
                esc(&v.description),
                v.id,
                v.vlan_id
            );
        }
        body.push_str("</td></tr>");
    }
    body.push_str("</table></div>");
    body.push_str("<p style=\"color:var(--ink-2);font-size:12.5px\">Split membuat child pool lebih kecil; Allocate mengambil subnet/IP kosong (first-fit); Revoke mengembalikan ke pool kosong dan auto-merge sibling kosong; Join menggabung subnet kosong bersebelahan / child kosong kembali ke parent.</p>");
    page("IPAM", "console", user_of(&user), &body)
}

// ---------- Mutations ----------

fn overlap_conflict(all: &[Prefix], net: &Net, exclude_id: Option<i64>) -> Option<String> {
    for p in all {
        if Some(p.id) == exclude_id {
            continue;
        }
        if p.net.cidr() == net.cidr() {
            return Some(format!("Prefix {} sudah ada", net.cidr()));
        }
        if p.net.overlaps(net) && !p.net.contains_net(net) && !net.contains_net(&p.net) {
            return Some(format!("{} overlap sebagian dengan {}", net.cidr(), p.net.cidr()));
        }
    }
    None
}

fn auto_parent(all: &[Prefix], net: &Net) -> Option<i64> {
    all.iter()
        .filter(|p| p.net.contains_net(net) && p.net.cidr() != net.cidr())
        .max_by_key(|p| p.net.len)
        .map(|p| p.id)
}

async fn insert_prefix(
    db: &PgPool,
    parent_id: Option<i64>,
    net: &Net,
    form: &HashMap<String, String>,
    status: &str,
    created_by: &str,
) -> Result<i64, String> {
    sqlx::query_scalar(
        "INSERT INTO ipam_prefixes (parent_id,cidr,family,prefix_len,name,description,location,assigned_to,site,device_id,vlan_id,status,created_by) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING id",
    )
    .bind(parent_id)
    .bind(net.cidr())
    .bind(i16::from(net.family))
    .bind(i16::from(net.len))
    .bind(f(form, "name"))
    .bind(f(form, "description"))
    .bind(f(form, "location"))
    .bind(f(form, "assigned_to"))
    .bind(f(form, "site"))
    .bind(f_opt_i64(form, "device_id"))
    .bind(f_opt_i32(form, "vlan_id"))
    .bind(status)
    .bind(created_by)
    .fetch_one(db)
    .await
    .map_err(|e| e.to_string())
}

pub async fn prefix_create(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    if !can_edit(&user) {
        return forbidden(&user);
    }
    let Some(db) = &state.db else { return redirect_msg("Database not connected") };
    let net = match Net::parse(&f(&form, "cidr")) {
        Ok(n) => n,
        Err(e) => return redirect_msg(&e),
    };
    let all = fetch_prefixes(db).await;
    if let Some(e) = overlap_conflict(&all, &net, None) {
        return redirect_msg(&e);
    }
    let parent = auto_parent(&all, &net);
    let status = status_of(&form, "pool");
    let by = user.as_ref().map(|u| u.username.clone()).unwrap_or_default();
    match insert_prefix(db, parent, &net, &form, &status, &by).await {
        Ok(id) => {
            // Existing contained roots become children of the new prefix.
            for p in &all {
                if net.contains_net(&p.net) && p.net.cidr() != net.cidr() {
                    let parent_net = p.parent_id.and_then(|pid| all.iter().find(|x| x.id == pid));
                    if parent_net.map(|pp| !net.contains_net(&pp.net)).unwrap_or(true) {
                        let _ = sqlx::query("UPDATE ipam_prefixes SET parent_id=$1 WHERE id=$2")
                            .bind(id)
                            .bind(p.id)
                            .execute(db)
                            .await;
                    }
                }
            }
            audit_ipam(db, &user, &headers, "ipam_prefix_create", &net.cidr()).await;
            redirect_msg(&format!("Prefix {} ditambahkan ({status})", net.cidr()))
        }
        Err(e) => redirect_msg(&format!("Gagal tambah prefix: {e}")),
    }
}

pub async fn prefix_edit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(id): Path<i64>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    if !can_edit(&user) {
        return forbidden(&user);
    }
    let Some(db) = &state.db else { return redirect_msg("Database not connected") };
    let r = sqlx::query(
        "UPDATE ipam_prefixes SET name=$1,description=$2,location=$3,assigned_to=$4,site=$5,device_id=$6,vlan_id=$7,status=$8,updated_at=now() WHERE id=$9",
    )
    .bind(f(&form, "name"))
    .bind(f(&form, "description"))
    .bind(f(&form, "location"))
    .bind(f(&form, "assigned_to"))
    .bind(f(&form, "site"))
    .bind(f_opt_i64(&form, "device_id"))
    .bind(f_opt_i32(&form, "vlan_id"))
    .bind(status_of(&form, "pool"))
    .bind(id)
    .execute(db)
    .await;
    match r {
        Ok(_) => {
            audit_ipam(db, &user, &headers, "ipam_prefix_edit", &format!("id={id}")).await;
            redirect_msg("Prefix disimpan")
        }
        Err(e) => redirect_msg(&format!("Gagal simpan: {e}")),
    }
}

pub async fn prefix_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(id): Path<i64>,
) -> Response {
    if !can_edit(&user) {
        return forbidden(&user);
    }
    let Some(db) = &state.db else { return redirect_msg("Database not connected") };
    let all = fetch_prefixes(db).await;
    let Some(p) = all.iter().find(|p| p.id == id) else { return redirect_msg("Prefix tidak ditemukan") };
    if !children_of(&all, id).is_empty() {
        return redirect_msg("Prefix masih punya child — join/hapus child dulu");
    }
    let naddr: i64 = sqlx::query_scalar("SELECT count(*) FROM ipam_addresses WHERE prefix_id=$1")
        .bind(id)
        .fetch_one(db)
        .await
        .unwrap_or(0);
    if naddr > 0 {
        return redirect_msg("Prefix masih punya alokasi IP — revoke dulu");
    }
    let cidr = p.net.cidr();
    let _ = sqlx::query("DELETE FROM ipam_prefixes WHERE id=$1").bind(id).execute(db).await;
    audit_ipam(db, &user, &headers, "ipam_prefix_delete", &cidr).await;
    redirect_msg(&format!("Prefix {cidr} dihapus, ruang kembali ke pool parent"))
}

pub async fn prefix_split(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(id): Path<i64>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    if !can_edit(&user) {
        return forbidden(&user);
    }
    let Some(db) = &state.db else { return redirect_msg("Database not connected") };
    let all = fetch_prefixes(db).await;
    let Some(p) = all.iter().find(|p| p.id == id) else { return redirect_msg("Prefix tidak ditemukan") };
    let new_len: u8 = if let Some(nl) = f(&form, "new_len").parse::<u8>().ok().filter(|v| *v > 0) {
        nl
    } else if let Some(count) = f(&form, "count").parse::<u32>().ok().filter(|v| *v >= 2) {
        if !count.is_power_of_two() {
            return redirect_msg("Jumlah split harus pangkat 2 (2,4,8,16…)");
        }
        p.net.len + count.trailing_zeros() as u8
    } else {
        return redirect_msg("Isi ukuran /n atau jumlah split");
    };
    let children = match p.net.split(new_len) {
        Ok(c) => c,
        Err(e) => return redirect_msg(&e),
    };
    for c in &children {
        if let Some(e) = overlap_conflict(&all, c, None) {
            return redirect_msg(&format!("Split ditolak: {e}"));
        }
    }
    let by = user.as_ref().map(|u| u.username.clone()).unwrap_or_default();
    let empty = HashMap::new();
    for c in &children {
        if let Err(e) = insert_prefix(db, Some(id), c, &empty, "pool", &by).await {
            return redirect_msg(&format!("Split gagal di {}: {e}", c.cidr()));
        }
    }
    audit_ipam(db, &user, &headers, "ipam_prefix_split", &format!("{} -> {} x /{new_len}", p.net.cidr(), children.len())).await;
    redirect_msg(&format!("{} di-split jadi {} child pool /{new_len}", p.net.cidr(), children.len()))
}

pub async fn allocate_subnet(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(id): Path<i64>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    if !can_edit(&user) {
        return forbidden(&user);
    }
    let Some(db) = &state.db else { return redirect_msg("Database not connected") };
    if f(&form, "assigned_to").is_empty() {
        return redirect_msg("Isi 'untuk siapa' alokasi subnet");
    }
    let all = fetch_prefixes(db).await;
    let Some(pool) = all.iter().find(|p| p.id == id) else { return redirect_msg("Pool tidak ditemukan") };
    let target: Net = if !f(&form, "cidr").is_empty() {
        match Net::parse(&f(&form, "cidr")) {
            Ok(n) if pool.net.contains_net(&n) && n.len > pool.net.len => n,
            Ok(n) => return redirect_msg(&format!("{} harus di dalam {} dan lebih kecil", n.cidr(), pool.net.cidr())),
            Err(e) => return redirect_msg(&e),
        }
    } else {
        let new_len: u8 = match f(&form, "new_len").parse() {
            Ok(v) if v > pool.net.len && v <= pool.net.bits() => v,
            _ => return redirect_msg("Isi ukuran subnet /n yang lebih kecil dari pool"),
        };
        let count = 1u128 << (new_len - pool.net.len).min(20);
        let mut found = None;
        for i in 0..count.min(4096) {
            let cand = pool.net.subnet_at(new_len, i).unwrap();
            let busy = all.iter().any(|p| {
                p.id != pool.id
                    && pool.net.contains_net(&p.net)
                    && p.net.cidr() != pool.net.cidr()
                    && p.net.overlaps(&cand)
            });
            if !busy {
                found = Some(cand);
                break;
            }
        }
        match found {
            Some(n) => n,
            None => return redirect_msg("Tidak ada subnet kosong ukuran itu di pool ini"),
        }
    };
    if let Some(e) = overlap_conflict(&all, &target, None) {
        return redirect_msg(&format!("Alokasi ditolak: {e}"));
    }
    let by = user.as_ref().map(|u| u.username.clone()).unwrap_or_default();
    let status = status_of(&form, "allocated");
    let status = if status == "pool" { "allocated".to_owned() } else { status };
    match insert_prefix(db, Some(id), &target, &form, &status, &by).await {
        Ok(_) => {
            audit_ipam(db, &user, &headers, "ipam_allocate_subnet", &format!("{} -> {}", target.cidr(), f(&form, "assigned_to"))).await;
            redirect_msg(&format!("Subnet {} dialokasikan ke {}", target.cidr(), f(&form, "assigned_to")))
        }
        Err(e) => redirect_msg(&format!("Gagal alokasi: {e}")),
    }
}

pub async fn allocate_ip(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(id): Path<i64>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    if !can_edit(&user) {
        return forbidden(&user);
    }
    let Some(db) = &state.db else { return redirect_msg("Database not connected") };
    if f(&form, "assigned_to").is_empty() {
        return redirect_msg("Isi 'untuk siapa' alokasi IP");
    }
    let all = fetch_prefixes(db).await;
    let addrs = fetch_addresses(db).await;
    let Some(pool) = all.iter().find(|p| p.id == id) else { return redirect_msg("Pool tidak ditemukan") };
    let ip: IpAddr = if !f(&form, "ip").is_empty() {
        match f(&form, "ip").parse::<IpAddr>() {
            Ok(ip) if pool.net.contains_ip(&ip) => ip,
            Ok(_) => return redirect_msg("IP di luar prefix pool ini"),
            Err(_) => return redirect_msg("Format IP tidak valid"),
        }
    } else {
        // First free: skip network/broadcast IPv4 (kecuali /31,/32).
        let start = if pool.net.family == 4 && pool.net.len <= 30 { pool.net.addr + 1 } else { pool.net.addr };
        let end = if pool.net.family == 4 && pool.net.len <= 30 { pool.net.last() - 1 } else { pool.net.last() };
        let mut found = None;
        let mut cur = start;
        let mut scanned = 0u32;
        while cur <= end && scanned < 65_536 {
            let cand = Net::ip_string(cur, pool.net.family);
            let taken = addrs.iter().any(|a| a.ip == cand)
                || all.iter().any(|p| {
                    p.id != pool.id
                        && p.status != "pool"
                        && cand.parse::<IpAddr>().map(|ip| p.net.contains_ip(&ip)).unwrap_or(false)
                });
            if !taken {
                found = cand.parse::<IpAddr>().ok();
                break;
            }
            cur += 1;
            scanned += 1;
        }
        match found {
            Some(ip) => ip,
            None => return redirect_msg("Tidak ada IP kosong di prefix ini"),
        }
    };
    if addrs.iter().any(|a| a.ip == ip.to_string()) {
        return redirect_msg(&format!("IP {ip} sudah teralokasi"));
    }
    let by = user.as_ref().map(|u| u.username.clone()).unwrap_or_default();
    let status = status_of(&form, "allocated");
    let status = if status == "pool" { "allocated".to_owned() } else { status };
    let r = sqlx::query(
        "INSERT INTO ipam_addresses (prefix_id,ip,hostname,assigned_to,location,site,device_id,vlan_id,status,description,created_by) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
    )
    .bind(id)
    .bind(ip.to_string())
    .bind(f(&form, "hostname"))
    .bind(f(&form, "assigned_to"))
    .bind(f(&form, "location"))
    .bind(f(&form, "site"))
    .bind(f_opt_i64(&form, "device_id"))
    .bind(f_opt_i32(&form, "vlan_id"))
    .bind(&status)
    .bind(f(&form, "description"))
    .bind(&by)
    .execute(db)
    .await;
    match r {
        Ok(_) => {
            audit_ipam(db, &user, &headers, "ipam_allocate_ip", &format!("{ip} -> {}", f(&form, "assigned_to"))).await;
            redirect_msg(&format!("IP {ip} dialokasikan ke {}", f(&form, "assigned_to")))
        }
        Err(e) => redirect_msg(&format!("Gagal alokasi IP: {e}")),
    }
}

/// Auto-merge: bila prefix pool kosong punya sibling pool kosong
/// bersebelahan, gabung jadi parent-nya; ulangi ke atas.
/// Return pesan hasil merge (kosong bila tidak merge).
async fn auto_merge(db: &PgPool, mut id: i64) -> String {
    let mut notes = Vec::new();
    loop {
        let all = fetch_prefixes(db).await;
        let addrs = fetch_addresses(db).await;
        let Some(p) = all.iter().find(|p| p.id == id).cloned() else { break };
        if p.status != "pool" || !children_of(&all, p.id).is_empty() || addrs.iter().any(|a| a.prefix_id == p.id) {
            break;
        }
        let Some(sib_net) = p.net.sibling() else { break };
        let Some(sib) = all
            .iter()
            .find(|x| x.net.cidr() == sib_net.cidr() && x.parent_id == p.parent_id)
            .cloned()
        else {
            break;
        };
        if sib.status != "pool" || !children_of(&all, sib.id).is_empty() || addrs.iter().any(|a| a.prefix_id == sib.id) {
            break;
        }
        let Some(merged) = p.net.parent_net() else { break };
        let parent = p.parent_id.and_then(|pid| all.iter().find(|x| x.id == pid).cloned());
        let _ = sqlx::query("DELETE FROM ipam_prefixes WHERE id IN ($1,$2)")
            .bind(p.id)
            .bind(sib.id)
            .execute(db)
            .await;
        if let Some(par) = &parent {
            if par.net.cidr() == merged.cidr() {
                notes.push(format!("{} + {} join kembali ke pool {}", p.net.cidr(), sib.net.cidr(), par.net.cidr()));
                id = par.id;
                // Parent sekarang mungkin bisa merge lagi dengan sibling-nya
                // hanya bila parent sendiri child pool kosong.
                if par.parent_id.is_none() {
                    break;
                }
                continue;
            }
        }
        let empty = HashMap::new();
        match insert_prefix(db, p.parent_id, &merged, &empty, "pool", "auto-merge").await {
            Ok(new_id) => {
                notes.push(format!("{} + {} auto-merge jadi {}", p.net.cidr(), sib.net.cidr(), merged.cidr()));
                id = new_id;
            }
            Err(_) => break,
        }
    }
    notes.join("; ")
}

pub async fn prefix_revoke(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(id): Path<i64>,
) -> Response {
    if !can_edit(&user) {
        return forbidden(&user);
    }
    let Some(db) = &state.db else { return redirect_msg("Database not connected") };
    let all = fetch_prefixes(db).await;
    let Some(p) = all.iter().find(|p| p.id == id) else { return redirect_msg("Prefix tidak ditemukan") };
    let cidr = p.net.cidr();
    let was = format!("{} ({})", p.assigned_to, p.location);
    let _ = sqlx::query(
        "UPDATE ipam_prefixes SET status='pool',assigned_to='',location='',site='',device_id=NULL,vlan_id=NULL,updated_at=now() WHERE id=$1",
    )
    .bind(id)
    .execute(db)
    .await;
    audit_ipam(db, &user, &headers, "ipam_revoke_subnet", &format!("{cidr} dari {was}")).await;
    let merged = auto_merge(db, id).await;
    if merged.is_empty() {
        redirect_msg(&format!("Alokasi {cidr} dicabut, kembali ke pool kosong"))
    } else {
        redirect_msg(&format!("Alokasi {cidr} dicabut. {merged}"))
    }
}

pub async fn prefix_join(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(id): Path<i64>,
) -> Response {
    if !can_edit(&user) {
        return forbidden(&user);
    }
    let Some(db) = &state.db else { return redirect_msg("Database not connected") };
    let all = fetch_prefixes(db).await;
    let addrs = fetch_addresses(db).await;
    let Some(p) = all.iter().find(|p| p.id == id).cloned() else { return redirect_msg("Prefix tidak ditemukan") };
    // Kasus 1: join semua child kosong kembali ke prefix ini.
    let kids = children_of(&all, id);
    if !kids.is_empty() {
        let cover: f64 = kids.iter().map(|k| p.net.fraction_of(&k.net)).sum();
        let all_free = kids.iter().all(|k| {
            k.status == "pool"
                && children_of(&all, k.id).is_empty()
                && !addrs.iter().any(|a| a.prefix_id == k.id)
        });
        if all_free && (cover - 1.0).abs() < 1e-9 {
            for k in &kids {
                let _ = sqlx::query("DELETE FROM ipam_prefixes WHERE id=$1").bind(k.id).execute(db).await;
            }
            audit_ipam(db, &user, &headers, "ipam_join_children", &p.net.cidr()).await;
            let merged = auto_merge(db, id).await;
            return redirect_msg(&format!(
                "Child kosong di-join kembali ke pool {}{}",
                p.net.cidr(),
                if merged.is_empty() { String::new() } else { format!(". {merged}") }
            ));
        }
        return redirect_msg("Join ditolak: child belum semua kosong / belum menutup penuh prefix ini");
    }
    // Kasus 2: join dengan sibling kosong bersebelahan.
    if p.status != "pool" {
        return redirect_msg("Join hanya untuk subnet pool/kosong — revoke alokasi dulu");
    }
    let merged = auto_merge(db, id).await;
    if merged.is_empty() {
        redirect_msg("Tidak ada sibling kosong bersebelahan untuk di-join")
    } else {
        audit_ipam(db, &user, &headers, "ipam_join_sibling", &merged).await;
        redirect_msg(&merged)
    }
}

pub async fn address_revoke(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(id): Path<i64>,
) -> Response {
    if !can_edit(&user) {
        return forbidden(&user);
    }
    let Some(db) = &state.db else { return redirect_msg("Database not connected") };
    let ip: Option<String> = sqlx::query_scalar("DELETE FROM ipam_addresses WHERE id=$1 RETURNING ip")
        .bind(id)
        .fetch_optional(db)
        .await
        .ok()
        .flatten();
    match ip {
        Some(ip) => {
            audit_ipam(db, &user, &headers, "ipam_revoke_ip", &ip).await;
            redirect_msg(&format!("IP {ip} dicabut, kembali ke pool kosong"))
        }
        None => redirect_msg("Alokasi IP tidak ditemukan"),
    }
}

// ---------- VLAN ----------

pub async fn vlan_create(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    if !can_edit(&user) {
        return forbidden(&user);
    }
    let Some(db) = &state.db else { return redirect_msg("Database not connected") };
    let Some(vlan_id) = f_opt_i32(&form, "vlan_id") else {
        return redirect_msg("VLAN id harus 1..4094");
    };
    let by = user.as_ref().map(|u| u.username.clone()).unwrap_or_default();
    let r = sqlx::query(
        "INSERT INTO ipam_vlans (vlan_id,name,location,assigned_to,site,device_id,status,description,created_by) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)",
    )
    .bind(vlan_id)
    .bind(f(&form, "name"))
    .bind(f(&form, "location"))
    .bind(f(&form, "assigned_to"))
    .bind(f(&form, "site"))
    .bind(f_opt_i64(&form, "device_id"))
    .bind(status_of(&form, "allocated"))
    .bind(f(&form, "description"))
    .bind(&by)
    .execute(db)
    .await;
    match r {
        Ok(_) => {
            audit_ipam(db, &user, &headers, "ipam_vlan_create", &format!("VLAN {vlan_id} site={}", f(&form, "site"))).await;
            redirect_msg(&format!("VLAN {vlan_id} ditambahkan"))
        }
        Err(e) => redirect_msg(&format!("Gagal tambah VLAN (mungkin sudah ada di site itu): {e}")),
    }
}

pub async fn vlan_edit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(id): Path<i64>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    if !can_edit(&user) {
        return forbidden(&user);
    }
    let Some(db) = &state.db else { return redirect_msg("Database not connected") };
    let r = sqlx::query(
        "UPDATE ipam_vlans SET name=$1,location=$2,assigned_to=$3,site=$4,device_id=$5,status=$6,description=$7,updated_at=now() WHERE id=$8",
    )
    .bind(f(&form, "name"))
    .bind(f(&form, "location"))
    .bind(f(&form, "assigned_to"))
    .bind(f(&form, "site"))
    .bind(f_opt_i64(&form, "device_id"))
    .bind(status_of(&form, "allocated"))
    .bind(f(&form, "description"))
    .bind(id)
    .execute(db)
    .await;
    match r {
        Ok(_) => {
            audit_ipam(db, &user, &headers, "ipam_vlan_edit", &format!("id={id}")).await;
            redirect_msg("VLAN disimpan")
        }
        Err(e) => redirect_msg(&format!("Gagal simpan VLAN: {e}")),
    }
}

pub async fn vlan_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(id): Path<i64>,
) -> Response {
    if !can_edit(&user) {
        return forbidden(&user);
    }
    let Some(db) = &state.db else { return redirect_msg("Database not connected") };
    let _ = sqlx::query("DELETE FROM ipam_vlans WHERE id=$1").bind(id).execute(db).await;
    audit_ipam(db, &user, &headers, "ipam_vlan_delete", &format!("id={id}")).await;
    redirect_msg("VLAN dihapus")
}

// ---------- JSON API (E2E / integrasi) ----------

pub async fn prefixes_api(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
) -> Response {
    if !can_view(&user) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error":"forbidden"}))).into_response();
    }
    let Some(db) = &state.db else {
        return Json(serde_json::json!({"prefixes":[],"addresses":[],"vlans":[]})).into_response();
    };
    let prefixes = fetch_prefixes(db).await;
    let addresses = fetch_addresses(db).await;
    let vlans = fetch_vlans(db).await;
    Json(serde_json::json!({
        "prefixes": prefixes.iter().map(|p| {
            let (used, subdivided, naddr) = utilization(&prefixes, &addresses, p);
            serde_json::json!({
                "id": p.id, "parent_id": p.parent_id, "cidr": p.net.cidr(),
                "family": p.net.family, "prefix_len": p.net.len, "name": p.name,
                "description": p.description, "location": p.location,
                "assigned_to": p.assigned_to, "site": p.site,
                "device_id": p.device_id, "device_name": p.device_name,
                "vlan_id": p.vlan_id, "status": p.status,
                "used_pct": (used*1000.0).round()/10.0,
                "subdivided_pct": (subdivided*1000.0).round()/10.0,
                "free_pct": ((1.0-used)*1000.0).round()/10.0,
                "ip_allocations": naddr,
            })
        }).collect::<Vec<_>>(),
        "addresses": addresses.iter().map(|a| serde_json::json!({
            "id": a.id, "prefix_id": a.prefix_id, "ip": a.ip, "hostname": a.hostname,
            "assigned_to": a.assigned_to, "location": a.location, "site": a.site,
            "vlan_id": a.vlan_id, "status": a.status, "description": a.description,
        })).collect::<Vec<_>>(),
        "vlans": vlans.iter().map(|v| serde_json::json!({
            "id": v.id, "vlan_id": v.vlan_id, "name": v.name, "location": v.location,
            "assigned_to": v.assigned_to, "site": v.site, "status": v.status,
            "description": v.description,
        })).collect::<Vec<_>>(),
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn net_parse_mask_contains_overlap() {
        let p = Net::parse("10.10.5.23/16").unwrap();
        assert_eq!(p.cidr(), "10.10.0.0/16");
        assert!(p.contains_net(&Net::parse("10.10.5.0/24").unwrap()));
        assert!(p.contains_ip(&"10.10.9.9".parse().unwrap()));
        assert!(!p.contains_ip(&"10.11.0.1".parse().unwrap()));
        assert!(Net::parse("10.0.0.0/25").unwrap().overlaps(&Net::parse("10.0.0.64/26").unwrap()));
        assert!(!Net::parse("10.0.0.0/25").unwrap().overlaps(&Net::parse("10.0.0.128/25").unwrap()));
        let v6 = Net::parse("2400:1234::1/32").unwrap();
        assert_eq!(v6.cidr(), "2400:1234::/32");
        assert!(v6.contains_ip(&"2400:1234:abcd::5".parse().unwrap()));
    }

    #[test]
    fn split_join_math() {
        let p = Net::parse("192.168.0.0/24").unwrap();
        let kids = p.split(26).unwrap();
        assert_eq!(kids.len(), 4);
        assert_eq!(kids[0].cidr(), "192.168.0.0/26");
        assert_eq!(kids[3].cidr(), "192.168.0.192/26");
        assert_eq!(kids[0].sibling().unwrap().cidr(), "192.168.0.64/26");
        assert_eq!(kids[0].parent_net().unwrap().cidr(), "192.168.0.0/25");
        assert!(p.split(24).is_err());
        assert!(p.split(33).is_err());
        let v6 = Net::parse("2001:db8::/48").unwrap();
        assert_eq!(v6.split(52).unwrap().len(), 16);
        assert_eq!(v6.fraction_of(&Net::parse("2001:db8::/52").unwrap()), 0.0625);
    }
}
