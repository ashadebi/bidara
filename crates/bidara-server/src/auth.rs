//! Auth argon2id + session + RBAC + ACL client + audit log.
//!
//! Default deny: permission tidak dikenal = ditolak. Role:
//! - admin: semua permission, semua device.
//! - support (NOC): menu operasional tertentu (default di bawah,
//!   bisa diubah admin lewat matriks), tanpa Settings/User
//!   Management/Telegram/kredensial backup kecuali diberi.
//! - client (viewer): hanya device/graph dalam ACL-nya; menu lain
//!   disembunyikan DAN API menolak (enforcement di middleware +
//!   filter query, bukan cuma sembunyi menu).

use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use sqlx::postgres::PgPool;
use sqlx::Row;
use std::collections::HashSet;
use std::io::Read as _;

use crate::secrets;

/// Semua permission yang dikenal: `<menu>.<aksi>`.
pub const PERMISSIONS: &[&str] = &[
    "console.view",
    "graphs.view",
    "monitor.view",
    "topology.view",
    "topology.edit",
    "new_graphs.view",
    "new_graphs.create",
    "graph_management.view",
    "graph_management.create",
    "graph_management.edit",
    "graph_management.delete",
    "graph_trees.view",
    "graph_trees.edit",
    "data_sources.view",
    "data_sources.edit",
    "devices.view",
    "devices.create",
    "devices.edit",
    "devices.delete",
    "mikrotik_users.view",
    "superlinks.view",
    "data_queries.view",
    "data_queries.edit",
    "data_input_methods.view",
    "data_input_methods.edit",
    "templates.view",
    "templates.edit",
    "import_export.view",
    "import_export.edit",
    "settings.view",
    "settings.edit",
    "plugin_management.view",
    "plugin_management.edit",
    "system_utilities.view",
    "user_management.view",
    "user_management.edit",
    "router_backups.view",
    "router_backups.edit",
    "router_backups.run",
    "router_backups.download",
    "telegram_settings.view",
    "telegram_settings.edit",
    "poller.view",
    "data_cleanup.view",
    "aggregate.view",
    "aggregate.create",
    "realtime.view",
    "reports.view",
    "reports.manage",
    "reports.send",
    "ipam.view",
    "ipam.edit",
    "api_tokens.manage",
];

/// Default permission per role (override di DB: role_permissions,
/// lalu user_permissions menang).
#[must_use]
pub fn role_default(role: &str, permission: &str) -> bool {
    match role {
        "admin" => PERMISSIONS.contains(&permission),
        "support" => matches!(
            permission,
            "console.view"
                | "graphs.view"
                | "monitor.view"
                | "topology.view"
                | "topology.edit"
                | "graph_management.view"
                | "graph_trees.view"
                | "graph_trees.edit"
                | "data_sources.view"
                | "devices.view"
                | "mikrotik_users.view"
                | "superlinks.view"
                | "data_queries.view"
                | "data_input_methods.view"
                | "templates.view"
                | "system_utilities.view"
                | "router_backups.view"
                | "poller.view"
                | "data_cleanup.view"
                | "aggregate.view"
                | "realtime.view"
                | "reports.view"
                | "reports.manage"
                | "ipam.view"
                | "ipam.edit"
        ),
        // Client: traffic-nya sendiri saja (difilter ACL).
        "client" => matches!(
            permission,
            "console.view"
                | "graphs.view"
                | "monitor.view"
                | "topology.view"
                | "devices.view"
                | "graph_trees.view"
                | "realtime.view"
                | "reports.view"
        ),
        _ => false,
    }
}

#[derive(Clone, Debug)]
pub struct CurrentUser {
    pub id: i64,
    pub username: String,
    pub role: String,
    pub must_change_password: bool,
    pub permissions: HashSet<String>,
    /// `None` = semua device (admin/support). `Some(set)` = ACL client.
    pub device_acl: Option<HashSet<i64>>,
    pub tree_acl: Option<HashSet<i64>>,
}

impl CurrentUser {
    #[must_use]
    pub fn can(&self, permission: &str) -> bool {
        self.permissions.contains(permission)
    }

    #[must_use]
    pub fn device_visible(&self, device_id: Option<i64>) -> bool {
        match (&self.device_acl, device_id) {
            (None, _) => true,
            (Some(set), Some(id)) => set.contains(&id),
            (Some(_), None) => false,
        }
    }

    /// SQL fragment filter device: `AND <col> = ANY($n)` tidak bisa
    /// generik; pemakai memakai `acl_ids()` untuk bind.
    #[must_use]
    pub fn acl_ids(&self) -> Option<Vec<i64>> {
        self.device_acl
            .as_ref()
            .map(|s| s.iter().copied().collect())
    }
}

/// Permission yang dibutuhkan untuk path+method tertentu.
/// `None` = publik / cukup login.
#[must_use]
pub fn required_permission(method: &str, path: &str) -> Option<&'static str> {
    let post = method == "POST";
    Some(match path {
        "/" => "console.view",
        "/graphs" => "graphs.view",
        p if p.starts_with("/graphs/") && p != "/graphs/new" => "graphs.view",
        "/graphs/new" => {
            if post {
                "new_graphs.create"
            } else {
                "new_graphs.view"
            }
        }
        p if p.starts_with("/api/graphs/") => "graphs.view",
        "/api/topology/status"
        | "/api/topology/data"
        | "/api/topology/link"
        | "/api/topology/link-preview"
        | "/api/topology/device-search"
        | "/api/topology/interfaces"
        | "/api/topology/graph-search" => "topology.view",
        p if p.starts_with("/api/topology/") && post => "topology.edit",
        "/api/monitor/status" => "monitor.view",
        "/propagation" => "monitor.view",
        "/ipam" => {
            if post {
                "ipam.edit"
            } else {
                "ipam.view"
            }
        }
        p if p.starts_with("/ipam/") => "ipam.edit",
        "/api/ipam/prefixes" => "ipam.view",
        p if p.starts_with("/api/propagation/") => "monitor.view",
        "/api/poller/status" => "poller.view",
        "/api/menu" => "console.view",
        "/admin/graphs" => "graph_management.view",
        "/admin/graphs/bulk" => "graph_management.delete",
        p if p.starts_with("/admin/graphs/") && p.ends_with("/swap") && post => {
            "graph_management.edit"
        }
        "/admin/trees" => {
            if post {
                "graph_trees.edit"
            } else {
                "graph_trees.view"
            }
        }
        p if p.starts_with("/admin/trees/") => {
            if post {
                "graph_trees.edit"
            } else {
                "graph_trees.view"
            }
        }
        "/admin/data-sources" | "/admin/retention" => "data_sources.view",
        "/admin/devices" => "devices.view",
        "/admin/devices/new"
        | "/admin/devices/test-snmp"
        | "/admin/devices/snmp-query"
        | "/admin/devices/test-ping" => "devices.create",
        "/admin/devices/bulk" => "devices.edit",
        p if p.starts_with("/admin/devices/")
            && (p.ends_with("/create-graphs") || p.ends_with("/create-graphs/refresh")) =>
        {
            "new_graphs.create"
        }
        p if p.starts_with("/admin/devices/") && p.ends_with("/delete") => "devices.delete",
        p if p.starts_with("/admin/devices/")
            && (p.ends_with("/edit")
                || p.ends_with("/duplicate")
                || p.ends_with("/toggle-disabled")) =>
        {
            "devices.edit"
        }
        p if p.starts_with("/admin/devices/")
            && (p.ends_with("/advanced-ping") || p.ends_with("/advanced-ping-bulk")) =>
        {
            "new_graphs.create"
        }
        p if p.starts_with("/admin/devices/") && p.ends_with("/backup") => {
            if post {
                "router_backups.edit"
            } else {
                "devices.view"
            }
        }
        p if p.starts_with("/admin/devices/") => "devices.view",
        "/admin/mikrotik-users" => "mikrotik_users.view",
        "/admin/superlinks" | "/topology" => "topology.view",
        "/admin/data-queries" => "data_queries.view",
        "/admin/data-queries/bulk" => "data_queries.edit",
        "/admin/data-inputs" => "data_input_methods.view",
        "/admin/data-inputs/bulk" => "data_input_methods.edit",
        "/admin/data-sources/bulk" => "data_sources.edit",
        "/admin/graph-templates/bulk" | "/admin/host-templates/bulk"
        | "/admin/data-templates/bulk" => "templates.edit",
        "/admin/graph-templates"
        | "/admin/host-templates"
        | "/admin/data-templates"
        | "/admin/map-templates" => "templates.view",
        "/admin/import" | "/admin/export" => "import_export.view",
        "/admin/settings" | "/admin/settings/alarm" => {
            if post {
                "settings.edit"
            } else {
                "settings.view"
            }
        }
        "/api/alarm-settings" => {
            if post {
                "settings.edit"
            } else {
                "monitor.view"
            }
        }
        "/admin/telegram" => {
            if post {
                "telegram_settings.edit"
            } else {
                "telegram_settings.view"
            }
        }
        p if p.starts_with("/admin/telegram/") => "telegram_settings.edit",
        "/admin/plugins" => "plugin_management.view",
        "/admin/api-tokens" => "api_tokens.manage",
        p if p.starts_with("/admin/api-tokens/") => "api_tokens.manage",
        "/admin/utilities" | "/admin/audit" => "system_utilities.view",
        "/admin/monitor" => "monitor.view",
        "/admin/aggregate" => "aggregate.view",
        "/admin/realtime" => "realtime.view",
        "/admin/poller" => "poller.view",
        "/admin/data-cleanup" => "data_cleanup.view",
        "/admin/reports" => {
            if post {
                "reports.manage"
            } else {
                "reports.view"
            }
        }
        p if p.starts_with("/admin/reports/") && p.ends_with("/send") => "reports.send",
        p if p.starts_with("/admin/reports/") => {
            if post {
                "reports.manage"
            } else {
                "reports.view"
            }
        }
        "/admin/backups" => "router_backups.view",
        p if p.starts_with("/admin/backups/") && p.ends_with("/run") => "router_backups.run",
        p if p.starts_with("/admin/backups/") && p.contains("/download") => {
            "router_backups.download"
        }
        p if p.starts_with("/admin/backups/") => "router_backups.view",
        "/admin/users" => "user_management.view",
        p if p.starts_with("/admin/users/") => {
            if post {
                "user_management.edit"
            } else {
                "user_management.view"
            }
        }
        _ => return None,
    })
}

/// Menu sidebar -> permission view (untuk menyembunyikan menu).
#[must_use]
pub fn menu_permission(route: &str) -> Option<&'static str> {
    required_permission("GET", route)
}

pub fn hash_password(password: &str) -> Result<String, String> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| format!("password hashing failed: {e}"))
}

#[must_use]
pub fn verify_password(password: &str, hash: &str) -> bool {
    PasswordHash::new(hash)
        .map(|h| {
            Argon2::default()
                .verify_password(password.as_bytes(), &h)
                .is_ok()
        })
        .unwrap_or(false)
}

fn random_token() -> String {
    let mut buf = [0u8; 32];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut buf);
    }
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

/// Buat session baru; return token mentah untuk cookie (DB hanya hash).
pub async fn create_session(
    db: &PgPool,
    user_id: i64,
    ip: &str,
    user_agent: &str,
) -> Result<String, sqlx::Error> {
    let token = random_token();
    sqlx::query(
        "INSERT INTO sessions (token_hash, user_id, expires_at, ip, user_agent) \
         VALUES ($1,$2, now() + interval '7 days', $3, $4)",
    )
    .bind(secrets::sha256_hex(token.as_bytes()))
    .bind(user_id)
    .bind(ip)
    .bind(user_agent)
    .execute(db)
    .await?;
    Ok(token)
}

pub async fn destroy_session(db: &PgPool, token: &str) {
    let _ = sqlx::query("DELETE FROM sessions WHERE token_hash=$1")
        .bind(secrets::sha256_hex(token.as_bytes()))
        .execute(db)
        .await;
}

/// Muat user dari token cookie (cek expiry + enabled).
pub async fn user_from_token(db: &PgPool, token: &str) -> Option<CurrentUser> {
    let row = sqlx::query(
        "SELECT u.id, u.username, u.role, u.must_change_password \
         FROM sessions s JOIN users u ON u.id=s.user_id \
         WHERE s.token_hash=$1 AND s.expires_at > now() AND u.enabled",
    )
    .bind(secrets::sha256_hex(token.as_bytes()))
    .fetch_optional(db)
    .await
    .ok()
    .flatten()?;
    let id: i64 = row.get("id");
    let role: String = row.get("role");
    // Throttle: jangan tulis WAL tiap request, cukup 5 menit sekali.
    let _ = sqlx::query(
        "UPDATE sessions SET last_seen=now() WHERE token_hash=$1 \
         AND last_seen < now() - interval '5 minutes'",
    )
    .bind(secrets::sha256_hex(token.as_bytes()))
    .execute(db)
    .await;
    load_user(
        db,
        id,
        row.get("username"),
        &role,
        row.get("must_change_password"),
    )
    .await
}

/// Bangun CurrentUser lengkap (permission efektif + ACL).
pub async fn load_user(
    db: &PgPool,
    id: i64,
    username: String,
    role: &str,
    must_change_password: bool,
) -> Option<CurrentUser> {
    let mut permissions: HashSet<String> = PERMISSIONS
        .iter()
        .filter(|p| role_default(role, p))
        .map(|p| (*p).to_owned())
        .collect();
    if let Ok(rows) = sqlx::query("SELECT permission, allowed FROM role_permissions WHERE role=$1")
        .bind(role)
        .fetch_all(db)
        .await
    {
        for r in rows {
            let perm: String = r.get("permission");
            if r.get::<bool, _>("allowed") {
                permissions.insert(perm);
            } else {
                permissions.remove(&perm);
            }
        }
    }
    if let Ok(rows) =
        sqlx::query("SELECT permission, allowed FROM user_permissions WHERE user_id=$1")
            .bind(id)
            .fetch_all(db)
            .await
    {
        for r in rows {
            let perm: String = r.get("permission");
            if r.get::<bool, _>("allowed") {
                permissions.insert(perm);
            } else {
                permissions.remove(&perm);
            }
        }
    }
    let (device_acl, tree_acl) = if role == "client" {
        let devs: Vec<i64> =
            sqlx::query_scalar("SELECT device_id FROM user_device_acl WHERE user_id=$1")
                .bind(id)
                .fetch_all(db)
                .await
                .unwrap_or_default();
        let trees: Vec<i64> =
            sqlx::query_scalar("SELECT tree_id FROM user_tree_acl WHERE user_id=$1")
                .bind(id)
                .fetch_all(db)
                .await
                .unwrap_or_default();
        (
            Some(devs.into_iter().collect()),
            Some(trees.into_iter().collect()),
        )
    } else {
        (None, None)
    };
    Some(CurrentUser {
        id,
        username,
        role: role.to_owned(),
        must_change_password,
        permissions,
        device_acl,
        tree_acl,
    })
}

pub async fn audit(
    db: &PgPool,
    user: Option<&CurrentUser>,
    username: &str,
    action: &str,
    detail: &str,
    ip: &str,
) {
    let _ = sqlx::query(
        "INSERT INTO audit_log (user_id, username, action, detail, ip) \
         VALUES ($1,$2,$3,$4,$5)",
    )
    .bind(user.map(|u| u.id))
    .bind(if username.is_empty() {
        user.map(|u| u.username.as_str()).unwrap_or("")
    } else {
        username
    })
    .bind(action)
    .bind(detail)
    .bind(ip)
    .execute(db)
    .await;
}

/// Token bootstrap setup awal: dibuat server bila belum ada admin
/// berpassword, disimpan file mode 600 di BIDARA_DATA_DIR (default
/// /var/lib/bidara). User membaca file itu di server, bukan chat.
#[must_use]
pub fn bootstrap_token_path() -> std::path::PathBuf {
    let dir = std::env::var("BIDARA_DATA_DIR").unwrap_or_else(|_| "/var/lib/bidara".to_owned());
    std::path::Path::new(&dir).join("bootstrap-token.txt")
}

pub fn ensure_bootstrap_token() -> Option<String> {
    let path = bootstrap_token_path();
    if let Ok(existing) = std::fs::read_to_string(&path) {
        let t = existing.trim().to_owned();
        if !t.is_empty() {
            return Some(t);
        }
    }
    let token = random_token();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if std::fs::write(&path, format!("{token}\n")).is_ok() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        Some(token)
    } else {
        None
    }
}

pub fn clear_bootstrap_token() {
    let _ = std::fs::remove_file(bootstrap_token_path());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_defaults_default_deny() {
        assert!(role_default("admin", "user_management.edit"));
        assert!(!role_default("support", "settings.view"));
        assert!(!role_default("support", "user_management.view"));
        assert!(!role_default("support", "telegram_settings.view"));
        assert!(role_default("support", "devices.view"));
        assert!(role_default("support", "router_backups.view"));
        assert!(!role_default("support", "router_backups.run"));
        assert!(role_default("support", "reports.view"));
        assert!(role_default("support", "reports.manage"));
        assert!(!role_default("support", "reports.send"));
        assert!(role_default("client", "reports.view"));
        assert!(!role_default("client", "reports.manage"));
        assert!(!role_default("client", "reports.send"));
        assert!(role_default("client", "graphs.view"));
        assert!(role_default("client", "topology.view"));
        assert!(!role_default("client", "topology.edit"));
        assert!(role_default("support", "topology.edit"));
        assert!(!role_default("client", "router_backups.view"));
        assert!(!role_default("ngawur", "console.view"));
        assert!(!role_default("admin", "permission.ngawur"));
    }

    #[test]
    fn argon2id_roundtrip() {
        let h = hash_password("password-uji-123").unwrap();
        assert!(h.starts_with("$argon2id$"));
        assert!(verify_password("password-uji-123", &h));
        assert!(!verify_password("salah", &h));
    }

    #[test]
    fn permission_mapping() {
        assert_eq!(
            required_permission("GET", "/admin/settings"),
            Some("settings.view")
        );
        assert_eq!(
            required_permission("POST", "/admin/backups/3/run"),
            Some("router_backups.run")
        );
        assert_eq!(
            required_permission("GET", "/api/graphs/9/series"),
            Some("graphs.view")
        );
        assert_eq!(
            required_permission("POST", "/admin/reports/3/send"),
            Some("reports.send")
        );
        assert_eq!(
            required_permission("POST", "/admin/reports/watchlist"),
            Some("reports.manage")
        );
        assert_eq!(
            required_permission("POST", "/admin/settings/alarm"),
            Some("settings.edit")
        );
        assert_eq!(
            required_permission("POST", "/api/alarm-settings"),
            Some("settings.edit")
        );
        assert_eq!(
            required_permission("GET", "/api/alarm-settings"),
            Some("monitor.view")
        );
        assert_eq!(required_permission("GET", "/login"), None);
    }

    #[test]
    fn client_acl_visibility() {
        let u = CurrentUser {
            id: 1,
            username: "client".into(),
            role: "client".into(),
            must_change_password: false,
            permissions: HashSet::new(),
            device_acl: Some([10].into_iter().collect()),
            tree_acl: Some(HashSet::new()),
        };
        assert!(u.device_visible(Some(10)));
        assert!(!u.device_visible(Some(11)));
        assert!(!u.device_visible(None));
    }
}
