//! Database layer: PostgreSQL + TimescaleDB (keputusan final user,
//! 2026-12-18). Stage 1 ships the schema as versioned SQL migrations;
//! the sqlx-backed repository lands with the metadata importer.

/// Terapkan migrasi yang belum jalan (idempoten via tabel
/// `schema_migrations`). Dipakai server & importer saat start.
pub async fn migrate(pool: &sqlx::postgres::PgPool) -> Result<Vec<&'static str>, sqlx::Error> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS schema_migrations (         name TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())",
    )
    .execute(pool)
    .await?;
    let mut applied = Vec::new();
    for (name, sql) in MIGRATIONS {
        let done: Option<String> =
            sqlx::query_scalar("SELECT name FROM schema_migrations WHERE name=$1")
                .bind(name)
                .fetch_optional(pool)
                .await?;
        if done.is_none() {
            // raw_sql: file migrasi berisi banyak statement + BEGIN/COMMIT
            sqlx::raw_sql(sqlx::AssertSqlSafe((*sql).to_owned()))
                .execute(pool)
                .await?;
            sqlx::query("INSERT INTO schema_migrations(name) VALUES($1)")
                .bind(name)
                .execute(pool)
                .await?;
            applied.push(*name);
        }
    }
    Ok(applied)
}

/// Ordered migrations. Apply with any migration runner (sqlx migrate,
/// refinery) or psql; each file is idempotent-safe to review, not to
/// re-run blindly.
pub const MIGRATIONS: &[(&str, &str)] = &[
    (
        "0001_metadata",
        include_str!("../migrations/0001_metadata.sql"),
    ),
    (
        "0002_metrics",
        include_str!("../migrations/0002_metrics.sql"),
    ),
    (
        "0003_plugins_users",
        include_str!("../migrations/0003_plugins_users.sql"),
    ),
    (
        "0004_import_stage2",
        include_str!("../migrations/0004_import_stage2.sql"),
    ),
    (
        "0005_native_features",
        include_str!("../migrations/0005_native_features.sql"),
    ),
    (
        "0006_poller_stage3",
        include_str!("../migrations/0006_poller_stage3.sql"),
    ),
    (
        "0007_backup_telegram",
        include_str!("../migrations/0007_backup_telegram.sql"),
    ),
    (
        "0008_auth_rbac",
        include_str!("../migrations/0008_auth_rbac.sql"),
    ),
    (
        "0009_enable_imported_users",
        include_str!("../migrations/0009_enable_imported_users.sql"),
    ),
    (
        "0010_reports_capacity",
        include_str!("../migrations/0010_reports_capacity.sql"),
    ),
    (
        "0011_graph_trees_customize",
        include_str!("../migrations/0011_graph_trees_customize.sql"),
    ),
    (
        "0012_topology_interactive",
        include_str!("../migrations/0012_topology_interactive.sql"),
    ),
    (
        "0013_alarm_settings",
        include_str!("../migrations/0013_alarm_settings.sql"),
    ),
    (
        "0014_perf_indexes",
        include_str!("../migrations/0014_perf_indexes.sql"),
    ),
    (
        "0015_device_crud",
        include_str!("../migrations/0015_device_crud.sql"),
    ),
    ("0016_ipam", include_str!("../migrations/0016_ipam.sql")),
    (
        "0017_api_tokens",
        include_str!("../migrations/0017_api_tokens.sql"),
    ),
    (
        "0018_api_token_encrypted",
        include_str!("../migrations/0018_api_token_encrypted.sql"),
    ),
    (
        "0019_snmp_v3_context",
        include_str!("../migrations/0019_snmp_v3_context.sql"),
    ),
    (
        "0020_vendor_templates",
        include_str!("../migrations/0020_vendor_templates.sql"),
    ),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrations_present_and_ordered() {
        assert_eq!(MIGRATIONS.len(), 20);
        assert!(MIGRATIONS[0].1.contains("CREATE TABLE devices"));
        assert!(MIGRATIONS[1].1.contains("create_hypertable"));
        assert!(MIGRATIONS[2].1.contains("CREATE TABLE plugins"));
        assert!(MIGRATIONS[3].1.contains("CREATE TABLE poller_items"));
    }
}
