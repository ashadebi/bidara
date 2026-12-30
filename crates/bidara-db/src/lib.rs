//! Database layer: PostgreSQL + TimescaleDB (keputusan final user,
//! 2026-12-18). Stage 1 ships the schema as versioned SQL migrations;
//! the sqlx-backed repository lands with the metadata importer.

/// Terapkan migrasi yang belum jalan (idempoten via tabel
/// `schema_migrations`). Dipakai server & importer saat start.
pub async fn migrate(pool: &sqlx::postgres::PgPool) -> Result<Vec<&'static str>, sqlx::Error> {
    // Satu koneksi untuk seluruh migrasi agar advisory lock konsisten.
    let mut conn = pool.acquire().await?;
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS schema_migrations (         name TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())",
    )
    .execute(&mut *conn)
    .await?;
    // Server + poller start bersamaan: kunci migrasi agar seed tidak
    // jalan dua kali (race check-then-insert schema_migrations).
    sqlx::query("SELECT pg_advisory_lock(727272)")
        .execute(&mut *conn)
        .await?;
    let mut applied = Vec::new();
    for (name, sql) in MIGRATIONS {
        let done: Option<String> =
            sqlx::query_scalar("SELECT name FROM schema_migrations WHERE name=$1")
                .bind(name)
                .fetch_optional(&mut *conn)
                .await?;
        if done.is_none() {
            // raw_sql: file migrasi berisi banyak statement + BEGIN/COMMIT
            sqlx::raw_sql(sqlx::AssertSqlSafe((*sql).to_owned()))
                .execute(&mut *conn)
                .await?;
            sqlx::query("INSERT INTO schema_migrations(name) VALUES($1) ON CONFLICT DO NOTHING")
                .bind(name)
                .execute(&mut *conn)
                .await?;
            applied.push(*name);
        }
    }
    let _ = sqlx::query("SELECT pg_advisory_unlock(727272)")
        .execute(&mut *conn)
        .await;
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
    (
        "0021_template_dedupe",
        include_str!("../migrations/0021_template_dedupe.sql"),
    ),
    (
        "0022_discovery_cache",
        include_str!("../migrations/0022_discovery_cache.sql"),
    ),
    (
        "0023_local_ds_legacy_namespace",
        include_str!("../migrations/0023_local_ds_legacy_namespace.sql"),
    ),
    (
        "0024_graph_swap_in_out",
        include_str!("../migrations/0024_graph_swap_in_out.sql"),
    ),
    (
        "0025_juniper_zte_sfp_templates",
        include_str!("../migrations/0025_juniper_zte_sfp_templates.sql"),
    ),
    (
        "0026_cegatan_dns",
        include_str!("../migrations/0026_cegatan_dns.sql"),
    ),
    (
        "0027_cisco_nexus_template",
        include_str!("../migrations/0027_cisco_nexus_template.sql"),
    ),
    (
        "0028_port_description",
        include_str!("../migrations/0028_port_description.sql"),
    ),
    (
        "0029_vendor_detection_backup",
        include_str!("../migrations/0029_vendor_detection_backup.sql"),
    ),
    (
        "0030_tplink_olt_switch_templates",
        include_str!("../migrations/0030_tplink_olt_switch_templates.sql"),
    ),
    (
        "0031_dynamic_graph_titles",
        include_str!("../migrations/0031_dynamic_graph_titles.sql"),
    ),
    (
        "0032_graph_manual_description",
        include_str!("../migrations/0032_graph_manual_description.sql"),
    ),
    (
        "0033_cegatan_snmp_extend",
        include_str!("../migrations/0033_cegatan_snmp_extend.sql"),
    ),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrations_present_and_ordered() {
        assert_eq!(MIGRATIONS.len(), 33);
        assert!(MIGRATIONS[32].1.contains("snmp_extend"));
        assert!(MIGRATIONS[26].1.contains("Cisco Nexus"));
        assert!(MIGRATIONS[24].1.contains("Juniper Junos"));
        assert!(MIGRATIONS[24].1.contains("ZTE ZXROS"));
        assert!(MIGRATIONS[25].1.contains("Cegatan DNS"));
        assert!(MIGRATIONS[0].1.contains("CREATE TABLE devices"));
        assert!(MIGRATIONS[1].1.contains("create_hypertable"));
        assert!(MIGRATIONS[2].1.contains("CREATE TABLE plugins"));
        assert!(MIGRATIONS[3].1.contains("CREATE TABLE poller_items"));
    }
}
