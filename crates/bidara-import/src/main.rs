//! Bidara metadata importer (tahap 2).
//!
//! Membaca MariaDB Cacti 0.8.8h secara READ-ONLY lalu upsert ke
//! PostgreSQL+TimescaleDB Bidara. Idempoten: kunci konflik `legacy_id`,
//! jalan dua kali tidak menggandakan. Password user MD5 lama TIDAK
//! diimpor (must_change_password=true), kredensial SNMP v3 dan setting
//! sensitif tidak diimpor. Community SNMP v1/v2 diimpor karena poller
//! membutuhkannya (enkripsi at-rest wajib sebelum produksi, tidak
//! pernah ditampilkan di UI).
//!
//! Env: CACTI_DATABASE_URL=mysql://user:pass@host:3306/newcacti88h
//!      DATABASE_URL=postgres://bidara:pass@host:5432/bidara
//! Kredensial hanya lewat env/file root-only, tidak pernah dicetak.

use sqlx::mysql::{MySqlPool, MySqlRow};
use sqlx::postgres::PgPool;
use sqlx::Row;
use std::collections::HashMap;

type BoxErr = Box<dyn std::error::Error + Send + Sync>;
type PollArgs = HashMap<(i64, String), (Option<String>, Option<String>, Option<String>)>;

fn gi(r: &MySqlRow, col: &str) -> Option<i64> {
    if let Ok(v) = r.try_get::<Option<i64>, _>(col) {
        return v;
    }
    if let Ok(v) = r.try_get::<Option<i32>, _>(col) {
        return v.map(i64::from);
    }
    if let Ok(v) = r.try_get::<Option<u32>, _>(col) {
        return v.map(i64::from);
    }
    if let Ok(v) = r.try_get::<Option<u64>, _>(col) {
        return v.map(|x| x as i64);
    }
    if let Ok(v) = r.try_get::<Option<f64>, _>(col) {
        return v.map(|x| x as i64);
    }
    None
}
fn gs(r: &MySqlRow, col: &str) -> Option<String> {
    if let Ok(v) = r.try_get::<Option<String>, _>(col) {
        return v;
    }
    if let Ok(v) = r.try_get::<Option<Vec<u8>>, _>(col) {
        return v.map(|b| String::from_utf8_lossy(&b).into_owned());
    }
    gi(r, col).map(|v| v.to_string())
}
fn gf(r: &MySqlRow, col: &str) -> Option<f64> {
    if let Ok(v) = r.try_get::<Option<f64>, _>(col) {
        return v;
    }
    gs(r, col).and_then(|s| s.parse().ok())
}
fn s(r: &MySqlRow, col: &str) -> String {
    gs(r, col).unwrap_or_default()
}
/// Default Bidara SNMPv2 sejak awal: Cacti lama menyimpan 1 sebagai
/// default yang tidak jelas, jadi 1/kosong/invalid dipetakan ke 2.
/// 0 (SNMP not in use) dan 3 dipertahankan apa adanya.
fn map_snmp_version(v: i64) -> i16 {
    match v {
        0 => 0,
        3 => 3,
        _ => 2,
    }
}

fn i(r: &MySqlRow, col: &str) -> i64 {
    gi(r, col).unwrap_or(0)
}
fn opt_id(v: i64) -> Option<i64> {
    if v > 0 {
        Some(v)
    } else {
        None
    }
}

/// Setting yang tidak boleh ikut terimpor (secret).
fn is_sensitive_setting(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    [
        "password",
        "community",
        "secret",
        "token",
        "private_key",
        "passphrase",
    ]
    .iter()
    .any(|k| n.contains(k))
}

fn ds_type(id: i64) -> &'static str {
    match id {
        1 => "gauge",
        3 => "derive",
        4 => "absolute",
        _ => "counter",
    }
}

async fn fetch(my: &MySqlPool, sql: &str) -> Result<Vec<MySqlRow>, BoxErr> {
    // SQL hanya dari konstanta internal importer; nilai selalu ter-bind.
    Ok(sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()))
        .fetch_all(my)
        .await?)
}

async fn load_map(pg: &PgPool, table: &str) -> Result<HashMap<i64, i64>, BoxErr> {
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT legacy_id, id FROM {table} WHERE legacy_id IS NOT NULL"
    )))
    .fetch_all(pg)
    .await?;
    Ok(rows
        .iter()
        .map(|r| (r.get::<i64, _>(0), r.get::<i64, _>(1)))
        .collect())
}

fn mapped(map: &HashMap<i64, i64>, legacy: i64) -> Option<i64> {
    if legacy > 0 {
        map.get(&legacy).copied()
    } else {
        None
    }
}

#[tokio::main]
async fn main() -> Result<(), BoxErr> {
    let cacti_url =
        std::env::var("CACTI_DATABASE_URL").map_err(|_| "CACTI_DATABASE_URL is not set")?;
    let pg_url = std::env::var("DATABASE_URL").map_err(|_| "DATABASE_URL is not set")?;
    let my = MySqlPool::connect(&cacti_url).await?;
    let pg = PgPool::connect(&pg_url).await?;
    let applied = bidara_db::migrate(&pg).await?;
    if !applied.is_empty() {
        println!("migrasi diterapkan: {applied:?}");
    }
    let mut counts: HashMap<&str, i64> = HashMap::new();
    let run_id: i64 =
        sqlx::query_scalar("INSERT INTO import_runs(source) VALUES ('cacti-0.8.8h') RETURNING id")
            .fetch_one(&pg)
            .await?;

    // --- template sederhana (id, name) ---
    for (src, dst, key) in [
        ("host_template", "host_templates", "host_templates"),
        ("data_template", "data_templates", "data_templates"),
        ("graph_templates", "graph_templates", "graph_templates"),
    ] {
        let rows = fetch(&my, &format!("SELECT id, name FROM {src}")).await?;
        for r in &rows {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "INSERT INTO {dst}(legacy_id,name) VALUES($1,$2) \
                 ON CONFLICT(legacy_id) DO UPDATE SET name=EXCLUDED.name"
            )))
            .bind(i(r, "id"))
            .bind(s(r, "name"))
            .execute(&pg)
            .await?;
        }
        counts.insert(key, rows.len() as i64);
    }
    let host_tpl = load_map(&pg, "host_templates").await?;
    let data_tpl = load_map(&pg, "data_templates").await?;
    let graph_tpl = load_map(&pg, "graph_templates").await?;

    // --- data input methods + fields ---
    let rows = fetch(&my, "SELECT id,name,type_id,input_string FROM data_input").await?;
    for r in &rows {
        sqlx::query(
            "INSERT INTO data_input_methods(legacy_id,name,type_id,input_string) \
             VALUES($1,$2,$3,$4) ON CONFLICT(legacy_id) DO UPDATE SET \
             name=EXCLUDED.name,type_id=EXCLUDED.type_id,input_string=EXCLUDED.input_string",
        )
        .bind(i(r, "id"))
        .bind(s(r, "name"))
        .bind(i(r, "type_id") as i16)
        .bind(s(r, "input_string"))
        .execute(&pg)
        .await?;
    }
    counts.insert("data_input_methods", rows.len() as i64);
    let inputs = load_map(&pg, "data_input_methods").await?;

    let rows = fetch(
        &my,
        "SELECT id,data_input_id,name,data_name,input_output,type_code,sequence \
         FROM data_input_fields",
    )
    .await?;
    for r in &rows {
        sqlx::query(
            "INSERT INTO data_input_fields(legacy_id,data_input_method_id,name,data_name,\
             input_output,type_code,sequence) VALUES($1,$2,$3,$4,$5,$6,$7) \
             ON CONFLICT(legacy_id) DO UPDATE SET name=EXCLUDED.name,data_name=EXCLUDED.data_name",
        )
        .bind(i(r, "id"))
        .bind(mapped(&inputs, i(r, "data_input_id")))
        .bind(s(r, "name"))
        .bind(s(r, "data_name"))
        .bind(s(r, "input_output"))
        .bind(s(r, "type_code"))
        .bind(i(r, "sequence") as i32)
        .execute(&pg)
        .await?;
    }
    counts.insert("data_input_fields", rows.len() as i64);

    // --- data queries (snmp_query) + graph-nya ---
    let rows = fetch(&my, "SELECT id,name,xml_path,data_input_id FROM snmp_query").await?;
    for r in &rows {
        sqlx::query(
            "INSERT INTO data_queries(legacy_id,name,xml_path,data_input_method_id) \
             VALUES($1,$2,$3,$4) ON CONFLICT(legacy_id) DO UPDATE SET \
             name=EXCLUDED.name,xml_path=EXCLUDED.xml_path",
        )
        .bind(i(r, "id"))
        .bind(s(r, "name"))
        .bind(s(r, "xml_path"))
        .bind(mapped(&inputs, i(r, "data_input_id")))
        .execute(&pg)
        .await?;
    }
    counts.insert("data_queries", rows.len() as i64);
    let queries = load_map(&pg, "data_queries").await?;

    let rows = fetch(
        &my,
        "SELECT id,snmp_query_id,graph_template_id,name FROM snmp_query_graph",
    )
    .await?;
    for r in &rows {
        sqlx::query(
            "INSERT INTO data_query_graphs(legacy_id,data_query_id,graph_template_id,name) \
             VALUES($1,$2,$3,$4) ON CONFLICT(legacy_id) DO UPDATE SET name=EXCLUDED.name",
        )
        .bind(i(r, "id"))
        .bind(mapped(&queries, i(r, "snmp_query_id")))
        .bind(mapped(&graph_tpl, i(r, "graph_template_id")))
        .bind(s(r, "name"))
        .execute(&pg)
        .await?;
    }
    counts.insert("data_query_graphs", rows.len() as i64);

    // --- retention profiles (rra) ---
    let rows = fetch(&my, "SELECT id,name,steps,`rows`,x_files_factor FROM rra").await?;
    for r in &rows {
        sqlx::query(
            "INSERT INTO retention_profiles(legacy_id,name,bucket_secs,rows,x_files_factor) \
             VALUES($1,$2,$3,$4,$5) ON CONFLICT(legacy_id) DO UPDATE SET \
             name=EXCLUDED.name,bucket_secs=EXCLUDED.bucket_secs,rows=EXCLUDED.rows",
        )
        .bind(i(r, "id"))
        .bind(s(r, "name"))
        .bind((i(r, "steps") * 60) as i32)
        .bind(i(r, "rows") as i32)
        .bind(gf(r, "x_files_factor").unwrap_or(0.5))
        .execute(&pg)
        .await?;
    }
    counts.insert("retention_profiles", rows.len() as i64);

    // --- colors, gprints, cdefs ---
    let rows = fetch(&my, "SELECT id,hex FROM colors").await?;
    let mut color_hex: HashMap<i64, String> = HashMap::new();
    for r in &rows {
        color_hex.insert(i(r, "id"), s(r, "hex"));
        sqlx::query(
            "INSERT INTO colors(legacy_id,hex) VALUES($1,$2) \
             ON CONFLICT(legacy_id) DO UPDATE SET hex=EXCLUDED.hex",
        )
        .bind(i(r, "id"))
        .bind(s(r, "hex"))
        .execute(&pg)
        .await?;
    }
    counts.insert("colors", rows.len() as i64);

    let rows = fetch(
        &my,
        "SELECT id,name,gprint_text FROM graph_templates_gprint",
    )
    .await?;
    for r in &rows {
        sqlx::query(
            "INSERT INTO gprint_presets(legacy_id,name,gprint_text) VALUES($1,$2,$3) \
             ON CONFLICT(legacy_id) DO UPDATE SET name=EXCLUDED.name,gprint_text=EXCLUDED.gprint_text",
        )
        .bind(i(r, "id"))
        .bind(s(r, "name"))
        .bind(s(r, "gprint_text"))
        .execute(&pg)
        .await?;
    }
    counts.insert("gprint_presets", rows.len() as i64);

    let cdef_items = fetch(
        &my,
        "SELECT cdef_id,sequence,type,value FROM cdef_items ORDER BY cdef_id,sequence",
    )
    .await?;
    let mut items_by_cdef: HashMap<i64, Vec<serde_json::Value>> = HashMap::new();
    for r in &cdef_items {
        items_by_cdef
            .entry(i(r, "cdef_id"))
            .or_default()
            .push(serde_json::json!({
                "sequence": i(r, "sequence"), "type": i(r, "type"), "value": s(r, "value")
            }));
    }
    let rows = fetch(&my, "SELECT id,name FROM cdef").await?;
    for r in &rows {
        let items =
            serde_json::Value::Array(items_by_cdef.get(&i(r, "id")).cloned().unwrap_or_default());
        sqlx::query(
            "INSERT INTO cdefs(legacy_id,name,items) VALUES($1,$2,$3) \
             ON CONFLICT(legacy_id) DO UPDATE SET name=EXCLUDED.name,items=EXCLUDED.items",
        )
        .bind(i(r, "id"))
        .bind(s(r, "name"))
        .bind(items)
        .execute(&pg)
        .await?;
    }
    counts.insert("cdefs", rows.len() as i64);
    let cdefs = load_map(&pg, "cdefs").await?;

    // --- devices (host) — tanpa kredensial SNMP v3 ---
    let rows = fetch(
        &my,
        "SELECT id,host_template_id,description,hostname,snmp_community,snmp_version,\
         snmp_port,snmp_timeout,availability_method,ping_method,disabled,status,monitor,monitor_text,\
         status_last_error FROM host",
    )
    .await?;
    for r in &rows {
        sqlx::query(
            "INSERT INTO devices(legacy_id,host_template_id,description,hostname,\
             snmp_community,snmp_version,snmp_port,snmp_timeout_ms,availability_method,\
             ping_method,disabled,status,status_last_error,monitor,monitor_text,updated_at) \
             VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,now()) \
             ON CONFLICT(legacy_id) DO UPDATE SET host_template_id=EXCLUDED.host_template_id,\
             description=EXCLUDED.description,hostname=EXCLUDED.hostname,\
             snmp_community=EXCLUDED.snmp_community,snmp_version=EXCLUDED.snmp_version,\
             snmp_port=EXCLUDED.snmp_port,disabled=EXCLUDED.disabled,\
             status=EXCLUDED.status,monitor=EXCLUDED.monitor,monitor_text=EXCLUDED.monitor_text,updated_at=now()",
        )
        .bind(i(r, "id"))
        .bind(mapped(&host_tpl, i(r, "host_template_id")))
        .bind(s(r, "description"))
        .bind(s(r, "hostname"))
        .bind(gs(r, "snmp_community"))
        .bind(map_snmp_version(i(r, "snmp_version")))
        .bind(i(r, "snmp_port") as i32)
        .bind(i(r, "snmp_timeout") as i32)
        .bind(i(r, "availability_method") as i16)
        .bind(gi(r, "ping_method").map(|v| v as i16))
        .bind(i(r, "disabled") != 0)
        .bind(i(r, "status") as i16)
        .bind(gs(r, "status_last_error"))
        .bind(i(r, "monitor") != 0)
        .bind(s(r, "monitor_text"))
        .execute(&pg)
        .await?;
    }
    counts.insert("devices", rows.len() as i64);
    let devices = load_map(&pg, "devices").await?;

    // --- users TANPA password MD5 ---
    let rows = fetch(&my, "SELECT id,username,full_name,enabled FROM user_auth").await?;
    for r in &rows {
        sqlx::query(
            "INSERT INTO users(legacy_id,username,password_hash,full_name,enabled,\
             must_change_password) VALUES($1,$2,NULL,$3,$4,TRUE) \
             ON CONFLICT(legacy_id) DO UPDATE SET username=EXCLUDED.username,\
             full_name=EXCLUDED.full_name,enabled=EXCLUDED.enabled",
        )
        .bind(i(r, "id"))
        .bind(s(r, "username"))
        .bind(s(r, "full_name"))
        .bind(i(r, "enabled") != 0)
        .execute(&pg)
        .await?;
    }
    counts.insert("users", rows.len() as i64);

    // --- settings (sensitif dilewati) ---
    let rows = fetch(&my, "SELECT name,value FROM settings").await?;
    let mut skipped = 0i64;
    for r in &rows {
        if is_sensitive_setting(&s(r, "name")) {
            skipped += 1;
            continue;
        }
        sqlx::query(
            "INSERT INTO settings(name,value) VALUES($1,$2) \
             ON CONFLICT(name) DO UPDATE SET value=EXCLUDED.value",
        )
        .bind(s(r, "name"))
        .bind(s(r, "value"))
        .execute(&pg)
        .await?;
    }
    counts.insert("settings", rows.len() as i64 - skipped);
    counts.insert("settings_skipped_sensitive", skipped);

    // --- data sources (data_local + data_template_data) ---
    let rows = fetch(
        &my,
        "SELECT dl.id, dl.data_template_id, dl.host_id, dl.snmp_query_id, dl.snmp_index,\
         dtd.data_input_id, dtd.name, dtd.name_cache, dtd.active, dtd.rrd_step \
         FROM data_local dl LEFT JOIN data_template_data dtd \
           ON dtd.local_data_id = dl.id",
    )
    .await?;
    for r in &rows {
        sqlx::query(
            "INSERT INTO data_sources(legacy_id,device_id,data_template_id,\
             data_input_method_id,data_query_id,snmp_index,name,name_cache,active,step_secs) \
             VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT(legacy_id) DO UPDATE SET \
             device_id=EXCLUDED.device_id,name=EXCLUDED.name,name_cache=EXCLUDED.name_cache,\
             active=EXCLUDED.active",
        )
        .bind(i(r, "id"))
        .bind(mapped(&devices, i(r, "host_id")))
        .bind(mapped(&data_tpl, i(r, "data_template_id")))
        .bind(mapped(&inputs, i(r, "data_input_id")))
        .bind(mapped(&queries, i(r, "snmp_query_id")))
        .bind(gs(r, "snmp_index"))
        .bind(s(r, "name"))
        .bind(s(r, "name_cache"))
        .bind(i(r, "active") != 0)
        .bind(if i(r, "rrd_step") > 0 {
            i(r, "rrd_step") as i32
        } else {
            60
        })
        .execute(&pg)
        .await?;
    }
    counts.insert("data_sources", rows.len() as i64);
    let data_sources = load_map(&pg, "data_sources").await?;

    // --- poller items (tanpa kredensial) ---
    let rows = fetch(
        &my,
        "SELECT local_data_id,host_id,action,hostname,rrd_name,rrd_step,arg1,arg2,arg3 \
         FROM poller_item",
    )
    .await?;
    let mut poll_args: PollArgs = HashMap::new();
    for r in &rows {
        poll_args.insert(
            (i(r, "local_data_id"), s(r, "rrd_name")),
            (gs(r, "arg1"), gs(r, "arg2"), gs(r, "arg3")),
        );
        sqlx::query(
            "INSERT INTO poller_items(legacy_data_source_id,data_source_id,device_id,\
             action,hostname,rrd_name,rrd_step,arg1,arg2,arg3) \
             VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) \
             ON CONFLICT(legacy_data_source_id,rrd_name,action) DO UPDATE SET \
             arg1=EXCLUDED.arg1,arg2=EXCLUDED.arg2,arg3=EXCLUDED.arg3,hostname=EXCLUDED.hostname",
        )
        .bind(i(r, "local_data_id"))
        .bind(mapped(&data_sources, i(r, "local_data_id")))
        .bind(mapped(&devices, i(r, "host_id")))
        .bind(i(r, "action") as i16)
        .bind(s(r, "hostname"))
        .bind(s(r, "rrd_name"))
        .bind(i(r, "rrd_step") as i32)
        .bind(gs(r, "arg1"))
        .bind(gs(r, "arg2"))
        .bind(gs(r, "arg3"))
        .execute(&pg)
        .await?;
    }
    counts.insert("poller_items", rows.len() as i64);

    // --- series (data_template_rrd lokal) ---
    let rows = fetch(
        &my,
        "SELECT r.id, r.local_data_id, r.data_template_id, r.data_source_name,\
         r.data_source_type_id, r.rrd_heartbeat, r.rrd_minimum, r.rrd_maximum,\
         dl.host_id, dl.snmp_query_id, dl.snmp_index, dtd.data_input_id, dtd.active \
         FROM data_template_rrd r \
         JOIN data_local dl ON dl.id = r.local_data_id \
         LEFT JOIN data_template_data dtd ON dtd.local_data_id = dl.id \
         WHERE r.local_data_id > 0",
    )
    .await?;
    for r in &rows {
        let args = poll_args.get(&(i(r, "local_data_id"), s(r, "data_source_name")));
        sqlx::query(
            "INSERT INTO series(legacy_id,legacy_data_source_id,data_source_id,device_id,\
             data_template_id,data_input_method_id,data_query_id,snmp_index,name,ds_type,\
             heartbeat_secs,min_value,max_value,poll_arg1,poll_arg2,poll_arg3,active) \
             VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17) \
             ON CONFLICT(legacy_id) DO UPDATE SET name=EXCLUDED.name,ds_type=EXCLUDED.ds_type,\
             poll_arg1=EXCLUDED.poll_arg1,poll_arg2=EXCLUDED.poll_arg2,\
             poll_arg3=EXCLUDED.poll_arg3,active=EXCLUDED.active",
        )
        .bind(i(r, "id"))
        .bind(i(r, "local_data_id"))
        .bind(mapped(&data_sources, i(r, "local_data_id")))
        .bind(mapped(&devices, i(r, "host_id")))
        .bind(mapped(&data_tpl, i(r, "data_template_id")))
        .bind(mapped(&inputs, i(r, "data_input_id")))
        .bind(mapped(&queries, i(r, "snmp_query_id")))
        .bind(gs(r, "snmp_index"))
        .bind(s(r, "data_source_name"))
        .bind(ds_type(i(r, "data_source_type_id")))
        .bind(if i(r, "rrd_heartbeat") > 0 {
            i(r, "rrd_heartbeat") as i32
        } else {
            120
        })
        .bind(gf(r, "rrd_minimum"))
        .bind(gf(r, "rrd_maximum"))
        .bind(args.and_then(|a| a.0.clone()))
        .bind(args.and_then(|a| a.1.clone()))
        .bind(args.and_then(|a| a.2.clone()))
        .bind(i(r, "active") != 0)
        .execute(&pg)
        .await?;
    }
    counts.insert("series", rows.len() as i64);
    let series = load_map(&pg, "series").await?;

    // --- graphs + items ---
    let rows = fetch(
        &my,
        "SELECT gl.id, gl.graph_template_id, gl.host_id,\
         COALESCE(NULLIF(gtg.title_cache,''), NULLIF(gtg.title,''), '') AS title \
         FROM graph_local gl \
         LEFT JOIN graph_templates_graph gtg ON gtg.local_graph_id = gl.id",
    )
    .await?;
    for r in &rows {
        sqlx::query(
            "INSERT INTO graphs(legacy_id,device_id,graph_template_id,title) \
             VALUES($1,$2,$3,$4) ON CONFLICT(legacy_id) DO UPDATE SET \
             device_id=EXCLUDED.device_id,title=EXCLUDED.title",
        )
        .bind(i(r, "id"))
        .bind(mapped(&devices, i(r, "host_id")))
        .bind(mapped(&graph_tpl, i(r, "graph_template_id")))
        .bind(s(r, "title"))
        .execute(&pg)
        .await?;
    }
    counts.insert("graphs", rows.len() as i64);
    let graphs = load_map(&pg, "graphs").await?;

    let rows = fetch(
        &my,
        "SELECT id,local_graph_id,graph_template_id,task_item_id,color_id,graph_type_id,\
         cdef_id,text_format,sequence FROM graph_templates_item WHERE local_graph_id > 0",
    )
    .await?;
    for r in &rows {
        sqlx::query(
            "INSERT INTO graph_items(legacy_id,graph_id,graph_template_id,series_id,cdef_id,\
             item_type,color_hex,text_format,sequence) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) \
             ON CONFLICT(legacy_id) DO UPDATE SET series_id=EXCLUDED.series_id,\
             color_hex=EXCLUDED.color_hex,text_format=EXCLUDED.text_format,\
             sequence=EXCLUDED.sequence",
        )
        .bind(i(r, "id"))
        .bind(mapped(&graphs, i(r, "local_graph_id")))
        .bind(mapped(&graph_tpl, i(r, "graph_template_id")))
        .bind(mapped(&series, i(r, "task_item_id")))
        .bind(mapped(&cdefs, i(r, "cdef_id")))
        .bind(i(r, "graph_type_id") as i16)
        .bind(color_hex.get(&i(r, "color_id")).cloned())
        .bind(gs(r, "text_format"))
        .bind(i(r, "sequence") as i32)
        .execute(&pg)
        .await?;
    }
    counts.insert("graph_items", rows.len() as i64);

    // --- graph trees + items (parent dari order_key menyusul; posisi disimpan) ---
    let rows = fetch(&my, "SELECT id,name,sort_type FROM graph_tree").await?;
    for r in &rows {
        sqlx::query(
            "INSERT INTO graph_trees(legacy_id,name,sort_type) VALUES($1,$2,$3) \
             ON CONFLICT(legacy_id) DO UPDATE SET name=EXCLUDED.name,sort_type=EXCLUDED.sort_type",
        )
        .bind(i(r, "id"))
        .bind(s(r, "name"))
        .bind(i(r, "sort_type") as i16)
        .execute(&pg)
        .await?;
    }
    counts.insert("graph_trees", rows.len() as i64);
    let trees = load_map(&pg, "graph_trees").await?;

    let rows = fetch(
        &my,
        "SELECT id,graph_tree_id,local_graph_id,title,host_id,order_key FROM graph_tree_items",
    )
    .await?;
    let mut tree_items = 0i64;
    for r in &rows {
        let Some(tree_id) = mapped(&trees, i(r, "graph_tree_id")) else {
            continue;
        };
        sqlx::query(
            "INSERT INTO graph_tree_items(legacy_id,tree_id,title,graph_id,device_id,position) \
             VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(legacy_id) DO UPDATE SET \
             title=EXCLUDED.title,graph_id=EXCLUDED.graph_id,device_id=EXCLUDED.device_id,\
             position=EXCLUDED.position",
        )
        .bind(i(r, "id"))
        .bind(tree_id)
        .bind(gs(r, "title"))
        .bind(mapped(&graphs, i(r, "local_graph_id")))
        .bind(mapped(&devices, i(r, "host_id")))
        .bind(s(r, "order_key"))
        .execute(&pg)
        .await?;
        tree_items += 1;
    }
    counts.insert("graph_tree_items", tree_items);
    let _ = opt_id(0);

    // --- fitur native dari plugin aktif: aggregate color templates ---
    let rows = fetch(
        &my,
        "SELECT color_template_id,name FROM plugin_aggregate_color_templates",
    )
    .await
    .unwrap_or_default();
    for r in &rows {
        sqlx::query(
            "INSERT INTO aggregate_color_templates(legacy_id,name) VALUES($1,$2) \
             ON CONFLICT(legacy_id) DO UPDATE SET name=EXCLUDED.name",
        )
        .bind(i(r, "color_template_id"))
        .bind(s(r, "name"))
        .execute(&pg)
        .await?;
    }
    counts.insert("aggregate_color_templates", rows.len() as i64);
    let agg_tpl = load_map(&pg, "aggregate_color_templates").await?;
    let rows = fetch(
        &my,
        "SELECT color_template_item_id,color_template_id,color_id,sequence \
         FROM plugin_aggregate_color_template_items",
    )
    .await
    .unwrap_or_default();
    for r in &rows {
        sqlx::query(
            "INSERT INTO aggregate_color_template_items(legacy_id,template_id,color_hex,sequence) \
             VALUES($1,$2,$3,$4) ON CONFLICT(legacy_id) DO UPDATE SET \
             color_hex=EXCLUDED.color_hex,sequence=EXCLUDED.sequence",
        )
        .bind(i(r, "color_template_item_id"))
        .bind(mapped(&agg_tpl, i(r, "color_template_id")))
        .bind(color_hex.get(&i(r, "color_id")).cloned())
        .bind(i(r, "sequence") as i32)
        .execute(&pg)
        .await?;
    }
    counts.insert("aggregate_color_template_items", rows.len() as i64);

    // --- rrdclean -> kandidat Data Cleanup (referensi dry-run) ---
    let rows = fetch(
        &my,
        "SELECT id,name,last_mod,size,name_cache,local_data_id,data_template_name \
         FROM plugin_rrdclean",
    )
    .await
    .unwrap_or_default();
    for r in &rows {
        sqlx::query(
            "INSERT INTO legacy_cleanup_candidates(legacy_id,name,name_cache,size_bytes,\
             legacy_data_source_id,data_template_name) VALUES($1,$2,$3,$4,$5,$6) \
             ON CONFLICT(legacy_id) DO UPDATE SET size_bytes=EXCLUDED.size_bytes",
        )
        .bind(i(r, "id"))
        .bind(s(r, "name"))
        .bind(s(r, "name_cache"))
        .bind(i(r, "size"))
        .bind(opt_id(i(r, "local_data_id")))
        .bind(s(r, "data_template_name"))
        .execute(&pg)
        .await?;
    }
    counts.insert("legacy_cleanup_candidates", rows.len() as i64);

    // --- plugin_config -> registry (status 1=aktif, 4=terpasang nonaktif) ---
    let rows = fetch(
        &my,
        "SELECT directory,name,status,author,version FROM plugin_config",
    )
    .await
    .unwrap_or_default();
    for r in &rows {
        let state = if i(r, "status") == 1 {
            "active"
        } else {
            "installed"
        };
        sqlx::query(
            "INSERT INTO plugins(name,display_name,version,author,state) \
             VALUES($1,$2,$3,$4,$5) ON CONFLICT(name) DO UPDATE SET \
             display_name=EXCLUDED.display_name,version=EXCLUDED.version,state=EXCLUDED.state",
        )
        .bind(s(r, "directory"))
        .bind(s(r, "name"))
        .bind(s(r, "version"))
        .bind(s(r, "author"))
        .bind(state)
        .execute(&pg)
        .await?;
    }
    counts.insert("plugins_registry", rows.len() as i64);

    let counts_json = serde_json::to_value(&counts)?;
    sqlx::query("UPDATE import_runs SET finished_at=now(), counts=$2 WHERE id=$1")
        .bind(run_id)
        .bind(&counts_json)
        .execute(&pg)
        .await?;
    println!("import selesai run_id={run_id}");
    let mut keys: Vec<_> = counts.keys().collect();
    keys.sort();
    for k in keys {
        println!("{k}={}", counts[k]);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensitive_settings_are_skipped() {
        assert!(is_sensitive_setting("snmp_community"));
        assert!(is_sensitive_setting("mail_smtp_password"));
        assert!(!is_sensitive_setting("poller_interval"));
        assert!(!is_sensitive_setting("path_rrdtool"));
    }

    #[test]
    fn snmp_version_defaults_to_v2() {
        assert_eq!(map_snmp_version(0), 0);
        assert_eq!(map_snmp_version(1), 2);
        assert_eq!(map_snmp_version(2), 2);
        assert_eq!(map_snmp_version(3), 3);
        assert_eq!(map_snmp_version(99), 2);
    }

    #[test]
    fn ds_type_mapping() {
        assert_eq!(ds_type(1), "gauge");
        assert_eq!(ds_type(2), "counter");
        assert_eq!(ds_type(3), "derive");
        assert_eq!(ds_type(4), "absolute");
    }
}
