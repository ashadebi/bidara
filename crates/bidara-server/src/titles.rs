//! Judul graph dinamis + refresh metadata hemat.
//!
//! Graph menyimpan `title_template` dengan placeholder
//! ({device} {ifName} {ifAlias} {vlan_id} {vlan_name} {category})
//! dan kunci metadata sumbernya (meta_if_index / meta_vlan_id).
//! `graphs.title` adalah hasil render terakhir dari metadata
//! tersimpan di data_sources, jadi halaman graph tidak pernah
//! query SNMP. Refresh metadata berjalan terpisah dari poller
//! 60 detik: interval dari Settings (default 30 menit, bisa
//! 5/15/30/60/off), di-stagger per device, dan hanya mengambil
//! OID nama untuk ifIndex/VLAN yang benar-benar punya graph.
//! Hanya baris yang berubah yang di-update; device tidak
//! menjawab dilewati sampai interval berikutnya (tanpa retry
//! agresif). Judul manual (title_manual) tidak pernah ditimpa.

use bidara_poller::snmp::SnmpValue;
use sqlx::postgres::PgPool;
use sqlx::Row;
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

/// Metadata nama yang menjadi sumber render judul.
#[derive(Default, Clone, Debug)]
pub struct TitleMeta {
    pub device: String,
    pub if_name: String,
    pub if_alias: String,
    pub vlan_id: Option<i64>,
    pub vlan_name: String,
}

/// Render pola judul dari metadata terbaru. Placeholder yang
/// kosong dibersihkan (kurung kosong, spasi ganda, " -" menggantung)
/// supaya judul tetap rapi.
#[must_use]
pub fn render_title(template: &str, meta: &TitleMeta) -> String {
    let mut out = template
        .replace("{device}", &meta.device)
        .replace("{ifName}", &meta.if_name)
        .replace("{ifAlias}", &meta.if_alias)
        .replace(
            "{vlan_id}",
            &meta.vlan_id.map(|v| v.to_string()).unwrap_or_default(),
        )
        .replace("{vlan_name}", &meta.vlan_name)
        .replace("{port_description}", &meta.if_alias);
    out = out.replace("()", "").replace("( )", "");
    while out.contains("  ") {
        out = out.replace("  ", " ");
    }
    out = out.replace(" - - ", " - ");
    out.trim()
        .trim_end_matches('-')
        .trim()
        .to_string()
}

/// Turunkan pola judul dari judul hasil discovery + metadata yang
/// diketahui saat itu. Hanya bagian yang dikenali pasti yang
/// menjadi placeholder; sisanya tetap teks statis.
#[must_use]
pub fn derive_template(title: &str, meta: &TitleMeta) -> String {
    let mut tpl = title.to_string();
    if !meta.device.is_empty() {
        if let Some(rest) = tpl.strip_prefix(&meta.device) {
            tpl = format!("{{device}}{rest}");
        }
    }
    // Nama VLAN lebih dulu (bisa mengandung nama interface).
    if meta.vlan_name.len() >= 2 && tpl.contains(&meta.vlan_name) {
        tpl = tpl.replacen(&meta.vlan_name, "{vlan_name}", 1);
    }
    if let Some(vid) = meta.vlan_id {
        let needle = format!("VLAN {vid}");
        if tpl.contains(&needle) {
            tpl = tpl.replacen(&needle, "VLAN {vlan_id}", 1);
        }
    }
    if meta.if_name.len() >= 2 && tpl.contains(&meta.if_name) {
        tpl = tpl.replacen(&meta.if_name, "{ifName}", 1);
    }
    if meta.if_alias.len() >= 2 && meta.if_alias != meta.if_name && tpl.contains(&meta.if_alias) {
        tpl = tpl.replacen(&meta.if_alias, "{ifAlias}", 1);
    }
    tpl
}

pub struct RefreshReport {
    pub oids_requested: usize,
    pub changed: usize,
    pub titles_updated: usize,
    pub duration_ms: u128,
    pub note: String,
}

/// Render ulang semua judul dinamis satu device dari metadata
/// tersimpan. Mengembalikan jumlah judul yang berubah.
pub async fn rerender_device_titles(db: &PgPool, device_id: i64) -> usize {
    let rows = sqlx::query(
        "SELECT g.id, g.title, g.title_template, g.meta_vlan_id, \
                COALESCE(d.description,'') AS device, \
                COALESCE(ds.if_name,'') AS if_name, \
                COALESCE(ds.port_description,'') AS if_alias, \
                COALESCE(ds.vlan_name,'') AS vlan_name, ds.vlan_id \
         FROM graphs g JOIN devices d ON d.id=g.device_id \
         LEFT JOIN LATERAL ( \
           SELECT ds2.if_name, ds2.port_description, ds2.vlan_name, ds2.vlan_id \
           FROM graph_items gi JOIN series s ON s.id=gi.series_id \
           JOIN data_sources ds2 ON ds2.id=s.data_source_id \
           WHERE gi.graph_id=g.id ORDER BY gi.id LIMIT 1 \
         ) ds ON true \
         WHERE g.device_id=$1 AND NOT g.title_manual \
           AND g.title_template IS NOT NULL AND g.title_template<>''",
    )
    .bind(device_id)
    .fetch_all(db)
    .await
    .unwrap_or_default();
    let mut updated = 0usize;
    for r in &rows {
        let meta = TitleMeta {
            device: r.get("device"),
            if_name: r.get("if_name"),
            if_alias: r.get("if_alias"),
            vlan_id: r
                .get::<Option<i64>, _>("meta_vlan_id")
                .or_else(|| r.get::<Option<i64>, _>("vlan_id")),
            vlan_name: r.get("vlan_name"),
        };
        let rendered = render_title(&r.get::<String, _>("title_template"), &meta);
        if !rendered.is_empty() && rendered != r.get::<String, _>("title") {
            let id: i64 = r.get("id");
            if sqlx::query("UPDATE graphs SET title=$2 WHERE id=$1 AND NOT title_manual")
                .bind(id)
                .bind(&rendered)
                .execute(db)
                .await
                .is_ok()
            {
                updated += 1;
            }
        }
    }
    updated
}

/// Refresh metadata nama satu device secara hemat: hanya ifName/
/// ifAlias untuk ifIndex yang punya graph, dan nama VLAN hanya
/// bila device punya graph VLAN. Tanpa walk tabel interface.
pub async fn refresh_device_metadata(db: &PgPool, device_id: i64) -> RefreshReport {
    let started = Instant::now();
    let mut report = RefreshReport {
        oids_requested: 0,
        changed: 0,
        titles_updated: 0,
        duration_ms: 0,
        note: String::new(),
    };
    // Kunci metadata yang benar-benar dipakai graph device ini.
    let if_indexes: Vec<i64> = sqlx::query_scalar(
        "SELECT DISTINCT meta_if_index FROM graphs \
         WHERE device_id=$1 AND meta_if_index IS NOT NULL",
    )
    .bind(device_id)
    .fetch_all(db)
    .await
    .unwrap_or_default();
    let vlan_ids: Vec<i64> = sqlx::query_scalar(
        "SELECT DISTINCT meta_vlan_id FROM graphs \
         WHERE device_id=$1 AND meta_vlan_id IS NOT NULL",
    )
    .bind(device_id)
    .fetch_all(db)
    .await
    .unwrap_or_default();
    if if_indexes.is_empty() && vlan_ids.is_empty() {
        report.titles_updated = rerender_device_titles(db, device_id).await;
        stamp_refresh(db, device_id, 0).await;
        report.note = "no dynamic graph metadata on this device".into();
        report.duration_ms = started.elapsed().as_millis();
        return report;
    }
    let target = match crate::devices::device_target(db, device_id).await {
        Ok((_, t)) => t,
        Err(e) => {
            report.note = format!("skipped: {e}");
            report.duration_ms = started.elapsed().as_millis();
            return report;
        }
    };
    // ifName + ifAlias per ifIndex yang punya graph: 2 OID/port,
    // satu GET banyak varbind per batch 25 port.
    let mut names: HashMap<i64, String> = HashMap::new();
    let mut aliases: HashMap<i64, String> = HashMap::new();
    for chunk in if_indexes.chunks(25) {
        let mut oids: Vec<Vec<u32>> = Vec::new();
        for idx in chunk {
            oids.push(vec![1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 1, *idx as u32]);
            oids.push(vec![1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 18, *idx as u32]);
        }
        report.oids_requested += oids.len();
        match target.get_many(&oids).await {
            Ok(map) => {
                for (oid, value) in map {
                    if let SnmpValue::OctetString(s) = value {
                        let parts: Vec<&str> = oid.trim_start_matches('.').split('.').collect();
                        if parts.len() >= 11 {
                            if let Ok(idx) = parts[10].parse::<i64>() {
                                if parts[9] == "1" {
                                    names.insert(idx, s.trim().to_string());
                                } else if parts[9] == "18" {
                                    aliases.insert(idx, s.trim().to_string());
                                }
                            }
                        }
                    }
                }
            }
            Err(e) => {
                report.note = format!("device did not answer, skipped until next interval: {e}");
                report.duration_ms = started.elapsed().as_millis();
                return report;
            }
        }
    }
    // Nama VLAN: walk tabel nama saja, hanya bila ada graph VLAN.
    let mut vlan_names: HashMap<i64, String> = HashMap::new();
    if !vlan_ids.is_empty() {
        match target.walk(&[1, 3, 6, 1, 2, 1, 17, 7, 1, 4, 3, 1, 1]).await {
            Ok(rows) => {
                report.oids_requested += rows.len();
                let wanted: HashSet<i64> = vlan_ids.iter().copied().collect();
                for (oid, value) in rows {
                    if let (Some(vid), SnmpValue::OctetString(s)) =
                        (oid.last().map(|v| *v as i64), value)
                    {
                        if wanted.contains(&vid) {
                            vlan_names.insert(vid, s.trim().to_string());
                        }
                    }
                }
            }
            Err(_) => {
                // Nama VLAN tidak dijawab: nama lama dipertahankan.
            }
        }
    }
    // Bandingkan dengan tersimpan; update hanya yang berubah.
    let ds_rows = sqlx::query(
        "SELECT DISTINCT ds.id, ds.snmp_index, COALESCE(ds.if_name,'') AS if_name, \
                COALESCE(ds.port_description,'') AS alias, ds.vlan_id, \
                COALESCE(ds.vlan_name,'') AS vlan_name \
         FROM data_sources ds \
         JOIN series s ON s.data_source_id=ds.id \
         JOIN graph_items gi ON gi.series_id=s.id \
         JOIN graphs g ON g.id=gi.graph_id \
         WHERE g.device_id=$1",
    )
    .bind(device_id)
    .fetch_all(db)
    .await
    .unwrap_or_default();
    for r in &ds_rows {
        let ds_id: i64 = r.get("id");
        let idx: Option<i64> = r
            .get::<Option<String>, _>("snmp_index")
            .and_then(|v| v.parse().ok());
        let mut new_name: Option<String> = None;
        let mut new_alias: Option<String> = None;
        if let Some(idx) = idx {
            if let Some(n) = names.get(&idx) {
                if !n.is_empty() && *n != r.get::<String, _>("if_name") {
                    new_name = Some(n.clone());
                }
            }
            if let Some(a) = aliases.get(&idx) {
                if *a != r.get::<String, _>("alias") {
                    new_alias = Some(a.clone());
                }
            }
        }
        let mut new_vlan_name: Option<String> = None;
        if let Some(vid) = r.get::<Option<i64>, _>("vlan_id") {
            if let Some(n) = vlan_names.get(&vid) {
                if *n != r.get::<String, _>("vlan_name") {
                    new_vlan_name = Some(n.clone());
                }
            }
        }
        if new_name.is_some() || new_alias.is_some() || new_vlan_name.is_some() {
            let res = sqlx::query(
                "UPDATE data_sources SET \
                 if_name=COALESCE($2,if_name), \
                 port_description=COALESCE($3,port_description), \
                 vlan_name=COALESCE($4,vlan_name) WHERE id=$1",
            )
            .bind(ds_id)
            .bind(&new_name)
            .bind(&new_alias)
            .bind(&new_vlan_name)
            .execute(db)
            .await;
            if res.is_ok() {
                report.changed += 1;
            }
        }
    }
    report.titles_updated = rerender_device_titles(db, device_id).await;
    stamp_refresh(db, device_id, report.changed as i32).await;
    if report.note.is_empty() {
        report.note = format!(
            "{} OID requested, {} metadata row(s) changed, {} title(s) updated",
            report.oids_requested, report.changed, report.titles_updated
        );
    }
    report.duration_ms = started.elapsed().as_millis();
    report
}

async fn stamp_refresh(db: &PgPool, device_id: i64, changed: i32) {
    let _ = sqlx::query(
        "UPDATE devices SET metadata_refreshed_at=now(), metadata_changed=$2 WHERE id=$1",
    )
    .bind(device_id)
    .bind(changed)
    .execute(db)
    .await;
}

/// Interval refresh dari Settings (menit); 0 = off.
pub async fn refresh_interval_minutes(db: &PgPool) -> i64 {
    sqlx::query_scalar::<_, String>(
        "SELECT value FROM settings WHERE name='metadata_refresh_minutes'",
    )
    .fetch_optional(db)
    .await
    .ok()
    .flatten()
    .and_then(|v| v.trim().parse::<i64>().ok())
    .unwrap_or(30)
}

/// Loop latar refresh metadata: cek tiap menit, device jatuh tempo
/// di-stagger dengan offset device_id supaya tidak serentak, dan
/// hanya device yang punya graph dinamis yang disentuh.
pub async fn scheduler_loop(db: PgPool) {
    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
        let interval = refresh_interval_minutes(&db).await;
        if interval <= 0 {
            continue;
        }
        let minute = (std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() / 60)
            .unwrap_or(0)) as i64;
        let due: Vec<i64> = sqlx::query_scalar(
            "SELECT DISTINCT d.id FROM devices d \
             JOIN graphs g ON g.device_id=d.id \
             WHERE g.title_template IS NOT NULL AND NOT d.disabled \
               AND (d.metadata_refreshed_at IS NULL \
                    OR d.metadata_refreshed_at < now() - make_interval(mins => $1))",
        )
        .bind(interval as i32)
        .fetch_all(&db)
        .await
        .unwrap_or_default();
        for device_id in due {
            // Stagger: tiap device hanya jalan pada menit
            // (minute + device_id) % interval == 0.
            if (minute + device_id) % interval != 0 {
                continue;
            }
            let _ = refresh_device_metadata(&db, device_id).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta() -> TitleMeta {
        TitleMeta {
            device: "SW1".into(),
            if_name: "sfp1.CLIENT-A".into(),
            if_alias: "Client A uplink".into(),
            vlan_id: Some(246),
            vlan_name: "vlan246-CLIENT-A".into(),
        }
    }

    #[test]
    fn render_and_derive_roundtrip() {
        let m = meta();
        let tpl = derive_template(
            "SW1 - Switch - MAC Count VLAN 246 (vlan246-CLIENT-A)",
            &m,
        );
        assert_eq!(
            tpl,
            "{device} - Switch - MAC Count VLAN {vlan_id} ({vlan_name})"
        );
        assert_eq!(
            render_title(&tpl, &m),
            "SW1 - Switch - MAC Count VLAN 246 (vlan246-CLIENT-A)"
        );
        // Nama client berubah A -> AB: judul mengikuti metadata.
        let mut m2 = m.clone();
        m2.vlan_name = "vlan246-CLIENT-AB".into();
        assert_eq!(
            render_title(&tpl, &m2),
            "SW1 - Switch - MAC Count VLAN 246 (vlan246-CLIENT-AB)"
        );
    }

    #[test]
    fn derive_interface_title() {
        let m = meta();
        let tpl = derive_template("SW1 - Traffic - sfp1.CLIENT-A (Client A uplink)", &m);
        assert_eq!(tpl, "{device} - Traffic - {ifName} ({ifAlias})");
        let mut m2 = m.clone();
        m2.if_name = "sfp1.CLIENT-AB".into();
        m2.if_alias = "Client AB uplink".into();
        assert_eq!(
            render_title(&tpl, &m2),
            "SW1 - Traffic - sfp1.CLIENT-AB (Client AB uplink)"
        );
    }

    #[test]
    fn render_cleans_empty_placeholders() {
        let m = TitleMeta {
            device: "SW1".into(),
            ..Default::default()
        };
        assert_eq!(
            render_title("{device} - MAC Count VLAN {vlan_id} ({vlan_name})", &m),
            "SW1 - MAC Count VLAN"
        );
    }
}
