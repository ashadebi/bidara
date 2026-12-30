//! Router Backup native (padanan plugin routerconfigs, model
//! mt-backup user): MikroTik `.rsc` export, BSDRP direktori file
//! (etc/rc.conf, etc/local/bird.conf, cfg/*, checkpoint Titian,
//! _meta.txt, _symlinks.txt), Linux/FreeBSD file .txt per section.
//! Jadwal default 08:00 & 18:00 WIB, retensi daily/weekly/monthly,
//! diff + download dari dashboard. Backup = read-only di device
//! (export/collect). Restore bukan v1. Kredensial terenkripsi
//! at-rest (secrets.rs), tidak pernah dilog/ditampilkan.

use bidara_poller::snmp::{parse_oid, SnmpTarget, SnmpValue};
use sqlx::postgres::PgPool;
use sqlx::Row;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::secrets;

#[must_use]
pub fn backup_dir() -> PathBuf {
    let dir =
        std::env::var("BIDARA_BACKUP_DIR").unwrap_or_else(|_| "/var/lib/bidara/backups".to_owned());
    PathBuf::from(dir)
}

#[derive(Clone, Debug)]
pub struct BackupConfig {
    pub device_id: i64,
    pub enabled: bool,
    pub device_type: String,
    pub method: String,
    pub port: i32,
    pub username: String,
    pub secret_encrypted: Option<String>,
    pub secret_kind: String,
    pub schedule: String,
    pub retention_daily: i32,
    pub retention_weekly: i32,
    pub retention_monthly: i32,
}

pub async fn load_config(db: &PgPool, device_id: i64) -> Option<BackupConfig> {
    let r = sqlx::query("SELECT * FROM backup_configs WHERE device_id=$1")
        .bind(device_id)
        .fetch_optional(db)
        .await
        .ok()
        .flatten()?;
    Some(BackupConfig {
        device_id,
        enabled: r.get("enabled"),
        device_type: r.get("device_type"),
        method: r.get("method"),
        port: r.get("port"),
        username: r.get("username"),
        secret_encrypted: r.get("secret_encrypted"),
        secret_kind: r.get("secret_kind"),
        schedule: r.get("schedule"),
        retention_daily: r.get("retention_daily"),
        retention_weekly: r.get("retention_weekly"),
        retention_monthly: r.get("retention_monthly"),
    })
}

/// Hasil deteksi vendor satu device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Detection {
    /// mikrotik|juniper|cisco-nexus|zte|huawei|bsdrp|linux|freebsd|unknown
    pub vendor: String,
    pub model: String,
    /// template|sysObjectID|sysDescr|none
    pub source: String,
}

#[must_use]
pub fn vendor_label(vendor: &str) -> &'static str {
    match vendor {
        "mikrotik" => "MikroTik RouterOS",
        "juniper" => "Juniper Junos",
        "cisco-nexus" => "Cisco Nexus NX-OS",
        "zte" => "ZTE ZXROS",
        "huawei" => "Huawei VRP",
        "tp-link" => "TP-Link OLT",
        "bsdrp" => "BSDRP",
        "linux" => "Linux",
        "freebsd" => "FreeBSD",
        _ => "Unknown",
    }
}

fn vendor_from_text(hay: &str) -> Option<&'static str> {
    let hay = hay.to_lowercase();
    if hay.contains("mikrotik") || hay.contains("routeros") {
        Some("mikrotik")
    } else if hay.contains("juniper") || hay.contains("junos") {
        Some("juniper")
    } else if hay.contains("nexus") || hay.contains("nx-os") || hay.contains("nxos") {
        Some("cisco-nexus")
    } else if hay.contains("zte") || hay.contains("zxros") || hay.contains("zxctn") {
        Some("zte")
    } else if hay.contains("tp-link") || hay.contains("deltastream") || hay.contains("ds-p7") {
        Some("tp-link")
    } else if hay.contains("huawei") || hay.contains("vrp") {
        Some("huawei")
    } else if hay.contains("bsdrp") {
        Some("bsdrp")
    } else if hay.contains("freebsd") {
        Some("freebsd")
    } else if hay.contains("linux") || hay.contains("debian") || hay.contains("ubuntu") {
        Some("linux")
    } else {
        None
    }
}

/// Nomor enterprise (PEN) dari sysObjectID 1.3.6.1.4.1.<pen>.*
fn enterprise_number(sys_object_id: &str) -> Option<u32> {
    let oid = sys_object_id.trim().trim_start_matches('.');
    let rest = oid.strip_prefix("1.3.6.1.4.1.")?;
    rest.split('.').next()?.parse().ok()
}

fn vendor_from_enterprise(pen: u32) -> Option<&'static str> {
    match pen {
        14988 => Some("mikrotik"),
        2636 => Some("juniper"),
        9 => Some("cisco-nexus"),
        3902 => Some("zte"),
        2011 => Some("huawei"),
        11863 => Some("tp-link"),
        _ => None,
    }
}

/// Model/OS ringkas dari sysDescr (tanpa mengarang: hanya potongan
/// teks yang device sendiri laporkan).
fn model_from_sys_descr(vendor: &str, sys_descr: &str) -> String {
    let descr = sys_descr.trim().trim_matches('"');
    if descr.is_empty() {
        return String::new();
    }
    if let Some(rest) = descr.strip_prefix("RouterOS ") {
        return rest.split_whitespace().next().unwrap_or("").to_owned();
    }
    if vendor == "juniper" {
        if let Some(start) = descr.find('[') {
            if let Some(end) = descr[start..].find(']') {
                return descr[start + 1..start + end].to_owned();
            }
        }
        for tok in descr.split(|c: char| c.is_whitespace() || c == ',') {
            let low = tok.to_lowercase();
            if low.starts_with("qfx")
                || low.starts_with("mx")
                || low.starts_with("ex")
                || low.starts_with("srx")
                || low.starts_with("acx")
            {
                return tok.to_owned();
            }
        }
    }
    let first = descr.lines().next().unwrap_or("").trim();
    let first = first.split(',').next().unwrap_or(first).trim();
    first.chars().take(80).collect()
}

/// Deteksi vendor berurutan: host template spesifik (bukan
/// Generic) -> sysObjectID enterprise -> kata kunci sysDescr ->
/// unknown jujur. Template Generic tidak pernah menang atas SNMP.
#[must_use]
pub fn detect_vendor(template: &str, sys_object_id: &str, sys_descr: &str) -> Detection {
    let tpl = template.trim();
    if !tpl.is_empty() && !tpl.to_lowercase().contains("generic") {
        if let Some(v) = vendor_from_text(tpl) {
            return Detection {
                vendor: v.to_owned(),
                model: model_from_sys_descr(v, sys_descr),
                source: "template".to_owned(),
            };
        }
    }
    if let Some(pen) = enterprise_number(sys_object_id) {
        if let Some(v) = vendor_from_enterprise(pen) {
            return Detection {
                vendor: v.to_owned(),
                model: model_from_sys_descr(v, sys_descr),
                source: "sysObjectID".to_owned(),
            };
        }
    }
    if let Some(v) = vendor_from_text(sys_descr) {
        return Detection {
            vendor: v.to_owned(),
            model: model_from_sys_descr(v, sys_descr),
            source: "sysDescr".to_owned(),
        };
    }
    Detection {
        vendor: "unknown".to_owned(),
        model: String::new(),
        source: "none".to_owned(),
    }
}

/// Kompatibilitas pemanggil lama.
#[must_use]
pub fn detect_type(template: &str, sys_descr: &str) -> &'static str {
    match detect_vendor(template, "", sys_descr).vendor.as_str() {
        "mikrotik" => "mikrotik",
        "juniper" => "juniper",
        "cisco-nexus" => "cisco-nexus",
        "zte" => "zte",
        "huawei" => "huawei",
        "tp-link" => "tp-link",
        "bsdrp" => "bsdrp",
        "linux" => "linux",
        "freebsd" => "freebsd",
        _ => "auto",
    }
}

/// Perintah backup config read-only per vendor + ekstensi file.
#[must_use]
pub fn backup_command(vendor: &str) -> Option<(&'static str, &'static str)> {
    match vendor {
        "mikrotik" => Some(("/export", "rsc")),
        "juniper" => Some(("show configuration | display set", "set.txt")),
        "cisco-nexus" => Some(("terminal length 0 ; show running-config", "cfg")),
        "zte" => Some(("terminal length 0 ; show running-config", "cfg")),
        "huawei" => Some((
            "screen-length 0 temporary ; display current-configuration",
            "cfg",
        )),
        _ => None,
    }
}

/// Perintah uji koneksi read-only per vendor.
#[must_use]
pub fn test_command(vendor: &str) -> &'static str {
    match vendor {
        "mikrotik" => "/system identity print",
        "juniper" => "show version | match Model",
        "cisco-nexus" => "show version | include NXOS",
        "zte" => "show version",
        "huawei" => "display version",
        "bsdrp" | "freebsd" => "hostname; uname -a",
        _ => "hostname; uname -a",
    }
}

/// Kredensial backup lengkap? (username + secret tersimpan)
#[must_use]
pub fn credentials_ready(cfg: &BackupConfig) -> bool {
    !cfg.username.trim().is_empty() && cfg.secret_encrypted.is_some()
}

struct SshTarget {
    host: String,
    port: i32,
    username: String,
    secret: String,
    secret_kind: String,
}

/// Jalankan perintah SSH read-only; password via SSHPASS env
/// (sshpass -e), key via file sementara 600 yang dihapus sesudahnya.
/// Output stdout dikembalikan; stderr dipotong & dibersihkan.
async fn ssh_run(target: &SshTarget, remote_cmd: &str) -> Result<Vec<u8>, String> {
    let mut key_file: Option<PathBuf> = None;
    let mut cmd = tokio::process::Command::new(if target.secret_kind == "password" {
        "sshpass"
    } else {
        "ssh"
    });
    if target.secret_kind == "password" {
        cmd.arg("-e").arg("ssh");
        cmd.env("SSHPASS", &target.secret);
    }
    cmd.args([
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-o",
        "ConnectTimeout=10",
        "-o",
        "BatchMode=no",
        "-o",
        "HostKeyAlgorithms=+ssh-rsa",
        "-o",
        "PubkeyAcceptedAlgorithms=+ssh-rsa",
        "-p",
        &target.port.to_string(),
    ]);
    if target.secret_kind == "key" {
        let path = std::env::temp_dir().join(format!("bidara-backup-key-{}", std::process::id()));
        tokio::fs::write(&path, &target.secret)
            .await
            .map_err(|e| format!("failed to write temporary key: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        cmd.arg("-i").arg(&path);
        cmd.args(["-o", "BatchMode=yes"]);
        key_file = Some(path);
    }
    cmd.arg(format!("{}@{}", target.username, target.host));
    cmd.arg(remote_cmd);
    let out = tokio::time::timeout(Duration::from_secs(120), cmd.output()).await;
    if let Some(path) = key_file {
        let _ = tokio::fs::remove_file(path).await;
    }
    let out = out
        .map_err(|_| "SSH timed out after 120 seconds".to_owned())?
        .map_err(|e| format!("could not run SSH: {e}"))?;
    if out.status.success() {
        Ok(out.stdout)
    } else {
        let err = String::from_utf8_lossy(&out.stderr);
        let first = err.lines().next().unwrap_or("").trim().to_owned();
        Err(format!(
            "SSH failed (exit {}): {}",
            out.status.code().unwrap_or(-1),
            first.chars().take(200).collect::<String>()
        ))
    }
}

fn wib_stamp(unix: i64) -> String {
    // WIB = UTC+7; format YYYYMMDD-HHMMSS tanpa dependensi chrono.
    let t = unix + 7 * 3600;
    let days = t.div_euclid(86_400);
    let secs = t.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}{m:02}{d:02}-{:02}{:02}{:02}",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    // Algoritme Howard Hinnant.
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Jalankan satu backup; catat backup_runs; return run id.
/// `trigger`: manual|schedule|telegram.
pub async fn run_backup(db: &PgPool, device_id: i64, trigger: &str) -> Result<i64, String> {
    let dev = sqlx::query(
        "SELECT d.description, d.hostname, COALESCE(d.snmp_sys_descr,'') AS descr, \
                COALESCE(d.detected_vendor,'') AS detected, \
                COALESCE(d.sys_object_id,'') AS sys_oid, \
                COALESCE(t.name,'') AS tpl \
         FROM devices d LEFT JOIN host_templates t ON t.id=d.host_template_id \
         WHERE d.id=$1",
    )
    .bind(device_id)
    .fetch_optional(db)
    .await
    .map_err(|e| e.to_string())?
    .ok_or_else(|| "device not found".to_owned())?;
    let description: String = dev.get("description");
    let hostname: String = dev.get("hostname");
    let cfg = load_config(db, device_id)
        .await
        .ok_or_else(|| "no backup config created for this device yet".to_owned())?;
    let device_type = if cfg.device_type == "auto" {
        let detected: String = dev.get("detected");
        if !detected.is_empty() && detected != "unknown" {
            detected
        } else {
            detect_vendor(
                &dev.get::<String, _>("tpl"),
                &dev.get::<String, _>("sys_oid"),
                &dev.get::<String, _>("descr"),
            )
            .vendor
        }
    } else {
        cfg.device_type.clone()
    };
    let run_id: i64 = sqlx::query_scalar(
        "INSERT INTO backup_runs (device_id, trigger, device_type) \
         VALUES ($1,$2,$3) RETURNING id",
    )
    .bind(device_id)
    .bind(trigger)
    .bind(&device_type)
    .fetch_one(db)
    .await
    .map_err(|e| e.to_string())?;

    let result = collect(&cfg, &device_type, &hostname, &description).await;
    match result {
        Ok((rel_path, size, sha)) => {
            let _ = sqlx::query(
                "UPDATE backup_runs SET status='ok', finished_at=now(), \
                 size_bytes=$2, path=$3, sha256=$4, message='ok' WHERE id=$1",
            )
            .bind(run_id)
            .bind(size)
            .bind(&rel_path)
            .bind(&sha)
            .execute(db)
            .await;
            prune_retention(db, &cfg).await;
            Ok(run_id)
        }
        Err(msg) => {
            let _ = sqlx::query(
                "UPDATE backup_runs SET status='failed', finished_at=now(), \
                 message=$2 WHERE id=$1",
            )
            .bind(run_id)
            .bind(msg.chars().take(500).collect::<String>())
            .execute(db)
            .await;
            Ok(run_id)
        }
    }
}

async fn collect(
    cfg: &BackupConfig,
    device_type: &str,
    hostname: &str,
    description: &str,
) -> Result<(String, i64, String), String> {
    if cfg.method == "api" {
        return Err(
            "API method is not available for this vendor yet; use SSH (MikroTik SSH export is supported)"
                .to_owned(),
        );
    }
    if cfg.username.is_empty() {
        return Err("backup username is empty".to_owned());
    }
    let secret_enc = cfg
        .secret_encrypted
        .as_deref()
        .ok_or_else(|| "backup credentials not set".to_owned())?;
    let secret = secrets::decrypt(secret_enc)?;
    let target = SshTarget {
        host: hostname.to_owned(),
        port: cfg.port,
        username: cfg.username.clone(),
        secret,
        secret_kind: cfg.secret_kind.clone(),
    };
    let stamp = wib_stamp(now_unix());
    let safe_name: String = description
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let base = backup_dir().join(cfg.device_id.to_string());
    tokio::fs::create_dir_all(&base)
        .await
        .map_err(|e| format!("failed to create backup directory: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700));
        if let Some(parent) = base.parent() {
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }

    match device_type {
        "mikrotik" | "juniper" | "cisco-nexus" | "zte" | "huawei" => {
            let (cmd, ext) = backup_command(device_type)
                .ok_or_else(|| format!("no backup command for vendor '{device_type}'"))?;
            let out = ssh_run(&target, cmd).await?;
            let text = String::from_utf8_lossy(&out);
            if out.len() < 32 || text.trim().is_empty() {
                return Err(format!(
                    "{} backup output is empty/too short ({} bytes)",
                    vendor_label(device_type),
                    out.len()
                ));
            }
            let lower = text.to_lowercase();
            if lower.contains("invalid input")
                || lower.contains("syntax error")
                || lower.contains("% unknown command")
                || lower.contains("unknown command")
            {
                return Err(format!(
                    "{} rejected the backup command; first line: {}",
                    vendor_label(device_type),
                    text.lines().next().unwrap_or("").chars().take(160).collect::<String>()
                ));
            }
            let file = format!("{safe_name}-{stamp}.{ext}");
            write_private(&base.join(&file), &out).await?;
            Ok((
                format!("{}/{file}", cfg.device_id),
                out.len() as i64,
                secrets::sha256_hex(&out),
            ))
        }
        "tp-link" => Err(
            "TP-Link OLT backup method is not verified yet for this firmware; \
             device is detected and waiting for a verified CLI backup method"
                .to_owned(),
        ),
        "bsdrp" => {
            let dir_name = format!("{safe_name}-{stamp}");
            let dir = base.join(&dir_name);
            let mut total: i64 = 0;
            let mut manifest = String::new();
            // File inti model mt-backup.
            let fixed = [
                "etc/rc.conf",
                "etc/local/bird.conf",
                "etc/rc.local",
                "etc/hosts",
                "etc/resolv.conf",
            ];
            for rel in fixed {
                if let Ok(out) = ssh_run(&target, &format!("cat /{rel} 2>/dev/null")).await {
                    if !out.is_empty() {
                        write_rel(&dir, rel, &out).await?;
                        total += out.len() as i64;
                        manifest.push_str(&format!("{rel} {} {}\n", out.len(), secrets::sha256_hex(&out)));
                    }
                }
            }
            // cfg/* dan checkpoint Titian: daftar lalu ambil satu-satu.
            for (remote_dir, local_prefix) in
                [("/cfg", "cfg"), ("/opt/titian/etc/checkpoints", "opt/titian/etc/checkpoints")]
            {
                if let Ok(list) =
                    ssh_run(&target, &format!("ls -1 {remote_dir} 2>/dev/null")).await
                {
                    for name in String::from_utf8_lossy(&list).lines() {
                        let name = name.trim();
                        if name.is_empty() || name.contains('/') || name.contains("..") {
                            continue;
                        }
                        if let Ok(out) =
                            ssh_run(&target, &format!("cat {remote_dir}/{name} 2>/dev/null"))
                                .await
                        {
                            if !out.is_empty() {
                                let rel = format!("{local_prefix}/{name}");
                                write_rel(&dir, &rel, &out).await?;
                                total += out.len() as i64;
                                manifest.push_str(&format!(
                                    "{rel} {} {}\n",
                                    out.len(),
                                    secrets::sha256_hex(&out)
                                ));
                            }
                        }
                    }
                }
            }
            if total == 0 {
                return Err("no BSDRP files could be retrieved".to_owned());
            }
            let symlinks = ssh_run(
                &target,
                "find /etc /cfg -type l -exec ls -l {} \\; 2>/dev/null | head -200",
            )
            .await
            .unwrap_or_default();
            write_rel(&dir, "_symlinks.txt", &symlinks).await?;
            let meta = format!(
                "device={description}\nhost={hostname}\ntype=bsdrp\nstamp_wib={stamp}\n{manifest}"
            );
            write_rel(&dir, "_meta.txt", meta.as_bytes()).await?;
            Ok((
                format!("{}/{dir_name}", cfg.device_id),
                total,
                secrets::sha256_hex(manifest.as_bytes()),
            ))
        }
        "linux" | "freebsd" => {
            let sections: &[(&str, &str)] = if device_type == "linux" {
                &[
                    ("hostname", "hostname; uname -a"),
                    ("ip-addr", "ip addr; ip route"),
                    ("interfaces", "cat /etc/network/interfaces 2>/dev/null; ls /etc/netplan 2>/dev/null"),
                    ("fstab", "cat /etc/fstab"),
                    ("hosts", "cat /etc/hosts"),
                    ("crontab", "crontab -l 2>/dev/null; ls /etc/cron.d 2>/dev/null"),
                    ("services", "systemctl list-unit-files --state=enabled 2>/dev/null | head -100"),
                ]
            } else {
                &[
                    ("hostname", "hostname; uname -a"),
                    ("ifconfig", "ifconfig -a; netstat -rn"),
                    ("rc-conf", "cat /etc/rc.conf; cat /etc/rc.conf.local 2>/dev/null"),
                    ("fstab", "cat /etc/fstab"),
                    ("hosts", "cat /etc/hosts"),
                    ("crontab", "crontab -l 2>/dev/null; ls /etc/cron.d 2>/dev/null"),
                ]
            };
            let mut body = format!("# Bidara backup {description} ({hostname}) {stamp} WIB\n");
            let mut ok_sections = 0;
            let mut last_err = String::new();
            for (name, cmd) in sections {
                body.push_str(&format!("\n===== {name} =====\n"));
                match ssh_run(&target, cmd).await {
                    Ok(out) => {
                        ok_sections += 1;
                        body.push_str(&String::from_utf8_lossy(&out));
                    }
                    Err(e) => {
                        last_err = e.clone();
                        body.push_str(&format!("(failed: {e})\n"));
                    }
                }
            }
            if ok_sections == 0 {
                return Err(format!("all SSH sections failed: {last_err}"));
            }
            let file = format!("{safe_name}-{stamp}.txt");
            write_private(&base.join(&file), body.as_bytes()).await?;
            Ok((
                format!("{}/{file}", cfg.device_id),
                body.len() as i64,
                secrets::sha256_hex(body.as_bytes()),
            ))
        }
        _ => Err(
            "vendor not detected for this device; run Detect vendor in Router Backups or choose the type manually (MikroTik/Juniper/Cisco Nexus/ZTE/Huawei/BSDRP/Linux/FreeBSD)"
                .to_owned(),
        ),
    }
}

async fn write_rel(dir: &Path, rel: &str, data: &[u8]) -> Result<(), String> {
    let path = dir.join(rel);
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| e.to_string())?;
    }
    write_private(&path, data).await
}

/// Tulis file backup dengan permission 600 (config berisi secret).
async fn write_private(path: &Path, data: &[u8]) -> Result<(), String> {
    tokio::fs::write(path, data)
        .await
        .map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// Baca isi backup sebagai teks untuk diff/download (direktori BSDRP
/// digabung per file dengan header). Batasi 2 MB.
pub async fn read_backup_text(rel_path: &str) -> Result<String, String> {
    let path = backup_dir().join(rel_path);
    // Cegah path traversal.
    let canon_base = backup_dir();
    if !path.starts_with(&canon_base) || rel_path.contains("..") {
        return Err("invalid backup path".to_owned());
    }
    if path.is_dir() {
        let mut out = String::new();
        let mut stack = vec![path.clone()];
        let mut files = Vec::new();
        while let Some(d) = stack.pop() {
            if let Ok(mut rd) = tokio::fs::read_dir(&d).await {
                while let Ok(Some(entry)) = rd.next_entry().await {
                    let p = entry.path();
                    if p.is_dir() {
                        stack.push(p);
                    } else {
                        files.push(p);
                    }
                }
            }
        }
        files.sort();
        for f in files {
            if out.len() > 2_000_000 {
                out.push_str("\n…(truncated at 2 MB)\n");
                break;
            }
            let rel = f.strip_prefix(&path).unwrap_or(&f).display();
            out.push_str(&format!("\n===== {rel} =====\n"));
            match tokio::fs::read(&f).await {
                Ok(data) => out.push_str(&String::from_utf8_lossy(&data)),
                Err(e) => out.push_str(&format!("(unreadable: {e})\n")),
            }
        }
        Ok(out)
    } else {
        let data = tokio::fs::read(&path)
            .await
            .map_err(|e| format!("backup file unreadable: {e}"))?;
        Ok(String::from_utf8_lossy(&data[..data.len().min(2_000_000)]).into_owned())
    }
}

/// Diff baris sederhana (LCS dibatasi; untuk config router cukup
/// tampilkan baris yang hanya ada di salah satu sisi).
#[must_use]
pub fn diff_lines(a: &str, b: &str) -> String {
    use std::collections::HashSet;
    let a_lines: Vec<&str> = a.lines().collect();
    let b_lines: Vec<&str> = b.lines().collect();
    let a_set: HashSet<&str> = a_lines.iter().copied().collect();
    let b_set: HashSet<&str> = b_lines.iter().copied().collect();
    let mut out = String::new();
    let mut removed = 0;
    let mut added = 0;
    for line in &a_lines {
        if !b_set.contains(line) {
            out.push_str(&format!("- {line}\n"));
            removed += 1;
        }
    }
    for line in &b_lines {
        if !a_set.contains(line) {
            out.push_str(&format!("+ {line}\n"));
            added += 1;
        }
    }
    if removed == 0 && added == 0 {
        "No line differences.\n".to_owned()
    } else {
        format!("{removed} lines removed, {added} lines added:\n{out}")
    }
}

/// Retensi daily/weekly/monthly: simpan semua run dalam
/// retention_daily hari; di luar itu simpan run pertama tiap minggu
/// (retention_weekly minggu) dan tiap bulan (retention_monthly
/// bulan); sisanya file dihapus, path dikosongkan.
async fn prune_retention(db: &PgPool, cfg: &BackupConfig) {
    let rows = sqlx::query(
        "SELECT id, path, extract(epoch FROM started_at)::bigint AS ts \
         FROM backup_runs WHERE device_id=$1 AND status='ok' AND path<>'' \
         ORDER BY started_at DESC",
    )
    .bind(cfg.device_id)
    .fetch_all(db)
    .await
    .unwrap_or_default();
    let runs: Vec<(i64, String, i64)> = rows
        .iter()
        .map(|r| (r.get("id"), r.get("path"), r.get("ts")))
        .collect();
    let keep = retention_keep(
        &runs.iter().map(|r| r.2).collect::<Vec<_>>(),
        now_unix(),
        cfg.retention_daily as i64,
        cfg.retention_weekly as i64,
        cfg.retention_monthly as i64,
    );
    for ((id, path, _), keep_it) in runs.iter().zip(keep.iter()) {
        if !keep_it {
            let full = backup_dir().join(path);
            if full.is_dir() {
                let _ = tokio::fs::remove_dir_all(&full).await;
            } else {
                let _ = tokio::fs::remove_file(&full).await;
            }
            let _ = sqlx::query(
                "UPDATE backup_runs SET path='', message='file deleted by retention' WHERE id=$1",
            )
            .bind(id)
            .execute(db)
            .await;
        }
    }
}

/// Keputusan retensi murni (diuji unit). `timestamps` urut menurun.
#[must_use]
pub fn retention_keep(
    timestamps: &[i64],
    now: i64,
    daily_days: i64,
    weekly_weeks: i64,
    monthly_months: i64,
) -> Vec<bool> {
    use std::collections::HashSet;
    let mut keep = vec![false; timestamps.len()];
    let mut weeks_seen: HashSet<i64> = HashSet::new();
    let mut months_seen: HashSet<i64> = HashSet::new();
    for (i, ts) in timestamps.iter().enumerate() {
        let age_days = (now - ts).max(0) / 86_400;
        if age_days <= daily_days {
            keep[i] = true;
            continue;
        }
        let week = ts.div_euclid(7 * 86_400);
        if age_days <= daily_days + weekly_weeks * 7 && weeks_seen.insert(week) {
            keep[i] = true;
            continue;
        }
        let month = ts.div_euclid(30 * 86_400);
        if age_days <= daily_days + monthly_months * 30 && months_seen.insert(month) {
            keep[i] = true;
        }
    }
    keep
}

/// Pastikan semua device punya baris backup config (nonaktif,
/// menunggu kredensial) supaya tampil di menu Router Backups.
pub async fn ensure_backup_configs(db: &PgPool) {
    let _ = sqlx::query(
        "INSERT INTO backup_configs (device_id) SELECT id FROM devices \
         ON CONFLICT (device_id) DO NOTHING",
    )
    .execute(db)
    .await;
}

/// Deteksi vendor satu device: SNMP GET sysObjectID.0 + sysDescr.0
/// memakai kredensial tersimpan (read-only), simpan hasilnya ke
/// devices.detected_*. SNMP tidak menjawab -> klasifikasi dari
/// template saja, atau unknown jujur; tidak pernah mengarang.
pub async fn detect_device(db: &PgPool, device_id: i64) -> Result<Detection, String> {
    let dev = sqlx::query(
        "SELECT d.hostname, d.snmp_version, d.snmp_port, d.snmp_timeout_ms, \
                COALESCE(d.snmp_sys_descr,'') AS descr, COALESCE(t.name,'') AS tpl \
         FROM devices d LEFT JOIN host_templates t ON t.id=d.host_template_id \
         WHERE d.id=$1",
    )
    .bind(device_id)
    .fetch_optional(db)
    .await
    .map_err(|e| e.to_string())?
    .ok_or_else(|| "device not found".to_owned())?;
    let hostname: String = dev.get("hostname");
    let template: String = dev.get("tpl");
    let mut sys_descr: String = dev.get("descr");
    let mut sys_oid = String::new();
    let version: i16 = dev.get("snmp_version");
    if version > 0 {
        let port = u16::try_from(dev.get::<i32, _>("snmp_port")).unwrap_or(161);
        let addr = match hostname.parse::<std::net::IpAddr>() {
            Ok(ip) => Some(std::net::SocketAddr::new(ip, port)),
            Err(_) => tokio::net::lookup_host((hostname.as_str(), port))
                .await
                .ok()
                .and_then(|mut it| it.next()),
        };
        if let Some(addr) = addr {
            let timeout_ms = dev.get::<i32, _>("snmp_timeout_ms").clamp(500, 3000) as u64;
            let target = SnmpTarget {
                addr,
                version: version as u8,
                community: crate::devices::device_community(db, device_id).await,
                v3: if version == 3 {
                    crate::devices::device_v3_config(db, device_id).await
                } else {
                    None
                },
                timeout: Duration::from_millis(timeout_ms),
                retries: 1,
            };
            let oids: Vec<Vec<u32>> = [".1.3.6.1.2.1.1.2.0", ".1.3.6.1.2.1.1.1.0"]
                .iter()
                .filter_map(|o| parse_oid(o))
                .collect();
            if let Ok(map) = target.get_many(&oids).await {
                if let Some(SnmpValue::Oid(oid)) = map.get(".1.3.6.1.2.1.1.2.0") {
                    sys_oid = format!(
                        ".{}",
                        oid.iter().map(u32::to_string).collect::<Vec<_>>().join(".")
                    );
                }
                if let Some(SnmpValue::OctetString(d)) = map.get(".1.3.6.1.2.1.1.1.0") {
                    if !d.trim().is_empty() {
                        sys_descr = d.trim().to_owned();
                    }
                }
            }
        }
    }
    let det = detect_vendor(&template, &sys_oid, &sys_descr);
    let _ = sqlx::query(
        "UPDATE devices SET detected_vendor=$2, detected_model=$3, \
                detection_source=$4, sys_object_id=$5, detected_at=now(), \
                snmp_sys_descr=CASE WHEN $6<>'' THEN $6 ELSE snmp_sys_descr END \
         WHERE id=$1",
    )
    .bind(device_id)
    .bind(&det.vendor)
    .bind(&det.model)
    .bind(&det.source)
    .bind(&sys_oid)
    .bind(&sys_descr)
    .execute(db)
    .await;
    Ok(det)
}

/// Deteksi semua device (berurutan; device mati kena timeout SNMP
/// singkat). Return ringkasan vendor -> jumlah.
pub async fn detect_all(db: &PgPool) -> Vec<(String, i64)> {
    ensure_backup_configs(db).await;
    let ids: Vec<i64> = sqlx::query_scalar("SELECT id FROM devices ORDER BY id")
        .fetch_all(db)
        .await
        .unwrap_or_default();
    for id in ids {
        let _ = detect_device(db, id).await;
    }
    sqlx::query(
        "SELECT COALESCE(NULLIF(detected_vendor,''),'unknown') AS v, count(*) AS c \
         FROM devices GROUP BY v ORDER BY c DESC",
    )
    .fetch_all(db)
    .await
    .unwrap_or_default()
    .iter()
    .map(|r| (r.get::<String, _>("v"), r.get::<i64, _>("c")))
    .collect()
}

/// Uji koneksi backup (SSH perintah read-only per vendor).
/// Return baris pertama output; error jelas bila kredensial salah.
pub async fn test_connection(db: &PgPool, device_id: i64) -> Result<String, String> {
    let dev = sqlx::query(
        "SELECT d.hostname, COALESCE(d.detected_vendor,'') AS detected, \
                COALESCE(d.snmp_sys_descr,'') AS descr, \
                COALESCE(d.sys_object_id,'') AS sys_oid, COALESCE(t.name,'') AS tpl \
         FROM devices d LEFT JOIN host_templates t ON t.id=d.host_template_id \
         WHERE d.id=$1",
    )
    .bind(device_id)
    .fetch_optional(db)
    .await
    .map_err(|e| e.to_string())?
    .ok_or_else(|| "device not found".to_owned())?;
    let cfg = load_config(db, device_id)
        .await
        .ok_or_else(|| "no backup config yet; save credentials first".to_owned())?;
    if !credentials_ready(&cfg) {
        return Err("waiting for credentials: fill SSH username + password/key first".to_owned());
    }
    let vendor = if cfg.device_type == "auto" {
        let detected: String = dev.get("detected");
        if !detected.is_empty() && detected != "unknown" {
            detected
        } else {
            detect_vendor(
                &dev.get::<String, _>("tpl"),
                &dev.get::<String, _>("sys_oid"),
                &dev.get::<String, _>("descr"),
            )
            .vendor
        }
    } else {
        cfg.device_type.clone()
    };
    if vendor == "unknown" {
        return Err(
            "vendor not detected; run Detect vendor or choose the type manually".to_owned(),
        );
    }
    let secret = secrets::decrypt(cfg.secret_encrypted.as_deref().unwrap_or_default())?;
    let target = SshTarget {
        host: dev.get("hostname"),
        port: cfg.port,
        username: cfg.username.clone(),
        secret,
        secret_kind: cfg.secret_kind.clone(),
    };
    let out = ssh_run(&target, test_command(&vendor)).await?;
    let first = String::from_utf8_lossy(&out)
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("connected")
        .chars()
        .take(160)
        .collect::<String>();
    Ok(format!("{} OK: {first}", vendor_label(&vendor)))
}

/// Scheduler: tiap menit cek jadwal WIB config enabled; jalankan
/// yang jatuh tempo dan belum ada run pada jam itu hari ini.
pub async fn scheduler_loop(db: PgPool) {
    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
        let t = now_unix() + 7 * 3600;
        let hhmm = format!(
            "{:02}:{:02}",
            (t % 86_400) / 3600,
            ((t % 86_400) % 3600) / 60
        );
        let Ok(rows) = sqlx::query("SELECT device_id, schedule FROM backup_configs WHERE enabled")
            .fetch_all(&db)
            .await
        else {
            continue;
        };
        for r in rows {
            let schedule: String = r.get("schedule");
            if !schedule.split(',').any(|s| s.trim() == hhmm) {
                continue;
            }
            let device_id: i64 = r.get("device_id");
            // Sudah jalan dalam 50 menit terakhir? lewati.
            let recent: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM backup_runs WHERE device_id=$1 \
                 AND started_at > now() - interval '50 minutes'",
            )
            .bind(device_id)
            .fetch_one(&db)
            .await
            .unwrap_or(0);
            if recent == 0 {
                let _ = run_backup(&db, device_id, "schedule").await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_types() {
        assert_eq!(detect_type("MikroTik Router", ""), "mikrotik");
        assert_eq!(detect_type("", "RouterOS v7"), "mikrotik");
        assert_eq!(detect_type("BSDRP", ""), "bsdrp");
        assert_eq!(detect_type("", "FreeBSD 13"), "freebsd");
        assert_eq!(detect_type("", "Linux Debian"), "linux");
        assert_eq!(detect_type("", ""), "auto");
    }

    #[test]
    fn detect_vendors() {
        // Template spesifik menang.
        assert_eq!(detect_vendor("Juniper Junos", "", "").vendor, "juniper");
        assert_eq!(detect_vendor("Cisco Nexus", "", "").vendor, "cisco-nexus");
        // Template Generic kalah dari sysObjectID (kasus STH).
        let d = detect_vendor(
            "Generic SNMP-enabled Host",
            ".1.3.6.1.4.1.14988.1",
            "RouterOS CCR1009-7G-1C-1S+",
        );
        assert_eq!(d.vendor, "mikrotik");
        assert_eq!(d.model, "CCR1009-7G-1C-1S+");
        assert_eq!(d.source, "sysObjectID");
        let d = detect_vendor("", ".1.3.6.1.4.1.2636.1.1.1.2.144", "Juniper [MX204] JUNOS");
        assert_eq!((d.vendor.as_str(), d.model.as_str()), ("juniper", "MX204"));
        assert_eq!(
            detect_vendor("", ".1.3.6.1.4.1.3902.3.100", "ZXCTN 6120H-S").vendor,
            "zte"
        );
        assert_eq!(
            detect_vendor("", ".1.3.6.1.4.1.9.12.3", "NX-OS").vendor,
            "cisco-nexus"
        );
        assert_eq!(
            detect_vendor("", ".1.3.6.1.4.1.2011.2", "").vendor,
            "huawei"
        );
        assert_eq!(
            detect_vendor("Generic SNMP-enabled Host", "", "").vendor,
            "unknown"
        );
        assert!(backup_command("juniper").is_some());
        assert!(backup_command("unknown").is_none());
    }

    #[test]
    fn retention_policy() {
        let now = 1_800_000_000;
        let day = 86_400;
        // urut menurun: hari ini, 10 hari lalu, 20, 21, 60, 400 hari lalu
        let ts: Vec<i64> = [0, 10, 20, 21, 60, 400]
            .iter()
            .map(|d| now - d * day)
            .collect();
        let keep = retention_keep(&ts, now, 14, 8, 12);
        assert!(keep[0] && keep[1], "within daily");
        assert!(keep[2], "first weekly beyond daily");
        assert!(!keep[5], "400 days beyond monthly 12");
    }

    #[test]
    fn diff_shows_changes() {
        let d = diff_lines("a\nb\nc\n", "a\nb\nd\n");
        assert!(d.contains("- c"));
        assert!(d.contains("+ d"));
        assert!(diff_lines("x\n", "x\n").contains("No line differences"));
    }

    #[test]
    fn wib_stamp_format() {
        // 2026-12-18 08:29:11 UTC = 15:29:11 WIB
        assert_eq!(wib_stamp(1_797_582_551), "20261218-152911");
    }
}
