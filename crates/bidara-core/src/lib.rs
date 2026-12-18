//! Bidara core: domain types shared by server, poller, and plugins.
//!
//! Bidara is a Rust reimplementation of the Cacti 0.8.8h monitoring model
//! (devices, data sources, graph templates, trees) without RRD files:
//! samples land in a PostgreSQL + TimescaleDB hypertable instead.

use serde::{Deserialize, Serialize};

/// Data source type, mirroring Cacti/RRDtool DS types.
///
/// Cacti 0.8.8h ids: 1=GAUGE, 2=COUNTER, 3=DERIVE, 4=ABSOLUTE
/// (`include/global_arrays.php`, `$data_source_types`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DsType {
    Gauge,
    Counter,
    Derive,
    Absolute,
}

impl DsType {
    /// Map a legacy Cacti `data_source_type_id` to a [`DsType`].
    #[must_use]
    pub fn from_cacti_id(id: i64) -> Option<Self> {
        match id {
            1 => Some(Self::Gauge),
            2 => Some(Self::Counter),
            3 => Some(Self::Derive),
            4 => Some(Self::Absolute),
            _ => None,
        }
    }
}

/// One raw observation from the poller, before rate conversion.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RawSample {
    /// Unix timestamp (seconds, UTC). Display timezone is Asia/Jakarta.
    pub ts: i64,
    pub value: f64,
}

/// Convert a raw counter-like reading into a per-second rate.
///
/// Returns `None` when no rate can be computed (first sample, non-positive
/// time delta, or a counter reset that is not a plausible wrap).
///
/// Wrap handling: when `value < prev`, assume a single wrap at
/// `wrap_bits` (32 or 64) if the resulting delta is plausible; the caller
/// passes the counter width from the data template (default 64 for
/// SNMP Counter64, 32 for Counter32). A reset to a small value after a
/// large uptime is indistinguishable from a wrap, so templates may also
/// set a maximum rate (`max_rate`) to reject implausible deltas, matching
/// RRDtool's `max` heartbeat behaviour.
#[must_use]
pub fn rate(
    ds: DsType,
    prev: RawSample,
    cur: RawSample,
    wrap_bits: u32,
    max_rate: Option<f64>,
) -> Option<f64> {
    let dt = cur.ts.checked_sub(prev.ts)?;
    if dt <= 0 {
        return None;
    }
    let dt = dt as f64;
    let r = match ds {
        DsType::Gauge => cur.value,
        DsType::Absolute => cur.value / dt,
        DsType::Derive => (cur.value - prev.value) / dt,
        DsType::Counter => {
            let delta = if cur.value >= prev.value {
                cur.value - prev.value
            } else {
                // Counter wrap: add 2^wrap_bits once.
                let modulus = 2f64.powi(i32::try_from(wrap_bits).ok()?);
                (modulus - prev.value) + cur.value
            };
            if delta < 0.0 {
                return None;
            }
            delta / dt
        }
    };
    if let Some(max) = max_rate {
        if r.abs() > max {
            return None;
        }
    }
    Some(r)
}

/// A device being monitored (Cacti `host`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Device {
    pub id: i64,
    pub description: String,
    pub hostname: String,
    pub host_template_id: Option<i64>,
    pub snmp_version: u8,
    pub disabled: bool,
}

/// A metric series (Cacti `data_local` + `data_template_rrd`): the unit
/// that replaces one RRD data source.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Series {
    pub id: i64,
    pub device_id: Option<i64>,
    pub data_template_id: Option<i64>,
    pub name: String,
    pub ds_type: DsType,
    pub heartbeat_secs: i64,
    pub min_value: Option<f64>,
    pub max_value: Option<f64>,
}

/// Retention/aggregation profile (Cacti `rra`): how long samples are kept
/// at each resolution. Implemented as TimescaleDB continuous aggregates
/// plus retention policies, not as fixed-size RRD archives.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RetentionProfile {
    pub id: i64,
    pub name: String,
    /// Aggregation bucket width in seconds (Cacti: steps * poller step).
    pub bucket_secs: i64,
    /// How many buckets to retain (Cacti: rows).
    pub rows: i64,
    pub x_files_factor: f64,
}

impl RetentionProfile {
    /// Total retention window in seconds.
    #[must_use]
    pub fn retention_secs(&self) -> i64 {
        self.bucket_secs.saturating_mul(self.rows)
    }
}

/// One menu entry in the console sidebar (Cacti-parity navigation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct MenuItem {
    pub section: &'static str,
    pub title: &'static str,
    /// Legacy Cacti PHP file this entry replaces.
    pub legacy_file: &'static str,
    /// Bidara route.
    pub route: &'static str,
}

/// Console menu mirroring Cacti 0.8.8h `include/global_arrays.php` `$menu`,
/// plus the Graphs tab (`graph_view.php`) and Plugin Management
/// (`plugins.php`, added by the Plugin Architecture).
/// Sidebar Console persis tab Cacti user (docs/CACTI-EXPLORE.md,
/// 2026-12-18) + menu native Bidara (Telegram, Router Backups,
/// Poller, Data Cleanup) di seksi yang sesuai.
pub const MENU: &[MenuItem] = &[
    MenuItem {
        section: "Create",
        title: "New Graphs",
        legacy_file: "graphs_new.php",
        route: "/graphs/new",
    },
    MenuItem {
        section: "Management",
        title: "Graph Management",
        legacy_file: "graphs.php",
        route: "/admin/graphs",
    },
    MenuItem {
        section: "Management",
        title: "---CDEFs",
        legacy_file: "cdef.php",
        route: "/admin/cdefs",
    },
    MenuItem {
        section: "Management",
        title: "---Colors",
        legacy_file: "color.php",
        route: "/admin/colors",
    },
    MenuItem {
        section: "Management",
        title: "---GPRINT Presets",
        legacy_file: "gprint_presets.php",
        route: "/admin/gprints",
    },
    MenuItem {
        section: "Management",
        title: "Graph Trees",
        legacy_file: "tree.php",
        route: "/admin/trees",
    },
    MenuItem {
        section: "Management",
        title: "Data Sources",
        legacy_file: "data_sources.php",
        route: "/admin/data-sources",
    },
    MenuItem {
        section: "Management",
        title: "---RRAs",
        legacy_file: "rra.php",
        route: "/admin/retention",
    },
    MenuItem {
        section: "Management",
        title: "Devices",
        legacy_file: "host.php",
        route: "/admin/devices",
    },
    MenuItem {
        section: "Management",
        title: "Mikrotik Users",
        legacy_file: "plugins/mikrotik/mikrotik.php",
        route: "/admin/mikrotik-users",
    },
    MenuItem {
        section: "Management",
        title: "SuperLinks Pages",
        legacy_file: "plugins/superlinks/superlinks.php",
        route: "/admin/superlinks",
    },
    MenuItem {
        section: "Collection Methods",
        title: "Data Queries",
        legacy_file: "data_queries.php",
        route: "/admin/data-queries",
    },
    MenuItem {
        section: "Collection Methods",
        title: "Data Input Methods",
        legacy_file: "data_input.php",
        route: "/admin/data-inputs",
    },
    MenuItem {
        section: "Templates",
        title: "Graph Templates",
        legacy_file: "graph_templates.php",
        route: "/admin/graph-templates",
    },
    MenuItem {
        section: "Templates",
        title: "Host Templates",
        legacy_file: "host_templates.php",
        route: "/admin/host-templates",
    },
    MenuItem {
        section: "Templates",
        title: "Data Templates",
        legacy_file: "data_templates.php",
        route: "/admin/data-templates",
    },
    MenuItem {
        section: "Templates",
        title: "Map Templates",
        legacy_file: "plugins/gpsmap/gpsmap.php",
        route: "/admin/map-templates",
    },
    MenuItem {
        section: "Import/Export",
        title: "Import Templates",
        legacy_file: "templates_import.php",
        route: "/admin/import",
    },
    MenuItem {
        section: "Import/Export",
        title: "Export Templates",
        legacy_file: "templates_export.php",
        route: "/admin/export",
    },
    MenuItem {
        section: "Configuration",
        title: "Settings",
        legacy_file: "settings.php",
        route: "/admin/settings",
    },
    MenuItem {
        section: "Configuration",
        title: "Telegram",
        legacy_file: "bidara:telegram",
        route: "/admin/telegram",
    },
    MenuItem {
        section: "Configuration",
        title: "Plugin Management",
        legacy_file: "plugins.php",
        route: "/admin/plugins",
    },
    MenuItem {
        section: "Utilities",
        title: "System Utilities",
        legacy_file: "utilities.php",
        route: "/admin/utilities",
    },
    MenuItem {
        section: "Utilities",
        title: "Router Backups",
        legacy_file: "plugins/routerconfigs/routerconfigs.php",
        route: "/admin/backups",
    },
    MenuItem {
        section: "Utilities",
        title: "Reports",
        legacy_file: "bidara:reports",
        route: "/admin/reports",
    },
    MenuItem {
        section: "Utilities",
        title: "Poller",
        legacy_file: "utilities.php",
        route: "/admin/poller",
    },
    MenuItem {
        section: "Utilities",
        title: "Data Cleanup",
        legacy_file: "plugins/rrdclean/rrdclean.php",
        route: "/admin/data-cleanup",
    },
    MenuItem {
        section: "Utilities",
        title: "User Management",
        legacy_file: "user_admin.php",
        route: "/admin/users",
    },
    MenuItem {
        section: "Utilities",
        title: "Logout User",
        legacy_file: "logout.php",
        route: "/logout",
    },
];

pub mod plugin;

#[cfg(test)]
mod tests {
    use super::*;

    fn s(ts: i64, value: f64) -> RawSample {
        RawSample { ts, value }
    }

    #[test]
    fn gauge_passes_through() {
        assert_eq!(
            rate(DsType::Gauge, s(0, 1.0), s(60, 42.0), 64, None),
            Some(42.0)
        );
    }

    #[test]
    fn counter_rate_per_second() {
        // 6000 units over 60 s = 100/s.
        assert_eq!(
            rate(DsType::Counter, s(0, 1000.0), s(60, 7000.0), 64, None),
            Some(100.0)
        );
    }

    #[test]
    fn counter_32bit_wrap() {
        // prev near 2^32, wraps to 100: delta = (2^32 - (2^32-100)) + 100 = 200 over 10 s.
        let prev = 2f64.powi(32) - 100.0;
        assert_eq!(
            rate(DsType::Counter, s(0, prev), s(10, 100.0), 32, None),
            Some(20.0)
        );
    }

    #[test]
    fn counter_reset_rejected_by_max_rate() {
        // Implausible jump (reset treated as wrap) exceeds max rate.
        assert_eq!(
            rate(DsType::Counter, s(0, 1.0e12), s(60, 5.0), 64, Some(1.0e9)),
            None
        );
    }

    #[test]
    fn derive_can_go_negative() {
        assert_eq!(
            rate(DsType::Derive, s(0, 100.0), s(10, 50.0), 64, None),
            Some(-5.0)
        );
    }

    #[test]
    fn absolute_divides_by_dt() {
        assert_eq!(
            rate(DsType::Absolute, s(0, 0.0), s(60, 600.0), 64, None),
            Some(10.0)
        );
    }

    #[test]
    fn non_positive_dt_rejected() {
        assert_eq!(
            rate(DsType::Counter, s(60, 1.0), s(60, 2.0), 64, None),
            None
        );
    }

    #[test]
    fn cacti_ds_ids() {
        assert_eq!(DsType::from_cacti_id(1), Some(DsType::Gauge));
        assert_eq!(DsType::from_cacti_id(2), Some(DsType::Counter));
        assert_eq!(DsType::from_cacti_id(99), None);
    }

    #[test]
    fn menu_covers_legacy_files() {
        assert!(MENU.iter().any(|m| m.legacy_file == "host.php"));
        assert!(MENU.iter().any(|m| m.title == "Mikrotik Users"));
        assert!(MENU.iter().any(|m| m.title == "Router Backups"));
        assert!(MENU.iter().any(|m| m.title == "Reports"));
        assert_eq!(MENU.len(), 29);
    }
}
