//! Cegatan DNS template: metric catalog + Prometheus text parser.
//!
//! Source of truth is the Cegatan dashboard `/metrics` endpoint
//! (Prometheus exposition, allowlist + optional Bearer token).
//! Counters become per-second rates (QPS) through the normal
//! Bidara counter/rate engine, so wrap/reset handling is shared.
//!
//! Honesty note: Cegatan's current `/metrics` exports dnsdist
//! rule-drop/ACL/dyn-block as `cegatan_dns_blocked_total`; that is
//! NOT the CDB spoof-block count (that lives in the dnstap
//! aggregates behind the dashboard login / peer-status). The
//! catalog therefore labels it "Drops (ACL/rate-limit)" and only
//! offers a true "Blocked (CDB)" item when a future
//! `cegatan_dns_blocked_cdb_total` metric is present. Items whose
//! metric is absent are never offered in Create Graphs.

use std::collections::HashMap;

/// One scrapeable Cegatan metric.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CegatanMetric {
    /// Stable key stored in poller item arg1 as `cegatan:<key>`.
    pub key: &'static str,
    /// Prometheus metric name.
    pub prom: &'static str,
    /// Required label match, e.g. `component="dnsdist"` ("" = any).
    pub label: &'static str,
    /// gauge | counter
    pub ds_type: &'static str,
    /// Series label in graphs.
    pub label_text: &'static str,
    /// Unit shown in discovery detail (qps, %, ms, ...).
    pub unit: &'static str,
}

const fn m(
    key: &'static str,
    prom: &'static str,
    label: &'static str,
    ds_type: &'static str,
    label_text: &'static str,
    unit: &'static str,
) -> CegatanMetric {
    CegatanMetric {
        key,
        prom,
        label,
        ds_type,
        label_text,
        unit,
    }
}

/// Catalog in display order. QPS items first.
pub const CEGATAN_METRICS: &[CegatanMetric] = &[
    m(
        "queries",
        "cegatan_dns_queries_total",
        "component=\"dnsdist\"",
        "counter",
        "Queries",
        "qps",
    ),
    m(
        "allowed",
        "cegatan_dns_allowed_total",
        "component=\"dnsdist\"",
        "counter",
        "Allowed (to Unbound)",
        "qps",
    ),
    m(
        "responses",
        "cegatan_dns_responses_total",
        "",
        "counter",
        "Responses",
        "qps",
    ),
    m(
        "blocked_cdb",
        "cegatan_dns_blocked_cdb_total",
        "",
        "counter",
        "Blocked (CDB)",
        "qps",
    ),
    m(
        "blocked_pct",
        "cegatan_dns_blocked_pct",
        "",
        "gauge",
        "Blocked %",
        "%",
    ),
    m(
        "drops",
        "cegatan_dns_blocked_total",
        "component=\"dnsdist\"",
        "counter",
        "Drops (ACL/rate-limit)",
        "qps",
    ),
    m(
        "cache_hits",
        "cegatan_dns_cache_hits_total",
        "component=\"unbound\"",
        "counter",
        "Cache Hits",
        "qps",
    ),
    m(
        "cache_misses",
        "cegatan_dns_cache_misses_total",
        "",
        "counter",
        "Cache Misses",
        "qps",
    ),
    m(
        "cache_hit_pct",
        "cegatan_dns_cache_hit_pct",
        "",
        "gauge",
        "Cache Hit %",
        "%",
    ),
    m(
        "recursed",
        "cegatan_dns_recursed_total",
        "component=\"unbound\"",
        "counter",
        "Recursed",
        "qps",
    ),
    m(
        "servfail",
        "cegatan_dns_servfail_total",
        "component=\"unbound\"",
        "counter",
        "SERVFAIL",
        "qps",
    ),
    m(
        "nxdomain",
        "cegatan_dns_nxdomain_total",
        "",
        "counter",
        "NXDOMAIN",
        "qps",
    ),
    m(
        "refused",
        "cegatan_dns_refused_total",
        "",
        "counter",
        "REFUSED",
        "qps",
    ),
    m(
        "timeouts",
        "cegatan_dns_timeouts_total",
        "",
        "counter",
        "Timeouts / no answer",
        "qps",
    ),
    m(
        "latency_avg_ms",
        "cegatan_dns_latency_avg_ms",
        "",
        "gauge",
        "Latency avg",
        "ms",
    ),
    m(
        "latency_p95_ms",
        "cegatan_dns_latency_p95_ms",
        "",
        "gauge",
        "Latency p95",
        "ms",
    ),
    m(
        "dnsdist_up",
        "cegatan_dnsdist_up",
        "",
        "gauge",
        "dnsdist up",
        "1=up",
    ),
    m(
        "unbound_up",
        "cegatan_unbound_up",
        "",
        "gauge",
        "Unbound up",
        "1=up",
    ),
    m("bird_up", "cegatan_bird_up", "", "gauge", "BIRD up", "1=up"),
    m(
        "bgp_established",
        "cegatan_bgp_established",
        "",
        "gauge",
        "BGP established",
        "1=yes",
    ),
    m(
        "rtbh_routes",
        "cegatan_rtbh_routes",
        "",
        "gauge",
        "RTBH routes",
        "routes",
    ),
    m(
        "cdb_entries",
        "cegatan_cdb_entries",
        "source=\"kominfo\"",
        "gauge",
        "CDB entries",
        "entries",
    ),
    m(
        "sync_age",
        "cegatan_sync_age_seconds",
        "source=\"kominfo\"",
        "gauge",
        "Sync age",
        "seconds",
    ),
    m(
        "load1",
        "cegatan_system_load1",
        "",
        "gauge",
        "Load 1m",
        "load",
    ),
    m(
        "mem_used_pct",
        "cegatan_system_mem_used_pct",
        "",
        "gauge",
        "RAM used %",
        "%",
    ),
    m(
        "disk_used_pct",
        "cegatan_system_disk_used_pct",
        "",
        "gauge",
        "Disk used %",
        "%",
    ),
];

#[must_use]
pub fn metric_by_key(key: &str) -> Option<&'static CegatanMetric> {
    CEGATAN_METRICS.iter().find(|x| x.key == key)
}

/// One parsed Prometheus sample.
#[derive(Debug, Clone, PartialEq)]
pub struct PromSample {
    pub name: String,
    pub labels: Vec<(String, String)>,
    pub value: f64,
}

impl PromSample {
    #[must_use]
    pub fn label(&self, name: &str) -> Option<&str> {
        self.labels
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

/// Parse Prometheus text exposition. Malformed lines are skipped;
/// comments (# HELP/# TYPE) ignored. Values must be finite.
#[must_use]
pub fn parse_prometheus(text: &str) -> Vec<PromSample> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // name{labels} value [timestamp]  |  name value
        let (head, rest) = match line.find(|c: char| c.is_whitespace()) {
            Some(i) => (&line[..i], line[i..].trim()),
            None => continue,
        };
        let value_str = rest.split_whitespace().next().unwrap_or("");
        let Ok(value) = value_str.parse::<f64>() else {
            continue;
        };
        if !value.is_finite() {
            continue;
        }
        let (name, labels) = match head.find('{') {
            Some(open) if head.ends_with('}') => {
                let name = &head[..open];
                let inner = &head[open + 1..head.len() - 1];
                (name.to_string(), parse_labels(inner))
            }
            _ => (head.to_string(), Vec::new()),
        };
        if name.is_empty() {
            continue;
        }
        out.push(PromSample {
            name,
            labels,
            value,
        });
    }
    out
}

fn parse_labels(inner: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = inner.trim();
    while !rest.is_empty() {
        let Some(eq) = rest.find('=') else { break };
        let key = rest[..eq].trim().to_string();
        rest = rest[eq + 1..].trim_start();
        if !rest.starts_with('"') {
            break;
        }
        // Quoted value with \" and \\ escapes.
        let mut val = String::new();
        let mut chars = rest[1..].chars();
        let mut consumed = 1usize;
        let mut closed = false;
        while let Some(c) = chars.next() {
            consumed += c.len_utf8();
            match c {
                '\\' => match chars.next() {
                    Some(n) => {
                        consumed += n.len_utf8();
                        val.push(match n {
                            'n' => '\n',
                            other => other,
                        });
                    }
                    None => break,
                },
                '"' => {
                    closed = true;
                    break;
                }
                _ => val.push(c),
            }
        }
        if !closed {
            break;
        }
        out.push((key, val));
        rest = rest[consumed..].trim_start();
        if let Some(stripped) = rest.strip_prefix(',') {
            rest = stripped.trim_start();
        }
    }
    out
}

/// Value of one catalog metric in a scrape, if present.
#[must_use]
pub fn metric_value(samples: &[PromSample], metric: &CegatanMetric) -> Option<f64> {
    samples
        .iter()
        .find(|s| {
            s.name == metric.prom
                && (metric.label.is_empty()
                    || s.labels
                        .iter()
                        .any(|(k, v)| format!("{k}=\"{v}\"") == metric.label))
        })
        .map(|s| s.value)
}

/// All catalog values present in a scrape, keyed by catalog key.
#[must_use]
pub fn catalog_values(samples: &[PromSample]) -> HashMap<&'static str, f64> {
    CEGATAN_METRICS
        .iter()
        .filter_map(|metric| metric_value(samples, metric).map(|v| (metric.key, v)))
        .collect()
}

/// Dynamic per-label series present in a scrape, e.g. query types
/// (`cegatan_dns_queries_by_type_total{qtype="A"}`) or downstream
/// backends (`cegatan_dns_downstream_queries_total{server="..."}`).
/// Returns (suffix, value) sorted by suffix.
#[must_use]
pub fn labeled_values(samples: &[PromSample], prom: &str, label: &str) -> Vec<(String, f64)> {
    let mut out: Vec<(String, f64)> = samples
        .iter()
        .filter(|s| s.name == prom)
        .filter_map(|s| s.label(label).map(|v| (v.to_string(), s.value)))
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out.dedup_by(|a, b| a.0 == b.0);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
# HELP cegatan_dns_queries_total Total
# TYPE cegatan_dns_queries_total counter
cegatan_dns_queries_total{component=\"dnsdist\"} 123456
cegatan_dns_blocked_total{component=\"dnsdist\"} 42
cegatan_dns_cache_hits_total{component=\"unbound\"} 999
cegatan_system_load1 0.42
cegatan_system_mem_used_pct 55.5
bad line here
cegatan_dns_queries_by_type_total{qtype=\"AAAA\"} 10
cegatan_dns_queries_by_type_total{qtype=\"A\"} 90
";

    #[test]
    fn parse_and_catalog() {
        let samples = parse_prometheus(SAMPLE);
        let values = catalog_values(&samples);
        assert_eq!(values.get("queries"), Some(&123456.0));
        assert_eq!(values.get("drops"), Some(&42.0));
        assert_eq!(values.get("cache_hits"), Some(&999.0));
        assert_eq!(values.get("load1"), Some(&0.42));
        // Absent metrics stay absent (never fabricated).
        assert!(!values.contains_key("blocked_cdb"));
        assert!(!values.contains_key("nxdomain"));
        assert_eq!(
            labeled_values(&samples, "cegatan_dns_queries_by_type_total", "qtype"),
            vec![("A".to_string(), 90.0), ("AAAA".to_string(), 10.0)]
        );
    }

    #[test]
    fn label_escapes() {
        let samples = parse_prometheus("x_total{server=\"a\\\"b\",component=\"dnsdist\"} 7\n");
        assert_eq!(samples.len(), 1);
        assert_eq!(samples[0].label("server"), Some("a\"b"));
        assert_eq!(samples[0].value, 7.0);
    }
}

/// Default net-snmp extend token for backend-only installs.
pub const DEFAULT_EXTEND_NAME: &str = "cegatan";

/// nsExtendOutputFull OID for an extend token name:
/// .1.3.6.1.4.1.8072.1.3.2.3.1.2.<len>.<ascii...>
#[must_use]
pub fn extend_oid(name: &str) -> String {
    let mut oid = String::from(".1.3.6.1.4.1.8072.1.3.2.3.1.2");
    oid.push_str(&format!(".{}", name.len()));
    for b in name.bytes() {
        oid.push_str(&format!(".{b}"));
    }
    oid
}

/// Parse backend-only SNMP extend output: one `key=value` per line,
/// keys are catalog keys (queries, allowed, drops, cache_hits, ...).
/// Unknown keys and non-finite values are ignored, never fabricated.
#[must_use]
pub fn parse_extend_output(text: &str) -> HashMap<&'static str, f64> {
    let mut out = HashMap::new();
    for line in text.lines() {
        let Some((key, value)) = line.trim().split_once('=') else {
            continue;
        };
        let Ok(value) = value.trim().parse::<f64>() else {
            continue;
        };
        if !value.is_finite() {
            continue;
        }
        if let Some(metric) = metric_by_key(key.trim()) {
            out.insert(metric.key, value);
        }
    }
    out
}

#[cfg(test)]
mod extend_tests {
    use super::*;

    #[test]
    fn extend_oid_and_parse() {
        assert_eq!(
            extend_oid("cegatan"),
            ".1.3.6.1.4.1.8072.1.3.2.3.1.2.7.99.101.103.97.116.97.110"
        );
        let values = parse_extend_output(
            "queries=123456\nallowed=120000\ndrops=3456\ncache_hit_pct=73.5\nbogus=1\nnxdomain=NaN\n",
        );
        assert_eq!(values.get("queries"), Some(&123456.0));
        assert_eq!(values.get("drops"), Some(&3456.0));
        assert_eq!(values.get("cache_hit_pct"), Some(&73.5));
        assert!(!values.contains_key("nxdomain"));
        assert_eq!(values.len(), 4);
    }
}
