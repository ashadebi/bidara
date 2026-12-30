//! Graph API tahap 3: series JSON untuk uPlot dari hypertable/aggregate,
//! termasuk evaluasi CDEF lama (bytes->bits, advanced ping, dll).

use serde::Serialize;
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RangeSpec {
    pub name: &'static str,
    pub span_secs: i64,
    pub bucket_secs: i64,
    /// Sumber data: raw | metric_5m | metric_1h | metric_1d.
    pub source: &'static str,
}

#[must_use]
pub fn range_spec(name: &str) -> RangeSpec {
    match name {
        "6h" => RangeSpec {
            name: "6h",
            span_secs: 6 * 3600,
            bucket_secs: 60,
            source: "raw",
        },
        "24h" => RangeSpec {
            name: "24h",
            span_secs: 24 * 3600,
            bucket_secs: 300,
            source: "metric_5m",
        },
        "7d" => RangeSpec {
            name: "7d",
            span_secs: 7 * 86_400,
            bucket_secs: 3600,
            source: "metric_1h",
        },
        "1y" => RangeSpec {
            name: "1y",
            span_secs: 365 * 86_400,
            bucket_secs: 86_400,
            source: "metric_1d",
        },
        "30d" => RangeSpec {
            name: "30d",
            span_secs: 30 * 86_400,
            bucket_secs: 86_400,
            source: "metric_1d",
        },
        _ => RangeSpec {
            name: "1h",
            span_secs: 3600,
            bucket_secs: 60,
            source: "raw",
        },
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SeriesOut {
    pub name: String,
    pub color: String,
    pub item_type: i16,
    pub values: Vec<Option<f64>>,
    pub current: Option<f64>,
    pub average: Option<f64>,
    pub maximum: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GraphResponse {
    pub graph_id: i64,
    pub title: String,
    pub unit: String,
    pub range: String,
    pub source: String,
    pub bucket_secs: i64,
    pub timestamps: Vec<i64>,
    pub series: Vec<SeriesOut>,
    /// True bila Download/Upload ditukar (perspektif switch -> user).
    pub swap_in_out: bool,
    /// Description port/interface (ifAlias) untuk baris kecil di
    /// bawah judul graph; None bila kosong.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port_description: Option<String>,
}

#[derive(Debug, Clone)]
pub struct GraphItemDef {
    pub series_id: i64,
    pub series_name: String,
    pub item_type: i16,
    pub color_hex: Option<String>,
    pub text_format: Option<String>,
    pub cdef_items: Option<serde_json::Value>,
}

const FALLBACK_COLORS: &[&str] = &[
    "002A97", "00CF00", "F51D30", "4668E4", "7CB3F1", "FF8000", "8000FF", "008080",
];

/// Bangun respons graph: grid bucket seragam, gap = null (bukan nol palsu),
/// CDEF dievaluasi per titik.
#[must_use]
pub fn build_response(
    graph_id: i64,
    title: String,
    spec: RangeSpec,
    now: i64,
    items: &[GraphItemDef],
    values: &HashMap<i64, HashMap<i64, f64>>,
) -> GraphResponse {
    build_response_at(graph_id, title, spec, now, items, values)
}

/// Sama seperti `build_response`, tetapi ujung jendela (`end_ts`,
/// epoch detik) bisa historis — dipakai API eksternal from/to.
#[must_use]
pub fn build_response_at(
    graph_id: i64,
    title: String,
    spec: RangeSpec,
    end_ts: i64,
    items: &[GraphItemDef],
    values: &HashMap<i64, HashMap<i64, f64>>,
) -> GraphResponse {
    let end = end_ts - end_ts.rem_euclid(spec.bucket_secs);
    let start = end - spec.span_secs + spec.bucket_secs;
    let timestamps: Vec<i64> = (0..=(spec.span_secs / spec.bucket_secs))
        .map(|i| start + i * spec.bucket_secs)
        .collect();
    // Variabel CDEF a,b,c,... = series unik urutan kemunculan di graph.
    let mut var_series: Vec<i64> = Vec::new();
    for item in items {
        if !var_series.contains(&item.series_id) {
            var_series.push(item.series_id);
        }
    }
    let mut series_out = Vec::new();
    for (idx, item) in items.iter().enumerate() {
        let mut vals: Vec<Option<f64>> = Vec::with_capacity(timestamps.len());
        for ts in &timestamps {
            let current = values.get(&item.series_id).and_then(|m| m.get(ts).copied());
            let vars: Vec<Option<f64>> = var_series
                .iter()
                .map(|sid| values.get(sid).and_then(|m| m.get(ts).copied()))
                .collect();
            let v = match &item.cdef_items {
                Some(cdef) => eval_cdef(cdef, current, &vars),
                None => current,
            };
            vals.push(v.filter(|x| x.is_finite()));
        }
        let finite: Vec<f64> = vals.iter().flatten().copied().collect();
        let current = vals.iter().rev().find_map(|v| *v);
        let average = if finite.is_empty() {
            None
        } else {
            Some(finite.iter().sum::<f64>() / finite.len() as f64)
        };
        let maximum = finite.iter().copied().fold(None, |acc: Option<f64>, v| {
            Some(acc.map_or(v, |a| a.max(v)))
        });
        let name = item
            .text_format
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(|| item.series_name.clone(), str::to_string);
        let color = item
            .color_hex
            .as_deref()
            .map(str::trim)
            .filter(|s| s.len() == 6 && s.chars().all(|c| c.is_ascii_hexdigit()))
            .map_or_else(
                || FALLBACK_COLORS[idx % FALLBACK_COLORS.len()].to_string(),
                str::to_string,
            );
        series_out.push(SeriesOut {
            name,
            color: format!("#{color}"),
            item_type: item.item_type,
            values: vals,
            current,
            average,
            maximum,
        });
    }
    let series_out = dedup_series(series_out);
    let unit = infer_unit(&title, items);
    GraphResponse {
        graph_id,
        title,
        unit,
        range: spec.name.to_string(),
        source: spec.source.to_string(),
        bucket_secs: spec.bucket_secs,
        timestamps,
        series: series_out,
        swap_in_out: false,
        port_description: None,
    }
}

/// Tukar nilai pasangan Inbound/Download <-> Outbound/Upload di layer
/// baca: nama & warna tetap (Inbound hijau menerima data outbound),
/// values/current/average/maximum bertukar. Tanda negatif mirror
/// dipertahankan mengikuti series tujuan. Data mentah tidak diubah.
pub fn apply_swap_in_out(resp: &mut GraphResponse) {
    resp.swap_in_out = true;
    let is_in = |n: &str| {
        let n = n.to_ascii_lowercase();
        n.contains("inbound") || n.contains("download") || n == "traffic_in"
    };
    let is_out = |n: &str| {
        let n = n.to_ascii_lowercase();
        n.contains("outbound") || n.contains("upload") || n == "traffic_out"
    };
    let (Some(i), Some(o)) = (
        resp.series.iter().position(|s| is_in(&s.name)),
        resp.series.iter().position(|s| is_out(&s.name)),
    ) else {
        return;
    };
    if i == o {
        return;
    }
    let neg = |s: &SeriesOut| {
        s.values.iter().flatten().any(|v| *v < 0.0)
            && !s.values.iter().flatten().any(|v| *v > 0.0)
    };
    let (neg_i, neg_o) = (neg(&resp.series[i]), neg(&resp.series[o]));
    let sign = |v: Option<f64>, want_neg: bool| {
        v.map(|x| if want_neg { -x.abs() } else { x.abs() })
    };
    let (a, b) = if i < o {
        let (l, r) = resp.series.split_at_mut(o);
        (&mut l[i], &mut r[0])
    } else {
        let (l, r) = resp.series.split_at_mut(i);
        (&mut r[0], &mut l[o])
    };
    std::mem::swap(&mut a.values, &mut b.values);
    std::mem::swap(&mut a.current, &mut b.current);
    std::mem::swap(&mut a.average, &mut b.average);
    std::mem::swap(&mut a.maximum, &mut b.maximum);
    for v in &mut a.values {
        *v = sign(*v, neg_i);
    }
    for v in &mut b.values {
        *v = sign(*v, neg_o);
    }
    a.current = sign(a.current, neg_i);
    a.average = sign(a.average, neg_i);
    a.maximum = a.maximum.map(|x| x.abs());
    b.current = sign(b.current, neg_o);
    b.average = sign(b.average, neg_o);
    b.maximum = b.maximum.map(|x| x.abs());
}

/// Dedup tampilan series warisan graph items Cacti: item yang sama digambar
/// berulang (AREA tanpa label + LINE berlabel "Inbound", outline hitam,
/// mirror negatif "traffic_out" untuk outbound). Data impor tidak diubah;
/// dedup hanya di layer render/API. Series STACK (item_type 5) tidak
/// pernah dibuang karena memang menjumlah.
fn dedup_series(series: Vec<SeriesOut>) -> Vec<SeriesOut> {
    fn same_values(a: &[Option<f64>], b: &[Option<f64>], negate: bool) -> bool {
        a.len() == b.len()
            && a.iter().zip(b.iter()).all(|(x, y)| match (x, y) {
                (None, None) => true,
                (Some(x), Some(y)) => {
                    let y = if negate { -y } else { *y };
                    (x - y).abs() <= 1e-9 * (1.0 + x.abs())
                }
                _ => false,
            })
    }
    let mut kept: Vec<SeriesOut> = Vec::new();
    for s in series {
        if s.item_type == 5 {
            kept.push(s);
            continue;
        }
        let dup_idx = kept.iter().position(|k| {
            k.item_type != 5
                && (s.name.contains('_') || k.name.contains('_') || s.name == k.name)
                && (same_values(&k.values, &s.values, false)
                    || same_values(&k.values, &s.values, true))
        });
        match dup_idx {
            Some(idx) => {
                // Pertahankan nama label manusia ("Inbound") di atas nama
                // series mentah ("traffic_in").
                let k = &mut kept[idx];
                if k.name.contains('_') && !s.name.contains('_') {
                    k.name = s.name;
                    k.values = s.values;
                    k.current = s.current;
                    k.average = s.average;
                    k.maximum = s.maximum;
                }
            }
            None => kept.push(s),
        }
    }
    kept
}

/// Unit sumbu Y gaya Cacti, ditebak dari judul/series/CDEF.
#[must_use]
pub fn infer_unit(title: &str, items: &[GraphItemDef]) -> String {
    let t = title.to_ascii_lowercase();
    let names: Vec<String> = items
        .iter()
        .map(|i| i.series_name.to_ascii_lowercase())
        .collect();
    if t.contains("advanced ping") || t.contains("ping latency") {
        return "ms".to_string();
    }
    // SFP DOM: judul builder "{desc} - SFP DOM - {port}"; graph
    // campuran signal/CCQ wireless tidak ikut (tanpa penanda DOM).
    if t.contains("sfp dom")
        || t.contains("optical dom")
        || names.iter().any(|n| n.contains("dbm"))
    {
        return "dBm".to_string();
    }
    if t.contains("bgp prefixes") {
        return "prefixes".to_string();
    }
    if t.contains("total routes") || t.contains("route count") {
        return "routes".to_string();
    }
    if t.contains("traffic")
        || names
            .iter()
            .any(|n| n.contains("traffic") || n.contains("bits"))
    {
        return "bit/s".to_string();
    }
    if t.contains("cpu") || t.contains("utilization") || t.contains("percent") {
        return "%".to_string();
    }
    if t.contains("temperature") || t.contains("suhu") {
        return "°C".to_string();
    }
    if t.contains("memory") || t.contains("disk") || t.contains("space") {
        return "bytes".to_string();
    }
    if t.contains("users") || t.contains("connections") || t.contains("sessions") {
        return "count".to_string();
    }
    String::new()
}

const CDEF_OPERATORS: &[&str] = &["+", "-", "*", "/", "%"];
const CDEF_FUNCTIONS: &[&str] = &[
    "SIN", "COS", "LOG", "EXP", "FLOOR", "CEIL", "LT", "LE", "GT", "GE", "EQ", "IF", "MIN", "MAX",
    "LIMIT", "DUP", "EXC", "POP", "UN", "UNKN", "PREV", "INF", "NEGINF",
];

fn cdef_tokens(items: &serde_json::Value) -> Option<Vec<String>> {
    let arr = items.as_array()?;
    let mut sorted: Vec<&serde_json::Value> = arr.iter().collect();
    sorted.sort_by_key(|v| v.get("sequence").and_then(|s| s.as_i64()).unwrap_or(0));
    let mut tokens = Vec::new();
    for item in sorted {
        let ty = item.get("type").and_then(|v| v.as_i64())?;
        let value = item.get("value").and_then(|v| v.as_str()).unwrap_or("");
        match ty {
            1 => {
                // Function: value = kode 1-based
                let code: usize = value.parse().ok()?;
                tokens.push(CDEF_FUNCTIONS.get(code - 1)?.to_string());
            }
            2 => {
                let code: usize = value.parse().ok()?;
                tokens.push(CDEF_OPERATORS.get(code - 1)?.to_string());
            }
            4 => tokens.push("CURRENT_DATA_SOURCE".to_string()),
            6 => {
                for tok in value.split(',') {
                    let tok = tok.trim();
                    if !tok.is_empty() {
                        tokens.push(tok.to_string());
                    }
                }
            }
            // 5 = Another CDEF (nested) belum didukung.
            _ => return None,
        }
    }
    Some(tokens)
}

/// Evaluasi CDEF RPN untuk satu titik. `vars` = nilai series a,b,c,...
/// None = UNKN (gap), menular lewat operasi kecuali IF/UN.
#[must_use]
pub fn eval_cdef(
    items: &serde_json::Value,
    current: Option<f64>,
    vars: &[Option<f64>],
) -> Option<f64> {
    let tokens = cdef_tokens(items)?;
    eval_rpn(&tokens, current, vars)
}

fn eval_rpn(tokens: &[String], current: Option<f64>, vars: &[Option<f64>]) -> Option<f64> {
    let mut stack: Vec<Option<f64>> = Vec::new();
    for tok in tokens {
        match tok.as_str() {
            "CURRENT_DATA_SOURCE" => stack.push(current),
            "UNKN" => stack.push(None),
            "INF" => stack.push(Some(f64::INFINITY)),
            "NEGINF" => stack.push(Some(f64::NEG_INFINITY)),
            "DUP" => stack.push(*stack.last()?),
            "POP" => {
                stack.pop()?;
            }
            "EXC" => {
                let a = stack.pop()?;
                let b = stack.pop()?;
                stack.push(a);
                stack.push(b);
            }
            "UN" => {
                let a = stack.pop()?;
                stack.push(Some(if a.is_none() { 1.0 } else { 0.0 }));
            }
            "IF" => {
                let else_v = stack.pop()?;
                let then_v = stack.pop()?;
                let cond = stack.pop()?;
                stack.push(match cond {
                    Some(c) if c != 0.0 => then_v,
                    Some(_) => else_v,
                    None => None,
                });
            }
            "+" | "-" | "*" | "/" | "%" | "LT" | "LE" | "GT" | "GE" | "EQ" | "MIN" | "MAX" => {
                let b = stack.pop()?;
                let a = stack.pop()?;
                let v = match (a, b) {
                    (Some(a), Some(b)) => Some(match tok.as_str() {
                        "+" => a + b,
                        "-" => a - b,
                        "*" => a * b,
                        "/" => {
                            if b == 0.0 {
                                return None;
                            }
                            a / b
                        }
                        "%" => a % b,
                        "LT" => f64::from(a < b),
                        "LE" => f64::from(a <= b),
                        "GT" => f64::from(a > b),
                        "GE" => f64::from(a >= b),
                        "EQ" => f64::from(a == b),
                        "MIN" => a.min(b),
                        _ => a.max(b),
                    }),
                    _ => None,
                };
                stack.push(v);
            }
            "SIN" | "COS" | "LOG" | "EXP" | "FLOOR" | "CEIL" => {
                let a = stack.pop()?;
                stack.push(a.map(|a| match tok.as_str() {
                    "SIN" => a.sin(),
                    "COS" => a.cos(),
                    "LOG" => a.ln(),
                    "EXP" => a.exp(),
                    "FLOOR" => a.floor(),
                    _ => a.ceil(),
                }));
            }
            "LIMIT" => {
                let max = stack.pop()?;
                let min = stack.pop()?;
                let a = stack.pop()?;
                stack.push(match (a, min, max) {
                    (Some(a), Some(min), Some(max)) if a >= min && a <= max => Some(a),
                    _ => None,
                });
            }
            _ => {
                if let Ok(n) = tok.parse::<f64>() {
                    stack.push(Some(n));
                } else if tok.len() == 1 {
                    let idx = (tok.as_bytes()[0].wrapping_sub(b'a')) as usize;
                    if idx >= 26 {
                        return None;
                    }
                    stack.push(vars.get(idx).copied().flatten());
                } else {
                    return None;
                }
            }
        }
    }
    if stack.len() == 1 {
        stack[0]
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn cdef_bytes_to_bits() {
        let cdef = json!([
            {"type":4,"value":"CURRENT_DATA_SOURCE","sequence":1},
            {"type":6,"value":"8","sequence":2},
            {"type":2,"value":"3","sequence":3}
        ]);
        assert_eq!(eval_cdef(&cdef, Some(100.0), &[]), Some(800.0));
        assert_eq!(eval_cdef(&cdef, None, &[]), None);
    }

    #[test]
    fn cdef_advanced_ping_custom_string() {
        // c,b,-,e,-,3,/ dengan a=min b=avg c=max d=loss e=dev
        let cdef = json!([{"type":6,"value":"c,b,-,e,-,3,/","sequence":1}]);
        let vars = vec![Some(1.0), Some(10.0), Some(40.0), Some(0.0), Some(3.0)];
        assert_eq!(eval_cdef(&cdef, None, &vars), Some(9.0));
        // loss band: d,15,GT,d,50,GT,b,INF,IF,UNKN,IF
        let cdef = json!([{"type":6,"value":"d,15,GT,d,50,GT,b,INF,IF,UNKN,IF","sequence":1}]);
        // loss 20% (dalam band 16-50): bottom = INF, loss 60%: bottom = avg
        let vars = vec![Some(1.0), Some(10.0), Some(40.0), Some(20.0), Some(3.0)];
        assert_eq!(eval_cdef(&cdef, None, &vars), Some(f64::INFINITY));
        let vars = vec![Some(1.0), Some(10.0), Some(40.0), Some(60.0), Some(3.0)];
        assert_eq!(eval_cdef(&cdef, None, &vars), Some(10.0));
        let vars = vec![Some(1.0), Some(10.0), Some(40.0), Some(0.0), Some(3.0)];
        assert_eq!(eval_cdef(&cdef, None, &vars), None);
    }

    #[test]
    fn build_response_grid_and_stats() {
        let spec = range_spec("1h");
        let items = vec![GraphItemDef {
            series_id: 7,
            series_name: "traffic_in".into(),
            item_type: 7,
            color_hex: Some("002A97".into()),
            text_format: Some("Inbound".into()),
            cdef_items: Some(json!([
                {"type":4,"value":"CURRENT_DATA_SOURCE","sequence":1},
                {"type":6,"value":"8","sequence":2},
                {"type":2,"value":"3","sequence":3}
            ])),
        }];
        let now = 1_700_000_400;
        let mut by_bucket = HashMap::new();
        by_bucket.insert(now - 60, 100.0);
        by_bucket.insert(now, 200.0);
        let mut values = HashMap::new();
        values.insert(7, by_bucket);
        let resp = build_response(1, "t".into(), spec, now, &items, &values);
        assert_eq!(resp.timestamps.len(), 61);
        assert_eq!(resp.series[0].current, Some(1600.0));
        assert_eq!(resp.series[0].average, Some(1200.0));
        assert_eq!(resp.series[0].maximum, Some(1600.0));
        assert_eq!(resp.series[0].color, "#002A97");
        assert_eq!(resp.source, "raw");
    }

    #[test]
    fn dedup_legacy_duplicate_series() {
        let mk = |name: &str, item_type: i16, values: Vec<Option<f64>>| SeriesOut {
            name: name.into(),
            color: "#000000".into(),
            item_type,
            current: values.iter().rev().find_map(|v| *v),
            average: None,
            maximum: None,
            values,
        };
        let out = dedup_series(vec![
            mk("traffic_in", 4, vec![Some(10.0), Some(20.0)]),
            mk("Inbound", 7, vec![Some(10.0), Some(20.0)]),
            mk("Outbound", 4, vec![Some(5.0), Some(7.0)]),
            mk("traffic_out", 4, vec![Some(-5.0), Some(-7.0)]),
            mk("traffic_in", 4, vec![Some(10.0), Some(20.0)]),
            mk("stacked", 5, vec![Some(10.0), Some(20.0)]),
            mk("ZeroIn", 4, vec![Some(0.0), Some(0.0)]),
            mk("ZeroOut", 4, vec![Some(0.0), Some(0.0)]),
        ]);
        let names: Vec<&str> = out.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(
            names,
            ["Inbound", "Outbound", "stacked", "ZeroIn", "ZeroOut"]
        );
        assert_eq!(out[0].values, vec![Some(10.0), Some(20.0)]);
    }

    #[test]
    fn swap_in_out_exchanges_values_keeps_labels() {
        let mk = |name: &str, color: &str, v: f64| SeriesOut {
            name: name.into(),
            color: color.into(),
            item_type: 4,
            values: vec![Some(v)],
            current: Some(v),
            average: Some(v),
            maximum: Some(v),
        };
        let mut resp = GraphResponse {
            graph_id: 1,
            title: "t".into(),
            unit: "bit/s".into(),
            range: "1h".into(),
            source: "raw".into(),
            bucket_secs: 60,
            timestamps: vec![0],
            // switch view: upload (outbound) 1G, download (inbound) 350M
            series: vec![mk("Inbound", "#16a34a", 350e6), mk("Outbound", "#2563eb", 1e9)],
            swap_in_out: false,
            port_description: None,
        };
        apply_swap_in_out(&mut resp);
        assert!(resp.swap_in_out);
        assert_eq!(resp.series[0].name, "Inbound");
        assert_eq!(resp.series[0].color, "#16a34a");
        assert_eq!(resp.series[0].current, Some(1e9));
        assert_eq!(resp.series[1].current, Some(350e6));
        // swap lagi = kembali semula
        apply_swap_in_out(&mut resp);
        assert_eq!(resp.series[0].current, Some(350e6));
    }

    #[test]
    fn infer_unit_dbm_prefixes_routes() {
        let item = |name: &str| GraphItemDef {
            series_id: 1,
            series_name: name.into(),
            item_type: 7,
            color_hex: None,
            text_format: None,
            cdef_items: None,
        };
        assert_eq!(
            infer_unit("MX - SFP DOM - et-0/0/2 Rx", &[item("rx_lane1")]),
            "dBm"
        );
        assert_eq!(
            infer_unit("SW - SFP DOM - sfp1", &[item("rx_power"), item("tx_power")]),
            "dBm"
        );
        assert_eq!(
            infer_unit("MX - BGP Prefixes - 192.0.2.1", &[item("prefixes_received")]),
            "prefixes"
        );
        assert_eq!(
            infer_unit("MX - Routing - Total Routes", &[item("routes_total")]),
            "routes"
        );
        // Graph campuran wireless signal/CCQ bukan graph DOM murni.
        assert_eq!(
            infer_unit("AP - Wireless Link 1 - Signal/CCQ", &[item("signal")]),
            ""
        );
        assert_eq!(infer_unit("MX - Traffic - et-0/0/2", &[item("traffic_in")]), "bit/s");
    }

    #[test]
    fn range_sources() {
        assert_eq!(range_spec("24h").source, "metric_5m");
        assert_eq!(range_spec("7d").source, "metric_1h");
        assert_eq!(range_spec("30d").source, "metric_1d");
        assert_eq!(range_spec("aneh").name, "1h");
    }
}
