//! PNG export of a graph, modern gradient card look (stats-dev IIX model),
//! report resolution.
//!
//! Pure-Rust rendering: an RGBA canvas is painted by hand (grid, areas,
//! lines, legend), text is rasterised with `ab_glyph` from the embedded
//! DejaVu Sans fonts, and the result is encoded with the `png` crate.
//! No RRD, no external tools. Timestamps are epoch seconds (UTC) and are
//! shown in WIB (UTC+7), converted manually — no chrono dependency.

use ab_glyph::{point, Font, FontRef, PxScale, ScaleFont};
use std::io::Cursor;

use crate::graph::GraphResponse;

const WIDTH: u32 = 1200;
const HEIGHT: u32 = 560;

const FONT_REGULAR: &[u8] = include_bytes!("../../../assets/fonts/DejaVuSans.ttf");
const FONT_BOLD: &[u8] = include_bytes!("../../../assets/fonts/DejaVuSans-Bold.ttf");
const LOGO_PNG: &[u8] = include_bytes!("../../../assets/logo.png");

#[derive(Clone, Copy)]
struct Rgba(u8, u8, u8, u8);

const WHITE: Rgba = Rgba(255, 255, 255, 255);
const NAVY: Rgba = Rgba(15, 42, 80, 255);
const DARK: Rgba = Rgba(30, 41, 59, 255);
const GRAY: Rgba = Rgba(100, 116, 139, 255);
const LIGHT_GRAY: Rgba = Rgba(148, 163, 184, 255);
const GRID: Rgba = Rgba(232, 238, 245, 255);
const BASELINE: Rgba = Rgba(203, 213, 225, 255);
const CARD_BORDER: Rgba = Rgba(219, 228, 240, 255);
const PAGE_BG: Rgba = Rgba(244, 247, 251, 255);

/// Gradient palette per series order, same as assets/bidara-graph.js:
/// (from, to, marker). User colour rule: Download/Inbound stays GREEN
/// (#4ade80→#15803d), Upload/Outbound stays BLUE (#38bdf8→#2563eb).
type Rgb = (u8, u8, u8);
const PALETTE: &[(Rgb, Rgb, Rgb)] = &[
    ((74, 222, 128), (21, 128, 61), (22, 163, 74)),
    ((56, 189, 248), (37, 99, 235), (37, 99, 235)),
    ((245, 158, 11), (236, 72, 153), (249, 115, 22)),
    ((139, 92, 246), (217, 70, 239), (168, 85, 247)),
    ((251, 113, 133), (239, 68, 68), (244, 63, 94)),
    ((45, 212, 191), (13, 148, 136), (13, 148, 136)),
    ((250, 204, 21), (249, 115, 22), (234, 179, 8)),
    ((129, 140, 248), (124, 58, 237), (99, 102, 241)),
];

fn lerp_color(a: Rgb, b: Rgb, t: f32) -> Rgb {
    let t = t.clamp(0.0, 1.0);
    (
        (a.0 as f32 + (b.0 as f32 - a.0 as f32) * t).round() as u8,
        (a.1 as f32 + (b.1 as f32 - a.1 as f32) * t).round() as u8,
        (a.2 as f32 + (b.2 as f32 - a.2 as f32) * t).round() as u8,
    )
}

// ---------------------------------------------------------------- canvas

struct Canvas {
    w: i32,
    h: i32,
    px: Vec<u8>,
}

impl Canvas {
    fn new(w: u32, h: u32, bg: Rgba) -> Self {
        let mut px = vec![0u8; (w * h * 4) as usize];
        for chunk in px.as_chunks_mut::<4>().0 {
            chunk.copy_from_slice(&[bg.0, bg.1, bg.2, bg.3]);
        }
        Canvas {
            w: w as i32,
            h: h as i32,
            px,
        }
    }

    /// Source-over alpha blend of one pixel.
    fn blend(&mut self, x: i32, y: i32, c: Rgba) {
        if x < 0 || y < 0 || x >= self.w || y >= self.h || c.3 == 0 {
            return;
        }
        let i = ((y * self.w + x) * 4) as usize;
        let a = c.3 as u32;
        let inv = 255 - a;
        self.px[i] = ((c.0 as u32 * a + self.px[i] as u32 * inv) / 255) as u8;
        self.px[i + 1] = ((c.1 as u32 * a + self.px[i + 1] as u32 * inv) / 255) as u8;
        self.px[i + 2] = ((c.2 as u32 * a + self.px[i + 2] as u32 * inv) / 255) as u8;
        self.px[i + 3] = 255;
    }

    fn hline(&mut self, x0: i32, x1: i32, y: i32, c: Rgba, dashed: bool) {
        for x in x0..=x1 {
            if dashed && (x - x0).rem_euclid(6) >= 4 {
                continue;
            }
            self.blend(x, y, c);
        }
    }

    fn vline(&mut self, x: i32, y0: i32, y1: i32, c: Rgba, dashed: bool) {
        for y in y0..=y1 {
            if dashed && (y - y0).rem_euclid(6) >= 4 {
                continue;
            }
            self.blend(x, y, c);
        }
    }

    /// Straight segment stamped with a square brush of `thick` px.
    fn line(&mut self, x0: f32, y0: f32, x1: f32, y1: f32, c: Rgba, thick: i32) {
        let steps = ((x1 - x0).abs().max((y1 - y0).abs())).ceil().max(1.0) as i32;
        let r = thick / 2;
        for s in 0..=steps {
            let t = s as f32 / steps as f32;
            let cx = (x0 + (x1 - x0) * t).round() as i32;
            let cy = (y0 + (y1 - y0) * t).round() as i32;
            for dy in -r..=(thick - 1 - r) {
                for dx in -r..=(thick - 1 - r) {
                    self.blend(cx + dx, cy + dy, c);
                }
            }
        }
    }
    fn rounded_rect(&mut self, x0: i32, y0: i32, x1: i32, y1: i32, r: i32, c: Rgba) {
        for y in y0..=y1 {
            for x in x0..=x1 {
                let dx = (x0 + r - x).max(x - (x1 - r)).max(0);
                let dy = (y0 + r - y).max(y - (y1 - r)).max(0);
                if dx * dx + dy * dy <= r * r {
                    self.blend(x, y, c);
                }
            }
        }
    }

    fn circle(&mut self, cx: i32, cy: i32, r: i32, c: Rgba) {
        for y in (cy - r)..=(cy + r) {
            for x in (cx - r)..=(cx + r) {
                if (x - cx) * (x - cx) + (y - cy) * (y - cy) <= r * r {
                    self.blend(x, y, c);
                }
            }
        }
    }

    fn ring(&mut self, cx: i32, cy: i32, r: i32, thick: i32, c: Rgba) {
        for y in (cy - r)..=(cy + r) {
            for x in (cx - r)..=(cx + r) {
                let d2 = (x - cx) * (x - cx) + (y - cy) * (y - cy);
                if d2 <= r * r && d2 >= (r - thick) * (r - thick) {
                    self.blend(x, y, c);
                }
            }
        }
    }
}

// ---------------------------------------------------------------- text

fn text_width(font: &FontRef<'_>, size: f32, text: &str) -> f32 {
    let scaled = font.as_scaled(PxScale::from(size));
    let mut width = 0.0f32;
    let mut prev = None;
    for ch in text.chars() {
        let id = font.glyph_id(ch);
        if let Some(p) = prev {
            width += scaled.kern(p, id);
        }
        width += scaled.h_advance(id);
        prev = Some(id);
    }
    width
}

/// Truncate with an ellipsis so the text fits `max_width` px.
fn truncate(font: &FontRef<'_>, size: f32, text: &str, max_width: f32) -> String {
    if text_width(font, size, text) <= max_width {
        return text.to_string();
    }
    let mut out = String::new();
    for ch in text.chars() {
        let candidate = format!("{out}{ch}…");
        if text_width(font, size, &candidate) > max_width {
            break;
        }
        out.push(ch);
    }
    out.push('…');
    out
}

/// Draw text with its baseline at `y`, left edge at `x`.
fn draw_text(cv: &mut Canvas, font: &FontRef<'_>, size: f32, x: f32, y: f32, text: &str, c: Rgba) {
    let scale = PxScale::from(size);
    let scaled = font.as_scaled(scale);
    let mut cursor = x;
    let mut prev = None;
    for ch in text.chars() {
        let id = font.glyph_id(ch);
        if let Some(p) = prev {
            cursor += scaled.kern(p, id);
        }
        let glyph = id.with_scale_and_position(scale, point(cursor, y));
        if let Some(outlined) = font.outline_glyph(glyph) {
            let bounds = outlined.px_bounds();
            let ox = bounds.min.x as i32;
            let oy = bounds.min.y as i32;
            outlined.draw(|gx, gy, coverage| {
                let alpha = (coverage * c.3 as f32).round() as u8;
                cv.blend(ox + gx as i32, oy + gy as i32, Rgba(c.0, c.1, c.2, alpha));
            });
        }
        cursor += scaled.h_advance(id);
        prev = Some(id);
    }
}

fn draw_text_right(
    cv: &mut Canvas,
    font: &FontRef<'_>,
    size: f32,
    x_right: f32,
    y: f32,
    text: &str,
    c: Rgba,
) {
    let w = text_width(font, size, text);
    draw_text(cv, font, size, x_right - w, y, text, c);
}

fn draw_text_center(
    cv: &mut Canvas,
    font: &FontRef<'_>,
    size: f32,
    x_center: f32,
    y: f32,
    text: &str,
    c: Rgba,
) {
    let w = text_width(font, size, text);
    draw_text(cv, font, size, x_center - w / 2.0, y, text, c);
}

// ---------------------------------------------------------------- format

/// Compact RRDtool-style number: 950, 1.25k, 3.4M, 2G, -0.5k …
fn format_compact(v: f64) -> String {
    if !v.is_finite() {
        return "-".to_string();
    }
    let a = v.abs();
    let (scaled, suffix) = if a >= 1e12 {
        (v / 1e12, "T")
    } else if a >= 1e9 {
        (v / 1e9, "G")
    } else if a >= 1e6 {
        (v / 1e6, "M")
    } else if a >= 1e3 {
        (v / 1e3, "k")
    } else {
        (v, "")
    };
    let decimals = if scaled.abs() >= 100.0 {
        0
    } else if scaled.abs() >= 10.0 {
        1
    } else if scaled.abs() >= 1.0 || scaled == 0.0 {
        2
    } else {
        3
    };
    let mut s = format!("{scaled:.decimals$}");
    if s.contains('.') {
        while s.ends_with('0') {
            s.pop();
        }
        if s.ends_with('.') {
            s.pop();
        }
    }
    if s == "-0" {
        s = "0".to_string();
    }
    format!("{s}{suffix}")
}

/// Warna marker legend PNG untuk series ke-`idx` (hex "#rrggbb"),
/// dipakai API stats supaya field `legend[].color` sama dengan PNG.
pub(crate) fn legend_marker_hex(idx: usize) -> String {
    let (_, _, m) = PALETTE[idx % PALETTE.len()];
    format!("#{:02x}{:02x}{:02x}", m.0, m.1, m.2)
}

/// Format nilai legend persis seperti teks di PNG (mis. "181 Mbps").
pub(crate) fn format_value(v: Option<f64>, unit: &str) -> String {
    let Some(v) = v.filter(|v| v.is_finite()) else {
        return "-".to_string();
    };
    let unit = unit.trim();
    if unit == "bit/s" || unit == "bps" {
        let units = ["bps", "kbps", "Mbps", "Gbps", "Tbps"];
        let mut a = v.abs();
        let mut u = 0;
        while a >= 1000.0 && u < units.len() - 1 {
            a /= 1000.0;
            u += 1;
        }
        return format!(
            "{}{} {}",
            if v < 0.0 { "-" } else { "" },
            trim_num(a),
            units[u]
        );
    }
    if unit == "bytes" {
        let units = ["B", "kB", "MB", "GB", "TB"];
        let mut a = v.abs();
        let mut u = 0;
        while a >= 1000.0 && u < units.len() - 1 {
            a /= 1000.0;
            u += 1;
        }
        return format!(
            "{}{} {}",
            if v < 0.0 { "-" } else { "" },
            trim_num(a),
            units[u]
        );
    }
    if unit.is_empty() {
        format_compact(v)
    } else {
        format!(
            "{}{} {unit}",
            if v < 0.0 { "-" } else { "" },
            trim_num(v.abs())
        )
    }
}

fn trim_num(a: f64) -> String {
    if a >= 100.0 {
        format!("{a:.0}")
    } else if a >= 10.0 {
        format!("{a:.1}").trim_end_matches(".0").to_string()
    } else if a >= 1.0 {
        let s = format!("{a:.2}");
        s.trim_end_matches('0').trim_end_matches('.').to_string()
    } else if a == 0.0 {
        "0".to_string()
    } else {
        let s = format!("{a:.3}");
        s.trim_end_matches('0').trim_end_matches('.').to_string()
    }
}

/// Axis tick labels with consistent decimals, e.g. 0, 2.5 G, 5.0 G, 10.0 G.
fn format_axis_set(ticks: &[f64]) -> Vec<String> {
    let max = ticks.iter().fold(0.0f64, |m, t| m.max(t.abs()));
    let (div, suf) = if max >= 1e12 {
        (1e12, " T")
    } else if max >= 1e9 {
        (1e9, " G")
    } else if max >= 1e6 {
        (1e6, " M")
    } else if max >= 1e3 {
        (1e3, " k")
    } else {
        (1.0, "")
    };
    let dec = if max / div >= 100.0 { 0 } else { 1 };
    ticks
        .iter()
        .map(|t| {
            let v = t / div;
            if v == 0.0 {
                "0".to_string()
            } else {
                format!("{v:.dec$}{suf}")
            }
        })
        .collect()
}

/// Civil date/time in WIB (UTC+7) from epoch seconds, computed manually.
/// Returns (day, month 1-12, hour, minute).
fn wib_parts(epoch_secs: i64) -> (u32, u32, u32, u32) {
    let wib = epoch_secs + 7 * 3600;
    let days = wib.div_euclid(86_400);
    let secs = wib.rem_euclid(86_400);
    let hour = (secs / 3600) as u32;
    let minute = ((secs % 3600) / 60) as u32;
    // Howard Hinnant's civil_from_days algorithm.
    let z = days + 719_468;
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (day, month, hour, minute)
}

fn format_time_label(epoch_secs: i64, span_secs: i64) -> String {
    let (day, month, hour, minute) = wib_parts(epoch_secs);
    if span_secs <= 2 * 86_400 {
        format!("{hour:02}:{minute:02}")
    } else {
        const MONTHS: [&str; 12] = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        format!("{day:02} {}", MONTHS[(month.clamp(1, 12) - 1) as usize])
    }
}

// ---------------------------------------------------------------- logo

/// Composite the Bidara leaf logo (scaled to `target_h` px) at the
/// bottom-right corner. Any decode problem silently skips the logo.
fn draw_logo(cv: &mut Canvas, target_h: i32) {
    let decoder = png::Decoder::new(Cursor::new(LOGO_PNG));
    let Ok(mut reader) = decoder.read_info() else {
        return;
    };
    let mut buf = vec![0u8; reader.output_buffer_size()];
    let Ok(info) = reader.next_frame(&mut buf) else {
        return;
    };
    if info.bit_depth != png::BitDepth::Eight {
        return;
    }
    let channels = match info.color_type {
        png::ColorType::Rgba => 4usize,
        png::ColorType::Rgb => 3usize,
        _ => return,
    };
    let (sw, sh) = (info.width as i32, info.height as i32);
    if sw <= 0 || sh <= 0 {
        return;
    }
    let dh = target_h.max(1);
    let dw = (sw * dh / sh).max(1);
    let x0 = cv.w - 56 - dw;
    let y0 = cv.h - 40 - dh;
    for dy in 0..dh {
        let sy = dy * sh / dh;
        for dx in 0..dw {
            let sx = dx * sw / dw;
            let i = ((sy * sw + sx) as usize) * channels;
            if i + channels > buf.len() {
                continue;
            }
            let alpha = if channels == 4 { buf[i + 3] } else { 255 };
            cv.blend(
                x0 + dx,
                y0 + dy,
                Rgba(buf[i], buf[i + 1], buf[i + 2], alpha),
            );
        }
    }
}

// ---------------------------------------------------------------- render

/// Render `resp` as a 1200×560 PNG in the modern gradient card style
/// (same look as the dashboard graph component).
///
/// `unit` is appended to legend values (e.g. `"bit/s"`), `range_label`
/// and `exported_wib` form the subtitle line.
pub fn render_graph_png(
    resp: &GraphResponse,
    unit: &str,
    range_label: &str,
    exported_wib: &str,
) -> Result<Vec<u8>, String> {
    let font =
        FontRef::try_from_slice(FONT_REGULAR).map_err(|e| format!("load DejaVuSans: {e}"))?;
    let font_bold =
        FontRef::try_from_slice(FONT_BOLD).map_err(|e| format!("load DejaVuSans-Bold: {e}"))?;

    let mut cv = Canvas::new(WIDTH, HEIGHT, PAGE_BG);
    let w = WIDTH as f32;
    let h = HEIGHT as f32;

    // ---- card ---------------------------------------------------------
    cv.rounded_rect(
        24,
        27,
        WIDTH as i32 - 24,
        HEIGHT as i32 - 21,
        16,
        Rgba(15, 42, 80, 18),
    );
    cv.rounded_rect(
        24,
        24,
        WIDTH as i32 - 24,
        HEIGHT as i32 - 24,
        16,
        CARD_BORDER,
    );
    cv.rounded_rect(25, 25, WIDTH as i32 - 25, HEIGHT as i32 - 25, 15, WHITE);

    // ---- layout -------------------------------------------------------
    let pad = 56.0f32;
    let plot_left = 104.0f32;
    let plot_right = w - 56.0;
    let legend_shown = resp.series.len().min(6);
    // Legend sits BELOW the plot (user preference): title on top, then
    // plot, x labels, legend rows, footer.
    let plot_top = 100.0f32;
    let plot_bottom = h - 104.0 - legend_shown as f32 * 23.0;
    let legend_top = plot_bottom + 46.0;
    let plot_w = plot_right - plot_left;
    let plot_h = (plot_bottom - plot_top).max(40.0);

    // ---- title / subtitle --------------------------------------------
    let title = if resp.title.trim().is_empty() {
        format!("Graph {}", resp.graph_id)
    } else {
        resp.title.trim().to_string()
    };
    let title = truncate(&font_bold, 24.0, &title, 720.0);
    draw_text(&mut cv, &font_bold, 24.0, pad, 68.0, &title, NAVY);
    let subtitle = format!("{range_label} · exported {exported_wib} WIB");
    draw_text_right(&mut cv, &font, 13.0, plot_right, 68.0, &subtitle, GRAY);

    // ---- legend below the plot ----------------------------------------
    for (idx, s) in resp.series.iter().take(legend_shown).enumerate() {
        let y = legend_top + idx as f32 * 23.0;
        let (_, _, marker) = PALETTE[idx % PALETTE.len()];
        cv.rounded_rect(
            pad as i32,
            y as i32 - 12,
            pad as i32 + 14,
            y as i32 + 2,
            4,
            Rgba(marker.0, marker.1, marker.2, 255),
        );
        let mut x = pad + 24.0;
        let segments: [(String, bool, Rgba); 7] = [
            (format!("{}:  ", s.name), true, NAVY),
            ("current ".to_string(), false, LIGHT_GRAY),
            (format_value(s.current, unit), true, DARK),
            ("   ·   average ".to_string(), false, LIGHT_GRAY),
            (format_value(s.average, unit), true, DARK),
            ("   ·   peak ".to_string(), false, LIGHT_GRAY),
            (format_value(s.maximum, unit), true, DARK),
        ];
        for (text, bold, color) in &segments {
            let f = if *bold { &font_bold } else { &font };
            let text = truncate(f, 15.0, text, (plot_right - x).max(0.0));
            draw_text(&mut cv, f, 15.0, x, y, &text, *color);
            x += text_width(f, 15.0, &text);
            if x > plot_right {
                break;
            }
        }
    }
    if resp.series.len() > legend_shown {
        draw_text_right(
            &mut cv,
            &font,
            12.0,
            plot_right,
            legend_top,
            &format!("+{} more", resp.series.len() - legend_shown),
            GRAY,
        );
    }

    // ---- effective (base, top) per series, honouring STACK -----------
    let n = resp.timestamps.len();
    let mut shapes: Vec<Vec<Option<(f64, f64)>>> = Vec::with_capacity(resp.series.len());
    let mut stack_base: Vec<Option<f64>> = vec![None; n];
    for s in &resp.series {
        let mut shape: Vec<Option<(f64, f64)>> = Vec::with_capacity(n);
        for (i, base_slot) in stack_base.iter().enumerate() {
            let v = s.values.get(i).copied().flatten().filter(|v| v.is_finite());
            let point = v.map(|v| match s.item_type {
                5 => {
                    let base = base_slot.unwrap_or(0.0);
                    (base, base + v)
                }
                _ => (0.0, v),
            });
            shape.push(point);
        }
        if matches!(s.item_type, 4 | 5) {
            for (slot, point) in stack_base.iter_mut().zip(shape.iter()) {
                if let Some((_, top)) = point {
                    *slot = Some(*top);
                }
            }
        }
        shapes.push(shape);
    }

    // ---- Y scale: 5 ticks, headroom ~12% above peak -------------------
    let mut data_min = f64::INFINITY;
    let mut data_max = f64::NEG_INFINITY;
    for shape in &shapes {
        for p in shape.iter().flatten() {
            data_min = data_min.min(p.0).min(p.1);
            data_max = data_max.max(p.0).max(p.1);
        }
    }
    let has_data = data_min.is_finite() && data_max.is_finite() && n > 0;
    let (y_min, y_max) = if !has_data {
        (0.0, 1.0)
    } else {
        let lo = if data_min >= 0.0 { 0.0 } else { data_min * 1.1 };
        let hi = if data_max > lo {
            data_max * 1.12
        } else {
            lo + 1.0
        };
        (lo, hi)
    };
    let y_of = |v: f64| -> f32 {
        let t = (v - y_min) / (y_max - y_min);
        plot_top + plot_h * (1.0 - t as f32)
    };
    let x_of = |i: usize| -> f32 {
        if n <= 1 {
            plot_left + plot_w / 2.0
        } else {
            plot_left + plot_w * (i as f32 / (n - 1) as f32)
        }
    };

    // ---- horizontal grid + Y labels ------------------------------------
    let ticks: Vec<f64> = (0..5)
        .map(|i| y_min + (y_max - y_min) * i as f64 / 4.0)
        .collect();
    let tick_labels = format_axis_set(&ticks);
    for (tick, label) in ticks.iter().zip(tick_labels.iter()) {
        let y = y_of(*tick).round() as i32;
        if y > plot_top as i32 && y < plot_bottom as i32 {
            cv.hline(plot_left as i32, plot_right as i32, y, GRID, false);
        }
        draw_text_right(
            &mut cv,
            &font,
            13.0,
            plot_left - 10.0,
            y as f32 + 4.0,
            label,
            GRAY,
        );
    }
    // baseline
    let zero_y = y_of(0.0).round() as i32;
    if zero_y >= plot_top as i32 && zero_y <= plot_bottom as i32 {
        cv.hline(plot_left as i32, plot_right as i32, zero_y, BASELINE, false);
    }
    // X time labels (WIB), ~7 ticks
    if n > 0 {
        let span = resp.timestamps[n - 1] - resp.timestamps[0];
        let labels = 7usize.min(n);
        for k in 0..labels {
            let i = if labels <= 1 {
                0
            } else {
                k * (n - 1) / (labels - 1)
            };
            let label = format_time_label(resp.timestamps[i], span);
            let half = text_width(&font, 13.0, &label) / 2.0;
            let cx = x_of(i).clamp(plot_left + half, plot_right - half - 64.0);
            draw_text_center(&mut cv, &font, 13.0, cx, plot_bottom + 22.0, &label, GRAY);
        }
    }

    // ---- series: vertical-gradient area fill, horizontal-gradient stroke
    for (idx, shape) in shapes.iter().enumerate() {
        let (from, to, _) = PALETTE[idx % PALETTE.len()];
        // area fill, column by column
        for i in 0..n.saturating_sub(1) {
            let (Some((base0, top0)), Some((base1, top1))) = (shape[i], shape[i + 1]) else {
                continue;
            };
            let (xa, xb) = (x_of(i), x_of(i + 1));
            let x_start = xa.round() as i32;
            let x_end = xb.round() as i32;
            let x_stop = if i + 2 == n { x_end + 1 } else { x_end };
            for x in x_start..x_stop.max(x_start + 1) {
                let t = if (xb - xa).abs() < f32::EPSILON {
                    0.0
                } else {
                    (x as f32 - xa) / (xb - xa)
                }
                .clamp(0.0, 1.0) as f64;
                let top = y_of(top0 + (top1 - top0) * t);
                let base = y_of(base0 + (base1 - base0) * t);
                let (yt, yb) = (top.min(base).round() as i32, top.max(base).round() as i32);
                let yt = yt.max(plot_top as i32);
                let yb = yb.min(plot_bottom as i32);
                let color = lerp_color(from, to, (x as f32 - plot_left) / plot_w);
                for y in yt..=yb {
                    let frac = (y as f32 - plot_top) / plot_h;
                    let alpha = (82.0 * (1.0 - frac)).clamp(0.0, 82.0) as u8;
                    cv.blend(x, y, Rgba(color.0, color.1, color.2, alpha));
                }
            }
        }
        // stroke, colour lerped along x
        for i in 0..n.saturating_sub(1) {
            let (Some((_, top0)), Some((_, top1))) = (shape[i], shape[i + 1]) else {
                continue;
            };
            let steps = 4;
            for s in 0..steps {
                let t0 = s as f32 / steps as f32;
                let t1 = (s + 1) as f32 / steps as f32;
                let xa = x_of(i) + (x_of(i + 1) - x_of(i)) * t0;
                let xb = x_of(i) + (x_of(i + 1) - x_of(i)) * t1;
                let ya = y_of(top0 + (top1 - top0) * t0 as f64);
                let yb = y_of(top0 + (top1 - top0) * t1 as f64);
                let color = lerp_color(from, to, (xa - plot_left) / plot_w);
                cv.line(xa, ya, xb, yb, Rgba(color.0, color.1, color.2, 255), 3);
            }
        }
        if n == 1 {
            if let Some((_, top)) = shape[0] {
                let (x, y) = (x_of(0).round() as i32, y_of(top).round() as i32);
                cv.circle(x, y, 4, Rgba(to.0, to.1, to.2, 255));
            }
        }
    }

    if !has_data {
        draw_text_center(
            &mut cv,
            &font,
            16.0,
            plot_left + plot_w / 2.0,
            plot_top + plot_h / 2.0,
            "No data in this range",
            GRAY,
        );
    }

    // ---- peak badge + current dots -------------------------------------
    if has_data {
        let mut peak: Option<(f64, usize, usize)> = None;
        for (idx, shape) in shapes.iter().enumerate() {
            for (i, p) in shape.iter().enumerate() {
                if let Some((_, top)) = p {
                    if peak.is_none_or(|(v, _, _)| *top > v) {
                        peak = Some((*top, i, idx));
                    }
                }
            }
        }
        if let Some((v, i, idx)) = peak.filter(|(v, _, _)| *v > 0.0) {
            let arrow = if idx == 1 { "↑" } else { "↓" };
            let text = format!("★ {arrow} {}", format_value(Some(v), unit));
            let tw = text_width(&font_bold, 15.0, &text);
            let pill_w = tw as i32 + 28;
            let pill_h = 30;
            let px = x_of(i).round() as i32;
            let py = y_of(v).round() as i32;
            let pill_x = (px - pill_w / 2).clamp(plot_left as i32, plot_right as i32 - pill_w);
            let pill_y = (py - pill_h - 16).max(plot_top as i32 - 6);
            let (_, _, marker) = PALETTE[idx % PALETTE.len()];
            let badge = Rgba(marker.0, marker.1, marker.2, 255);
            cv.vline(px, pill_y + pill_h, py, badge, false);
            cv.vline(px + 1, pill_y + pill_h, py, badge, false);
            cv.rounded_rect(pill_x, pill_y, pill_x + pill_w, pill_y + pill_h, 15, badge);
            draw_text_center(
                &mut cv,
                &font_bold,
                15.0,
                (pill_x + pill_w / 2) as f32,
                (pill_y + 21) as f32,
                &text,
                WHITE,
            );
            cv.circle(px, py, 4, badge);
            cv.circle(px, py, 2, WHITE);
        }
        // current-value dot with halo per series
        for (idx, shape) in shapes.iter().enumerate() {
            let (_, to, _) = PALETTE[idx % PALETTE.len()];
            for (i, p) in shape.iter().enumerate().rev() {
                if let Some((_, top)) = p {
                    let x = x_of(i).round() as i32;
                    let y = y_of(*top).round() as i32;
                    cv.circle(x, y, 11, Rgba(to.0, to.1, to.2, 46));
                    cv.circle(x, y, 6, WHITE);
                    cv.ring(x, y, 6, 3, Rgba(to.0, to.1, to.2, 255));
                    break;
                }
            }
        }
    }

    // ---- footer + logo -------------------------------------------------
    draw_text(
        &mut cv,
        &font,
        12.0,
        pad,
        h - 42.0,
        "Bidara — TimescaleDB, no RRD",
        LIGHT_GRAY,
    );
    draw_logo(&mut cv, 28);

    // ---- encode ---------------------------------------------------------
    let mut out: Vec<u8> = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut out, WIDTH, HEIGHT);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(png::Compression::Best);
        encoder.set_adaptive_filter(png::AdaptiveFilterType::Adaptive);
        let mut writer = encoder
            .write_header()
            .map_err(|e| format!("png header: {e}"))?;
        writer
            .write_image_data(&cv.px)
            .map_err(|e| format!("png data: {e}"))?;
    }
    Ok(out)
}

/// Decode a PNG produced by [`render_graph_png`] into (w, h, RGBA).
fn decode_png(bytes: &[u8]) -> Result<(u32, u32, Vec<u8>), String> {
    let decoder = png::Decoder::new(Cursor::new(bytes));
    let mut reader = decoder
        .read_info()
        .map_err(|e| format!("png decode: {e}"))?;
    let mut buf = vec![0u8; reader.output_buffer_size()];
    let info = reader
        .next_frame(&mut buf)
        .map_err(|e| format!("png frame: {e}"))?;
    if info.bit_depth != png::BitDepth::Eight {
        return Err("png decode: unsupported bit depth".to_string());
    }
    let channels = match info.color_type {
        png::ColorType::Rgba => 4usize,
        png::ColorType::Rgb => 3usize,
        other => return Err(format!("png decode: unsupported color type {other:?}")),
    };
    let (w, h) = (info.width, info.height);
    let mut rgba = vec![0u8; (w * h * 4) as usize];
    for i in 0..(w * h) as usize {
        let src = i * channels;
        let dst = i * 4;
        rgba[dst..dst + 3].copy_from_slice(&buf[src..src + 3]);
        rgba[dst + 3] = if channels == 4 { buf[src + 3] } else { 255 };
    }
    Ok((w, h, rgba))
}

/// One contact-sheet PNG holding every graph of a device: header with
/// device title + subtitle, then the per-graph PNGs (rendered by
/// [`render_graph_png`]) scaled into a grid. Sheet width stays bounded
/// (~2400px); thumbnails shrink as the graph count grows.
pub fn render_contact_sheet(
    title: &str,
    subtitle: &str,
    graph_pngs: &[Vec<u8>],
) -> Result<Vec<u8>, String> {
    if graph_pngs.is_empty() {
        return Err("no graphs to render".to_string());
    }
    let font =
        FontRef::try_from_slice(FONT_REGULAR).map_err(|e| format!("load DejaVuSans: {e}"))?;
    let font_bold =
        FontRef::try_from_slice(FONT_BOLD).map_err(|e| format!("load DejaVuSans-Bold: {e}"))?;
    let n = graph_pngs.len();
    let cols: u32 = match n {
        1 => 1,
        2..=4 => 2,
        5..=9 => 3,
        _ => 4,
    };
    let rows = (n as u32).div_ceil(cols);
    let gap: u32 = 16;
    let header_h: u32 = 92;
    // Thumbnail width: fill a ~2400px sheet, capped at 800px each.
    let thumb_w = ((2400 - gap * (cols + 1)) / cols).min(800);
    let thumb_h = thumb_w * HEIGHT / WIDTH;
    let sheet_w = gap + cols * (thumb_w + gap);
    let sheet_h = header_h + rows * (thumb_h + gap) + gap;

    let mut cv = Canvas::new(sheet_w, sheet_h, PAGE_BG);
    let title = truncate(&font_bold, 28.0, title, sheet_w as f32 - 96.0);
    draw_text(&mut cv, &font_bold, 28.0, 32.0, 48.0, &title, NAVY);
    let subtitle = truncate(&font, 15.0, subtitle, sheet_w as f32 - 96.0);
    draw_text(&mut cv, &font, 15.0, 32.0, 74.0, &subtitle, GRAY);

    for (i, png_bytes) in graph_pngs.iter().enumerate() {
        let (sw, sh, rgba) = decode_png(png_bytes)?;
        let col = (i as u32) % cols;
        let row = (i as u32) / cols;
        let x0 = (gap + col * (thumb_w + gap)) as i32;
        let y0 = (header_h + row * (thumb_h + gap)) as i32;
        for dy in 0..thumb_h {
            let sy = (dy * sh / thumb_h.max(1)).min(sh - 1);
            for dx in 0..thumb_w {
                let sx = (dx * sw / thumb_w.max(1)).min(sw - 1);
                let idx = ((sy * sw + sx) * 4) as usize;
                cv.blend(
                    x0 + dx as i32,
                    y0 + dy as i32,
                    Rgba(rgba[idx], rgba[idx + 1], rgba[idx + 2], rgba[idx + 3]),
                );
            }
        }
    }

    let mut out: Vec<u8> = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut out, sheet_w, sheet_h);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(png::Compression::Best);
        encoder.set_adaptive_filter(png::AdaptiveFilterType::Adaptive);
        let mut writer = encoder
            .write_header()
            .map_err(|e| format!("png header: {e}"))?;
        writer
            .write_image_data(&cv.px)
            .map_err(|e| format!("png data: {e}"))?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::SeriesOut;

    fn sample() -> GraphResponse {
        let base = 1_767_225_600i64; // fixed epoch, no wall clock in tests
        let timestamps: Vec<i64> = (0..96).map(|i| base + i * 900).collect();
        let inbound: Vec<Option<f64>> = (0..96)
            .map(|i| {
                if i == 40 {
                    None // gap
                } else {
                    Some(40_000_000.0 + (i as f64 * 0.35).sin().abs() * 60_000_000.0)
                }
            })
            .collect();
        let outbound: Vec<Option<f64>> = (0..96)
            .map(|i| Some(10_000_000.0 + (i as f64 * 0.22).cos().abs() * 25_000_000.0))
            .collect();
        GraphResponse {
            graph_id: 6114,
            title: "core-router-1 - Traffic - ether1".to_string(),
            unit: "bit/s".to_string(),
            range: "24h".to_string(),
            source: "timescale".to_string(),
            bucket_secs: 900,
            timestamps,
            swap_in_out: false,
            port_description: None,
            series: vec![
                SeriesOut {
                    name: "Inbound".to_string(),
                    color: "#00CF00".to_string(),
                    item_type: 4, // AREA
                    values: inbound,
                    current: Some(72_500_000.0),
                    average: Some(61_200_000.0),
                    maximum: Some(99_800_000.0),
                },
                SeriesOut {
                    name: "Outbound".to_string(),
                    color: "#0000FF".to_string(),
                    item_type: 2, // LINE
                    values: outbound,
                    current: Some(21_000_000.0),
                    average: Some(18_400_000.0),
                    maximum: Some(34_900_000.0),
                },
            ],
        }
    }

    fn assert_png_1200x560(bytes: &[u8]) {
        assert_eq!(&bytes[0..4], &[0x89, 0x50, 0x4E, 0x47], "PNG magic");
        let width = u32::from_be_bytes(bytes[16..20].try_into().unwrap());
        let height = u32::from_be_bytes(bytes[20..24].try_into().unwrap());
        assert_eq!((width, height), (1200, 560), "IHDR dimensions");
    }

    #[test]
    fn renders_two_series_png() {
        let bytes = render_graph_png(&sample(), " bps", "Last 24 hours", "2026-12-18 16:00")
            .expect("render");
        assert_png_1200x560(&bytes);
        assert!(bytes.len() > 5_000, "png too small: {} bytes", bytes.len());
    }

    #[test]
    fn renders_contact_sheet_png() {
        let one = render_graph_png(&sample(), " bps", "Last 24 hours", "2026-12-18 16:00")
            .expect("render graph");
        let sheet = render_contact_sheet(
            "ROUTER-A — all graphs",
            "24h · 3 graphs · exported 2026-12-18 16:00 WIB",
            &[one.clone(), one.clone(), one],
        )
        .expect("render sheet");
        assert_eq!(&sheet[0..4], &[0x89, 0x50, 0x4E, 0x47], "PNG magic");
        let width = u32::from_be_bytes(sheet[16..20].try_into().unwrap());
        let height = u32::from_be_bytes(sheet[20..24].try_into().unwrap());
        // 3 graphs -> 2 cols x 2 rows of 800x373 thumbs + header.
        assert_eq!(width, 16 + 2 * (800 + 16));
        assert!(height > 92 + 2 * 373, "sheet height {height}");
        assert!(render_contact_sheet("x", "y", &[]).is_err());
    }

    #[test]
    fn renders_empty_series_png() {
        let resp = GraphResponse {
            graph_id: 1,
            title: "Empty".to_string(),
            unit: String::new(),
            range: "24h".to_string(),
            source: "timescale".to_string(),
            bucket_secs: 900,
            timestamps: Vec::new(),
            swap_in_out: false,
            port_description: None,
            series: Vec::new(),
        };
        let bytes = render_graph_png(&resp, " bps", "Last 24 hours", "2026-12-18 16:00")
            .expect("render empty");
        assert_png_1200x560(&bytes);
    }
}
