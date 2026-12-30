/* Bidara graph component — modern gradient style (stats-dev IIX model),
   rendered with vendored uPlot from TimescaleDB data. No RRD. */
(function () {
  "use strict";
  if (window.__bidaraGraphInit) { window.__bidaraGraphScan && window.__bidaraGraphScan(); return; }
  window.__bidaraGraphInit = true;

  /* User colour rule: Download/Inbound stays GREEN, Upload/Outbound
     stays BLUE (gradients within those hues); later series harmonious. */
  var PALETTE = [
    { from: "#4ade80", to: "#15803d", marker: "#16a34a" },
    { from: "#38bdf8", to: "#2563eb", marker: "#2563eb" },
    { from: "#f59e0b", to: "#ec4899", marker: "#f97316" },
    { from: "#8b5cf6", to: "#d946ef", marker: "#a855f7" },
    { from: "#fb7185", to: "#ef4444", marker: "#f43f5e" },
    { from: "#2dd4bf", to: "#0d9488", marker: "#0d9488" },
    { from: "#facc15", to: "#f97316", marker: "#eab308" },
    { from: "#818cf8", to: "#7c3aed", marker: "#6366f1" }
  ];
  var RANGES = ["1h", "6h", "24h", "7d", "30d", "1y"];

  function hexRgb(hex) {
    var n = parseInt(hex.slice(1), 16);
    return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
  }
  function rgba(hex, a) {
    var c = hexRgb(hex);
    return "rgba(" + c[0] + "," + c[1] + "," + c[2] + "," + a + ")";
  }
  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }

  /* Value formatting with unit, e.g. 8.81 Gbps, 12.3 ms, 42 %. */
  function fmtVal(v, unit) {
    if (v === null || v === undefined || !isFinite(v)) return "-";
    var neg = v < 0, a = Math.abs(v);
    if (unit === "bit/s") {
      var units = ["bps", "kbps", "Mbps", "Gbps", "Tbps"], u = 0;
      while (a >= 1000 && u < units.length - 1) { a /= 1000; u++; }
      return (neg ? "-" : "") + trimNum(a) + " " + units[u];
    }
    if (unit === "bytes") {
      var bu = ["B", "kB", "MB", "GB", "TB"], b = 0;
      while (a >= 1000 && b < bu.length - 1) { a /= 1000; b++; }
      return (neg ? "-" : "") + trimNum(a) + " " + bu[b];
    }
    var s = trimNum(a);
    return (neg ? "-" : "") + s + (unit ? " " + unit : "");
  }
  function trimNum(a) {
    if (a >= 100) return String(Math.round(a));
    if (a >= 10) return a.toFixed(1).replace(/\.0$/, "");
    if (a >= 1) return a.toFixed(2).replace(/0$/, "").replace(/\.0$/, "");
    if (a === 0) return "0";
    return a.toFixed(3).replace(/0+$/, "").replace(/\.$/, "");
  }
  /* Compact axis tick: 10.0 G, 500 k, 12.5 — consistent decimals per set. */
  function fmtAxisSet(ticks) {
    var max = 0;
    ticks.forEach(function (t) { max = Math.max(max, Math.abs(t)); });
    var div = 1, suf = "";
    if (max >= 1e12) { div = 1e12; suf = " T"; }
    else if (max >= 1e9) { div = 1e9; suf = " G"; }
    else if (max >= 1e6) { div = 1e6; suf = " M"; }
    else if (max >= 1e3) { div = 1e3; suf = " k"; }
    var scaledMax = max / div;
    var dec = scaledMax >= 100 ? 0 : 1;
    return ticks.map(function (t) {
      var v = t / div;
      return (v === 0 ? "0" : v.toFixed(dec)) + (v === 0 ? "" : suf);
    });
  }
  function fmtTime(ts, span) {
    var d = new Date(ts * 1000);
    var opts = { timeZone: "Asia/Jakarta" };
    if (span <= 2 * 86400) {
      return d.toLocaleTimeString("en-GB", Object.assign({ hour: "2-digit", minute: "2-digit", hour12: false }, opts));
    }
    if (span <= 40 * 86400) {
      return d.toLocaleDateString("en-GB", Object.assign({ day: "2-digit", month: "short" }, opts));
    }
    return d.toLocaleDateString("en-GB", Object.assign({ month: "short", year: "2-digit" }, opts));
  }
  function fmtDateTime(ts) {
    var d = new Date(ts * 1000);
    return d.toLocaleString("en-GB", {
      timeZone: "Asia/Jakarta", day: "2-digit", month: "short", year: "numeric",
      hour: "2-digit", minute: "2-digit", hour12: false
    }) + " WIB";
  }

  function initCard(card) {
    if (card.dataset.bgInit) return;
    card.dataset.bgInit = "1";
    var graphId = card.dataset.graphId;
    var height = parseInt(card.dataset.height || "260", 10);
    var compact = card.dataset.compact === "1";
    var realtime = card.dataset.realtime === "1";
    var state = {
      range: card.dataset.range || "24h",
      chart: null, data: null, zoomed: false
    };
    var titleEl = card.querySelector(".bg-title");
    var legendEl = card.querySelector(".bg-legend");
    var hintEl = card.querySelector(".bg-hint");
    var plotEl = card.querySelector(".bg-plot");
    var emptyEl = card.querySelector(".bg-empty");
    var badgeEl = card.querySelector(".bg-peak");
    var tipEl = card.querySelector(".bg-tooltip");
    var exportEl = card.querySelector(".bg-export");
    var rangeBtns = card.querySelectorAll(".bg-range button");

    function syncRangeUi() {
      rangeBtns.forEach(function (b) {
        b.classList.toggle("active", b.dataset.range === state.range);
      });
      if (exportEl) exportEl.href = "/api/graphs/" + graphId + "/export.png?range=" + state.range;
    }
    rangeBtns.forEach(function (b) {
      b.addEventListener("click", function () {
        if (state.range === b.dataset.range) return;
        state.range = b.dataset.range;
        state.zoomed = false;
        syncRangeUi();
        load();
      });
    });
    syncRangeUi();

    function peakPoint(data) {
      var best = null;
      data.series.forEach(function (s, si) {
        s.values.forEach(function (v, i) {
          if (v !== null && isFinite(v) && (!best || v > best.v)) {
            best = { v: v, i: i, si: si, name: s.name };
          }
        });
      });
      return best;
    }

    function positionBadge(u) {
      if (!badgeEl || !state.data) return;
      var pk = state.peak;
      if (!pk) { badgeEl.style.display = "none"; return; }
      var x = u.valToPos(state.data.timestamps[pk.i], "x");
      var y = u.valToPos(pk.v, "y");
      var plotRect = plotEl.getBoundingClientRect();
      var over = u.over.getBoundingClientRect();
      var left = (over.left - plotRect.left) + x;
      var top = (over.top - plotRect.top) + y;
      badgeEl.style.display = "block";
      var bw = badgeEl.offsetWidth;
      var bx = Math.max(2, Math.min(left - bw / 2, plotRect.width - bw - 2));
      badgeEl.style.left = bx + "px";
      badgeEl.style.top = Math.max(0, top - badgeEl.offsetHeight - 14) + "px";
      badgeEl.style.setProperty("--stem-x", (left - bx) + "px");
    }

    function drawHooks(u) {
      var ctx = u.ctx;
      var left = u.bbox.left, top = u.bbox.top, width = u.bbox.width, heightPx = u.bbox.height;
      /* baseline */
      var zeroY = u.valToPos(0, "y", true);
      if (zeroY >= top && zeroY <= top + heightPx) {
        ctx.save();
        ctx.strokeStyle = "#cbd5e1";
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.moveTo(left, zeroY);
        ctx.lineTo(left + width, zeroY);
        ctx.stroke();
        ctx.restore();
      }
      /* current-value dot with halo on each series' last point */
      if (!state.data) return;
      state.data.series.forEach(function (s, si) {
        for (var i = s.values.length - 1; i >= 0; i--) {
          var v = s.values[i];
          if (v === null || !isFinite(v)) continue;
          var x = u.valToPos(state.data.timestamps[i], "x", true);
          var y = u.valToPos(v, "y", true);
          var pal = PALETTE[si % PALETTE.length];
          ctx.save();
          ctx.beginPath();
          ctx.arc(x, y, 9 * u.pxRatio, 0, Math.PI * 2);
          ctx.fillStyle = rgba(pal.to, 0.18);
          ctx.fill();
          ctx.beginPath();
          ctx.arc(x, y, 4 * u.pxRatio, 0, Math.PI * 2);
          ctx.fillStyle = "#ffffff";
          ctx.fill();
          ctx.lineWidth = 2 * u.pxRatio;
          ctx.strokeStyle = pal.to;
          ctx.stroke();
          ctx.restore();
          break;
        }
      });
      positionBadge(u);
    }

    function buildChart(data) {
      var span = data.timestamps.length > 1
        ? data.timestamps[data.timestamps.length - 1] - data.timestamps[0] : 3600;
      var series = [{}].concat(data.series.map(function (s, si) {
        var pal = PALETTE[si % PALETTE.length];
        return {
          label: s.name,
          width: 2,
          spanGaps: false,
          points: { show: false },
          paths: uPlot.paths.spline(),
          stroke: function (u) {
            var g = u.ctx.createLinearGradient(u.bbox.left, 0, u.bbox.left + u.bbox.width, 0);
            g.addColorStop(0, pal.from);
            g.addColorStop(1, pal.to);
            return g;
          },
          fill: function (u) {
            var g = u.ctx.createLinearGradient(0, u.bbox.top, 0, u.bbox.top + u.bbox.height);
            g.addColorStop(0, rgba(pal.from, 0.32));
            g.addColorStop(1, rgba(pal.to, 0.0));
            return g;
          }
        };
      }));
      var opts = {
        width: Math.max(280, plotEl.clientWidth || 800),
        height: height,
        tzDate: function (ts) {
          return new Date(new Date(ts * 1000).toLocaleString("en-US", { timeZone: "Asia/Jakarta" }));
        },
        series: series,
        scales: {
          y: {
            range: function (u, min, max) {
              var lo = min >= 0 ? 0 : min * 1.1;
              var hi = max > lo ? max * 1.12 : lo + 1;
              return [lo, hi];
            }
          }
        },
        axes: [
          {
            stroke: "#64748b",
            font: "11px Inter, system-ui, 'Segoe UI', Roboto, sans-serif",
            grid: { show: false },
            ticks: { show: false },
            size: 26,
            splits: function (u, axisIdx, scaleMin, scaleMax) {
              var out = [], n = compact ? 5 : 7;
              for (var i = 0; i < n; i++) out.push(scaleMin + (scaleMax - scaleMin) * i / (n - 1));
              return out;
            },
            values: function (u, ticks) {
              return ticks.map(function (t) { return fmtTime(t, span); });
            }
          },
          {
            stroke: "#64748b",
            font: "11px Inter, system-ui, 'Segoe UI', Roboto, sans-serif",
            grid: { stroke: "#e8eef5", width: 1 },
            ticks: { show: false },
            size: compact ? 42 : 52,
            splits: function (u, axisIdx, scaleMin, scaleMax) {
              var out = [], n = 5;
              for (var i = 0; i < n; i++) out.push(scaleMin + (scaleMax - scaleMin) * i / (n - 1));
              return out;
            },
            values: function (u, ticks) { return fmtAxisSet(ticks); }
          }
        ],
        cursor: {
          points: { show: false },
          drag: { x: true, y: false, setScale: true },
          focus: { prox: 30 }
        },
        legend: { show: false },
        hooks: {
          draw: [drawHooks],
          setCursor: [function (u) { updateTooltip(u); }],
          setScale: [function (u, key) {
            if (key === "x" && state.data) {
              var full = state.data.timestamps;
              state.zoomed = !(u.scales.x.min <= full[0] && u.scales.x.max >= full[full.length - 1]);
            }
          }]
        }
      };
      var plotData = [data.timestamps].concat(data.series.map(function (s) { return s.values; }));
      if (state.chart) state.chart.destroy();
      state.chart = new uPlot(opts, plotData, plotEl.querySelector(".bg-chart"));
      state.chart.over.addEventListener("dblclick", function () {
        if (!state.data) return;
        var ts = state.data.timestamps;
        state.chart.setScale("x", { min: ts[0], max: ts[ts.length - 1] });
        state.zoomed = false;
      });
      positionBadge(state.chart);
    }

    function updateTooltip(u) {
      if (!tipEl || !state.data) return;
      var idx = u.cursor.idx;
      if (idx === null || idx === undefined || u.cursor.left < 0) {
        tipEl.style.display = "none";
        return;
      }
      var data = state.data;
      var rows = data.series.map(function (s, si) {
        var pal = PALETTE[si % PALETTE.length];
        var arrow = si === 0 ? "▼" : si === 1 ? "▲" : "●";
        return '<div class="bg-tip-row" style="color:' + pal.marker + '">' + arrow + " " +
          esc(s.name) + ' <b>' + esc(fmtVal(s.values[idx], data.unit)) + "</b></div>";
      }).join("");
      tipEl.innerHTML = '<div class="bg-tip-head">' + esc(fmtDateTime(data.timestamps[idx])) + "</div>" + rows;
      tipEl.style.display = "block";
      var plotRect = plotEl.getBoundingClientRect();
      var over = u.over.getBoundingClientRect();
      var x = (over.left - plotRect.left) + u.cursor.left;
      var y = (over.top - plotRect.top) + u.cursor.top;
      var tw = tipEl.offsetWidth, th = tipEl.offsetHeight;
      var left = x + 14;
      if (left + tw > plotRect.width - 4) left = x - tw - 14;
      var top = Math.max(2, Math.min(y - th / 2, plotRect.height - th - 2));
      tipEl.style.left = Math.max(2, left) + "px";
      tipEl.style.top = top + "px";
    }
    plotEl.addEventListener("mouseleave", function () {
      if (tipEl) tipEl.style.display = "none";
    });

    function renderLegend(data) {
      legendEl.innerHTML = data.series.map(function (s, si) {
        var pal = PALETTE[si % PALETTE.length];
        return '<span class="bg-leg-item"><span class="bg-leg-marker" style="background:' +
          pal.marker + '"></span><span class="bg-leg-name">' + esc(s.name) + ":</span> " +
          '<span class="bg-leg-label">current</span> <b>' + esc(fmtVal(s.current, data.unit)) + "</b> · " +
          '<span class="bg-leg-label">average</span> <b>' + esc(fmtVal(s.average, data.unit)) + "</b> · " +
          '<span class="bg-leg-label">peak</span> <b>' + esc(fmtVal(s.maximum, data.unit)) + "</b></span>";
      }).join("");
    }

    async function load() {
      try {
        var resp = await fetch("/api/graphs/" + graphId + "/series?range=" + state.range);
        if (!resp.ok) throw new Error("http " + resp.status);
        var data = await resp.json();
        state.data = data;
        state.peak = peakPoint(data);
        if (titleEl && !titleEl.dataset.fixed) {
          var titleLink = titleEl.querySelector("a");
          if (titleLink) titleLink.textContent = data.title;
          else titleEl.textContent = data.title;
          var descEl = titleEl.querySelector(".bg-desc");
          var pdesc = (data.port_description || "").trim();
          if (pdesc && pdesc !== data.title) {
            if (!descEl) {
              descEl = document.createElement("div");
              descEl.className = "bg-desc";
              titleEl.appendChild(descEl);
            }
            descEl.textContent = pdesc;
            descEl.title = pdesc;
          } else if (descEl) {
            descEl.remove();
          }
        }
        renderLegend(data);
        if (hintEl) {
          hintEl.textContent = "Drag on the graph to zoom, double-click to reset" +
            " · source: " + data.source + ", bucket " + data.bucket_secs + " s (Asia/Jakarta)";
        }
        if (badgeEl) {
          if (state.peak && state.peak.v > 0) {
            var arrow = state.peak.si === 1 ? "↑" : "↓";
            badgeEl.textContent = "★ " + arrow + " " + fmtVal(state.peak.v, data.unit);
            var peakColor = PALETTE[state.peak.si % PALETTE.length].marker;
            badgeEl.style.background = peakColor;
            badgeEl.style.setProperty("--peak-color", peakColor);
            badgeEl.style.boxShadow = "0 2px 6px " + rgba(peakColor, 0.35);
          } else {
            badgeEl.style.display = "none";
          }
        }
        var hasData = data.series.some(function (s) {
          return s.values.some(function (v) { return v !== null; });
        });
        emptyEl.style.display = hasData ? "none" : "block";
        plotEl.style.display = hasData ? "block" : "none";
        if (hasData) buildChart(data);
      } catch (e) {
        emptyEl.style.display = "block";
        plotEl.style.display = "none";
      }
    }

    if (window.ResizeObserver) {
      var ro = new ResizeObserver(function () {
        if (state.chart && plotEl.clientWidth > 0) {
          state.chart.setSize({ width: Math.max(280, plotEl.clientWidth), height: height });
          positionBadge(state.chart);
        }
      });
      ro.observe(plotEl);
    }
    load();
    if (realtime) {
      // Countdown refresh: interval picker (5/10/15/30/60s, default 10),
      // visible counter ticking down each second; at zero the graph data
      // is re-fetched and re-rendered in place, then the counter repeats.
      var intervalSel = card.querySelector(".bg-rt-interval");
      var countdownEl = card.querySelector(".bg-countdown");
      var intervalSecs = 10;
      try {
        var saved = parseInt(localStorage.getItem("bidara-rt-interval") || "", 10);
        if ([5, 10, 15, 30, 60].indexOf(saved) >= 0) intervalSecs = saved;
      } catch (e) { /* storage unavailable: keep default */ }
      if (intervalSel) intervalSel.value = String(intervalSecs);
      var remaining = intervalSecs;
      function showCountdown() {
        if (countdownEl) countdownEl.textContent = "Next update in " + remaining + "s";
      }
      showCountdown();
      if (intervalSel) {
        intervalSel.addEventListener("change", function () {
          var v = parseInt(intervalSel.value, 10);
          if (!isFinite(v) || v <= 0) return;
          intervalSecs = v;
          remaining = intervalSecs;
          try { localStorage.setItem("bidara-rt-interval", String(v)); } catch (e) {}
          showCountdown();
        });
      }
      setInterval(function () {
        if (document.hidden) return; // pause while tab hidden, stay consistent
        remaining -= 1;
        if (remaining <= 0) {
          remaining = intervalSecs;
          showCountdown();
          load();
        } else {
          showCountdown();
        }
      }, 1000);
    }
  }

  function scan() {
    document.querySelectorAll(".bg-card").forEach(initCard);
  }
  window.__bidaraGraphScan = scan;
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", scan);
  } else {
    scan();
  }
})();
