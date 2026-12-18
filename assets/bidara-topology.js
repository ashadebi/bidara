/* Bidara Topologi: visual sama dengan Space Topologi Router Turbo
   (lingkaran polos per degree, nama+IP di bawah router, link
   melengkung warna unik + pill nomor, grid) + drag autosave,
   zoom/pan/fit/minimap, klik link -> pop-up graph interface
   berhadapan, status live Monitor (halo merah berdenyut + badge
   DOWN), alarm suara Settings. */
(function () {
  "use strict";
  var data = window.BIDARA_TOPOLOGY || { nodes: [], edges: [], can_edit: false };
  var svg = document.getElementById("topo-svg");
  var minimap = document.getElementById("topo-minimap");
  var tip = document.getElementById("topo-tip");
  var wrap = document.getElementById("topo-wrap");
  if (!svg) return;
  var NS = "http://www.w3.org/2000/svg";
  var nodes = data.nodes, edges = data.edges, canEdit = !!data.can_edit;
  var simulateDown = data.simulate_down || "";
  var byId = {};
  nodes.forEach(function (n) { byId[n.id] = n; });
  var view = { x: 0, y: 0, k: 1 };
  var saveTimer = null;
  var selectedId = null;

  function el(name, attrs, parent) {
    var e = document.createElementNS(NS, name);
    for (var k in attrs) e.setAttribute(k, attrs[k]);
    if (parent) parent.appendChild(e);
    return e;
  }
  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }
  function isDark() {
    return document.documentElement.getAttribute("data-theme") === "dark";
  }
  function degree(n) { return Number(n.degree || 0); }
  function nodeRadius(n) {
    var d = degree(n);
    return d >= 5 ? 17 : d >= 2 ? 14 : 11;
  }
  function baseColor(n) {
    if (n.color === "red" || n.region === "Jakarta") return "#dc2626";
    if (n.color === "orange") return "#f97316";
    var d = degree(n);
    return d >= 5 ? "#0f766e" : d >= 2 ? "#0e7490" : "#64748b";
  }
  function shortName(hostname) {
    return String(hostname || "").replace(/^Router\.BTS\./i, "");
  }
  function linkColor(e) {
    var hue = ((Number(e.id || 1) * 137.508) % 360).toFixed(1);
    return "hsl(" + hue + ",72%," + (isDark() ? "62%" : "42%") + ")";
  }

  /* Grid 40px seperti Space, ikut pan/zoom dunia. */
  var defs = el("defs", {}, svg);
  var pattern = el("pattern", {
    id: "topo-grid", width: 40, height: 40, patternUnits: "userSpaceOnUse"
  }, defs);
  el("path", { d: "M40 0H0V40", fill: "none", "class": "topo-grid-line" }, pattern);

  var root = el("g", {}, svg);
  var gridRect = el("rect", {
    x: -3000, y: -3000, width: 8000, height: 7000, fill: "url(#topo-grid)"
  }, root);
  var linkLayer = el("g", {}, root);
  var nodeLayer = el("g", {}, root);
  var linkEls = [], nodeEls = {};

  edges.forEach(function (e) {
    var g = el("g", { "class": "topo-link-group", tabindex: "0", role: "button" }, linkLayer);
    var a = byId[e.a], b = byId[e.b];
    var label = (a ? a.hostname : e.a) + " ↔ " + (b ? b.hostname : e.b);
    g.setAttribute("aria-label", "Link " + e.id + " " + label + " — open interface graphs");
    var title = el("title", {}, g);
    title.textContent = "Link " + e.id + ": " + label + " — click for facing-interface graphs";
    var low = e.confidence === "low";
    var path = el("path", {
      "class": "topo-link", fill: "none",
      stroke: linkColor(e),
      "stroke-width": low ? 1.1 : 2.4,
      "stroke-opacity": low ? 0.55 : 0.88,
      "stroke-linecap": "round",
      "stroke-dasharray": e.confidence === "manual" ? "6,4" : "none"
    }, g);
    var hit = el("path", { "class": "topo-link-hit", fill: "none" }, g);
    var pill = el("g", { "class": "topo-link-pill" }, g);
    el("rect", {
      x: -13, y: -8, width: 26, height: 16, rx: 7,
      "class": "topo-pill-rect", stroke: linkColor(e)
    }, pill);
    var pillText = el("text", {
      "class": "topo-pill-text", "text-anchor": "middle", y: 3.5
    }, pill);
    pillText.textContent = e.id;
    g.addEventListener("click", function (ev) { ev.stopPropagation(); openLink(e); });
    g.addEventListener("keydown", function (ev) {
      if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); openLink(e); }
    });
    g.addEventListener("pointermove", function (ev) {
      showTip(ev, "<b>Link " + e.id + "</b> " + esc(label) + "<br>Click for interface graphs");
    });
    g.addEventListener("pointerleave", hideTip);
    linkEls.push({ edge: e, path: path, hit: hit, pill: pill });
  });

  nodes.forEach(function (n) {
    var r = nodeRadius(n);
    var g = el("g", { "class": "topo-node-group" }, nodeLayer);
    var halo = el("circle", { "class": "topo-halo", r: r + 8, fill: "none" }, g);
    halo.style.display = "none";
    var selectHalo = el("circle", {
      "class": "topo-select-halo", r: r + 5, fill: "none",
      stroke: "#f59e0b", "stroke-width": 3
    }, g);
    selectHalo.style.display = "none";
    var circle = el("circle", {
      "class": "toponode" + (canEdit ? " draggable" : ""),
      r: r, fill: baseColor(n)
    }, g);
    if (n.verify === "unverified") {
      circle.setAttribute("stroke", "#c2410c");
      circle.setAttribute("stroke-width", "2.5");
      circle.setAttribute("stroke-dasharray", "4,3");
    }
    circle.dataset.ip = n.ip;
    circle.dataset.hostname = n.hostname;
    circle.dataset.status = n.status;
    var title = el("title", {}, circle);
    title.textContent = n.hostname + " — " + n.ip;
    var degText = el("text", {
      "class": "topo-degree", "text-anchor": "middle", y: 4
    }, g);
    degText.textContent = degree(n);
    var nameText = el("text", {
      "class": "topo-node-name", "text-anchor": "middle", y: r + 16
    }, g);
    nameText.textContent = shortName(n.hostname);
    var ipText = el("text", {
      "class": "topo-node-ip", "text-anchor": "middle", y: r + 30
    }, g);
    ipText.textContent = n.ip;
    var badge = el("g", { "class": "topo-down-badge" }, g);
    badge.setAttribute("transform", "translate(" + (r - 2) + "," + (-r - 12) + ")");
    el("rect", { x: -19, y: -8, width: 38, height: 16, rx: 8 }, badge);
    var badgeText = el("text", { "text-anchor": "middle", y: 3.5 }, badge);
    badgeText.textContent = "DOWN";
    badge.style.display = "none";
    nodeEls[n.id] = {
      g: g, circle: circle, halo: halo, selectHalo: selectHalo,
      badge: badge, title: title, r: r
    };
    applyStatus(n);
    circle.addEventListener("pointerdown", function (ev) { nodeDown(ev, n); });
    circle.addEventListener("pointermove", function (ev) {
      selectNode(n.id);
      showTip(ev, "<b>" + esc(n.hostname) + "</b> — " + esc(n.ip) +
        "<br>Status: " + esc(n.status) + " · degree " + degree(n) +
        (n.verify && n.verify !== "verified" ? " · " + esc(n.verify) : "") +
        (n.ping_cur_ms != null ? "<br>Ping: " + Number(n.ping_cur_ms).toFixed(1) + " ms" : "") +
        (canEdit ? "<br>Drag to move · click for graphs" : "<br>Click for graphs"));
    });
    circle.addEventListener("pointerleave", hideTip);
  });

  function selectNode(id) {
    if (selectedId === id) return;
    if (selectedId && nodeEls[selectedId]) {
      nodeEls[selectedId].selectHalo.style.display = "none";
    }
    selectedId = id;
    if (id && nodeEls[id]) nodeEls[id].selectHalo.style.display = "";
  }

  function applyStatus(n) {
    var rec = nodeEls[n.id];
    if (!rec) return;
    rec.circle.dataset.status = n.status;
    rec.title.textContent = n.hostname + " — " + n.ip + " (" + n.status + ")";
    if (n.status === "down") {
      rec.halo.setAttribute("class", "topo-halo halo-down");
      rec.halo.style.display = "";
      rec.badge.style.display = "";
    } else if (n.status === "recovering") {
      rec.halo.setAttribute("class", "topo-halo halo-recovering");
      rec.halo.style.display = "";
      rec.badge.style.display = "none";
    } else {
      rec.halo.style.display = "none";
      rec.badge.style.display = "none";
    }
  }

  function curveFor(e, a, b) {
    var mx = (a.x + b.x) / 2, my = (a.y + b.y) / 2;
    var dx = b.x - a.x, dy = b.y - a.y;
    var dist = Math.hypot(dx, dy) || 1;
    var offset = Math.min(42, dist * 0.14) * (Number(e.id || 1) % 2 === 0 ? 1 : -1);
    var cx = mx + (-dy / dist) * offset;
    var cy = my + (dx / dist) * offset;
    return {
      d: "M" + a.x + " " + a.y + " Q" + cx + " " + cy + " " + b.x + " " + b.y,
      midX: 0.25 * a.x + 0.5 * cx + 0.25 * b.x,
      midY: 0.25 * a.y + 0.5 * cy + 0.25 * b.y
    };
  }

  function layout() {
    root.setAttribute("transform",
      "translate(" + view.x + "," + view.y + ") scale(" + view.k + ")");
    linkEls.forEach(function (rec) {
      var a = byId[rec.edge.a], b = byId[rec.edge.b];
      if (!a || !b) return;
      var curve = curveFor(rec.edge, a, b);
      rec.path.setAttribute("d", curve.d);
      rec.hit.setAttribute("d", curve.d);
      rec.pill.setAttribute("transform",
        "translate(" + curve.midX + "," + curve.midY + ")");
    });
    nodes.forEach(function (n) {
      nodeEls[n.id].g.setAttribute("transform", "translate(" + n.x + "," + n.y + ")");
    });
    drawMinimap();
  }

  function bounds() {
    var xs = nodes.map(function (n) { return n.x; });
    var ys = nodes.map(function (n) { return n.y; });
    return {
      minX: Math.min.apply(null, xs.concat([0])) - 95,
      maxX: Math.max.apply(null, xs.concat([1000])) + 95,
      minY: Math.min.apply(null, ys.concat([0])) - 75,
      maxY: Math.max.apply(null, ys.concat([700])) + 95
    };
  }
  function fit() {
    var r = svg.getBoundingClientRect(), b = bounds();
    var k = Math.min(r.width / (b.maxX - b.minX), r.height / (b.maxY - b.minY));
    view.k = Math.max(0.15, Math.min(3, k));
    view.x = (r.width - (b.maxX - b.minX) * view.k) / 2 - b.minX * view.k;
    view.y = (r.height - (b.maxY - b.minY) * view.k) / 2 - b.minY * view.k;
    layout();
  }
  function zoomAt(cx, cy, factor) {
    var k2 = Math.max(0.12, Math.min(5, view.k * factor));
    var wx = (cx - view.x) / view.k, wy = (cy - view.y) / view.k;
    view.k = k2;
    view.x = cx - wx * k2;
    view.y = cy - wy * k2;
    layout();
  }
  function svgPoint(ev) {
    var r = svg.getBoundingClientRect();
    return { x: ev.clientX - r.left, y: ev.clientY - r.top };
  }
  function worldPoint(ev) {
    var p = svgPoint(ev);
    return { x: (p.x - view.x) / view.k, y: (p.y - view.y) / view.k };
  }

  /* Pan + pinch */
  var pointers = new Map(), panStart = null, pinchStart = null;
  svg.addEventListener("pointerdown", function (ev) {
    if (ev.target !== svg && ev.target !== root && ev.target !== gridRect) return;
    selectNode(null);
    pointers.set(ev.pointerId, svgPoint(ev));
    svg.setPointerCapture(ev.pointerId);
    if (pointers.size === 1) {
      panStart = { p: svgPoint(ev), x: view.x, y: view.y };
      svg.classList.add("panning");
    } else if (pointers.size === 2) {
      var pts = Array.from(pointers.values());
      pinchStart = {
        d: Math.hypot(pts[0].x - pts[1].x, pts[0].y - pts[1].y),
        cx: (pts[0].x + pts[1].x) / 2, cy: (pts[0].y + pts[1].y) / 2, k: view.k
      };
      panStart = null;
    }
  });
  svg.addEventListener("pointermove", function (ev) {
    if (!pointers.has(ev.pointerId)) return;
    pointers.set(ev.pointerId, svgPoint(ev));
    if (pointers.size === 2 && pinchStart) {
      var pts = Array.from(pointers.values());
      var d = Math.hypot(pts[0].x - pts[1].x, pts[0].y - pts[1].y);
      zoomAt(pinchStart.cx, pinchStart.cy, (d / pinchStart.d) * (pinchStart.k / view.k));
    } else if (panStart) {
      var p = svgPoint(ev);
      view.x = panStart.x + (p.x - panStart.p.x);
      view.y = panStart.y + (p.y - panStart.p.y);
      layout();
    }
  });
  function endPointer(ev) {
    pointers.delete(ev.pointerId);
    if (pointers.size === 0) { panStart = null; pinchStart = null; svg.classList.remove("panning"); }
  }
  svg.addEventListener("pointerup", endPointer);
  svg.addEventListener("pointercancel", endPointer);
  svg.addEventListener("wheel", function (ev) {
    ev.preventDefault();
    var p = svgPoint(ev);
    zoomAt(p.x, p.y, ev.deltaY < 0 ? 1.14 : 1 / 1.14);
  }, { passive: false });
  svg.addEventListener("dblclick", function (ev) {
    if (ev.target === svg || ev.target === gridRect) fit();
  });

  document.getElementById("topo-zoom-in").addEventListener("click", function () {
    var r = svg.getBoundingClientRect(); zoomAt(r.width / 2, r.height / 2, 1.3);
  });
  document.getElementById("topo-zoom-out").addEventListener("click", function () {
    var r = svg.getBoundingClientRect(); zoomAt(r.width / 2, r.height / 2, 1 / 1.3);
  });
  document.getElementById("topo-fit").addEventListener("click", fit);
  var resetViewBtn = document.getElementById("topo-reset-view");
  if (resetViewBtn) resetViewBtn.addEventListener("click", fit);
  var resetBtn = document.getElementById("topo-reset");
  if (resetBtn) resetBtn.addEventListener("click", async function () {
    if (!confirm("Reset topology layout to the canonical JSON positions?")) return;
    setSaveState("Resetting…");
    var resp = await fetch("/api/topology/layout/reset", { method: "POST" });
    if (resp.ok) location.reload();
    else setSaveState("Reset failed (" + resp.status + ")");
  });

  /* Drag node */
  function nodeDown(ev, n) {
    ev.stopPropagation();
    hideTip();
    selectNode(n.id);
    var start = worldPoint(ev), orig = { x: n.x, y: n.y }, moved = false;
    var target = ev.currentTarget;
    target.setPointerCapture(ev.pointerId);
    function move(e2) {
      if (!canEdit) return;
      var w = worldPoint(e2);
      var dx = w.x - start.x, dy = w.y - start.y;
      if (Math.abs(dx) + Math.abs(dy) > 2) moved = true;
      if (moved) { n.x = orig.x + dx; n.y = orig.y + dy; layout(); }
    }
    function up() {
      target.removeEventListener("pointermove", move);
      target.removeEventListener("pointerup", up);
      target.removeEventListener("pointercancel", up);
      if (moved && canEdit) {
        scheduleSave(n);
      } else if (!moved) {
        location.href = n.device_id ? "/graphs?device_id=" + n.device_id : "/admin/monitor";
      }
    }
    target.addEventListener("pointermove", move);
    target.addEventListener("pointerup", up);
    target.addEventListener("pointercancel", up);
  }

  function setSaveState(text) {
    var s = document.getElementById("topo-save-state");
    if (s) s.textContent = text;
  }
  function scheduleSave() {
    setSaveState("Unsaved changes…");
    clearTimeout(saveTimer);
    saveTimer = setTimeout(saveLayout, 600);
  }
  async function saveLayout() {
    setSaveState("Saving layout…");
    try {
      var resp = await fetch("/api/topology/layout", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          positions: nodes.map(function (n) { return { id: n.id, x: n.x, y: n.y }; })
        })
      });
      if (!resp.ok) throw new Error("http " + resp.status);
      var out = await resp.json();
      setSaveState("Layout saved" + (out.canonical_json_written ? " (canonical JSON updated)" : ""));
    } catch (e) {
      setSaveState("Save failed: " + e.message);
    }
  }

  function showTip(ev, html) {
    var r = wrap.getBoundingClientRect();
    tip.innerHTML = html;
    tip.style.display = "block";
    tip.style.left = Math.min(ev.clientX - r.left + 14, r.width - tip.offsetWidth - 8) + "px";
    tip.style.top = Math.max(6, ev.clientY - r.top - tip.offsetHeight - 10) + "px";
  }
  function hideTip() { tip.style.display = "none"; }

  /* Minimap */
  function drawMinimap() {
    if (!minimap) return;
    while (minimap.firstChild) minimap.removeChild(minimap.firstChild);
    var b = bounds(), W = 168, H = 118;
    minimap.setAttribute("viewBox", "0 0 " + W + " " + H);
    var sx = W / (b.maxX - b.minX), sy = H / (b.maxY - b.minY), s = Math.min(sx, sy);
    edges.forEach(function (e) {
      var a = byId[e.a], c = byId[e.b];
      if (!a || !c) return;
      el("line", {
        x1: (a.x - b.minX) * s, y1: (a.y - b.minY) * s,
        x2: (c.x - b.minX) * s, y2: (c.y - b.minY) * s,
        stroke: linkColor(e), "stroke-width": 0.7, "stroke-opacity": 0.7
      }, minimap);
    });
    nodes.forEach(function (n) {
      el("circle", {
        cx: (n.x - b.minX) * s, cy: (n.y - b.minY) * s, r: 2.4,
        fill: n.status === "down" ? "#dc2626" : baseColor(n)
      }, minimap);
    });
    var r = svg.getBoundingClientRect();
    el("rect", {
      x: ((-view.x / view.k) - b.minX) * s, y: ((-view.y / view.k) - b.minY) * s,
      width: (r.width / view.k) * s, height: (r.height / view.k) * s,
      fill: "none", stroke: "#38bdf8", "stroke-width": 1.4
    }, minimap);
    minimap.onclick = function (ev) {
      var mr = minimap.getBoundingClientRect();
      var wx = b.minX + ((ev.clientX - mr.left) / mr.width * W) / s;
      var wy = b.minY + ((ev.clientY - mr.top) / mr.height * H) / s;
      view.x = r.width / 2 - wx * view.k;
      view.y = r.height / 2 - wy * view.k;
      layout();
    };
  }

  /* Warna link mengikuti tema terang/gelap. */
  function recolorLinks() {
    linkEls.forEach(function (rec) {
      rec.path.setAttribute("stroke", linkColor(rec.edge));
      var rect = rec.pill.querySelector("rect");
      if (rect) rect.setAttribute("stroke", linkColor(rec.edge));
    });
    drawMinimap();
  }
  new MutationObserver(recolorLinks).observe(document.documentElement, {
    attributes: true, attributeFilter: ["data-theme"]
  });

  /* Status live + alarm */
  function reportDown() {
    var down = nodes.filter(function (n) { return n.status === "down"; }).length;
    if (window.BidaraAlert) window.BidaraAlert.setDown(down, "nodes");
    return down;
  }
  async function refreshStatus() {
    try {
      var resp = await fetch("/api/topology/status");
      if (!resp.ok) return;
      var out = await resp.json();
      nodes.forEach(function (n) {
        if (simulateDown && (simulateDown === n.hostname || simulateDown === n.ip)) {
          n.status = "down";
          applyStatus(n);
          return;
        }
        var info = out.nodes[n.ip];
        if (info) {
          n.status = info.status;
          n.device_id = info.device_id;
          n.ping_cur_ms = info.ping_cur_ms;
          applyStatus(n);
        }
      });
      reportDown();
      drawMinimap();
    } catch (e) { /* keep last state */ }
  }

  /* Pop-up graph link */
  var modal = document.getElementById("topo-modal");
  var modalBody = document.getElementById("topo-modal-body");
  var modalTitle = document.getElementById("topo-modal-title");
  document.getElementById("topo-modal-close").addEventListener("click", closeModal);
  modal.addEventListener("click", function (ev) { if (ev.target === modal) closeModal(); });
  document.addEventListener("keydown", function (ev) {
    if (ev.key === "Escape") closeModal();
  });
  function closeModal() { modal.style.display = "none"; modalBody.innerHTML = ""; }

  function graphCardHtml(graphId, title) {
    var ranges = ["1h", "6h", "24h", "7d", "30d", "1y"].map(function (r) {
      return '<button type="button" data-range="' + r + '">' + r + "</button>";
    }).join("");
    return '<div class="bg-card" data-graph-id="' + graphId + '" data-range="24h" data-height="240" data-compact="0" data-realtime="0">' +
      '<div class="bg-head"><div class="bg-title" data-fixed="1"><a href="/graphs/' + graphId + '">' + esc(title) + "</a></div>" +
      '<div class="bg-actions"><span class="bg-range">' + ranges + "</span>" +
      '<a class="bg-btn bg-export" href="/api/graphs/' + graphId + '/export.png?range=24h" title="Download PNG report">Export PNG</a></div></div>' +
      '<div class="bg-hint">Drag on the graph to zoom, double-click to reset</div>' +
      '<div class="bg-plot"><div class="bg-chart"></div><div class="bg-peak"></div><div class="bg-tooltip"></div></div>' +
      '<div class="bg-empty"><b>No data in this range yet</b></div><div class="bg-legend"></div></div>';
  }

  async function openLink(edge) {
    var a = byId[edge.a], b = byId[edge.b];
    modalTitle.textContent = "Link " + a.hostname + " ↔ " + b.hostname;
    modalBody.innerHTML = "<p>Loading interface graphs…</p>";
    modal.style.display = "flex";
    try {
      var resp = await fetch("/api/topology/link?a=" + encodeURIComponent(edge.a) +
        "&b=" + encodeURIComponent(edge.b));
      if (!resp.ok) throw new Error("http " + resp.status);
      var out = await resp.json();
      renderLink(out, edge);
    } catch (e) {
      modalBody.innerHTML = '<div class="error">Failed to load link graphs: ' + esc(e.message) + "</div>";
    }
  }

  function renderLink(out, edge) {
    var m = out.mapping || {};
    var chosen = { a: m.graph_a_id || null, b: m.graph_b_id || null };
    var sides = out.sides || [];
    var html = '<p class="topo-hint" style="margin:0 0 8px">Facing-interface traffic: each side shows the graph on that router toward its peer. ' +
      (out.can_edit ? "Pick a candidate or search, then Save mapping." : "Mapping is view-only for your role.") + "</p>" +
      '<div class="topo-sides">';
    sides.forEach(function (side) {
      var isA = side.side === "a";
      var gid = isA ? chosen.a : chosen.b;
      var gtitle = isA ? m.graph_a_title : m.graph_b_title;
      var iface = isA ? m.graph_a_interface : m.graph_b_interface;
      var suggested = side.suggested_graph_id;
      if (!gid && suggested) {
        gid = suggested;
        var cand = side.candidates.filter(function (c) { return c.graph_id === suggested; })[0];
        gtitle = cand ? cand.title : "";
        iface = cand ? cand.interface : "";
        chosen[side.side] = gid;
      }
      html += '<div class="topo-side" data-side="' + side.side + '">' +
        "<h3>" + esc(side.node) + " — " + esc(iface || "interface ?") + " → " + esc(side.peer) + "</h3>";
      if (gid) {
        html += graphCardHtml(gid,
          side.node + " — " + (iface || "interface") + " → " + side.peer);
        if (!(isA ? m.graph_a_id : m.graph_b_id)) {
          html += '<p class="topo-hint">Auto-suggested mapping (not saved yet).</p>';
        }
      } else {
        html += '<div class="notice">No confident interface graph found for this side yet — ' +
          "pick a candidate below" + (out.can_edit ? " and Save mapping." : ".") + "</div>";
      }
      if (out.can_edit) {
        html += '<div class="topo-assign"><b>Assign graph — ' + esc(side.node) + " side</b>" +
          '<div><input type="search" class="topo-search" placeholder="Search graph title…" ' +
          'data-device="' + (side.device_id || "") + '"> ' +
          '<span class="topo-hint">candidates from this device, scored vs peer</span></div>' +
          '<div class="topo-candidates">';
        side.candidates.forEach(function (c) {
          html += '<button type="button" class="topo-cand' +
            (c.graph_id === chosen[side.side] ? " selected" : "") +
            '" data-graph-id="' + c.graph_id + '">' +
            '<span class="topo-score">' + c.score + "</span><b>" + esc(c.interface) + "</b><br>" +
            esc(c.title) + '<br><span class="topo-hint">' + esc((c.reasons || []).join(" · ")) + "</span></button>";
        });
        if (!side.candidates.length) {
          html += '<p class="topo-hint">No traffic-graph candidates on the matched device' +
            (side.device_id ? "" : " (node not matched to a Bidara device)") + ".</p>";
        }
        html += '</div><div class="topo-search-results"></div></div>';
      } else if (side.candidates && side.candidates.length) {
        html += '<p class="topo-hint">Top candidate: ' + esc(side.candidates[0].title) +
          " (score " + side.candidates[0].score + ")</p>";
      }
      html += "</div>";
    });
    html += "</div>";
    if (out.can_edit) {
      html += '<p><button type="button" id="topo-save-mapping" class="addlink" style="float:none">Save mapping</button> ' +
        '<span id="topo-mapping-state" class="topo-save-state"></span></p>';
    }
    modalBody.innerHTML = html;
    if (window.__bidaraGraphScan) window.__bidaraGraphScan();

    modalBody.querySelectorAll(".topo-side").forEach(function (sideEl) {
      var side = sideEl.dataset.side;
      sideEl.querySelectorAll(".topo-cand").forEach(function (btn) {
        btn.addEventListener("click", function () {
          chosen[side] = parseInt(btn.dataset.graphId, 10);
          sideEl.querySelectorAll(".topo-cand").forEach(function (x) {
            x.classList.toggle("selected", x === btn);
          });
        });
      });
      var search = sideEl.querySelector(".topo-search");
      if (search) {
        var timer = null;
        search.addEventListener("input", function () {
          clearTimeout(timer);
          timer = setTimeout(async function () {
            var q = search.value.trim();
            var box = sideEl.querySelector(".topo-search-results");
            if (q.length < 2) { box.innerHTML = ""; return; }
            var url = "/api/topology/graph-search?q=" + encodeURIComponent(q) +
              (search.dataset.device ? "&device_id=" + search.dataset.device : "");
            var resp = await fetch(url);
            if (!resp.ok) return;
            var out2 = await resp.json();
            box.innerHTML = out2.graphs.map(function (g) {
              return '<button type="button" class="topo-cand" data-graph-id="' + g.graph_id + '">' +
                "<b>" + esc(g.interface) + "</b><br>" + esc(g.title) + "</button>";
            }).join("") || '<p class="topo-hint">No graphs match.</p>';
            box.querySelectorAll(".topo-cand").forEach(function (btn) {
              btn.addEventListener("click", function () {
                chosen[side] = parseInt(btn.dataset.graphId, 10);
                box.querySelectorAll(".topo-cand").forEach(function (x) {
                  x.classList.toggle("selected", x === btn);
                });
              });
            });
          }, 300);
        });
      }
    });
    var saveBtn = document.getElementById("topo-save-mapping");
    if (saveBtn) saveBtn.addEventListener("click", async function () {
      var state = document.getElementById("topo-mapping-state");
      state.textContent = "Saving…";
      var resp = await fetch("/api/topology/link/mapping", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          a: edge.a, b: edge.b,
          graph_a_id: chosen.a, graph_b_id: chosen.b
        })
      });
      if (resp.ok) {
        state.textContent = "Mapping saved — reopening…";
        openLink(edge);
      } else {
        state.textContent = "Save failed (" + resp.status + ")";
      }
    });
  }

  fit();
  reportDown();
  refreshStatus();
  setInterval(refreshStatus, 20000);
  window.addEventListener("resize", layout);
})();
