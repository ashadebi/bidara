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
    g.addEventListener("click", function (ev) {
      ev.stopPropagation();
      hideHover();
      if (editMode) { openLinkForm(e); return; }
      // Sentuh (tanpa hover): tap pertama = preview, tap lagi = pop-up besar.
      if (window.matchMedia && window.matchMedia("(hover: none)").matches &&
          touchPreviewEdge !== e) {
        touchPreviewEdge = e;
        scheduleHover(e, ev);
        return;
      }
      touchPreviewEdge = null;
      openLink(e);
    });
    g.addEventListener("keydown", function (ev) {
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        if (editMode) openLinkForm(e); else openLink(e);
      }
    });
    g.addEventListener("pointerenter", function (ev) {
      if (ev.pointerType === "mouse" || ev.pointerType === "pen") scheduleHover(e, ev);
    });
    // Pop-up hover tidak mengikuti kursor: posisinya tetap supaya
    // toggle sisi A/B di dalamnya bisa diklik.
    g.addEventListener("pointerleave", function () {
      if (touchPreviewEdge !== e) scheduleHideHover();
    });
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
    touchPreviewEdge = null;
    hideHover();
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
      } else if (!moved && editMode) {
        openNodeForm(n);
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
  var statusBusy = false;
  async function refreshStatus() {
    if (statusBusy) return; statusBusy = true;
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
    } catch (e) { /* keep last state */ } finally { statusBusy = false; }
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


  /* ---------- Hover link: preview traffic mini ---------- */
  var hoverBox = document.getElementById("topo-hover");
  var hoverTimer = null, hoverEdge = null, hoverCache = {};
  var touchPreviewEdge = null;
  function fmtBps(v) {
    if (v == null || !isFinite(v)) return "—";
    var abs = Math.abs(v);
    if (abs >= 1e9) return (v / 1e9).toFixed(2) + " Gbps";
    if (abs >= 1e6) return (v / 1e6).toFixed(1) + " Mbps";
    if (abs >= 1e3) return (v / 1e3).toFixed(1) + " kbps";
    return v.toFixed(0) + " bps";
  }
  var hoverHideTimer = null;
  function scheduleHideHover() {
    clearTimeout(hoverHideTimer);
    hoverHideTimer = setTimeout(hideHover, 260);
  }
  if (hoverBox) {
    hoverBox.addEventListener("pointerenter", function () {
      clearTimeout(hoverHideTimer);
    });
    hoverBox.addEventListener("pointerleave", function () {
      if (!touchPreviewEdge) scheduleHideHover();
    });
    hoverBox.addEventListener("click", function (ev) { ev.stopPropagation(); });
  }
  function fmtClock(ts) {
    return new Date(ts * 1000).toLocaleTimeString("en-GB", {
      timeZone: "Asia/Jakarta", hour: "2-digit", minute: "2-digit", hour12: false
    });
  }
  /* Graph utama hover: area hijau (download) + biru (upload),
     grid + sumbu nilai/waktu, gaya graph Bidara. */
  function mainGraph(side, w, h) {
    var series = side.series || [], ts = side.timestamps || [];
    var max = 0;
    series.forEach(function (sr) {
      (sr.points || []).forEach(function (v) { if (v != null && v > max) max = v; });
    });
    if (!max) max = 1;
    var padL = 52, padR = 8, padT = 8, padB = 20;
    var iw = w - padL - padR, ih = h - padT - padB;
    var colors = ["#16a34a", "#2563eb"], fills = ["rgba(22,163,74,.20)", "rgba(37,99,235,.16)"];
    var out = '<svg width="' + w + '" height="' + h + '" class="topo-hover-graph" role="img" aria-label="Traffic graph ' +
      esc(side.interface || "") + '">';
    for (var gi = 0; gi <= 4; gi++) {
      var gy = padT + ih - (gi / 4) * ih;
      out += '<line x1="' + padL + '" y1="' + gy.toFixed(1) + '" x2="' + (w - padR) +
        '" y2="' + gy.toFixed(1) + '" class="topo-grid-line"/>' +
        '<text x="' + (padL - 5) + '" y="' + (gy + 3).toFixed(1) +
        '" text-anchor="end" class="topo-axis">' + esc(fmtBps(max * gi / 4)) + "</text>";
    }
    series.forEach(function (sr, si) {
      var pts = sr.points || [], line = "", area = "", started = false, firstX = 0, lastX = 0;
      pts.forEach(function (v, i) {
        if (v == null) { started = false; return; }
        var x = padL + (i / Math.max(1, pts.length - 1)) * iw;
        var y = padT + ih - (v / max) * ih;
        if (!started) { firstX = x; }
        lastX = x;
        line += (started ? "L" : "M") + x.toFixed(1) + " " + y.toFixed(1) + " ";
        started = true;
      });
      if (line) {
        area = line + "L" + lastX.toFixed(1) + " " + (padT + ih) + " L" +
          firstX.toFixed(1) + " " + (padT + ih) + " Z";
        out += '<path d="' + area + '" fill="' + fills[si % 2] + '" stroke="none"/>' +
          '<path d="' + line + '" fill="none" stroke="' + colors[si % 2] +
          '" stroke-width="2" stroke-linejoin="round"/>';
      }
    });
    if (ts.length) {
      [0, Math.floor(ts.length / 2), ts.length - 1].forEach(function (ti, k) {
        var x = padL + (ti / Math.max(1, ts.length - 1)) * iw;
        var anchor = k === 0 ? "start" : (k === 2 ? "end" : "middle");
        out += '<text x="' + x.toFixed(1) + '" y="' + (h - 5) + '" text-anchor="' +
          anchor + '" class="topo-axis">' + fmtClock(ts[ti]) + "</text>";
      });
    }
    return out + "</svg>";
  }
  function sideHasGraph(side) {
    return !!(side && side.series && side.series.length);
  }
  function renderHover(edge, out, selected) {
    var sides = out.sides || [];
    if (selected == null) {
      selected = 0;
      for (var i = 0; i < sides.length; i++) {
        if (sides[i].mapped && sideHasGraph(sides[i])) { selected = i; break; }
        if (sideHasGraph(sides[i]) && !sideHasGraph(sides[selected])) selected = i;
      }
    }
    var side = sides[selected] || {};
    var html = '<div class="topo-hover-head"><b>Link ' + edge.id + "</b> " +
      esc(out.a.hostname) + " ↔ " + esc(out.b.hostname) +
      '<span class="topo-hint"> last 1h · click for full graphs</span></div>';
    // Toggle graph utama: sisi A / sisi B.
    html += '<div class="topo-hover-toggle" role="tablist" aria-label="Graph side">';
    sides.forEach(function (sd, i) {
      html += '<button type="button" role="tab" data-hover-side="' + i + '"' +
        (i === selected ? ' class="active" aria-selected="true"' : "") +
        (sideHasGraph(sd) ? "" : " disabled") + ">" +
        (i === 0 ? "A · " : "B · ") + esc(shortName(sd.node)) +
        (sd.interface ? " " + esc(sd.interface) : "") + "</button>";
    });
    html += "</div>";
    if (sideHasGraph(side)) {
      html += '<div class="topo-hover-title"><b>' + esc(shortName(side.node)) +
        '</b> <span class="topo-iface">' + esc(side.interface || "") + "</span> → " +
        esc(shortName(side.peer)) +
        (side.mapped
          ? ' <span class="topo-badge topo-badge-device">selected interface</span>'
          : ' <span class="topo-badge topo-badge-manual">suggested, click to assign</span>') +
        "</div>";
      html += mainGraph(side, 348, 158);
      html += '<div class="topo-hover-legend">' + side.series.map(function (sr, i) {
        return '<span><i class="topo-dot" style="background:' +
          (i === 0 ? "#16a34a" : "#2563eb") + '"></i>' + esc(sr.name) +
          " <b>" + fmtBps(sr.current) + "</b>" +
          (sr.average != null ? ' <span class="topo-hint">avg ' + fmtBps(sr.average) + "</span>" : "") +
          "</span>";
      }).join("") + "</div>";
    } else if (side.candidate) {
      html += '<div class="topo-hint">Not mapped yet — top candidate <span class="topo-iface">' +
        esc(side.candidate.interface || "") + "</span> " + esc(side.candidate.title || "") +
        " (score " + side.candidate.score + "). Click the link to assign.</div>";
    } else {
      html += '<div class="topo-hint">No interface graph candidate on the matched device — click the link to assign.</div>';
    }
    // Nilai current kedua ujung, ringkas.
    html += '<div class="topo-hover-ends">' + sides.map(function (sd) {
      var vals = (sd.series || []).map(function (sr, i) {
        return '<span class="' + (i === 0 ? "val-down" : "val-up") + '">' +
          esc(sr.name) + " <b>" + fmtBps(sr.current) + "</b></span>";
      }).join(" · ");
      return "<div><b>" + esc(shortName(sd.node)) + "</b> " +
        (sd.interface ? '<span class="topo-iface">' + esc(sd.interface) + "</span> " : "") +
        (vals || '<span class="topo-hint">no data</span>') + "</div>";
    }).join("") + "</div>";
    hoverBox.innerHTML = html;
    hoverBox.querySelectorAll("[data-hover-side]").forEach(function (btn) {
      btn.addEventListener("click", function (ev) {
        ev.stopPropagation();
        renderHover(edge, out, parseInt(btn.dataset.hoverSide, 10));
      });
    });
  }
  function positionHover(clientX, clientY) {
    var r = wrap.getBoundingClientRect();
    hoverBox.style.display = "block";
    var w = hoverBox.offsetWidth, h = hoverBox.offsetHeight;
    var x = clientX - r.left + 16, y = clientY - r.top + 16;
    if (x + w > r.width - 6) x = clientX - r.left - w - 12;
    if (y + h > r.height - 6) y = clientY - r.top - h - 12;
    hoverBox.style.left = Math.max(6, x) + "px";
    hoverBox.style.top = Math.max(6, y) + "px";
  }
  function hideHover() {
    clearTimeout(hoverTimer);
    clearTimeout(hoverHideTimer);
    hoverEdge = null;
    if (hoverBox) hoverBox.style.display = "none";
  }
  function scheduleHover(edge, ev) {
    if (!hoverBox || editMode) return;
    hoverEdge = edge;
    clearTimeout(hoverTimer);
    var cx = ev.clientX, cy = ev.clientY;
    hoverTimer = setTimeout(async function () {
      if (hoverEdge !== edge) return;
      var key = edge.a + "|" + edge.b;
      var cached = hoverCache[key];
      if (cached && Date.now() - cached.at < 60000) {
        renderHover(edge, cached.out);
        positionHover(cx, cy);
        return;
      }
      hoverBox.innerHTML = '<div class="topo-hover-head">Loading traffic…</div>';
      positionHover(cx, cy);
      try {
        var resp = await fetch("/api/topology/link-preview?a=" +
          encodeURIComponent(edge.a) + "&b=" + encodeURIComponent(edge.b));
        if (!resp.ok) throw new Error("http " + resp.status);
        var out = await resp.json();
        hoverCache[key] = { at: Date.now(), out: out };
        if (hoverEdge !== edge) return;
        renderHover(edge, out);
        positionHover(cx, cy);
      } catch (e) {
        if (hoverEdge === edge) {
          hoverBox.innerHTML = '<div class="topo-hover-head">Preview failed: ' +
            esc(e.message) + "</div>";
          positionHover(cx, cy);
        }
      }
    }, 350);
  }

  /* ---------- Editor topologi (form CRUD) ---------- */
  var editMode = false;
  var editorEl = document.getElementById("topo-editor");
  var editToggle = document.getElementById("topo-edit-toggle");
  function editorMsg(html, isError) {
    var m = document.getElementById("topo-editor-msg");
    if (m) m.innerHTML = html ? '<div class="' + (isError ? "error" : "notice") + '">' + html + "</div>" : "";
  }
  async function editorPost(url, payload) {
    var resp = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    var out = {};
    try { out = await resp.json(); } catch (e) { /* empty */ }
    if (!resp.ok) throw new Error(out.error || ("http " + resp.status));
    return out;
  }
  function nodeOptions(selected) {
    return nodes.slice().sort(function (x, y) {
      return x.hostname.localeCompare(y.hostname);
    }).map(function (n) {
      return '<option value="' + esc(n.id) + '"' +
        (n.id === selected ? " selected" : "") + ">" +
        esc(n.hostname) + " (" + esc(n.ip) + ")</option>";
    }).join("");
  }
  function renderEditorLists() {
    if (!editorEl) return;
    var nq = (document.getElementById("topo-node-search").value || "").toLowerCase();
    var lq = (document.getElementById("topo-link-search").value || "").toLowerCase();
    var nlist = document.getElementById("topo-node-list");
    nlist.innerHTML = nodes.filter(function (n) {
      return !nq || (n.hostname + " " + n.ip + " " + (n.region || "")).toLowerCase().includes(nq);
    }).sort(function (x, y) { return x.hostname.localeCompare(y.hostname); })
      .map(function (n) {
        var linked = !!n.device_id;
        return '<div class="topo-editor-row"><div class="topo-editor-row-main">' +
          "<b>" + esc(shortName(n.hostname)) + '</b> <span class="mono">' + esc(n.ip) + "</span><br>" +
          '<span class="topo-hint">' + esc(n.status) + " · degree " + degree(n) +
          (n.region ? " · " + esc(n.region) : "") + "</span> " +
          (linked
            ? '<span class="topo-badge topo-badge-device">device #' + n.device_id + "</span>"
            : '<span class="topo-badge topo-badge-manual">manual node</span>') +
          '</div><div class="topo-editor-row-btns">' +
          '<button type="button" data-edit-node="' + esc(n.id) + '">Edit</button>' +
          '<button type="button" class="danger" data-del-node="' + esc(n.id) + '">Delete</button>' +
          "</div></div>";
      }).join("") || '<p class="topo-hint">No routers match.</p>';
    var llist = document.getElementById("topo-link-list");
    llist.innerHTML = edges.filter(function (e) {
      var a = byId[e.a], b = byId[e.b];
      var text = ("#" + e.id + " " + (a ? a.hostname : e.a) + " " +
        (b ? b.hostname : e.b) + " " + e.type + " " + (e.note || "")).toLowerCase();
      return !lq || text.includes(lq);
    }).map(function (e) {
      var a = byId[e.a], b = byId[e.b];
      return '<div class="topo-editor-row"><div class="topo-editor-row-main">' +
        "<b>#" + e.id + "</b> " + esc(a ? shortName(a.hostname) : e.a) + " ↔ " +
        esc(b ? shortName(b.hostname) : e.b) + "<br>" +
        '<span class="topo-hint">' + esc(e.type) + " · confidence " + esc(e.confidence) +
        (e.interface_a || e.interface_b
          ? " · " + esc(e.interface_a || "?") + " ↔ " + esc(e.interface_b || "?")
          : "") +
        (e.note ? " · " + esc(e.note) : "") + "</span></div>" +
        '<div class="topo-editor-row-btns">' +
        '<button type="button" data-graphs-link="' + e.id + '">Graphs</button>' +
        '<button type="button" data-edit-link="' + e.id + '">Edit</button>' +
        '<button type="button" class="danger" data-del-link="' + e.id + '">Delete</button>' +
        "</div></div>";
    }).join("") || '<p class="topo-hint">No links match.</p>';
    nlist.querySelectorAll("[data-edit-node]").forEach(function (btn) {
      btn.addEventListener("click", function () { openNodeForm(byId[btn.dataset.editNode]); });
    });
    nlist.querySelectorAll("[data-del-node]").forEach(function (btn) {
      btn.addEventListener("click", function () { deleteNode(byId[btn.dataset.delNode]); });
    });
    llist.querySelectorAll("[data-edit-link]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        openLinkForm(edges.filter(function (e) { return e.id === Number(btn.dataset.editLink); })[0]);
      });
    });
    llist.querySelectorAll("[data-del-link]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        deleteLink(edges.filter(function (e) { return e.id === Number(btn.dataset.delLink); })[0]);
      });
    });
    llist.querySelectorAll("[data-graphs-link]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        openLink(edges.filter(function (e) { return e.id === Number(btn.dataset.graphsLink); })[0]);
      });
    });
  }
  function formField(label, inner) {
    return '<label class="topo-form-field"><span>' + label + "</span>" + inner + "</label>";
  }
  function openNodeForm(node) {
    var isNew = !node;
    node = node || { hostname: "", ip: "", region: "", color: "blue", verify: "manual", device_id: null, x: "", y: "" };
    var box = document.getElementById("topo-editor-form");
    box.innerHTML =
      "<h3>" + (isNew ? "Add router" : "Edit router — " + esc(shortName(node.hostname))) + "</h3>" +
      '<div class="topo-form-source">' +
      '<label><input type="radio" name="topo-src" value="device"' + (node.device_id || isNew ? " checked" : "") +
      "> From registered Device</label>" +
      '<label><input type="radio" name="topo-src" value="manual"' + (!node.device_id && !isNew ? " checked" : "") +
      "> Manual (not a device yet)</label></div>" +
      '<div id="topo-device-picker">' +
      formField("Registered device (search hostname / IP)",
        '<input type="search" id="nf-device-search" placeholder="Type to search devices…" autocomplete="off">') +
      '<div id="nf-device-results" class="topo-device-results"></div>' +
      '<p class="topo-hint" id="nf-device-chosen">' +
      (node.device_id
        ? "Linked to device #" + node.device_id + " — live status follows that device."
        : "Pick a device: hostname + IP fill in automatically and live status follows it.") +
      "</p></div>" +
      formField("Hostname", '<input id="nf-hostname" value="' + esc(node.hostname) + '" maxlength="120">') +
      formField("IP address", '<input id="nf-ip" value="' + esc(node.ip) + '" placeholder="10.0.0.1">') +
      formField("Region", '<input id="nf-region" value="' + esc(node.region || "") + '" maxlength="80">') +
      formField("Category", '<select id="nf-color">' +
        '<option value="blue"' + (node.color === "blue" ? " selected" : "") + ">Auto (hub/router/leaf by degree)</option>" +
        '<option value="orange"' + (node.color === "orange" ? " selected" : "") + ">Special (orange)</option>" +
        '<option value="red"' + (node.color === "red" ? " selected" : "") + ">Jakarta (red)</option></select>") +
      formField("Verification", '<select id="nf-verify">' +
        ["verified", "manual", "unverified"].map(function (v) {
          return '<option value="' + v + '"' + (node.verify === v ? " selected" : "") + ">" + v + "</option>";
        }).join("") + "</select>") +
      '<div class="topo-form-xy">' +
      formField("Position X", '<input id="nf-x" type="number" step="1" value="' + (node.x === "" ? "" : Math.round(node.x)) + '">') +
      formField("Position Y", '<input id="nf-y" type="number" step="1" value="' + (node.y === "" ? "" : Math.round(node.y)) + '">') +
      "</div>" +
      '<label class="topo-form-check" id="nf-register-wrap"><input type="checkbox" id="nf-register"> ' +
      "Also register as a Bidara Device (SNMP/graphs completed later in Devices)</label>" +
      '<div class="topo-form-btns"><button type="button" id="nf-save" class="addlink" style="float:none">' +
      (isNew ? "Add router" : "Save router") + "</button>" +
      '<button type="button" id="nf-cancel">Cancel</button></div>' +
      '<div id="nf-error"></div>';
    var chosenDevice = node.device_id || null;
    var srcRadios = box.querySelectorAll('input[name="topo-src"]');
    function applySource() {
      var src = box.querySelector('input[name="topo-src"]:checked').value;
      document.getElementById("topo-device-picker").style.display = src === "device" ? "" : "none";
      document.getElementById("nf-register-wrap").style.display =
        src === "manual" && isNew ? "" : "none";
      if (src === "manual") chosenDevice = null;
    }
    srcRadios.forEach(function (r) { r.addEventListener("change", applySource); });
    applySource();
    var search = document.getElementById("nf-device-search");
    var timer = null;
    search.addEventListener("input", function () {
      clearTimeout(timer);
      timer = setTimeout(async function () {
        var q = search.value.trim();
        var results = document.getElementById("nf-device-results");
        if (q.length < 2) { results.innerHTML = ""; return; }
        try {
          var resp = await fetch("/api/topology/device-search?q=" + encodeURIComponent(q));
          if (!resp.ok) throw new Error("http " + resp.status);
          var out = await resp.json();
          results.innerHTML = out.devices.map(function (d) {
            return '<button type="button" class="topo-device-opt" data-id="' + d.id +
              '" data-desc="' + esc(d.description) + '" data-host="' + esc(d.hostname) + '">' +
              '<span class="topo-status-dot status-' + esc(d.status) + '"></span><b>' +
              esc(d.description) + '</b> <span class="mono">' + esc(d.hostname) + "</span> " +
              '<span class="topo-hint">' + esc(d.status) + (d.disabled ? " · disabled" : "") +
              " · device #" + d.id + "</span></button>";
          }).join("") || '<p class="topo-hint">No registered devices match.</p>';
          results.querySelectorAll(".topo-device-opt").forEach(function (btn) {
            btn.addEventListener("click", function () {
              chosenDevice = Number(btn.dataset.id);
              document.getElementById("nf-hostname").value = btn.dataset.desc;
              if (/^[0-9.]+$/.test(btn.dataset.host) || btn.dataset.host.includes(":")) {
                document.getElementById("nf-ip").value = btn.dataset.host;
              }
              document.getElementById("nf-device-chosen").textContent =
                "Linked to device #" + chosenDevice + " (" + btn.dataset.desc +
                ") — hostname/IP filled from the device, edit if needed.";
              results.innerHTML = "";
              search.value = btn.dataset.desc;
            });
          });
        } catch (e) {
          results.innerHTML = '<p class="topo-hint">Device search failed: ' + esc(e.message) + "</p>";
        }
      }, 300);
    });
    document.getElementById("nf-cancel").addEventListener("click", function () {
      box.innerHTML = '<p class="topo-hint">Cancelled.</p>';
    });
    document.getElementById("nf-save").addEventListener("click", async function () {
      var src = box.querySelector('input[name="topo-src"]:checked').value;
      var payload = {
        hostname: document.getElementById("nf-hostname").value.trim(),
        ip: document.getElementById("nf-ip").value.trim(),
        region: document.getElementById("nf-region").value.trim(),
        color: document.getElementById("nf-color").value,
        verify: document.getElementById("nf-verify").value,
        device_id: src === "device" ? chosenDevice : null,
        register_device: src === "manual" &&
          document.getElementById("nf-register").checked,
        x: document.getElementById("nf-x").value === "" ? null
          : Number(document.getElementById("nf-x").value),
        y: document.getElementById("nf-y").value === "" ? null
          : Number(document.getElementById("nf-y").value)
      };
      var errBox = document.getElementById("nf-error");
      if (src === "device" && !chosenDevice) {
        errBox.innerHTML = '<div class="error">Pick a registered device first, or switch to Manual.</div>';
        return;
      }
      try {
        if (isNew) {
          await editorPost("/api/topology/nodes", payload);
        } else {
          payload.id = node.id;
          await editorPost("/api/topology/nodes/update", payload);
        }
        location.reload();
      } catch (e) {
        errBox.innerHTML = '<div class="error">' + esc(e.message) + "</div>";
      }
    });
    box.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }
  async function deleteNode(node) {
    if (!node) return;
    var linkCount = edges.filter(function (e) { return e.a === node.id || e.b === node.id; }).length;
    if (!confirm("Delete router " + node.hostname + " (" + node.ip + ")?\n" +
      linkCount + " link(s) connected to it will also be removed, " +
      "including their interface-graph mappings. The Bidara Device itself is NOT deleted.")) return;
    try {
      var out = await editorPost("/api/topology/nodes/delete", { id: node.id });
      editorMsg("Router deleted (" + out.links_removed + " links, " +
        out.mappings_removed + " mappings removed). Reloading…");
      setTimeout(function () { location.reload(); }, 600);
    } catch (e) { editorMsg(esc(e.message), true); }
  }
  function openLinkForm(edge) {
    var isNew = !edge;
    edge = edge || { id: null, a: nodes[0] && nodes[0].id, b: nodes[1] && nodes[1].id, type: "physical", confidence: "ok", note: "" };
    var box = document.getElementById("topo-editor-form");
    box.innerHTML =
      "<h3>" + (isNew ? "Add link" : "Edit link #" + edge.id) + "</h3>" +
      formField("Router A", '<select id="lf-a">' + nodeOptions(edge.a) + "</select>") +
      '<div class="topo-iface-picker" id="lf-iface-a"></div>' +
      formField("Router B", '<select id="lf-b">' + nodeOptions(edge.b) + "</select>") +
      '<div class="topo-iface-picker" id="lf-iface-b"></div>' +
      formField("Type", '<select id="lf-type">' +
        '<option value="physical"' + (edge.type === "physical" ? " selected" : "") + ">physical</option>" +
        '<option value="vlan"' + (edge.type === "vlan" ? " selected" : "") + ">vlan</option></select>") +
      formField("Confidence", '<select id="lf-confidence">' +
        '<option value="ok"' + (edge.confidence === "ok" ? " selected" : "") + ">ok</option>" +
        '<option value="low"' + (edge.confidence === "low" ? " selected" : "") + ">low (thin line)</option></select>") +
      formField("Note", '<input id="lf-note" value="' + esc(edge.note || "") + '" maxlength="200" placeholder="e.g. ether3 ↔ ether5, AF60 radio">') +
      '<p class="topo-hint">Pick the SNMP interface on each router that connects to the other side — ' +
      "the chosen interfaces become the link's traffic-graph mapping for hover preview and the click pop-up. " +
      "Changing the endpoints clears the previous mapping.</p>" +
      '<div class="topo-form-btns"><button type="button" id="lf-save" class="addlink" style="float:none">' +
      (isNew ? "Add link" : "Save link") + "</button>" +
      '<button type="button" id="lf-cancel">Cancel</button></div>' +
      '<div id="lf-error"></div>';
    document.getElementById("lf-cancel").addEventListener("click", function () {
      box.innerHTML = '<p class="topo-hint">Cancelled.</p>';
    });
    var chosenIface = {
      a: edge.interface_a ? { name: edge.interface_a, if_index: edge.ifindex_a || null } : null,
      b: edge.interface_b ? { name: edge.interface_b, if_index: edge.ifindex_b || null } : null
    };
    function loadInterfaces(side, refresh) {
      var nodeId = document.getElementById("lf-" + side).value;
      var node = byId[nodeId];
      var picker = document.getElementById("lf-iface-" + side);
      picker.innerHTML = '<p class="topo-hint">Loading SNMP interfaces of ' +
        esc(node ? shortName(node.hostname) : nodeId) + "…</p>";
      fetch("/api/topology/interfaces?node=" + encodeURIComponent(nodeId) +
        (refresh ? "&refresh=1" : ""))
        .then(function (resp) {
          if (!resp.ok) throw new Error("http " + resp.status);
          return resp.json();
        })
        .then(function (out) {
          var list = out.interfaces || [];
          var html = '<div class="topo-iface-head"><b>Interface on ' +
            esc(node ? shortName(node.hostname) : nodeId) + "</b>" +
            '<button type="button" class="topo-iface-refresh">↻ Refresh interfaces</button></div>' +
            '<input type="search" class="topo-iface-search" placeholder="Filter interface / alias…">' +
            '<div class="topo-iface-list">';
          if (!list.length) {
            html += '<p class="topo-hint">No interfaces found.</p>';
          }
          list.forEach(function (i) {
            var selected = chosenIface[side] && chosenIface[side].name === i.name;
            var cur = (i.current || []).filter(function (v) { return v != null; });
            html += '<button type="button" class="topo-iface-opt' +
              (selected ? " selected" : "") + '" data-name="' + esc(i.name) +
              '" data-ifindex="' + (i.if_index == null ? "" : i.if_index) + '">' +
              '<span class="topo-status-dot status-' + esc(i.oper_status) + '"></span>' +
              "<b>" + esc(i.name) + "</b>" +
              (i.alias && i.alias !== i.name ? ' <span class="topo-hint">' + esc(i.alias) + "</span>" : "") +
              '<br><span class="topo-hint">' + esc(i.oper_status) +
              (i.speed_mbps ? " · " + i.speed_mbps + " Mbps" : "") +
              (cur.length ? " · now " + cur.map(fmtBps).join(" / ") : "") +
              (i.graph_id ? " · graph #" + i.graph_id : " · no traffic graph") +
              (i.used_by_link && i.used_by_link !== edge.id
                ? ' · <b class="topo-used">used by link #' + i.used_by_link + "</b>" : "") +
              "</span></button>";
          });
          html += "</div>" +
            '<p class="topo-hint">' + esc(out.source_note || "") +
            (out.cached ? " (cached, Refresh re-walks SNMP)" : "") + "</p>" +
            '<p class="topo-iface-chosen">' +
            (chosenIface[side]
              ? "Selected: <b>" + esc(chosenIface[side].name) + "</b>"
              : "No interface selected for this side.") + "</p>";
          picker.innerHTML = html;
          picker.querySelector(".topo-iface-refresh").addEventListener("click", function () {
            loadInterfaces(side, true);
          });
          var filter = picker.querySelector(".topo-iface-search");
          filter.addEventListener("input", function () {
            var q = filter.value.toLowerCase();
            picker.querySelectorAll(".topo-iface-opt").forEach(function (btn) {
              btn.style.display = btn.textContent.toLowerCase().includes(q) ? "" : "none";
            });
          });
          picker.querySelectorAll(".topo-iface-opt").forEach(function (btn) {
            btn.addEventListener("click", function () {
              chosenIface[side] = {
                name: btn.dataset.name,
                if_index: btn.dataset.ifindex === "" ? null : Number(btn.dataset.ifindex)
              };
              picker.querySelectorAll(".topo-iface-opt").forEach(function (x) {
                x.classList.toggle("selected", x === btn);
              });
              picker.querySelector(".topo-iface-chosen").innerHTML =
                "Selected: <b>" + esc(chosenIface[side].name) + "</b>";
            });
          });
        })
        .catch(function (e) {
          picker.innerHTML = '<p class="topo-hint">Interfaces failed to load: ' +
            esc(e.message) + "</p>";
        });
    }
    ["a", "b"].forEach(function (side) {
      document.getElementById("lf-" + side).addEventListener("change", function () {
        chosenIface[side] = null;
        loadInterfaces(side, false);
      });
      loadInterfaces(side, false);
    });
    document.getElementById("lf-save").addEventListener("click", async function () {
      var payload = {
        a: document.getElementById("lf-a").value,
        b: document.getElementById("lf-b").value,
        type: document.getElementById("lf-type").value,
        confidence: document.getElementById("lf-confidence").value,
        note: document.getElementById("lf-note").value.trim(),
        interface_a: chosenIface.a ? chosenIface.a.name : "",
        interface_b: chosenIface.b ? chosenIface.b.name : "",
        ifindex_a: chosenIface.a ? chosenIface.a.if_index : null,
        ifindex_b: chosenIface.b ? chosenIface.b.if_index : null
      };
      try {
        if (isNew) {
          await editorPost("/api/topology/links", payload);
        } else {
          payload.id = edge.id;
          await editorPost("/api/topology/links/update", payload);
        }
        location.reload();
      } catch (e) {
        document.getElementById("lf-error").innerHTML =
          '<div class="error">' + esc(e.message) + "</div>";
      }
    });
    box.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }
  async function deleteLink(edge) {
    if (!edge) return;
    var a = byId[edge.a], b = byId[edge.b];
    if (!confirm("Delete link #" + edge.id + " " +
      (a ? a.hostname : edge.a) + " ↔ " + (b ? b.hostname : edge.b) +
      "?\nIts saved interface-graph mapping will be cleared.")) return;
    try {
      await editorPost("/api/topology/links/delete", { id: edge.id });
      editorMsg("Link deleted. Reloading…");
      setTimeout(function () { location.reload(); }, 600);
    } catch (e) { editorMsg(esc(e.message), true); }
  }
  if (editToggle && editorEl) {
    editToggle.addEventListener("click", function () {
      editMode = !editMode;
      editorEl.style.display = editMode ? "" : "none";
      editToggle.setAttribute("aria-pressed", editMode ? "true" : "false");
      editToggle.textContent = editMode ? "✎ Editing — click to finish" : "✎ Edit topology";
      document.body.classList.toggle("topo-editing", editMode);
      hideHover();
      if (editMode) renderEditorLists();
    });
    document.getElementById("topo-add-node").addEventListener("click", function () { openNodeForm(null); });
    document.getElementById("topo-add-link").addEventListener("click", function () { openLinkForm(null); });
    document.getElementById("topo-node-search").addEventListener("input", renderEditorLists);
    document.getElementById("topo-link-search").addEventListener("input", renderEditorLists);
  }


  fit();
  reportDown();
  refreshStatus();
  setInterval(refreshStatus, 20000);
  window.addEventListener("resize", layout);
})();
