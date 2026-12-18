/* Bidara Topologi interaktif: drag node (autosave), zoom/pan/fit,
   minimap, klik link -> pop-up graph interface berhadapan. */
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
  var byId = {};
  nodes.forEach(function (n) { byId[n.id] = n; });
  var view = { x: 0, y: 0, k: 1 };
  var saveTimer = null;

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
  function baseColor(n) {
    return n.color === "red" ? "#ef4444" : n.color === "orange" ? "#f97316" : "#3b82f6";
  }

  var root = el("g", {}, svg);
  var linkLayer = el("g", {}, root);
  var nodeLayer = el("g", {}, root);
  var linkEls = [], nodeEls = {};

  edges.forEach(function (e) {
    var g = el("g", { "class": "topo-link-group", tabindex: "0", role: "button" }, linkLayer);
    var a = byId[e.a], b = byId[e.b];
    var label = (a ? a.hostname : e.a) + " ↔ " + (b ? b.hostname : e.b);
    g.setAttribute("aria-label", "Link " + label + " — open interface graphs");
    var title = el("title", {}, g);
    title.textContent = label + " — click for facing-interface graphs";
    var line = el("line", {
      "class": "topo-link",
      "stroke-width": e.confidence === "low" ? 1.4 : 2.4,
      "stroke-dasharray": e.confidence === "manual" ? "6,4" : "none"
    }, g);
    var hit = el("line", { "class": "topo-link-hit" }, g);
    g.addEventListener("click", function (ev) { ev.stopPropagation(); openLink(e); });
    g.addEventListener("keydown", function (ev) {
      if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); openLink(e); }
    });
    g.addEventListener("pointermove", function (ev) { showTip(ev, label + "<br>Click for interface graphs"); });
    g.addEventListener("pointerleave", hideTip);
    linkEls.push({ edge: e, line: line, hit: hit });
  });

  nodes.forEach(function (n) {
    var g = el("g", {}, nodeLayer);
    var circle = el("circle", {
      "class": "toponode" + (canEdit ? " draggable" : ""),
      r: 10, fill: baseColor(n)
    }, g);
    circle.dataset.ip = n.ip;
    circle.dataset.hostname = n.hostname;
    circle.dataset.status = n.status;
    var title = el("title", {}, circle);
    title.textContent = n.hostname + " (" + n.ip + ") status: " + n.status;
    var text = el("text", { "class": "topo-node-label", "text-anchor": "middle" }, g);
    text.textContent = n.hostname;
    nodeEls[n.id] = { g: g, circle: circle, text: text, title: title };
    applyStatus(n);
    circle.addEventListener("pointerdown", function (ev) { nodeDown(ev, n); });
    circle.addEventListener("pointermove", function (ev) {
      showTip(ev, "<b>" + esc(n.hostname) + "</b> " + esc(n.ip) + "<br>Status: " + esc(n.status) +
        (n.ping_cur_ms != null ? "<br>Ping: " + Number(n.ping_cur_ms).toFixed(1) + " ms" : "") +
        (canEdit ? "<br>Drag to move · click for graphs" : "<br>Click for graphs"));
    });
    circle.addEventListener("pointerleave", hideTip);
  });

  function applyStatus(n) {
    var rec = nodeEls[n.id];
    if (!rec) return;
    rec.circle.dataset.status = n.status;
    rec.circle.setAttribute("class", "toponode" + (canEdit ? " draggable" : "") +
      (n.status === "down" ? " node-down" : n.status === "recovering" ? " node-recovering"
        : n.status === "up" ? " node-up" : ""));
    rec.title.textContent = n.hostname + " (" + n.ip + ") status: " + n.status;
  }

  function layout() {
    root.setAttribute("transform",
      "translate(" + view.x + "," + view.y + ") scale(" + view.k + ")");
    linkEls.forEach(function (rec) {
      var a = byId[rec.edge.a], b = byId[rec.edge.b];
      if (!a || !b) return;
      [rec.line, rec.hit].forEach(function (l) {
        l.setAttribute("x1", a.x); l.setAttribute("y1", a.y);
        l.setAttribute("x2", b.x); l.setAttribute("y2", b.y);
      });
    });
    nodes.forEach(function (n) {
      var rec = nodeEls[n.id];
      rec.circle.setAttribute("cx", n.x);
      rec.circle.setAttribute("cy", n.y);
      rec.text.setAttribute("x", n.x);
      rec.text.setAttribute("y", n.y - 15);
    });
    drawMinimap();
  }

  function bounds() {
    var xs = nodes.map(function (n) { return n.x; });
    var ys = nodes.map(function (n) { return n.y; });
    return {
      minX: Math.min.apply(null, xs.concat([0])) - 70,
      maxX: Math.max.apply(null, xs.concat([1000])) + 70,
      minY: Math.min.apply(null, ys.concat([0])) - 60,
      maxY: Math.max.apply(null, ys.concat([700])) + 60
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
    if (ev.target !== svg && ev.target !== root) return;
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
    if (ev.target === svg) fit();
  });

  document.getElementById("topo-zoom-in").addEventListener("click", function () {
    var r = svg.getBoundingClientRect(); zoomAt(r.width / 2, r.height / 2, 1.3);
  });
  document.getElementById("topo-zoom-out").addEventListener("click", function () {
    var r = svg.getBoundingClientRect(); zoomAt(r.width / 2, r.height / 2, 1 / 1.3);
  });
  document.getElementById("topo-fit").addEventListener("click", fit);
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
    function up(e2) {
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
        stroke: "#475569", "stroke-width": 0.7
      }, minimap);
    });
    nodes.forEach(function (n) {
      el("circle", {
        cx: (n.x - b.minX) * s, cy: (n.y - b.minY) * s, r: 2.4,
        fill: n.status === "down" ? "#ef4444" : baseColor(n)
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

  /* Status live */
  async function refreshStatus() {
    try {
      var resp = await fetch("/api/topology/status");
      if (!resp.ok) return;
      var out = await resp.json(), down = 0;
      nodes.forEach(function (n) {
        var info = out.nodes[n.ip];
        if (info) {
          n.status = info.status;
          n.device_id = info.device_id;
          n.ping_cur_ms = info.ping_cur_ms;
          applyStatus(n);
        }
        if (n.status === "down") down++;
      });
      if (window.BidaraAlert) window.BidaraAlert.setDown(down, "nodes");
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
  refreshStatus();
  setInterval(refreshStatus, 20000);
  window.addEventListener("resize", layout);
})();
