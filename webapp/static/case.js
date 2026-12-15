// Halaman hasil: peta tujuan jaringan dan grafik timeline (SVG dibuat dengan DOM, teks lewat textContent).
(function () {
  "use strict";
  const data = JSON.parse(document.getElementById("case-data").textContent);
  const NS = "http://www.w3.org/2000/svg";
  const S = (tag, attrs, text) => {
    const e = document.createElementNS(NS, tag);
    for (const k in attrs || {}) e.setAttribute(k, attrs[k]);
    if (text != null) e.textContent = text;
    return e;
  };
  const SEV = { high: "#b42318", medium: "#a15c07", low: "#8a94a6" };
  const cut = (s, n) => (s.length > n ? s.slice(0, n - 1) + "…" : s);

  // ---------------------------------------------------------------- peta tujuan
  const map = document.getElementById("flowmap");
  if (map && data.destinations.length) {
    const MAX = 12;
    const dests = data.destinations.slice(0, MAX);
    const extra = data.destinations.length - dests.length;
    const rowH = 34, W = 960, top = 30;
    const H = Math.max(170, top + dests.length * rowH + (extra ? rowH : 0) + 10);
    const svg = S("svg", { viewBox: `0 0 ${W} ${H}`, role: "img" });
    svg.appendChild(S("title", {}, "Aplikasi mencoba menghubungi " + data.destinations.length + " tujuan; semua ditahan sandbox"));

    const appX = 20, appW = 210, wallX = 430, destX = 560;
    const midY = H / 2;
    // node aplikasi
    svg.appendChild(S("rect", { x: appX, y: midY - 34, width: appW, height: 68, rx: 8, fill: "#f4f5f7", stroke: "#c3cad4" }));
    svg.appendChild(S("text", { x: appX + 14, y: midY - 8, "font-weight": "700" }, "Aplikasi"));
    svg.appendChild(S("text", { x: appX + 14, y: midY + 12, class: "lbl-muted" }, cut(data.package || "", 28)));
    // dinding sandbox
    svg.appendChild(S("rect", { x: wallX, y: 8, width: 26, height: H - 16, rx: 4, fill: "#f3d6d3" }));
    for (let y = 14; y < H - 16; y += 12) svg.appendChild(S("line", { x1: wallX, x2: wallX + 26, y1: y, y2: y, stroke: "#fff", "stroke-width": 3 }));
    svg.appendChild(S("text", { x: wallX + 13, y: 22, "text-anchor": "middle", fill: "#b42318", "font-weight": "700" }, "×"));
    svg.appendChild(S("text", { x: wallX - 6, y: H - 12, "text-anchor": "end", class: "lbl-muted" }, "ditahan sandbox"));
    svg.appendChild(S("text", { x: destX, y: 18, class: "lbl-muted" }, "Tujuan yang sebenarnya diinginkan (tidak tercapai)"));

    dests.forEach((d, i) => {
      const y = top + i * rowH + rowH / 2;
      const color = SEV[d.severity] || SEV.low;
      const sx = appX + appW, sy = midY;
      svg.appendChild(S("path", { d: `M${sx},${sy} C${sx + 110},${sy} ${wallX - 110},${y} ${wallX},${y}`, fill: "none",
        stroke: color, "stroke-width": d.observed ? 2.2 : 1.4, "stroke-dasharray": d.observed ? "" : "4 4", opacity: 0.85 }));
      svg.appendChild(S("line", { x1: wallX + 26, y1: y, x2: destX - 14, y2: y, stroke: "#c3cad4", "stroke-dasharray": "2 5" }));
      svg.appendChild(S("circle", { cx: destX - 6, cy: y, r: 5, fill: color }));
      const label = S("text", { x: destX + 4, y: y + 4, "font-weight": d.severity === "high" ? "700" : "400" }, cut(d.host, 46));
      svg.appendChild(label);
      const tag = d.observed ? "dihubungi" : d.hidden ? "kode tersembunyi" : "tertanam di file";
      svg.appendChild(S("text", { x: W - 8, y: y + 4, "text-anchor": "end", class: "lbl-muted" }, tag));
    });
    if (extra > 0) {
      svg.appendChild(S("text", { x: destX + 4, y: top + dests.length * rowH + rowH / 2 + 4, class: "lbl-muted" }, "+ " + extra + " tujuan lain (lihat tabel)"));
    }
    // legenda
    const lg = S("g", { transform: `translate(${appX},${H - 14})` });
    lg.appendChild(S("line", { x1: 0, x2: 24, y1: -4, y2: -4, stroke: "#5b6676", "stroke-width": 2 }));
    lg.appendChild(S("text", { x: 30, y: 0, class: "lbl-muted" }, "garis penuh = dihubungi saat dijalankan"));
    svg.appendChild(lg);
    map.appendChild(svg);
  }

  // ---------------------------------------------------------------- timeline
  const tl = document.getElementById("timeline");
  if (tl && data.timeline.points.length) {
    const LANE = { custody: "#8a94a6", sandbox: "#1d3557", hook: "#b42318", dns: "#a15c07", http: "#2b6cb0" };
    const pts = data.timeline.points, lanes = data.timeline.lanes;
    const W = Math.max(720, tl.clientWidth || 900), left = 150, right = 20, laneH = 38, topPad = 16;
    const H = topPad + lanes.length * laneH + 34;
    let t0 = Math.min(...pts.map((p) => p.t)), t1 = Math.max(...pts.map((p) => p.t));
    if (t1 - t0 < 1) t1 = t0 + 1;
    const x = (t) => left + ((t - t0) / (t1 - t0)) * (W - left - right);
    const svg = S("svg", { width: W, height: H, viewBox: `0 0 ${W} ${H}`, role: "img" });
    svg.appendChild(S("title", {}, "Timeline kejadian"));
    lanes.forEach((l, i) => {
      const y = topPad + i * laneH + laneH / 2;
      svg.appendChild(S("line", { x1: left, x2: W - right, y1: y, y2: y, stroke: "#e3e6eb" }));
      svg.appendChild(S("text", { x: left - 10, y: y + 4, "text-anchor": "end", class: "lane-label" }, l.label));
    });
    const axisY = topPad + lanes.length * laneH + 6;
    const step = niceStep((t1 - t0) / 8);
    for (let t = Math.ceil(t0 / step) * step; t <= t1; t += step) {
      svg.appendChild(S("line", { x1: x(t), x2: x(t), y1: topPad, y2: axisY, stroke: "#f0f2f5" }));
      svg.appendChild(S("text", { x: x(t), y: axisY + 14, "text-anchor": "middle", class: "axis" }, (Math.round(t * 10) / 10) + " s"));
    }
    if (data.timeline.start_label && t0 <= 0 && t1 >= 0) {
      svg.appendChild(S("line", { x1: x(0), x2: x(0), y1: topPad - 6, y2: axisY, stroke: "#1d3557", "stroke-dasharray": "3 3" }));
      svg.appendChild(S("text", { x: x(0) + 4, y: topPad - 4, class: "axis" }, data.timeline.start_label));
    }
    const detail = document.getElementById("tl-detail");
    let selected = null;
    pts.forEach((p) => {
      const li = lanes.findIndex((l) => l.id === p.lane);
      const y = topPad + li * laneH + laneH / 2;
      const c = S("circle", { cx: x(p.t), cy: y, r: 5, fill: LANE[p.lane] || "#5b6676", "fill-opacity": 0.75, tabindex: 0 });
      c.appendChild(S("title", {}, p.ts + "  " + p.text));
      const show = () => {
        if (selected) selected.classList.remove("sel");
        selected = c; c.classList.add("sel");
        detail.textContent = p.ts + " UTC · " + (lanes[li] ? lanes[li].label : p.lane) + " · " + p.text;
      };
      c.addEventListener("mouseenter", show); c.addEventListener("click", show); c.addEventListener("focus", show);
      svg.appendChild(c);
    });
    tl.appendChild(svg);
  }

  function niceStep(raw) {
    const p = Math.pow(10, Math.floor(Math.log10(raw || 1)));
    for (const m of [1, 2, 5, 10]) if (raw <= m * p) return m * p;
    return 10 * p;
  }
})();
