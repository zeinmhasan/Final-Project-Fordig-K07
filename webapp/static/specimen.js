// Spesimen 3D: awan glyph heksadesimal yang bentuknya dari SHA-256 sampel (titik dihitung di server,
// modules/report/specimen.py). Garis pindai lewat pelan-pelan; glyph yang terkena menyala putih.
// Berhenti saat tidak terlihat, satu frame statis untuk prefers-reduced-motion.
(function () {
  "use strict";
  const host = document.getElementById("specimen");
  const src = document.getElementById("specimen-data");
  if (!host || !src) return;
  const pts = JSON.parse(src.textContent).points || [];
  const canvas = host.querySelector("canvas");
  const ctx = canvas && canvas.getContext("2d");
  if (!ctx || !pts.length) return;

  const css = getComputedStyle(document.documentElement);
  const v = (name, dflt) => css.getPropertyValue(name).trim() || dflt;
  const FRONT = v("--spec-front", "#ef4444"), BACK = v("--spec-back", "#5a4f4e"), LIT = v("--text", "#efe9e7");
  const LINE = "rgba(239, 68, 68, 0.28)";
  const hex = (c) => [1, 3, 5].map((i) => parseInt(c.slice(i, i + 2), 16));
  const mix = (a, b, t, alpha) => {
    const A = hex(a), B = hex(b);
    return `rgba(${A.map((x, i) => Math.round(x + (B[i] - x) * t)).join(",")},${alpha})`;
  };
  const BUCKETS = 5;
  const colors = Array.from({ length: BUCKETS }, (_, i) => {
    const t = i / (BUCKETS - 1);
    return t < 0.5 ? mix(BACK, BACK, 0, 0.35 + t * 0.6) : mix(BACK, FRONT, (t - 0.5) * 2, 0.7 + (t - 0.5) * 0.6);
  });
  const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  let W = 0, H = 0, dpr = 1;
  function resize() {
    const r = host.getBoundingClientRect();
    dpr = Math.min(2, window.devicePixelRatio || 1);
    W = r.width; H = r.height;
    canvas.width = Math.round(W * dpr); canvas.height = Math.round(H * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }

  const proj = pts.map(() => ({ x: 0, y: 0, d: 0, g: "" }));
  let yaw = 0.6, offset = 0, offsetTarget = 0;
  const TILT = 0.38, F = 3.2;

  function draw(t) {
    ctx.clearRect(0, 0, W, H);
    const s0 = Math.min(W, H);
    const scale = s0 * 0.4, hx = W / 2, hy = H / 2, k = s0 / 200;
    const a = yaw + offset;
    const cy = Math.cos(a), sy = Math.sin(a), cx = Math.cos(TILT), sx = Math.sin(TILT);
    for (let i = 0; i < pts.length; i++) {
      const p = pts[i], o = proj[i];
      const x1 = p[0] * cy + p[2] * sy, z1 = -p[0] * sy + p[2] * cy;
      const y2 = p[1] * cx - z1 * sx, z2 = p[1] * sx + z1 * cx;
      const s = F / (F - z2);
      o.x = hx + x1 * s * scale; o.y = hy + y2 * s * scale; o.d = (z2 + 1) / 2; o.g = p[3];
    }
    const order = proj.slice().sort((m, n) => m.d - n.d);
    const scanY = reduce ? -1e9 : hy + Math.sin(t / 2400) * scale * 1.05;
    if (!reduce) {
      ctx.fillStyle = LINE;
      ctx.fillRect(hx - scale * 1.25, Math.round(scanY), scale * 2.5, 1);
    }
    ctx.textAlign = "center"; ctx.textBaseline = "middle";
    let lastFont = "";
    for (const o of order) {
      const b = Math.min(BUCKETS - 1, Math.floor(o.d * BUCKETS));
      const font = `500 ${((4.6 + 3.6 * (b + 0.5) / BUCKETS) * k).toFixed(1)}px "Plex Mono", Consolas, monospace`;
      if (font !== lastFont) { ctx.font = font; lastFont = font; }
      ctx.fillStyle = Math.abs(o.y - scanY) < 4 * k && o.d > 0.35 ? LIT : colors[b];
      ctx.fillText(o.g, o.x, o.y);
    }
  }

  let visible = true, raf = 0, last = 0;
  function frame(t) {
    raf = 0;
    if (!visible || document.hidden) return;
    const dt = last ? Math.min(64, t - last) : 16;
    if (t - last >= 33) {           // ±30 fps sudah cukup halus untuk rotasi pelan
      yaw += dt * 0.00022;
      offset += (offsetTarget - offset) * 0.08;
      draw(t);
      last = t;
    }
    raf = requestAnimationFrame(frame);
  }
  const start = () => { if (!reduce && !raf) { last = 0; raf = requestAnimationFrame(frame); } };

  host.addEventListener("pointermove", (e) => {
    const r = host.getBoundingClientRect();
    offsetTarget = ((e.clientX - r.left) / r.width - 0.5) * 0.9;
  });
  host.addEventListener("pointerleave", () => { offsetTarget = 0; });
  if ("IntersectionObserver" in window) {
    new IntersectionObserver((es) => { visible = es[0].isIntersecting; if (visible) start(); }).observe(host);
  }
  document.addEventListener("visibilitychange", () => { if (!document.hidden) start(); });
  window.addEventListener("resize", () => { resize(); draw(performance.now()); });

  const begin = () => { resize(); draw(0); start(); };
  if (document.fonts && document.fonts.load) document.fonts.load('500 12px "Plex Mono"').then(begin, begin);
  else begin();
})();
