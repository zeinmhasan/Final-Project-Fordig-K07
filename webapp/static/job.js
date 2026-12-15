// Halaman progres: polling /api/job/<id> setiap detik, memperbarui pipeline, sandbox, dan feed aksi.
(function () {
  "use strict";
  const jobId = JSON.parse(document.getElementById("job-data").textContent).id;
  const $ = (id) => document.getElementById(id);
  const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
  const fmt = (s) => Math.floor(s / 60) + ":" + String(s % 60).padStart(2, "0");
  const STATUS = { queued: "Menunggu giliran", preparing: "Menyiapkan sampel", running: "Sedang dianalisis", done: "Selesai", error: "Gagal" };
  const CAT = { sms: "SMS", privasi: "data pribadi", kode: "kode tersembunyi", jaringan: "jaringan" };
  let last = {}, redirected = false, timer = null;

  // Paket kecil berjalan dari HP virtual ke server palsu setiap kali hitungan DNS/HTTP bertambah.
  const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  function packet() {
    const lane = $("sd-lane");
    if (!lane || reduce || lane.childElementCount >= 3) return;
    const p = el("span", "pkt");
    p.addEventListener("animationend", () => p.remove());
    lane.appendChild(p);
  }

  function setNum(id, n) {
    const e = $(id);
    if (String(n) !== e.textContent) {
      const grew = Number(n) > Number(e.textContent || 0);
      e.textContent = n; e.classList.remove("bump"); void e.offsetWidth; e.classList.add("bump");
      if (grew) packet();
    }
  }

  function replaceList(ul, items, emptyText) {
    ul.replaceChildren(...(items.length ? items : [el("li", "muted", emptyText)]));
  }

  function render(d) {
    let status = STATUS[d.status] || d.status;
    if (d.status === "queued" && d.queue_position) status += " (antrean ke-" + d.queue_position + ")";
    if (d.status === "preparing" && d.message) status = d.message[0].toUpperCase() + d.message.slice(1);
    $("job-status").textContent = status;
    if (d.sha256) $("job-sha").textContent = "SHA-256 " + d.sha256;
    $("elapsed").textContent = fmt(d.elapsed || 0);

    document.querySelectorAll("#pipeline li").forEach((li) => {
      li.className = d.stage_state[li.dataset.stage] || "pending";
    });

    const live = d.live || {};
    if (live.dns) setNum("c-dns", live.dns.total);
    if (live.http) setNum("c-http", live.http.total);

    if (live.observe) {
      $("observe").classList.remove("hidden");
      const done = live.observe.seconds - live.observe.remaining;
      $("observe-fill").style.transform = "scaleX(" + Math.min(1, done / live.observe.seconds) + ")";
      $("observe-text").textContent = live.observe.remaining > 0
        ? "Mengamati aplikasi: sisa " + live.observe.remaining + " dari " + live.observe.seconds + " detik"
        : "Pengamatan selesai, mengumpulkan rekaman…";
    } else if (d.stage !== "extract") {
      $("observe").classList.add("hidden");
    }

    if (live.worker_steps && live.worker_steps.length) {
      replaceList($("worker-steps"), live.worker_steps.map((s) => {
        const li = el("li", s.state, s.label);
        if (s.detail) li.appendChild(el("div", "small muted break", s.detail));
        return li;
      }), "");
    } else if (d.static_only) {
      replaceList($("worker-steps"), [], "Mode statis: aplikasi tidak dijalankan.");
    }

    const counts = live.action_counts || {};
    $("action-counts").replaceChildren(...Object.keys(counts).map((k) => el("span", "chip", (CAT[k] || k) + ": " + counts[k])));
    if (live.actions) {
      replaceList($("feed"), live.actions.map((a) => {
        const li = el("li", "c-" + a.cat);
        li.appendChild(el("span", "t", a.ts));
        li.appendChild(document.createTextNode(a.text));
        if (a.n > 1) li.appendChild(el("span", "x", "×" + a.n));
        return li;
      }), d.stage === "extract" ? "Menunggu aplikasi berjalan…" : "Belum ada aksi yang terekam.");
    }
    if (live.dns && live.dns.recent) {
      replaceList($("dnslist"), live.dns.recent.map((q) => el("li", q.os ? "os" : "", q.name)), "Belum ada.");
    }

    if (d.log_tail && d.log_tail.join("\n") !== (last.log || "")) {
      last.log = d.log_tail.join("\n");
      $("log").textContent = last.log;
    }

    if (d.status === "error") {
      $("job-error").textContent = "Analisis gagal: " + (d.error || "lihat log teknis di bawah.");
      $("job-error").classList.remove("hidden");
    }
    if (d.status === "done" && d.case_url) {
      if (d.message === "kasus ini sudah pernah dianalisis") {
        $("existing-link").href = d.case_url;
        $("job-existing").classList.remove("hidden");
      } else {
        $("done-box").classList.remove("hidden");
        $("done-link").href = d.case_url;
        $("done-msg").textContent = d.message === "selesai" ? "Membuka hasil…" : d.message;
        if (!redirected && d.message === "selesai") {
          redirected = true;
          setTimeout(() => { window.location.href = d.case_url; }, 2500);
        }
      }
    }
    return d.status === "done" || d.status === "error";
  }

  async function poll() {
    try {
      const r = await fetch("/api/job/" + encodeURIComponent(jobId), { cache: "no-store" });
      if (r.ok) {
        const finished = render(await r.json());
        if (finished) { clearInterval(timer); return; }
      }
    } catch (e) { /* server sibuk: coba lagi di putaran berikut */ }
  }
  poll();
  timer = setInterval(poll, 1000);
})();
