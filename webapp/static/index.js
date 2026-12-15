// Beranda: tab input, drag & drop file, tombol kirim dinonaktifkan saat mengunggah.
(function () {
  "use strict";
  const tabs = document.querySelectorAll(".tab");
  tabs.forEach((t) => t.addEventListener("click", () => {
    tabs.forEach((x) => { x.classList.toggle("active", x === t); x.setAttribute("aria-selected", x === t); });
    document.querySelectorAll(".tabpane").forEach((p) => p.classList.toggle("active", p.id === "pane-" + t.dataset.tab));
  }));

  const drop = document.getElementById("drop");
  const file = document.getElementById("file");
  const title = document.getElementById("drop-title");
  if (drop && file) {
    const show = () => {
      if (file.files.length) {
        const f = file.files[0];
        title.textContent = f.name + " (" + (f.size / 1048576).toFixed(1) + " MB)";
      }
    };
    file.addEventListener("change", show);
    ["dragenter", "dragover"].forEach((e) => drop.addEventListener(e, (ev) => { ev.preventDefault(); drop.classList.add("over"); }));
    ["dragleave", "drop"].forEach((e) => drop.addEventListener(e, (ev) => { ev.preventDefault(); drop.classList.remove("over"); }));
    drop.addEventListener("drop", (ev) => {
      if (ev.dataTransfer && ev.dataTransfer.files.length) { file.files = ev.dataTransfer.files; show(); }
    });
  }

  document.querySelectorAll("form").forEach((f) => f.addEventListener("submit", () => {
    const b = f.querySelector("button[type=submit]");
    if (b) { b.disabled = true; b.textContent = f.querySelector("input[name=mode][value=upload]") ? "Mengunggah…" : "Memulai…"; }
  }));
})();
