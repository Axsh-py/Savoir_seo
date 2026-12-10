// Savoir SEO dashboard: job progress polling and small form helpers. No inline scripts (strict CSP).
(function () {
  "use strict";
  document.querySelectorAll(".progress > div[data-width]").forEach(function (d) {
    d.style.width = Math.round(parseFloat(d.getAttribute("data-width") || "0") * 100) + "%";
  });
  document.querySelectorAll("[data-job-poll]").forEach(function (box) {
    var url = box.getAttribute("data-job-poll");
    var bar = box.querySelector(".progress > div");
    var stage = box.querySelector("[data-stage]");
    var msg = box.querySelector("[data-message]");
    var status = box.querySelector("[data-status]");
    var tick = function () {
      fetch(url, { credentials: "same-origin", headers: { Accept: "application/json" } })
        .then(function (r) { return r.json(); })
        .then(function (j) {
          if (bar) bar.style.width = Math.round((j.progress || 0) * 100) + "%";
          if (stage) stage.textContent = j.stage || "";
          if (msg) msg.textContent = j.message || "";
          if (status) { status.textContent = j.status; status.className = "pill st-" + j.status; }
          if (j.agents && j.agents.length) {
            var table = document.querySelector("[data-agents]");
            if (!table) { window.location.reload(); return; }  // agents were planned since the page loaded
            j.agents.forEach(function (a) {
              var row = table.querySelector('tr[data-agent="' + a.agent + '"]');
              if (!row) return;
              var pill = row.querySelector("[data-agent-status]");
              var cls = a.status === "completed" ? "succeeded" : (a.status === "skipped" ? "blocked" : a.status);
              if (pill) { pill.textContent = a.status; pill.className = "pill st-" + cls; }
              var fc = row.querySelector("[data-agent-findings]");
              if (fc && a.status === "completed") fc.textContent = a.findings;
              var note = row.querySelector("[data-agent-note]");
              if (note && a.error) note.textContent = a.error;
            });
          }
          if (j.status === "queued" || j.status === "running") { setTimeout(tick, 2000); }
          else { setTimeout(function () { window.location.reload(); }, 800); }
        })
        .catch(function () { setTimeout(tick, 5000); });
    };
    var initial = box.getAttribute("data-status");
    if (initial === "queued" || initial === "running") setTimeout(tick, 1500);
  });
  var all = document.querySelector("[data-select-all]");
  if (all) {
    all.addEventListener("change", function () {
      document.querySelectorAll("input[name=finding_id]").forEach(function (c) { if (!c.disabled) c.checked = all.checked; });
    });
  }
  document.querySelectorAll("form[data-confirm]").forEach(function (f) {
    f.addEventListener("submit", function (e) { if (!window.confirm(f.getAttribute("data-confirm"))) e.preventDefault(); });
  });
})();
