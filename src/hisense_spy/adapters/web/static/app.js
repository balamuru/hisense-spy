"use strict";

function fmtBytes(n) {
  const num = Number(n || 0);
  const units = ["B", "KB", "MB", "GB"];
  let val = num;
  for (let i = 0; i < units.length; i++) {
    if (val < 1024 || i === units.length - 1) {
      return i === 0 ? `${Math.round(val)} B` : `${val.toFixed(2)} ${units[i]}`;
    }
    val /= 1024;
  }
  return `${num} B`;
}

function escapeHtml(s) {
  return String(s ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function renderStatus(st) {
  const pAdb = document.getElementById("pill-adb");
  const pPow = document.getElementById("pill-power");
  const pApp = document.getElementById("pill-app");
  if (!st) {
    pAdb.textContent = "ADB: Waiting…";
    return;
  }
  const ok = Boolean(st.adb_connected);
  pAdb.textContent = ok ? "ADB: Connected" : "ADB: Disconnected";
  pAdb.className = `pill ${ok ? "pill-ok" : "pill-danger"}`;

  const wake = st.wakefulness || "Unknown";
  pPow.textContent = `Power: ${wake}`;
  pPow.className = `pill ${wake === "Awake" ? "pill-ok" : "pill-warn"}`;

  pApp.textContent = `App: ${st.active_package || "none"}`;
}

async function fetchJson(url) {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`${url} -> HTTP ${res.status}`);
  return res.json();
}

async function refreshAll() {
  const cat = document.getElementById("cat-filter").value;
  const talkersUrl = cat ? `/api/talkers?hours=24&category=${encodeURIComponent(cat)}` : "/api/talkers?hours=24";

  const [overview, talkers, leaks, sockets, auditData] = await Promise.all([
    fetchJson("/api/overview?hours=24"),
    fetchJson(talkersUrl),
    fetchJson("/api/standby-leaks?hours=24"),
    fetchJson("/api/sockets"),
    fetchJson("/api/audit"),
  ]);

  renderStatus(overview.status);

  const sum = overview.summary || {};
  document.getElementById("m-tx").textContent = fmtBytes(sum.total_tx_bytes);
  document.getElementById("m-rx").textContent = fmtBytes(sum.total_rx_bytes);
  document.getElementById("m-leaks").textContent = `${fmtBytes(sum.standby_leak_tx_bytes)} (${sum.standby_leak_packages || 0} pkgs)`;
  document.getElementById("m-sockets").textContent = `${sum.active_sockets || 0} / ${sum.dns_bypass_sockets || 0} bypass`;
  document.getElementById("m-flags-sub").textContent = `High-risk privacy flags: ${sum.high_risk_flags || 0}`;

  // Standby leaks
  const tbLeaks = document.getElementById("tbody-leaks");
  if (!leaks.items.length) {
    tbLeaks.innerHTML = '<tr><td colspan="5" class="muted">No standby TX leaks recorded in the last 24h yet.</td></tr>';
  } else {
    tbLeaks.innerHTML = leaks.items
      .map(
        (r) => `<tr>
          <th>${escapeHtml(r.primary_label)} <span class="muted mono">(${r.uid})</span></th>
          <td><span class="badge badge-${escapeHtml(r.category)}">${escapeHtml(r.category)}</span></td>
          <td class="mono">${fmtBytes(r.standby_tx_bytes)}</td>
          <td class="mono">${fmtBytes(r.standby_rx_bytes)}</td>
          <td class="mono">${r.leak_events}</td>
        </tr>`
      )
      .join("");
  }

  // Top talkers
  const tbTalkers = document.getElementById("tbody-talkers");
  if (!talkers.items.length) {
    tbTalkers.innerHTML = '<tr><td colspan="5" class="muted">No traffic samples recorded yet.</td></tr>';
  } else {
    tbTalkers.innerHTML = talkers.items
      .slice(0, 25)
      .map(
        (r) => `<tr>
          <th>${escapeHtml(r.primary_label)} <span class="muted mono">(${r.uid})</span></th>
          <td><span class="badge badge-${escapeHtml(r.category)}">${escapeHtml(r.category)}</span></td>
          <td class="mono">${fmtBytes(r.tx_bytes)}</td>
          <td class="mono">${fmtBytes(r.rx_bytes)}</td>
          <td class="mono">${fmtBytes(r.standby_tx_bytes)}</td>
        </tr>`
      )
      .join("");
  }

  // Live sockets
  const tbSockets = document.getElementById("tbody-sockets");
  if (!sockets.items.length) {
    tbSockets.innerHTML = '<tr><td colspan="5" class="muted">No active non-listening sockets recorded.</td></tr>';
  } else {
    tbSockets.innerHTML = sockets.items
      .slice(0, 60)
      .map(
        (s) => `<tr>
          <th>${escapeHtml(s.primary_label || `uid_${s.uid}`)} <span class="muted mono">(${s.uid})</span></th>
          <td><span class="badge badge-${escapeHtml(s.scope)}">${escapeHtml(s.scope)}</span></td>
          <td class="mono">${escapeHtml(s.proto)} ${escapeHtml(s.state)}</td>
          <td class="mono">${escapeHtml(s.remote_ip)}:${s.remote_port}</td>
          <td class="mono muted">${escapeHtml(s.rdns || "—")}</td>
        </tr>`
      )
      .join("");
  }

  // Privacy audit
  const tbAudit = document.getElementById("tbody-audit");
  const audit = auditData.audit;
  if (!audit) {
    tbAudit.innerHTML = '<tr><td colspan="4" class="muted">Waiting for initial privacy audit…</td></tr>';
  } else {
    document.getElementById("audit-meta").textContent =
      `Packages: ${audit.total_packages} | Vendor: ${(audit.vendor_packages || []).length} | DNS: ${(audit.dns_addresses || []).join(", ")}`;
    tbAudit.innerHTML = (audit.flags || [])
      .map(
        (f) => `<tr>
          <th class="mono">${escapeHtml(f.namespace)}.${escapeHtml(f.key)}</th>
          <td><span class="badge badge-${escapeHtml(f.risk)}">${escapeHtml(f.risk)}</span></td>
          <td class="mono">${escapeHtml(f.value)}</td>
          <td>${escapeHtml(f.note)}</td>
        </tr>`
      )
      .join("");
  }
}

function connectStream() {
  const es = new EventSource("/api/stream");
  es.addEventListener("snapshot", () => {
    refreshAll().catch(console.error);
  });
  es.addEventListener("audit", () => {
    refreshAll().catch(console.error);
  });
}

document.getElementById("btn-refresh").addEventListener("click", () => {
  refreshAll().catch(console.error);
});
document.getElementById("cat-filter").addEventListener("change", () => {
  refreshAll().catch(console.error);
});

refreshAll().catch(console.error);
connectStream();
