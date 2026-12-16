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
  const hours = document.getElementById("window-select").value || "24";
  const cat = document.getElementById("cat-filter").value;
  const dnsCat = document.getElementById("dns-cat-filter").value;
  const showLan = document.getElementById("chk-show-lan").checked;

  document.getElementById("link-export-md").href = `/api/report?hours=${encodeURIComponent(hours)}&format=markdown`;
  document.getElementById("link-export-json").href = `/api/report?hours=${encodeURIComponent(hours)}&format=json`;

  const talkersUrl = cat
    ? `/api/talkers?hours=${encodeURIComponent(hours)}&category=${encodeURIComponent(cat)}`
    : `/api/talkers?hours=${encodeURIComponent(hours)}`;
  const dnsUrl = dnsCat
    ? `/api/dns?hours=${encodeURIComponent(hours)}&category=${encodeURIComponent(dnsCat)}`
    : `/api/dns?hours=${encodeURIComponent(hours)}`;
  const socketsUrl = showLan ? "/api/sockets?wan_only=false" : "/api/sockets?wan_only=true";

  const [overview, insightsData, talkers, leaks, sockets, dnsData, auditData] = await Promise.all([
    fetchJson(`/api/overview?hours=${encodeURIComponent(hours)}`),
    fetchJson(`/api/insights?hours=${encodeURIComponent(hours)}`),
    fetchJson(talkersUrl),
    fetchJson(`/api/standby-leaks?hours=${encodeURIComponent(hours)}`),
    fetchJson(socketsUrl),
    fetchJson(dnsUrl),
    fetchJson("/api/audit"),
  ]);

  renderStatus(overview.status);

  const sum = overview.summary || {};
  const samples = overview.samples || {};
  document.getElementById("m-alerts").textContent = `${sum.high_alerts || 0} High / ${sum.total_alerts || 0} Total`;
  document.getElementById("m-alerts-sub").textContent = `High-risk audit flags: ${sum.high_risk_flags || 0}`;
  document.getElementById("m-tx").textContent = fmtBytes(sum.total_tx_bytes);
  document.getElementById("m-rx").textContent = `RX: ${fmtBytes(sum.total_rx_bytes)} (${hours}h)`;
  document.getElementById("m-leaks").textContent = `${fmtBytes(sum.standby_leak_tx_bytes)} (${sum.standby_leak_packages || 0} pkgs)`;
  document.getElementById("m-leaks-sub").textContent = `Coverage: ${samples.awake || 0} Awake / ${samples.standby || 0} Standby polls`;
  document.getElementById("m-sockets").textContent = `${sum.wan_sockets || 0} WAN / ${sum.dns_bypass_sockets || 0} bypass`;
  document.getElementById("m-dns-sub").textContent = `DNS logged (${hours}h): ${sum.dns_queries || 0} queries (${sum.dns_domains || 0} domains)`;

  // Actionable Insights & Alerts
  const insightsEl = document.getElementById("insights-list");
  const insights = insightsData.items || [];
  if (!insights.length) {
    insightsEl.innerHTML = '<p class="muted">No active privacy or standby alerts detected.</p>';
  } else {
    insightsEl.innerHTML = insights
      .map(
        (i) => `<article class="insight-card insight-${escapeHtml(i.severity)}">
          <div class="insight-header">
            <h3 class="insight-title">${escapeHtml(i.title)}</h3>
            <span class="badge badge-${escapeHtml(i.severity)}">${escapeHtml(i.severity)}</span>
          </div>
          <p class="insight-summary">${escapeHtml(i.summary)}</p>
          <p class="insight-evidence mono">${escapeHtml(i.evidence)}</p>
          <p class="insight-rec"><strong>Action:</strong> ${escapeHtml(i.recommendation)}</p>
        </article>`
      )
      .join("");
  }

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

  // Live sockets (WAN-focused by default, with cloud owner + matched DNS domain)
  const tbSockets = document.getElementById("tbody-sockets");
  if (!sockets.items.length) {
    tbSockets.innerHTML = '<tr><td colspan="5" class="muted">No external WAN sockets active right now.</td></tr>';
  } else {
    tbSockets.innerHTML = sockets.items
      .slice(0, 60)
      .map((s) => {
        const ownerParts = [];
        if (s.matched_domain) ownerParts.push(s.matched_domain);
        if (s.ip_owner) ownerParts.push(s.ip_owner);
        else if (s.rdns) ownerParts.push(s.rdns);
        const ownerText = ownerParts.join(" · ") || "—";
        return `<tr>
          <th>${escapeHtml(s.primary_label || `uid_${s.uid}`)} <span class="muted mono">(${s.uid})</span></th>
          <td><span class="badge badge-${escapeHtml(s.scope)}">${escapeHtml(s.scope)}</span></td>
          <td class="mono">${escapeHtml(ownerText)}</td>
          <td class="mono">${escapeHtml(s.proto)} ${escapeHtml(s.state)}</td>
          <td class="mono muted">${escapeHtml(s.remote_ip)}:${s.remote_port}</td>
        </tr>`;
      })
      .join("");
  }

  // DNS Domain Activity
  const tbDns = document.getElementById("tbody-dns");
  const dnsItems = dnsData.summary || [];
  if (!dnsItems.length) {
    tbDns.innerHTML =
      '<tr><td colspan="5" class="muted">No DNS queries logged yet. Run <code>hisense-spy run --dns-port 53</code> (or set <code>ENABLE_DNS_PROXY=true</code> on Raspberry Pi) and point TV DNS to this host to correlate IPs with exact domains.</td></tr>';
  } else {
    tbDns.innerHTML = dnsItems
      .slice(0, 50)
      .map(
        (d) => `<tr>
          <th class="mono">${escapeHtml(d.domain)}</th>
          <td><span class="badge badge-${escapeHtml(d.domain_category)}">${escapeHtml(d.domain_category)}</span></td>
          <td class="mono">${d.query_count}</td>
          <td class="mono">${d.unique_ips}</td>
          <td class="mono">${escapeHtml(d.last_status)}</td>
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
document.getElementById("window-select").addEventListener("change", () => {
  refreshAll().catch(console.error);
});
document.getElementById("cat-filter").addEventListener("change", () => {
  refreshAll().catch(console.error);
});
document.getElementById("dns-cat-filter").addEventListener("change", () => {
  refreshAll().catch(console.error);
});
document.getElementById("chk-show-lan").addEventListener("change", () => {
  refreshAll().catch(console.error);
});

refreshAll().catch(console.error);
connectStream();
