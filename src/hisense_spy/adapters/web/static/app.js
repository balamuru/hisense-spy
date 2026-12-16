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

function fmtCount(n) {
  const num = Number(n || 0);
  if (num >= 1_000_000) return `${(num / 1_000_000).toFixed(2)}M`;
  if (num >= 1_000) return `${(num / 1_000).toFixed(1)}K`;
  return `${Math.round(num)}`;
}

function fmtHour(epochSec) {
  const d = new Date(Number(epochSec) * 1000);
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
}

function renderInlineSparkline(values) {
  if (!values || values.length < 2) return '<span class="muted">—</span>';
  const max = Math.max(...values, 1);
  const w = 72;
  const h = 18;
  const pts = values
    .map((v, idx) => {
      const x = (idx / (values.length - 1)) * (w - 2) + 1;
      const y = h - 2 - (Number(v || 0) / max) * (h - 4);
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .join(" ");
  return `<svg class="spark-svg" viewBox="0 0 ${w} ${h}" aria-hidden="true">
    <polyline fill="none" stroke="var(--accent)" stroke-width="1.6" points="${pts}" />
  </svg>`;
}

let lastTrendTimeseries = [];
let lastStandbyIntervals = [];
let lastDebloatData = null;

function copyTextFallback(text) {
  if (navigator.clipboard && window.isSecureContext) {
    return navigator.clipboard.writeText(text);
  }
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.style.position = "fixed";
  ta.style.opacity = "0";
  document.body.appendChild(ta);
  ta.select();
  try {
    document.execCommand("copy");
  } finally {
    document.body.removeChild(ta);
  }
  return Promise.resolve();
}

function renderDebloatTable(debloatData) {
  const sumEl = document.getElementById("debloat-summary");
  const discEl = document.getElementById("debloat-disclaimer");
  const tbody = document.getElementById("tbody-debloat");
  if (!tbody || !debloatData) return;

  if (discEl && debloatData.disclaimer) {
    discEl.textContent = debloatData.disclaimer;
  }

  const s = debloatData.summary || {};
  if (sumEl) {
    sumEl.innerHTML = [
      `<span class="pill">Actionable: ${s.actionable || 0}</span>`,
      `<span class="pill pill-ok">Safe: ${s.safe || 0}</span>`,
      `<span class="pill pill-warn">Caution: ${s.caution || 0}</span>`,
      `<span class="pill pill-ok">Already Applied: ${s.applied || 0}</span>`,
      `<span class="pill">Keep Enabled: ${s.protected || 0}</span>`,
    ].join("");
  }

  const actionFilter = document.getElementById("debloat-action-filter")?.value || "";
  const safetyFilter = document.getElementById("debloat-safety-filter")?.value || "";

  const items = (debloatData.items || []).filter((item) => {
    if (actionFilter && item.action !== actionFilter) return false;
    if (safetyFilter && item.safety !== safetyFilter) return false;
    return true;
  });

  if (!items.length) {
    tbody.innerHTML = '<tr><td colspan="7" class="muted">No recommendations match the selected filter.</td></tr>';
    return;
  }

  const safetyRank = { safe: 3, caution: 2, keep: 1 };
  const statusRank = { recommended: 3, applied: 2, protected: 1 };

  tbody.innerHTML = items
    .map((r) => {
      const undoHtml = r.undo_command
        ? `<div class="cmd-undo"><strong>Undo:</strong> <span class="mono">${escapeHtml(r.undo_command)}</span></div>`
        : "";
      return `<tr>
        <th data-value="${escapeHtml(r.title)} ${escapeHtml(r.target)}">
          <div>${escapeHtml(r.title)}</div>
          <div class="muted mono">${escapeHtml(r.target)}</div>
        </th>
        <td data-value="${escapeHtml(r.action)}"><span class="badge badge-${escapeHtml(r.action)}">${escapeHtml(r.action)}</span></td>
        <td data-value="${safetyRank[r.safety] ?? 0}"><span class="badge badge-${escapeHtml(r.safety)}">${escapeHtml(r.safety)}</span></td>
        <td data-value="${escapeHtml(r.impact)}">${escapeHtml(r.impact)}</td>
        <td data-value="${statusRank[r.status] ?? 0}"><span class="badge badge-${escapeHtml(r.status)}">${escapeHtml(r.status)}</span></td>
        <td class="debloat-why">
          <div>${escapeHtml(r.reason)}</div>
          <div class="debloat-evidence mono">${escapeHtml(r.evidence)}</div>
        </td>
        <td class="debloat-cmd">
          <div class="cmd-row">
            <code class="cmd-code mono">${escapeHtml(r.command)}</code>
            <button type="button" class="btn-copy" data-cmd="${escapeHtml(r.command)}">Copy</button>
          </div>
          ${undoHtml}
        </td>
      </tr>`;
    })
    .join("");
  reapplyActiveSort("tbl-debloat");
}

function renderTrendChart(timeseries, standbyIntervals, metric) {
  const el = document.getElementById("trend-chart");
  const meta = document.getElementById("trend-meta");
  if (!timeseries || timeseries.length < 2) {
    el.innerHTML = '<p class="muted">Not enough hourly buckets to plot yet.</p>';
    meta.textContent = "";
    return;
  }

  const isBytes = metric.endsWith("_bytes");
  const fmt = isBytes ? fmtBytes : fmtCount;
  const vals = timeseries.map((b) => Number(b[metric] || 0));
  const epochs = timeseries.map((b) => Number(b.bucket_start_epoch || 0));
  const minEp = epochs[0];
  const maxEp = epochs[epochs.length - 1] || minEp + 3600;
  const spanEp = Math.max(3600, maxEp - minEp);
  const maxVal = Math.max(...vals, 1);

  const W = 860;
  const H = 190;
  const padL = 74;
  const padR = 16;
  const padT = 14;
  const padB = 26;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;

  const xOf = (ep) => padL + ((ep - minEp) / spanEp) * plotW;
  const yOf = (v) => padT + plotH - (v / maxVal) * plotH;

  const standbySvg = (standbyIntervals || [])
    .map(([s, e]) => {
      const cs = Math.max(minEp, Number(s || 0));
      const ce = Math.min(maxEp, Math.max(Number(e || 0), Number(s || 0) + 60));
      if (ce <= cs) return "";
      const x1 = xOf(cs);
      const w = Math.max(3, xOf(ce) - x1);
      return `<rect x="${x1.toFixed(1)}" y="${padT}" width="${w.toFixed(1)}" height="${plotH}" fill="var(--warn)" opacity="0.18"><title>TV Standby window</title></rect>`;
    })
    .join("");

  const coords = timeseries.map((b, i) => [xOf(epochs[i]), yOf(vals[i])]);
  const linePts = coords.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(" ");
  const areaPts = `${padL},${padT + plotH} ${linePts} ${coords[coords.length - 1][0].toFixed(1)},${padT + plotH}`;

  const dotsSvg = timeseries
    .map((b, i) => {
      const [x, y] = coords[i];
      const lbl = `${fmtHour(epochs[i])}: ${fmt(vals[i])}`;
      return `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="3.2" fill="var(--accent)"><title>${escapeHtml(lbl)}</title></circle>`;
    })
    .join("");

  const midEp = minEp + spanEp / 2;
  el.innerHTML = `<svg class="trend-svg" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">
    <line x1="${padL}" y1="${padT}" x2="${W - padR}" y2="${padT}" stroke="var(--border)" stroke-dasharray="3,3" />
    <line x1="${padL}" y1="${padT + plotH / 2}" x2="${W - padR}" y2="${padT + plotH / 2}" stroke="var(--border)" stroke-dasharray="3,3" />
    <line x1="${padL}" y1="${padT + plotH}" x2="${W - padR}" y2="${padT + plotH}" stroke="var(--border)" />
    ${standbySvg}
    <polygon points="${areaPts}" fill="var(--accent)" opacity="0.14" />
    <polyline fill="none" stroke="var(--accent)" stroke-width="2.2" points="${linePts}" />
    ${dotsSvg}
    <text x="${padL - 8}" y="${padT + 4}" text-anchor="end" font-size="11" fill="var(--muted)">${escapeHtml(fmt(maxVal))}</text>
    <text x="${padL - 8}" y="${padT + plotH / 2 + 4}" text-anchor="end" font-size="11" fill="var(--muted)">${escapeHtml(fmt(maxVal / 2))}</text>
    <text x="${padL - 8}" y="${padT + plotH + 4}" text-anchor="end" font-size="11" fill="var(--muted)">0</text>
    <text x="${padL}" y="${H - 6}" text-anchor="start" font-size="11" fill="var(--muted)">${escapeHtml(fmtHour(minEp))}</text>
    <text x="${padL + plotW / 2}" y="${H - 6}" text-anchor="middle" font-size="11" fill="var(--muted)">${escapeHtml(fmtHour(midEp))}</text>
    <text x="${W - padR}" y="${H - 6}" text-anchor="end" font-size="11" fill="var(--muted)">${escapeHtml(fmtHour(maxEp))}</text>
  </svg>`;

  const totalVal = vals.reduce((a, b) => a + b, 0);
  const avgVal = totalVal / vals.length;
  meta.textContent = `Buckets: ${timeseries.length} hourly | Total: ${fmt(totalVal)} | Peak: ${fmt(maxVal)}/hr | Avg: ${fmt(avgVal)}/hr`;
}

function renderCategoryBars(categories, elementId, metricKey, suffix) {
  const el = document.getElementById(elementId);
  if (!el) return;
  const entries = Object.entries(categories || {})
    .map(([cat, v]) => ({
      cat,
      val: Number(v[metricKey] || 0),
      tx: Number(v.tx_bytes || 0),
      rx: Number(v.rx_bytes || 0),
    }))
    .sort((a, b) => b.val - a.val);
  if (!entries.length) {
    el.innerHTML = '<p class="muted">No category traffic data yet.</p>';
    return;
  }
  const maxVal = Math.max(...entries.map((e) => e.val), 1);
  el.innerHTML = entries
    .map((e) => {
      const pct = e.val > 0 ? Math.max(2, (e.val / maxVal) * 100) : 0;
      return `<div class="cat-bar-row">
        <span class="badge badge-${escapeHtml(e.cat)}">${escapeHtml(e.cat)}</span>
        <div class="cat-bar-track" title="TX: ${fmtBytes(e.tx)} / RX: ${fmtBytes(e.rx)}">
          <div class="cat-bar-fill cat-${escapeHtml(e.cat)}" style="width: ${pct.toFixed(1)}%"></div>
        </div>
        <span class="mono">${fmtBytes(e.val)} ${suffix}</span>
      </div>`;
    })
    .join("");
}

const sortCollator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });

function sortTableRows(table, th, direction, { announce = true } = {}) {
  const tbody = table.tBodies[0];
  if (!tbody) return;
  const dataRows = Array.from(tbody.rows).filter((r) => r.cells.length > 1);
  if (!dataRows.length) return;

  const colIdx = th.cellIndex;
  const type = th.dataset.type || "text";
  const factor = direction === "ascending" ? 1 : -1;

  const keyed = dataRows.map((row) => {
    const cell = row.cells[colIdx];
    const raw = cell ? (cell.dataset.value ?? cell.textContent.trim()) : "";
    return { row, key: type === "number" ? Number(raw || 0) : String(raw) };
  });

  keyed.sort((a, b) =>
    factor * (type === "number" ? a.key - b.key : sortCollator.compare(a.key, b.key))
  );

  // Move existing <tr> nodes without rebuilding tbody (preserves identity & state)
  for (const { row } of keyed) {
    if (typeof tbody.moveBefore === "function") {
      tbody.moveBefore(row, null);
    } else {
      tbody.appendChild(row);
    }
  }

  if (announce) {
    const statusEl = document.getElementById("sort-status");
    const btn = th.querySelector("button");
    if (statusEl && btn) {
      statusEl.textContent = `Sorted by ${btn.textContent.trim()}, ${direction}, ${keyed.length} rows`;
    }
  }
}

function reapplyActiveSort(tableId) {
  const table = document.getElementById(tableId);
  if (!table || !table.tHead) return;
  const activeTh = table.tHead.querySelector("th[aria-sort]");
  if (!activeTh) return;
  const dir = activeTh.getAttribute("aria-sort");
  if (dir === "ascending" || dir === "descending") {
    sortTableRows(table, activeTh, dir, { announce: false });
  }
}

function initSortableTables() {
  const tables = Array.from(document.querySelectorAll("table.sortable-table"));
  const hasInvoker = "commandForElement" in HTMLButtonElement.prototype;

  for (const table of tables) {
    function handleSortButton(button) {
      const th = button.closest("th");
      if (!th || !table.tHead) return;
      const cur = th.getAttribute("aria-sort");
      const nextDir = cur
        ? cur === "ascending"
          ? "descending"
          : "ascending"
        : th.dataset.type === "number"
          ? "descending"
          : "ascending";
      for (const header of table.tHead.rows[0].cells) {
        header.removeAttribute("aria-sort");
      }
      th.setAttribute("aria-sort", nextDir);
      sortTableRows(table, th, nextDir, { announce: true });
    }

    table.addEventListener("command", (event) => {
      if (event.command === "--sort" && event.source) {
        handleSortButton(event.source);
      }
    });

    // Only attach click listener when browser lacks Invoker Commands (prevents double-sorting)
    if (!hasInvoker && table.tHead) {
      for (const btn of table.tHead.querySelectorAll('button[command="--sort"]')) {
        btn.addEventListener("click", () => handleSortButton(btn));
      }
    }
  }
}

function initTabs() {
  const container = document.getElementById("dashboard-tabs");
  if (!container) return;
  const tabs = Array.from(container.querySelectorAll('[role="tab"]'));
  const panels = Array.from(container.querySelectorAll('[role="tabpanel"]'));

  function selectTab(targetTab, { moveFocus = false } = {}) {
    for (const t of tabs) {
      const active = t === targetTab;
      t.setAttribute("aria-selected", active ? "true" : "false");
      t.tabIndex = active ? 0 : -1;
      t.toggleAttribute("focusgroupstart", active);
    }
    for (const p of panels) {
      const active = p.getAttribute("aria-labelledby") === targetTab.id;
      if (active) {
        p.removeAttribute("hidden");
        p.tabIndex = 0;
      } else {
        p.setAttribute("hidden", "until-found");
        p.removeAttribute("tabindex");
      }
    }
    targetTab.scrollIntoView({ block: "nearest", inline: "nearest" });
    if (moveFocus) targetTab.focus();
  }

  for (const t of tabs) {
    t.addEventListener("click", () => selectTab(t));
    t.addEventListener("keydown", (ev) => {
      const idx = tabs.indexOf(t);
      if (ev.key === "ArrowRight") {
        ev.preventDefault();
        selectTab(tabs[(idx + 1) % tabs.length], { moveFocus: true });
      } else if (ev.key === "ArrowLeft") {
        ev.preventDefault();
        selectTab(tabs[(idx - 1 + tabs.length) % tabs.length], { moveFocus: true });
      } else if (ev.key === "Home") {
        ev.preventDefault();
        selectTab(tabs[0], { moveFocus: true });
      } else if (ev.key === "End") {
        ev.preventDefault();
        selectTab(tabs[tabs.length - 1], { moveFocus: true });
      }
    });
  }

  // Sync tab selection when browser Find-in-Page matches hidden="until-found" content
  for (const p of panels) {
    p.addEventListener("beforematch", () => {
      const ownerId = p.getAttribute("aria-labelledby");
      const owner = tabs.find((t) => t.id === ownerId);
      if (owner) selectTab(owner);
    });
  }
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

  const [overview, talkers, leaks, sockets, dnsData, auditData, debloatData] = await Promise.all([
    fetchJson(`/api/overview?hours=${encodeURIComponent(hours)}`),
    fetchJson(talkersUrl),
    fetchJson(`/api/standby-leaks?hours=${encodeURIComponent(hours)}`),
    fetchJson(socketsUrl),
    fetchJson(dnsUrl),
    fetchJson("/api/audit"),
    fetchJson(`/api/debloat?hours=${encodeURIComponent(hours)}`),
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

  const metric = document.getElementById("trend-metric").value || "tx_bytes";
  lastTrendTimeseries = overview.timeseries || [];
  lastStandbyIntervals = overview.standby_intervals || [];
  renderTrendChart(lastTrendTimeseries, lastStandbyIntervals, metric);
  renderCategoryBars(overview.categories || {}, "category-bars-tx", "tx_bytes", "TX");
  renderCategoryBars(overview.categories || {}, "category-bars-rx", "rx_bytes", "RX");

  // Actionable Insights & Alerts (included in /api/overview to avoid duplicate queries)
  const insightsEl = document.getElementById("insights-list");
  const insights = overview.insights || [];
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
    tbLeaks.innerHTML = '<tr><td colspan="5" class="muted">No standby TX leaks recorded in this window yet.</td></tr>';
  } else {
    tbLeaks.innerHTML = leaks.items
      .map(
        (r) => `<tr>
          <th data-value="${escapeHtml(r.primary_label)}">${escapeHtml(r.primary_label)} <span class="muted mono">(${r.uid})</span></th>
          <td data-value="${escapeHtml(r.category)}"><span class="badge badge-${escapeHtml(r.category)}">${escapeHtml(r.category)}</span></td>
          <td class="mono" data-value="${Number(r.standby_tx_bytes || 0)}">${fmtBytes(r.standby_tx_bytes)}</td>
          <td class="mono" data-value="${Number(r.standby_rx_bytes || 0)}">${fmtBytes(r.standby_rx_bytes)}</td>
          <td class="mono" data-value="${Number(r.leak_events || 0)}">${r.leak_events}</td>
        </tr>`
      )
      .join("");
    reapplyActiveSort("tbl-leaks");
  }

  // Live sockets (WAN-focused by default, with cloud owner + matched DNS domain)
  const tbSockets = document.getElementById("tbody-sockets");
  if (!sockets.items.length) {
    tbSockets.innerHTML = '<tr><td colspan="5" class="muted">No external WAN sockets active right now.</td></tr>';
  } else {
    tbSockets.innerHTML = sockets.items
      .slice(0, 60)
      .map((s) => {
        const domain = s.matched_domain || s.rdns || "";
        const owner = s.ip_owner || "";
        const sortKey = [domain, owner].filter(Boolean).join(" ") || "—";
        const domainHtml = domain
          ? `<div>${escapeHtml(domain)}</div>${
              owner && owner !== "External WAN"
                ? `<div class="muted">${escapeHtml(owner)}</div>`
                : ""
            }`
          : escapeHtml(owner || "—");
        const pkgLabel = s.primary_label || `uid_${s.uid}`;
        return `<tr>
          <th data-value="${escapeHtml(pkgLabel)}">${escapeHtml(pkgLabel)} <span class="muted mono">(${s.uid})</span></th>
          <td data-value="${escapeHtml(s.scope)}"><span class="badge badge-${escapeHtml(s.scope)}">${escapeHtml(s.scope)}</span></td>
          <td class="mono" data-value="${escapeHtml(sortKey)}">${domainHtml}</td>
          <td class="mono" data-value="${escapeHtml(s.proto)} ${escapeHtml(s.state)}">${escapeHtml(s.proto)} ${escapeHtml(s.state)}</td>
          <td class="mono muted" data-value="${escapeHtml(s.remote_ip)}:${s.remote_port}">${escapeHtml(s.remote_ip)}:${s.remote_port}</td>
        </tr>`;
      })
      .join("");
    reapplyActiveSort("tbl-sockets");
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
          <th class="mono" data-value="${escapeHtml(d.domain)}">${escapeHtml(d.domain)}</th>
          <td data-value="${escapeHtml(d.domain_category)}"><span class="badge badge-${escapeHtml(d.domain_category)}">${escapeHtml(d.domain_category)}</span></td>
          <td class="mono" data-value="${Number(d.query_count || 0)}">${d.query_count}</td>
          <td class="mono" data-value="${Number(d.unique_ips || 0)}">${d.unique_ips}</td>
          <td class="mono" data-value="${escapeHtml(d.last_status)}">${escapeHtml(d.last_status)}</td>
        </tr>`
      )
      .join("");
    reapplyActiveSort("tbl-dns");
  }

  // Top talkers
  const tbTalkers = document.getElementById("tbody-talkers");
  if (!talkers.items.length) {
    tbTalkers.innerHTML = '<tr><td colspan="6" class="muted">No traffic samples recorded yet.</td></tr>';
  } else {
    tbTalkers.innerHTML = talkers.items
      .slice(0, 25)
      .map(
        (r) => `<tr>
          <th data-value="${escapeHtml(r.primary_label)}">${escapeHtml(r.primary_label)} <span class="muted mono">(${r.uid})</span></th>
          <td data-value="${escapeHtml(r.category)}"><span class="badge badge-${escapeHtml(r.category)}">${escapeHtml(r.category)}</span></td>
          <td>${renderInlineSparkline(r.tx_series)}</td>
          <td class="mono" data-value="${Number(r.tx_bytes || 0)}">${fmtBytes(r.tx_bytes)}</td>
          <td class="mono" data-value="${Number(r.rx_bytes || 0)}">${fmtBytes(r.rx_bytes)}</td>
          <td class="mono" data-value="${Number(r.standby_tx_bytes || 0)}">${fmtBytes(r.standby_tx_bytes)}</td>
        </tr>`
      )
      .join("");
    reapplyActiveSort("tbl-talkers");
  }

  // Privacy audit
  const tbAudit = document.getElementById("tbody-audit");
  const audit = auditData.audit;
  if (!audit) {
    tbAudit.innerHTML = '<tr><td colspan="4" class="muted">Waiting for initial privacy audit…</td></tr>';
  } else {
    const riskRank = { high: 3, medium: 2, info: 1, low: 0 };
    document.getElementById("audit-meta").textContent =
      `Packages: ${audit.total_packages} | Vendor: ${(audit.vendor_packages || []).length} | DNS: ${(audit.dns_addresses || []).join(", ")}`;
    tbAudit.innerHTML = (audit.flags || [])
      .map(
        (f) => `<tr>
          <th class="mono" data-value="${escapeHtml(f.namespace)}.${escapeHtml(f.key)}">${escapeHtml(f.namespace)}.${escapeHtml(f.key)}</th>
          <td data-value="${riskRank[f.risk] ?? 0}"><span class="badge badge-${escapeHtml(f.risk)}">${escapeHtml(f.risk)}</span></td>
          <td class="mono" data-value="${escapeHtml(f.value)}">${escapeHtml(f.value)}</td>
          <td>${escapeHtml(f.note)}</td>
        </tr>`
      )
      .join("");
    reapplyActiveSort("tbl-audit");
  }

  // Debloat & Tune (read-only advisor)
  lastDebloatData = debloatData;
  renderDebloatTable(debloatData);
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
document.getElementById("trend-metric").addEventListener("change", () => {
  const metric = document.getElementById("trend-metric").value || "tx_bytes";
  if (lastTrendTimeseries.length >= 2) {
    renderTrendChart(lastTrendTimeseries, lastStandbyIntervals, metric);
  } else {
    refreshAll().catch(console.error);
  }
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
document.getElementById("debloat-action-filter").addEventListener("change", () => {
  if (lastDebloatData) renderDebloatTable(lastDebloatData);
});
document.getElementById("debloat-safety-filter").addEventListener("change", () => {
  if (lastDebloatData) renderDebloatTable(lastDebloatData);
});
document.getElementById("tbody-debloat").addEventListener("click", (ev) => {
  const btn = ev.target.closest("button.btn-copy");
  if (!btn) return;
  const cmd = btn.dataset.cmd || "";
  if (!cmd) return;
  copyTextFallback(cmd)
    .then(() => {
      const prev = btn.textContent;
      btn.textContent = "Copied";
      setTimeout(() => {
        btn.textContent = prev;
      }, 1400);
    })
    .catch(console.error);
});

initTabs();
initSortableTables();
refreshAll().catch(console.error);
connectStream();
