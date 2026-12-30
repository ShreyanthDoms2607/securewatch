/* SecureWatch — SOC Admin Console client logic, Canvas chart & live polling */

(() => {
  const layout = document.querySelector(".app-layout");
  if (!layout) return;

  const CSRF = layout.dataset.csrf || "";
  const state = {
    alertStatus: "ALL",
    logStatus: "ALL",
    logQuery: "",
    timeline: [],
    refreshTimer: null,
  };

  function escapeHtml(value) {
    return String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatTs(iso) {
    if (!iso) return "—";
    return String(iso).replace("T", " ").replace("Z", "");
  }

  function riskColor(score) {
    if (score >= 75) return "#ef4444";
    if (score >= 45) return "#f59e0b";
    return "#00e5a0";
  }

  function showToast(message, isError = false) {
    const container = document.getElementById("toast-container");
    if (!container) return;
    const el = document.createElement("div");
    el.className = `toast${isError ? " error" : ""}`;
    el.textContent = message;
    container.appendChild(el);
    setTimeout(() => el.remove(), 4200);
  }

  async function apiFetch(url, options = {}) {
    const headers = {
      ...(options.headers || {}),
      "X-CSRF-Token": CSRF,
    };
    if (options.body && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }
    const res = await fetch(url, { ...options, headers });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || `Request failed (${res.status})`);
    }
    return data;
  }

  // Tab navigation
  function switchTab(tabName) {
    document.querySelectorAll(".nav-btn[data-tab]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.tab === tabName);
    });
    document.querySelectorAll(".tab-panel").forEach((panel) => {
      panel.classList.toggle("active", panel.id === `tab-${tabName}`);
    });
    if (tabName === "overview") {
      requestAnimationFrame(drawTimelineChart);
    }
  }

  document.querySelectorAll(".nav-btn[data-tab]").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  document.querySelectorAll("[data-switch-tab]").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.switchTab));
  });

  const jumpSimBtn = document.getElementById("btn-jump-sim");
  if (jumpSimBtn) {
    jumpSimBtn.addEventListener("click", () => {
      switchTab("users");
      document.getElementById("simulator-section")?.scrollIntoView({ behavior: "smooth" });
    });
  }

  // -------------------------------------------------------------------------
  // Canvas 24h Stacked Bar Chart (crisp HiDPI, zero external dependencies)
  // -------------------------------------------------------------------------
  function drawTimelineChart() {
    const canvas = document.getElementById("timeline-chart");
    if (!canvas || !canvas.parentElement) return;
    const rect = canvas.parentElement.getBoundingClientRect();
    const width = Math.max(280, Math.floor(rect.width));
    const height = Math.max(180, Math.floor(rect.height));
    const dpr = window.devicePixelRatio || 1;

    canvas.width = width * dpr;
    canvas.height = height * dpr;
    canvas.style.width = `${width}px`;
    canvas.style.height = `${height}px`;

    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, width, height);

    const data = state.timeline || [];
    if (!data.length) return;

    const pad = { top: 14, right: 10, bottom: 28, left: 32 };
    const plotW = width - pad.left - pad.right;
    const plotH = height - pad.top - pad.bottom;

    const maxVal = Math.max(
      4,
      ...data.map((d) => d.success + d.failed + d.blocked)
    );
    const yTicks = 4;

    // Grid lines & Y-axis labels
    ctx.font = "11px JetBrains Mono, monospace";
    ctx.textAlign = "right";
    ctx.textBaseline = "middle";
    for (let i = 0; i <= yTicks; i++) {
      const val = Math.round((maxVal / yTicks) * i);
      const y = pad.top + plotH - (val / maxVal) * plotH;
      ctx.strokeStyle = "rgba(148, 163, 184, 0.1)";
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(pad.left, y);
      ctx.lineTo(width - pad.right, y);
      ctx.stroke();

      ctx.fillStyle = "#64748b";
      ctx.fillText(String(val), pad.left - 8, y);
    }

    // Bars
    const slotW = plotW / data.length;
    const barW = Math.max(4, Math.min(20, slotW * 0.66));

    data.forEach((d, idx) => {
      const x = pad.left + idx * slotW + (slotW - barW) / 2;
      let currentY = pad.top + plotH;

      const segments = [
        { count: d.success, color: "#00e5a0" },
        { count: d.failed, color: "#f59e0b" },
        { count: d.blocked, color: "#ef4444" },
      ];

      segments.forEach((seg) => {
        if (!seg.count) return;
        const h = Math.max(3, (seg.count / maxVal) * plotH);
        ctx.fillStyle = seg.color;
        ctx.beginPath();
        const r = Math.min(3, h / 2, barW / 2);
        ctx.roundRect(x, currentY - h, barW, h - 0.5, [r, r, 0, 0]);
        ctx.fill();
        currentY -= h;
      });

      // X-axis label every 4 hours
      if (idx % 4 === 0 || idx === data.length - 1) {
        ctx.fillStyle = "#64748b";
        ctx.textAlign = "center";
        ctx.textBaseline = "top";
        ctx.fillText(d.label, x + barW / 2, pad.top + plotH + 9);
      }
    });
  }

  window.addEventListener("resize", () => {
    if (document.getElementById("tab-overview")?.classList.contains("active")) {
      drawTimelineChart();
    }
  });

  // -------------------------------------------------------------------------
  // Render helpers
  // -------------------------------------------------------------------------
  function renderAlertCard(alert, compact = false) {
    const canBlock = alert.ip_address && alert.ip_address !== "multiple";
    const statusActions =
      compact
        ? `<button type="button" class="btn btn-ghost btn-sm" data-alert-action="RESOLVED" data-alert-id="${alert.id}">Resolve</button>`
        : `
          ${alert.status === "OPEN" ? `<button type="button" class="btn btn-ghost btn-sm" data-alert-action="ACKNOWLEDGED" data-alert-id="${alert.id}">Ack</button>` : ""}
          ${alert.status !== "RESOLVED" ? `<button type="button" class="btn btn-primary btn-sm" data-alert-action="RESOLVED" data-alert-id="${alert.id}">Resolve</button>` : `<button type="button" class="btn btn-ghost btn-sm" data-alert-action="OPEN" data-alert-id="${alert.id}">Reopen</button>`}
          ${canBlock ? `<button type="button" class="btn btn-danger btn-sm" data-ip-action="block" data-ip="${escapeHtml(alert.ip_address)}">Block IP</button>` : ""}
        `;

    return `
      <div class="alert-card sev-${escapeHtml(alert.severity)}">
        <div style="min-width:0;">
          <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;margin-bottom:4px;">
            <span class="badge badge-${escapeHtml(alert.severity.toLowerCase())}">${escapeHtml(alert.severity)}</span>
            <span class="badge badge-${escapeHtml(alert.status.toLowerCase())}">${escapeHtml(alert.status)}</span>
            <span class="flag-chip">${escapeHtml(alert.alert_type)}</span>
          </div>
          <h4>${escapeHtml(alert.title)}</h4>
          <p>${escapeHtml(alert.description)}</p>
          <div class="alert-meta mono">
            <span>IP: ${escapeHtml(alert.ip_address || "N/A")}</span>
            <span>User: ${escapeHtml(alert.username || "N/A")}</span>
            <span>Risk: ${escapeHtml(alert.risk_score)}/100</span>
            <span>${escapeHtml(formatTs(alert.created_at))}</span>
          </div>
        </div>
        <div class="alert-actions">${statusActions}</div>
      </div>
    `;
  }

  function updatePostureGauge(score) {
    const arc = document.getElementById("posture-arc");
    const txt = document.getElementById("posture-text");
    const lbl = document.getElementById("posture-label");
    if (!arc || !txt || !lbl) return;

    const circumference = 251.2;
    const clamped = Math.max(0, Math.min(100, score));
    const offset = circumference - (clamped / 100) * circumference;

    let color = "#00e5a0";
    let label = "Low Risk — Healthy";
    if (clamped >= 70) {
      color = "#ef4444";
      label = "High Risk — Active Threats";
    } else if (clamped >= 40) {
      color = "#f59e0b";
      label = "Elevated — Watch Closely";
    }

    arc.setAttribute("stroke", color);
    arc.setAttribute("stroke-dashoffset", offset.toFixed(1));
    txt.textContent = String(clamped);
    lbl.textContent = label;
    lbl.style.color = color;
  }

  // -------------------------------------------------------------------------
  // Data loaders
  // -------------------------------------------------------------------------
  async function loadOverview() {
    const data = await apiFetch("/api/overview");
    const k = data.kpis;
    document.getElementById("kpi-total").textContent = k.total_events_24h;
    document.getElementById("kpi-success").textContent = k.success_24h;
    document.getElementById("kpi-failed").textContent = k.failed_24h;
    document.getElementById("kpi-locked").textContent = k.locked_accounts;
    document.getElementById("kpi-open-alerts").textContent = k.open_alerts;
    document.getElementById("kpi-crit-badge").textContent = `${k.critical_alerts} Critical`;
    document.getElementById("kpi-suspicious-ips").textContent = k.suspicious_ips;
    document.getElementById("kpi-blocked-badge").textContent = `${k.blocked_ips} Blocked`;
    document.getElementById("nav-alert-count").textContent = k.open_alerts;
    document.getElementById("last-updated").textContent =
      `Live telemetry synchronized (${formatTs(data.updated_at)} UTC) · Auto-refresh 15s`;

    state.timeline = data.timeline || [];
    drawTimelineChart();
    updatePostureGauge(k.posture_score);

    const breakdownEl = document.getElementById("threat-breakdown");
    if (breakdownEl) {
      const types = data.alert_types || [];
      const maxCount = Math.max(1, ...types.map((t) => t.count));
      breakdownEl.innerHTML = types.length
        ? types
            .map(
              (t) => `
            <div class="breakdown-row">
              <div class="breakdown-meta">
                <span>${escapeHtml(t.alert_type.replaceAll("_", " "))}</span>
                <span class="mono">${escapeHtml(t.count)}</span>
              </div>
              <div class="bar-track">
                <div class="bar-fill" style="width:${Math.round((t.count / maxCount) * 100)}%;background:${
                t.alert_type === "BRUTE_FORCE" ? "#ef4444" : t.alert_type === "CREDENTIAL_STUFFING" ? "#f59e0b" : "#38bdf8"
              };"></div>
              </div>
            </div>`
            )
            .join("")
        : `<div class="empty-state" style="padding:12px;">No threat alerts recorded.</div>`;
    }
  }

  async function loadAlerts() {
    const data = await apiFetch(`/api/alerts?status=${encodeURIComponent(state.alertStatus)}`);
    const alerts = data.alerts || [];

    const fullList = document.getElementById("alerts-list");
    if (fullList) {
      fullList.innerHTML = alerts.length
        ? alerts.map((a) => renderAlertCard(a, false)).join("")
        : `<div class="empty-state">No alerts matching filter "${escapeHtml(state.alertStatus)}".</div>`;
    }

    // Overview priority alerts (top 3 non-resolved)
    const overviewEl = document.getElementById("overview-alerts");
    if (overviewEl) {
      const allData = state.alertStatus === "ALL" ? data : await apiFetch("/api/alerts?status=ALL");
      const active = (allData.alerts || []).filter((a) => a.status !== "RESOLVED").slice(0, 3);
      overviewEl.innerHTML = active.length
        ? active.map((a) => renderAlertCard(a, true)).join("")
        : `<div class="empty-state">All clear — no active alerts requiring triage.</div>`;
    }
  }

  async function loadLogs() {
    const params = new URLSearchParams({
      status: state.logStatus,
      q: state.logQuery,
    });
    const data = await apiFetch(`/api/logs?${params.toString()}`);
    const tbody = document.getElementById("logs-tbody");
    if (!tbody) return;

    const logs = data.logs || [];
    tbody.innerHTML = logs.length
      ? logs
          .map(
            (l) => `
          <tr>
            <td class="mono" style="color:var(--text-secondary);white-space:nowrap;">${escapeHtml(formatTs(l.created_at))}</td>
            <td class="mono" style="font-weight:600;">${escapeHtml(l.username)}</td>
            <td class="mono">${escapeHtml(l.ip_address)}</td>
            <td><span class="badge badge-${escapeHtml(l.status.toLowerCase())}">${escapeHtml(l.status)}</span></td>
            <td>
              <div class="risk-meter">
                <div class="risk-bar"><span style="width:${escapeHtml(l.risk_score)}%;background:${riskColor(l.risk_score)};"></span></div>
                <span class="mono" style="font-size:11px;">${escapeHtml(l.risk_score)}</span>
              </div>
            </td>
            <td>${
              l.anomaly_flags && l.anomaly_flags.length
                ? l.anomaly_flags.map((f) => `<span class="flag-chip">${escapeHtml(f)}</span>`).join("")
                : `<span style="color:var(--text-muted);">—</span>`
            }</td>
            <td style="color:var(--text-secondary);max-width:260px;">
              <div>${escapeHtml(l.failure_reason || "Verified login")}</div>
              <div class="mono" style="font-size:11px;color:var(--text-muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(l.user_agent)}</div>
            </td>
          </tr>`
          )
          .join("")
      : `<tr><td colspan="7" class="empty-state">No matching login events found.</td></tr>`;
  }

  async function loadIps() {
    const data = await apiFetch("/api/ips");
    const ips = data.ips || [];

    const overviewBody = document.getElementById("overview-ips");
    if (overviewBody) {
      const top = ips.slice(0, 5);
      overviewBody.innerHTML = top
        .map(
          (ip) => `
          <tr>
            <td class="mono" style="font-weight:600;">${escapeHtml(ip.ip_address)}</td>
            <td><span class="badge badge-${escapeHtml(ip.status.toLowerCase())}">${escapeHtml(ip.status)}</span></td>
            <td class="mono">${escapeHtml(ip.failed_attempts)}</td>
            <td class="mono" style="color:${riskColor(ip.risk_score)};">${escapeHtml(ip.risk_score)}</td>
          </tr>`
        )
        .join("");
    }

    const tbody = document.getElementById("ips-tbody");
    if (tbody) {
      tbody.innerHTML = ips.length
        ? ips
            .map(
              (ip) => `
            <tr>
              <td class="mono" style="font-weight:600;">${escapeHtml(ip.ip_address)}</td>
              <td><span class="badge badge-${escapeHtml(ip.status.toLowerCase())}">${escapeHtml(ip.status)}</span></td>
              <td class="mono">${escapeHtml(ip.failed_attempts)}</td>
              <td class="mono">${escapeHtml(ip.success_attempts)}</td>
              <td class="mono">${escapeHtml(ip.distinct_users)}</td>
              <td>
                <div class="risk-meter">
                  <div class="risk-bar"><span style="width:${escapeHtml(ip.risk_score)}%;background:${riskColor(ip.risk_score)};"></span></div>
                  <span class="mono" style="font-size:11px;">${escapeHtml(ip.risk_score)}</span>
                </div>
              </td>
              <td style="color:var(--text-secondary);max-width:220px;">${escapeHtml(ip.reason || "—")}</td>
              <td style="white-space:nowrap;">
                ${
                  ip.status === "BLOCKED"
                    ? `<button type="button" class="btn btn-ghost btn-sm" data-ip-action="unblock" data-ip="${escapeHtml(ip.ip_address)}">Unblock</button>`
                    : `<button type="button" class="btn btn-danger btn-sm" data-ip-action="block" data-ip="${escapeHtml(ip.ip_address)}">Block</button>`
                }
                ${
                  ip.status !== "TRUSTED"
                    ? `<button type="button" class="btn btn-ghost btn-sm" data-ip-action="trust" data-ip="${escapeHtml(ip.ip_address)}">Trust</button>`
                    : ""
                }
              </td>
            </tr>`
            )
            .join("")
        : `<tr><td colspan="8" class="empty-state">No IP records observed yet.</td></tr>`;
    }
  }

  async function loadUsers() {
    const data = await apiFetch("/api/users");
    const tbody = document.getElementById("users-tbody");
    if (!tbody) return;
    const users = data.users || [];

    tbody.innerHTML = users
      .map(
        (u) => `
        <tr>
          <td class="mono" style="font-weight:600;">${escapeHtml(u.username)}</td>
          <td style="color:var(--text-secondary);">${escapeHtml(u.email)}</td>
          <td><span class="badge ${u.role === "admin" ? "badge-info" : "badge-trusted"}">${escapeHtml(u.role.toUpperCase())}</span></td>
          <td>${
            u.is_locked
              ? `<span class="badge badge-locked">LOCKED</span>`
              : `<span class="badge badge-success">ACTIVE</span>`
          }</td>
          <td class="mono">${escapeHtml(u.failed_streak)}</td>
          <td class="mono" style="color:var(--text-secondary);">${escapeHtml(u.last_login_ip || "—")}</td>
          <td>${
            u.is_locked
              ? `<button type="button" class="btn btn-primary btn-sm" data-unlock-user="${escapeHtml(u.id)}">Unlock</button>`
              : `<span style="color:var(--text-muted);font-size:12px;">Normal</span>`
          }</td>
        </tr>`
      )
      .join("");
  }

  async function refreshAll() {
    try {
      await Promise.all([loadOverview(), loadAlerts(), loadLogs(), loadIps(), loadUsers()]);
    } catch (err) {
      showToast(err.message, true);
    }
  }

  // Event delegation for action buttons
  document.body.addEventListener("click", async (e) => {
    const alertBtn = e.target.closest("[data-alert-action]");
    if (alertBtn) {
      const id = alertBtn.dataset.alertId;
      const status = alertBtn.dataset.alertAction;
      try {
        await apiFetch(`/api/alerts/${id}/status`, {
          method: "POST",
          body: JSON.stringify({ status }),
        });
        showToast(`Alert #${id} marked as ${status}.`);
        await refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
      return;
    }

    const ipBtn = e.target.closest("[data-ip-action]");
    if (ipBtn) {
      const ip_address = ipBtn.dataset.ip;
      const action = ipBtn.dataset.ipAction;
      try {
        await apiFetch("/api/ips/action", {
          method: "POST",
          body: JSON.stringify({ ip_address, action }),
        });
        showToast(`IP ${ip_address} updated (${action}).`);
        await refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
      return;
    }

    const unlockBtn = e.target.closest("[data-unlock-user]");
    if (unlockBtn) {
      const uid = unlockBtn.dataset.unlockUser;
      try {
        await apiFetch(`/api/users/${uid}/unlock`, { method: "POST" });
        showToast("User account unlocked successfully.");
        await refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
      return;
    }

    const simBtn = e.target.closest("[data-sim]");
    if (simBtn) {
      const scenario = simBtn.dataset.sim;
      simBtn.disabled = true;
      try {
        const res = await apiFetch("/api/simulate", {
          method: "POST",
          body: JSON.stringify({ scenario }),
        });
        showToast(`${res.summary} (${res.alerts_triggered} new alert(s))`);
        await refreshAll();
      } catch (err) {
        showToast(err.message, true);
      } finally {
        simBtn.disabled = false;
      }
    }
  });

  // Filters & search
  document.querySelectorAll("#alert-filters .pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      document.querySelectorAll("#alert-filters .pill").forEach((p) => p.classList.remove("active"));
      pill.classList.add("active");
      state.alertStatus = pill.dataset.alertStatus;
      loadAlerts().catch((err) => showToast(err.message, true));
    });
  });

  document.querySelectorAll("#log-filters .pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      document.querySelectorAll("#log-filters .pill").forEach((p) => p.classList.remove("active"));
      pill.classList.add("active");
      state.logStatus = pill.dataset.logStatus;
      loadLogs().catch((err) => showToast(err.message, true));
    });
  });

  let searchTimer = null;
  document.getElementById("log-search")?.addEventListener("input", (e) => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => {
      state.logQuery = e.target.value.trim();
      loadLogs().catch((err) => showToast(err.message, true));
    }, 220);
  });

  document.getElementById("btn-refresh")?.addEventListener("click", () => {
    refreshAll();
    showToast("Telemetry refreshed.");
  });

  // Initial load + 15s polling
  refreshAll();
  state.refreshTimer = setInterval(refreshAll, 15000);
})();
