/* Autonomous Error Healer — Telegram Mini App Client (CSP Strict, Zero Inline JS) */
(function () {
  "use strict";

  const state = {
    jwt: null,
    filter: "all",
    activeTab: "dossiers",
    dashboard: {
      errors: [],
      containers: [],
      audit_logs: [],
      hostinger: {},
      health: {},
    },
  };

  const tg = window.Telegram && window.Telegram.WebApp ? window.Telegram.WebApp : null;

  function haptic(type) {
    try {
      if (tg && tg.HapticFeedback) {
        if (type === "success" || type === "error" || type === "warning") {
          tg.HapticFeedback.notificationOccurred(type);
        } else {
          tg.HapticFeedback.impactOccurred("light");
        }
      }
    } catch (_) {}
  }

  function showBanner(msg) {
    const el = document.getElementById("status-banner");
    if (!el) return;
    if (!msg) {
      el.classList.add("hidden");
      el.textContent = "";
      return;
    }
    el.textContent = msg;
    el.classList.remove("hidden");
  }

  function setAuthBadge(label, ok) {
    const el = document.getElementById("auth-state-badge");
    if (!el) return;
    el.textContent = label;
    el.className = ok ? "badge badge-primary" : "badge badge-critical";
  }

  async function authenticateTma() {
    if (!tg || !tg.initData) {
      setAuthBadge("Auth Required", false);
      showBanner("Authentication required.");
      await loadPublicHealth();
      return false;
    }

    try {
      const resp = await fetch("/api/v1/tma/auth", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ init_data: tg.initData }),
      });

      if (!resp.ok) {
        const err = await resp.json().catch(() => ({}));
        setAuthBadge("Auth Rejected", false);
        showBanner("Authentication failed: " + (err.detail || resp.statusText));
        return false;
      }

      const data = await resp.json();
      state.jwt = data.access_token;
      setAuthBadge("TLS · Verified TMA", true);
      showBanner("");
      return true;
    } catch (err) {
      setAuthBadge("Offline", false);
      showBanner("Connection error: " + String(err));
      return false;
    }
  }

  async function loadPublicHealth() {
    try {
      const resp = await fetch("/api/v1/health");
      if (!resp.ok) return;
      const health = await resp.json();
      if (typeof health.uptime_seconds === "number") {
        document.getElementById("metric-uptime").textContent =
          "UPTIME " + Math.floor(health.uptime_seconds / 3600) + "h";
      } else if (health.status) {
        document.getElementById("metric-uptime").textContent = String(health.status).toUpperCase();
      }
    } catch (_) {}
  }

  async function fetchDashboard() {
    if (!state.jwt) {
      const authed = await authenticateTma();
      if (!authed) return;
    }

    try {
      const resp = await fetch("/api/v1/tma/dashboard", {
        headers: { Authorization: "Bearer " + state.jwt },
      });

      if (resp.status === 401) {
        state.jwt = null;
        const reauthed = await authenticateTma();
        if (reauthed) return fetchDashboard();
        return;
      }

      if (!resp.ok) {
        showBanner("Failed loading dashboard telemetry (" + resp.status + ")");
        return;
      }

      state.dashboard = await resp.json();
      renderAll();
    } catch (err) {
      showBanner("Telemetry refresh failed: " + String(err));
    }
  }

  function renderTelemetry() {
    const h = state.dashboard.hostinger || {};
    const health = state.dashboard.health || {};
    const metrics = h.latest_metrics || {};

    if (h.hostname) {
      document.getElementById("vps-hostname").textContent = h.hostname;
    }
    if (h.template) {
      document.getElementById("vps-template").textContent = h.template;
    }

    const cpu = typeof metrics.cpu_percent === "number" ? metrics.cpu_percent.toFixed(1) + "%" : "Live";
    const ramPct =
      metrics.ram_bytes && h.memory_mb
        ? Math.round((metrics.ram_bytes / (h.memory_mb * 1024 * 1024)) * 100) + "%"
        : "OK";

    document.getElementById("metric-cpu").textContent = cpu;
    document.getElementById("metric-ram").textContent = ramPct;
    document.getElementById("bar-cpu").style.width =
      typeof metrics.cpu_percent === "number" ? Math.min(100, metrics.cpu_percent) + "%" : "18%";
    document.getElementById("bar-ram").style.width = ramPct.endsWith("%") ? ramPct : "40%";

    const activeCount = (state.dashboard.errors || []).length;
    document.getElementById("metric-errors").textContent = String(activeCount);
    document.getElementById("active-count-badge").textContent = activeCount + " ACTIVE";

    const upSec = metrics.uptime_seconds || health.uptime_seconds || 0;
    const days = Math.floor(upSec / 86400);
    const hrs = Math.floor((upSec % 86400) / 3600);
    document.getElementById("metric-uptime").textContent = "UP " + days + "d " + hrs + "h";
  }

  function createEl(tag, className, text) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (text !== undefined && text !== null) el.textContent = String(text);
    return el;
  }

  function renderDossiers() {
    const container = document.getElementById("dossiers-list");
    container.replaceChildren();

    const errors = (state.dashboard.errors || []).filter((e) => {
      if (state.filter === "all") return true;
      return e.status === state.filter;
    });

    if (errors.length === 0) {
      const empty = createEl("div", "card");
      empty.appendChild(createEl("div", "badge badge-primary", "ALL SYSTEMS HEALTHY"));
      empty.appendChild(
        createEl("p", "", "No active errors match the selected filter on monitored containers.")
      );
      container.appendChild(empty);
      return;
    }

    errors.forEach((err) => {
      const card = createEl("article", "card critical");
      card.appendChild(createEl("div", "card-accent critical"));

      const topRow = createEl("div", "row-between");
      const leftBadges = createEl("div", "row-wrap");
      leftBadges.appendChild(createEl("span", "badge badge-critical", err.status || "ACTIVE"));
      leftBadges.appendChild(
        createEl("span", "badge badge-container", err.container_name || "host")
      );

      const confPct = err.dossier ? Math.round((err.dossier.confidence_score || 0) * 100) : 0;
      const confBadge = createEl("span", "badge badge-conf", confPct + "% AI CONF");

      topRow.appendChild(leftBadges);
      topRow.appendChild(confBadge);
      card.appendChild(topRow);

      card.appendChild(
        createEl("h3", "error-title", (err.exception_type || "Error") + ": " + (err.message || ""))
      );

      const locText = (err.repo_relative_path || "unknown") + ":" + (err.line_number || 0);
      const locBar = createEl("div", "file-loc");
      locBar.appendChild(createEl("span", "", locText));
      const copyBtn = createEl("button", "icon-btn", "Copy");
      copyBtn.type = "button";
      copyBtn.style.minHeight = "28px";
      copyBtn.style.fontSize = "11px";
      copyBtn.addEventListener("click", () => {
        navigator.clipboard?.writeText(locText);
        haptic("impact");
        copyBtn.textContent = "Copied";
        setTimeout(() => {
          copyBtn.textContent = "Copy";
        }, 1200);
      });
      locBar.appendChild(copyBtn);
      card.appendChild(locBar);

      const rootCause = err.dossier ? err.dossier.root_cause : "Background AI analysis queued...";
      card.appendChild(createEl("div", "root-cause-box", rootCause));

      if (err.dossier && err.dossier.patch_plan) {
        const patchBox = createEl("div", "patch-box");
        patchBox.appendChild(createEl("div", "patch-header", "PROPOSED HEALING PATCH PLAN"));
        patchBox.appendChild(createEl("div", "patch-body", err.dossier.patch_plan));
        card.appendChild(patchBox);
      }

      const actions = createEl("div", "actions-grid");

      const restartBtn = createEl("button", "btn", "Restart");
      restartBtn.type = "button";
      restartBtn.addEventListener("click", () => restartContainer(err.container_name));

      const shareBtn = createEl("button", "btn", "Share");
      shareBtn.type = "button";
      shareBtn.addEventListener("click", () => {
        haptic("impact");
        if (tg && tg.switchInlineQuery) {
          tg.switchInlineQuery(err.exception_type || "");
        } else {
          navigator.clipboard?.writeText(window.location.origin + "/tma?startapp=err_" + err.error_id);
          showBanner("Copied dossier link to clipboard.");
        }
      });

      const resolveBtn = createEl("button", "btn btn-primary", "Resolve");
      resolveBtn.type = "button";
      resolveBtn.addEventListener("click", () => resolveError(err.error_id));

      actions.appendChild(restartBtn);
      actions.appendChild(shareBtn);
      actions.appendChild(resolveBtn);
      card.appendChild(actions);

      container.appendChild(card);
    });
  }

  function renderContainers() {
    const container = document.getElementById("containers-list");
    container.replaceChildren();
    const items = state.dashboard.containers || [];

    if (items.length === 0) {
      const empty = createEl("div", "card");
      empty.appendChild(createEl("p", "", "No running Docker containers reported yet."));
      container.appendChild(empty);
      return;
    }

    items.forEach((c) => {
      const card = createEl("div", "card");
      const top = createEl("div", "row-between");
      top.appendChild(createEl("strong", "", c.Names || c.ID || "container"));
      top.appendChild(createEl("span", "badge badge-primary", c.Status || "running"));
      card.appendChild(top);
      card.appendChild(createEl("div", "file-loc", c.Image || ""));
      const restartBtn = createEl("button", "btn", "Restart Container");
      restartBtn.type = "button";
      restartBtn.style.width = "100%";
      restartBtn.addEventListener("click", () => restartContainer(c.Names));
      card.appendChild(restartBtn);
      container.appendChild(card);
    });
  }

  function renderAudit() {
    const container = document.getElementById("audit-list");
    container.replaceChildren();
    const logs = state.dashboard.audit_logs || [];
    if (logs.length === 0) {
      const empty = createEl("div", "card");
      empty.appendChild(createEl("p", "", "No remote execution audit entries logged yet."));
      container.appendChild(empty);
      return;
    }
    logs.forEach((entry) => {
      const card = createEl("div", "card");
      const top = createEl("div", "row-between");
      top.appendChild(createEl("span", "badge badge-container", entry.tier || "tier1"));
      top.appendChild(
        createEl("span", "metric-label", "EXIT " + entry.exit_code + " · " + entry.duration_ms + "ms")
      );
      card.appendChild(top);
      card.appendChild(createEl("div", "file-loc", (entry.argv || []).join(" ")));
      container.appendChild(card);
    });
  }

  function renderAll() {
    renderTelemetry();
    renderDossiers();
    renderContainers();
    renderAudit();
  }

  async function resolveError(errorId) {
    if (!state.jwt || !errorId) return;
    haptic("impact");
    const resp = await fetch("/api/v1/tma/errors/" + encodeURIComponent(errorId) + "/resolve", {
      method: "POST",
      headers: { Authorization: "Bearer " + state.jwt },
    });
    if (resp.ok) {
      haptic("success");
      await fetchDashboard();
    } else {
      haptic("error");
      showBanner("Could not resolve error (" + resp.status + ")");
    }
  }

  async function restartContainer(containerName) {
    if (!state.jwt || !containerName) {
      showBanner("Container identifier unavailable for restart.");
      return;
    }
    haptic("impact");
    const resp = await fetch("/api/v1/tma/docker/restart", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer " + state.jwt,
      },
      body: JSON.stringify({ container_name: containerName }),
    });
    if (resp.ok) {
      haptic("success");
      showBanner("Restarted container: " + containerName);
      await fetchDashboard();
    } else {
      haptic("error");
      const err = await resp.json().catch(() => ({}));
      showBanner("Restart failed: " + (err.detail || resp.statusText));
    }
  }

  function bindNavigation() {
    document.querySelectorAll(".filter-pill").forEach((pill) => {
      pill.addEventListener("click", () => {
        document.querySelectorAll(".filter-pill").forEach((p) => p.classList.remove("active"));
        pill.classList.add("active");
        state.filter = pill.dataset.filter || "all";
        renderDossiers();
      });
    });

    document.querySelectorAll(".nav-tab").forEach((tab) => {
      tab.addEventListener("click", () => {
        document.querySelectorAll(".nav-tab").forEach((t) => t.classList.remove("active"));
        tab.classList.add("active");
        const target = tab.dataset.tab || "dossiers";
        state.activeTab = target;
        ["dossiers", "containers", "audit"].forEach((name) => {
          document.getElementById("tab-" + name).classList.toggle("hidden", name !== target);
        });
        haptic("impact");
      });
    });

    document.getElementById("refresh-btn").addEventListener("click", () => {
      haptic("impact");
      fetchDashboard();
    });
  }

  document.addEventListener("DOMContentLoaded", async () => {
    const domainEl = document.getElementById("header-domain");
    if (domainEl && window.location && window.location.host) {
      domainEl.textContent = window.location.host;
    }
    if (tg) {
      tg.ready();
      tg.expand();
    }
    bindNavigation();
    await fetchDashboard();
  });
})();
