(() => {
  "use strict";

  const TOKEN_KEY = "sentinel_api_token";
  const state = {
    token: "",
    items: [],
    nextCursor: null,
    selectedKey: null,
    loadingEvents: false,
    loadingDetail: false,
    incidents: [],
    incidentsLoaded: false,
    activeIncidentDetail: null,
    loadingIncident: false,
    suppressions: [],
    suppressionsLoaded: false,
    rulesLoaded: false,
    rules: [],
  };

  const $ = (id) => document.getElementById(id);
  const els = {
    tokenGate: $("token-gate"),
    tokenForm: $("token-form"),
    tokenInput: $("token-input"),
    gateError: $("gate-error"),
    app: $("app"),
    bannerError: $("banner-error"),
    connStatus: $("conn-status"),
    autoRefresh: $("auto-refresh"),
    refreshButton: $("refresh-button"),
    healthCards: $("health-cards"),
    healthMeta: $("health-meta"),
    gapsSection: $("gaps-section"),
    gapsBody: $("gaps-body"),
    gapsCount: $("gaps-count"),
    gapsEmpty: $("gaps-empty"),
    gapsError: $("gaps-error"),
    filtersDisclosure: $("filters-disclosure"),
    filters: $("filters"),
    filtersSummary: $("filters-summary"),
    from: $("filter-from"),
    to: $("filter-to"),
    outcome: $("filter-outcome"),
    account: $("filter-account"),
    ip: $("filter-ip"),
    generation: $("filter-generation"),
    limit: $("filter-limit"),
    resetFilters: $("reset-filters"),
    eventsBody: $("events-body"),
    eventsEmpty: $("events-empty"),
    eventsError: $("events-error"),
    eventsLoading: $("events-loading"),
    eventsSummary: $("events-summary"),
    eventsMore: $("events-more"),
    loadMore: $("load-more"),
    exportCsv: $("export-csv"),
    exportJson: $("export-json"),
    dialog: $("detail-dialog"),
    detailClose: $("detail-close"),
    detailMessage: $("detail-message"),
    detailLoading: $("detail-loading"),
    detailSummary: $("detail-summary"),
    detailNormalized: $("detail-normalized"),
    detailRaw: $("detail-raw"),
    rulesMeta: $("rules-meta"),
    incidentsCount: $("incidents-count"),
    incidentsBody: $("incidents-body"),
    incidentsEmpty: $("incidents-empty"),
    incidentsError: $("incidents-error"),
    incidentsLoading: $("incidents-loading"),
    incidentDialog: $("incident-dialog"),
    incidentClose: $("incident-close"),
    incidentMessage: $("incident-message"),
    incidentLoading: $("incident-loading"),
    incidentSummary: $("incident-summary"),
    incidentAlerts: $("incident-alerts"),
    incidentTimeline: $("incident-timeline"),
    statusForm: $("status-form"),
    statusNext: $("status-next"),
    statusReason: $("status-reason"),
    statusActor: $("status-actor"),
    noteForm: $("note-form"),
    noteBody: $("note-body"),
    noteActor: $("note-actor"),
    suppressionsBody: $("suppressions-body"),
    suppressionsCount: $("suppressions-count"),
    suppressionsEmpty: $("suppressions-empty"),
    suppressionsError: $("suppressions-error"),
    suppressionsLoading: $("suppressions-loading"),
    suppressionsMessage: $("suppressions-message"),
    newSuppression: $("new-suppression"),
    suppressionDialog: $("suppression-dialog"),
    suppressionClose: $("suppression-close"),
    suppressionCancel: $("suppression-cancel"),
    suppressionForm: $("suppression-form"),
    suppressionFormMessage: $("suppression-form-message"),
    suppressionRule: $("suppression-rule"),
    suppressionHost: $("suppression-host"),
    suppressionAccount: $("suppression-account"),
    suppressionCreatedBy: $("suppression-created-by"),
    suppressionExpires: $("suppression-expires"),
    suppressionReason: $("suppression-reason"),
    suppressionSubmit: $("suppression-submit"),
  };

  const pad = (value) => String(value).padStart(2, "0");

  function toLocalInput(date) {
    return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
  }

  function fmtUtc(value) {
    if (!value) return "N/D";
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return String(value);
    return `${date.toISOString().slice(0, 19).replace("T", " ")}Z`;
  }

  function fmtBytes(value) {
    const bytes = Number(value || 0);
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }

  const logonNames = {
    0: "system",
    2: "interactive",
    3: "network",
    4: "batch",
    5: "service",
    6: "unlock",
    7: "network_cleartext",
    8: "new_credentials",
    9: "remote_interactive",
    10: "cached_interactive",
    11: "cached_remote_interactive",
    12: "cached_unlock",
  };

  function logonLabel(value) {
    if (value === null || value === undefined) return "N/D";
    const name = logonNames[value];
    return name ? `${name} (${value})` : String(value);
  }

  function readHashToken() {
    if (!location.hash || location.hash.length < 2) return "";
    const params = new URLSearchParams(location.hash.slice(1));
    const token = params.get("token");
    if (token) history.replaceState(null, "", location.pathname + location.search);
    return token || "";
  }

  function setBanner(message) {
    if (!message) {
      els.bannerError.hidden = true;
      els.bannerError.textContent = "";
      return;
    }
    els.bannerError.hidden = false;
    els.bannerError.textContent = message;
  }

  function showGate(message) {
    els.app.hidden = true;
    els.tokenGate.hidden = false;
    els.gateError.hidden = !message;
    els.gateError.textContent = message || "";
    els.tokenInput.focus();
  }

  function hideGate() {
    els.tokenGate.hidden = true;
    els.gateError.hidden = true;
    els.app.hidden = false;
  }

  async function api(path, options = {}) {
    const headers = { Authorization: `Bearer ${state.token}` };
    if (options.body !== undefined) headers["Content-Type"] = "application/json";
    const response = await fetch(path, {
      method: options.method || "GET",
      headers,
      body: options.body === undefined ? undefined : JSON.stringify(options.body),
      cache: "no-store",
    });
    let data = null;
    try {
      data = await response.json();
    } catch {
      data = null;
    }
    if (response.status === 401) {
      sessionStorage.removeItem(TOKEN_KEY);
      state.token = "";
      showGate("Token inválido o expirado. Vuelve a pegar el token.");
      throw new Error("unauthorized");
    }
    if (!response.ok) {
      throw new Error(data && data.error ? data.error.message : `HTTP ${response.status}`);
    }
    return data;
  }

  function metric(label, value, hint, tone, mono) {
    const node = document.createElement("div");
    node.className = `metric${tone ? ` metric-${tone}` : ""}`;
    const labelEl = document.createElement("dt");
    labelEl.className = "metric-label";
    labelEl.textContent = label;
    const valueEl = document.createElement("dd");
    valueEl.className = `metric-value${mono ? " mono" : ""}`;
    valueEl.textContent = value;
    node.append(labelEl, valueEl);
    if (hint) {
      const hintEl = document.createElement("dd");
      hintEl.className = "metric-hint";
      hintEl.textContent = hint;
      node.append(hintEl);
    }
    return node;
  }

  function setConnStatus(text, tone) {
    els.connStatus.textContent = text;
    els.connStatus.className = `status-pill status-${tone}`;
  }

  async function loadHealth() {
    const health = await api("/api/v1/health");
    const degraded = Boolean(health.degraded_reason);
    const tone = degraded ? "warn" : "ok";
    const cards = [
      metric(
        "Estado del colector",
        degraded ? "Degradado" : "Saludable",
        degraded ? health.degraded_reason : "Sin degradación reportada",
        tone,
      ),
      metric("Fuente", health.source || "N/D", "Namespace de origen", "", true),
      metric("Generación activa", health.generation || "N/D", "Cambia tras reinicio de canal", "", true),
      metric(
        "Último record ID",
        health.last_record_id === null || health.last_record_id === undefined ? "N/D" : String(health.last_record_id),
        "Bookmark persistido",
        "",
        true,
      ),
      metric("Hechos almacenados", Number(health.fact_count || 0).toLocaleString("es-CO"), "Retención de 12 meses"),
      metric("XML crudo (comprimido)", fmtBytes(health.raw_bytes), "Retención de 30 días", "", true),
      metric(
        "Brechas abiertas",
        String(health.open_gaps || 0),
        Number(health.open_gaps) > 0 ? "Revisar cobertura" : "Cobertura completa",
        Number(health.open_gaps) > 0 ? "warn" : "",
      ),
      metric("API", `v${health.version}`, `Servidor ${fmtUtc(health.server_time)}`, "", true),
    ];
    els.healthCards.replaceChildren(...cards);
    els.healthMeta.textContent = `Actualizado ${fmtUtc(health.server_time)}. Servidor v${health.version}.`;
    if (degraded || Number(health.open_gaps) > 0) {
      setConnStatus(degraded ? "Conectado, degradado" : "Conectado, con brechas", "warn");
    } else {
      setConnStatus("Conectado, saludable", "ok");
    }
  }

  function cell(text, className, label) {
    const node = document.createElement("td");
    node.textContent = text === null || text === undefined || text === "" ? "N/D" : String(text);
    if (className) node.className = className;
    if (label) node.dataset.label = label;
    return node;
  }

  function cellNode(child, className, label) {
    const node = document.createElement("td");
    if (className) node.className = className;
    if (label) node.dataset.label = label;
    node.append(child);
    return node;
  }

  async function loadGaps() {
    try {
      const data = await api("/api/v1/gaps");
      const gaps = Array.isArray(data.items) ? data.items : [];
      els.gapsCount.textContent = String(gaps.length);
      els.gapsError.hidden = true;
      els.gapsError.textContent = "";
      els.gapsSection.hidden = gaps.length === 0;
      els.gapsBody.replaceChildren();
      els.gapsEmpty.hidden = gaps.length > 0;
      const rows = [...gaps].reverse().slice(0, 20);
      for (const gap of rows) {
        const tr = document.createElement("tr");
        const lastGood =
          gap.last_good_record_id === null || gap.last_good_record_id === undefined
            ? "N/D"
            : String(gap.last_good_record_id);
        const lowerBound =
          gap.lower_bound === null || gap.lower_bound === undefined ? "Desconocido" : `≥ ${gap.lower_bound}`;
        const recovered = gap.recovered_at ? fmtUtc(gap.recovered_at) : "Abierta";
        tr.append(
          cell(fmtUtc(gap.observed_at), "mono-cell", "Observada (UTC)"),
          cell(gap.reason, "", "Motivo"),
          cell(gap.generation, "mono-cell", "Generación"),
          cell(lastGood, "mono-cell", "Último bueno"),
          cell(lowerBound, "mono-cell", "Pérdida mínima"),
          cell(recovered, gap.recovered_at ? "mono-cell" : "muted-cell", "Recuperada (UTC)"),
        );
        els.gapsBody.append(tr);
      }
    } catch (error) {
      if (error.message === "unauthorized") throw error;
      els.gapsSection.hidden = false;
      els.gapsCount.textContent = "0";
      els.gapsBody.replaceChildren();
      els.gapsEmpty.hidden = true;
      els.gapsError.hidden = false;
      els.gapsError.textContent = `No se pudieron cargar las brechas: ${error.message}`;
    }
  }

  const severityLabels = {
    low: "Baja",
    medium: "Media",
    high: "Alta",
    critical: "Crítica",
  };

  const severityTones = {
    low: "neutral",
    medium: "warn",
    high: "high",
    critical: "danger",
  };

  const statusLabels = {
    open: "Abierto",
    investigating: "Investigando",
    resolved: "Resuelto",
    closed: "Cerrado",
  };

  const statusTones = {
    open: "accent",
    investigating: "warn",
    resolved: "ok",
    closed: "neutral",
  };

  const outcomeTones = {
    success: "ok",
    failure: "danger",
    unknown: "warn",
  };

  function badge(text, tone) {
    const span = document.createElement("span");
    span.className = `badge badge-${tone || "neutral"}`;
    span.textContent = text;
    return span;
  }

  function setIncidentMessage(message) {
    if (!message) {
      els.incidentMessage.hidden = true;
      els.incidentMessage.textContent = "";
      els.incidentMessage.className = "banner";
      return;
    }
    els.incidentMessage.hidden = false;
    els.incidentMessage.className = "banner banner-error";
    els.incidentMessage.textContent = message;
  }

  function populateRuleOptions() {
    if (!state.rules.length) return;
    const current = els.suppressionRule.value;
    const options = state.rules.map((rule) => {
      const option = document.createElement("option");
      option.value = rule.id;
      option.textContent = `${rule.id} v${rule.version}, ${rule.title}`;
      return option;
    });
    els.suppressionRule.replaceChildren(...options);
    if ([...els.suppressionRule.options].some((option) => option.value === current)) {
      els.suppressionRule.value = current;
    }
  }

  async function loadRules() {
    try {
      const data = await api("/api/v1/rules");
      const rules = Array.isArray(data.items) ? data.items : [];
      state.rules = rules;
      state.rulesLoaded = true;
      els.rulesMeta.textContent = rules.length
        ? rules.map((rule) => `${rule.id} v${rule.version} (${rule.title})`).join("; ")
        : "Sin reglas activas";
      populateRuleOptions();
    } catch (error) {
      if (error.message === "unauthorized") throw error;
      els.rulesMeta.textContent = "Reglas no disponibles";
    }
  }

  async function loadIncidents() {
    if (!state.incidentsLoaded) {
      els.incidentsLoading.hidden = false;
      els.incidentsEmpty.hidden = true;
    }
    try {
      const data = await api("/api/v1/incidents?limit=100");
      state.incidents = Array.isArray(data.items) ? data.items : [];
      state.incidentsLoaded = true;
      els.incidentsLoading.hidden = true;
      els.incidentsError.hidden = true;
      els.incidentsError.textContent = "";
      renderIncidents();
    } catch (error) {
      if (error.message === "unauthorized") throw error;
      els.incidentsLoading.hidden = true;
      els.incidentsError.hidden = false;
      els.incidentsError.textContent = `No se pudieron cargar los incidentes: ${error.message}`;
      els.incidentsEmpty.hidden = true;
    }
  }

  function renderIncidents() {
    els.incidentsBody.replaceChildren();
    els.incidentsCount.textContent = String(state.incidents.length);
    els.incidentsEmpty.hidden = state.incidents.length > 0 || !state.incidentsLoaded;
    for (const incident of state.incidents) {
      const row = document.createElement("tr");
      row.className = "is-clickable";

      const idCell = document.createElement("td");
      idCell.dataset.label = "Incidente";
      const openButton = document.createElement("button");
      openButton.type = "button";
      openButton.className = "row-link";
      openButton.textContent = `#${incident.id}`;
      openButton.setAttribute("aria-label", `Abrir incidente #${incident.id}`);
      const open = () => openIncident(incident.id);
      openButton.addEventListener("click", (event) => {
        event.stopPropagation();
        open();
      });
      idCell.append(openButton);
      row.append(idCell);

      row.append(cellNode(badge(severityLabels[incident.severity] || incident.severity, severityTones[incident.severity]), "", "Severidad"));
      row.append(cell(String(incident.risk_score), "mono-cell", "Riesgo"));
      row.append(cellNode(badge(statusLabels[incident.status] || incident.status, statusTones[incident.status]), "", "Estado"));
      row.append(cell(incident.host || "N/D", incident.host ? "mono-cell" : "muted-cell", "Host"));
      row.append(cell(incident.account || "N/D", incident.account ? "mono-cell" : "muted-cell", "Cuenta"));
      row.append(cell(String(incident.alert_count), "mono-cell", "Alertas"));
      row.append(cell(fmtUtc(incident.updated_at), "mono-cell", "Actualizado (UTC)"));
      row.addEventListener("click", open);
      els.incidentsBody.append(row);
    }
  }

  async function openIncident(id) {
    if (state.loadingIncident) return;
    state.loadingIncident = true;
    state.activeIncidentDetail = null;
    setIncidentMessage("");
    els.incidentLoading.hidden = false;
    els.incidentSummary.replaceChildren();
    els.incidentAlerts.replaceChildren();
    els.incidentTimeline.replaceChildren();
    if (!els.incidentDialog.open) els.incidentDialog.showModal();
    try {
      const detail = await api(`/api/v1/incidents/${id}`);
      state.activeIncidentDetail = detail;
      renderIncidentDetail(detail);
    } catch (error) {
      if (error.message !== "unauthorized") {
        setIncidentMessage(`No se pudo abrir el incidente: ${error.message}`);
      }
    } finally {
      els.incidentLoading.hidden = true;
      state.loadingIncident = false;
    }
  }

  function renderIncidentDetail(detail) {
    const incident = detail.incident;
    const fields = [
      ["Incidente", `#${incident.id}`, true],
      ["Estado", statusLabels[incident.status] || incident.status, true],
      ["Severidad", severityLabels[incident.severity] || incident.severity, true],
      ["Riesgo", `${incident.risk_score}/100`, true],
      ["Revisión", String(incident.revision), true],
      ["Host", incident.host, true],
      ["Cuenta", incident.account, true],
      ["Creado", fmtUtc(incident.created_at), true],
      ["Actualizado", fmtUtc(incident.updated_at), true],
    ];
    els.incidentSummary.replaceChildren(...fields.map(([label, value, mono]) => detailItem(label, value, mono)));

    els.incidentAlerts.replaceChildren();
    for (const alert of detail.alerts || []) {
      const item = document.createElement("article");
      item.className = "alert-item";
      const head = document.createElement("div");
      head.className = "alert-head";
      const title = document.createElement("p");
      title.className = "alert-title";
      title.textContent = `${alert.rule_id} v${alert.rule_version}`;
      head.append(
        title,
        badge(severityLabels[alert.risk_level] || alert.risk_level, severityTones[alert.risk_level]),
        badge(`${alert.risk_score}/100`, "neutral"),
      );
      const meta = document.createElement("p");
      meta.className = "meta";
      const score = alert.score || {};
      meta.textContent =
        `Ventana ${fmtUtc(alert.window_start)} a ${fmtUtc(alert.window_end)}. ` +
        `Componentes: base ${score.base_rule_impact}, corroboración ${score.corroboration}, criticidad ${score.asset_criticality}. ` +
        `Huella ${alert.fingerprint}.`;
      const evidenceList = document.createElement("div");
      evidenceList.className = "evidence-list";
      for (const evidence of alert.evidence || []) {
        const button = document.createElement("button");
        button.type = "button";
        button.className = "evidence-link";
        const roleLabels = { trigger: "Disparador", failure: "Fallo", precursor: "Precursor" };
        const role = roleLabels[evidence.role] || "Evidencia";
        button.textContent = `${role}: ${fmtUtc(evidence.occurred_at)} (${evidence.generation}/${evidence.record_id})`;
        button.setAttribute("aria-label", `Abrir evidencia ${role.toLowerCase()} del registro ${evidence.record_id}`);
        button.addEventListener("click", () => {
          els.incidentDialog.close();
          openDetail({ generation: evidence.generation, record_id: evidence.record_id });
        });
        evidenceList.append(button);
      }
      item.append(head, meta, evidenceList);
      els.incidentAlerts.append(item);
    }
    if (!els.incidentAlerts.children.length) {
      const empty = document.createElement("p");
      empty.className = "empty-state";
      empty.textContent = "Sin alertas asociadas.";
      els.incidentAlerts.append(empty);
    }

    const kindLabels = { alert: "Alerta", status: "Estado", note: "Nota" };
    els.incidentTimeline.replaceChildren();
    for (const entry of detail.timeline || []) {
      const item = document.createElement("li");
      item.className = "timeline-item";
      const top = document.createElement("div");
      top.className = "timeline-top";
      const kind = document.createElement("span");
      kind.className = `timeline-kind timeline-kind-${entry.kind}`;
      kind.textContent = kindLabels[entry.kind] || entry.kind;
      top.append(
        kind,
        tdText(entry.actor || "N/D", "timeline-actor"),
        tdText(fmtUtc(entry.at), "timeline-time mono-cell"),
      );
      item.append(top);
      let bodyText = entry.body || "";
      if (entry.kind === "status") {
        const transition = `${statusLabels[entry.old_value] || entry.old_value || "N/D"} a ${statusLabels[entry.new_value] || entry.new_value || "N/D"}`;
        bodyText = bodyText ? `${transition}. ${bodyText}` : transition;
      }
      if (entry.alert_id !== null && entry.alert_id !== undefined) {
        bodyText = bodyText ? `${bodyText} (alerta #${entry.alert_id})` : `Alerta #${entry.alert_id}`;
      }
      if (bodyText) item.append(tdText(bodyText, "timeline-body"));
      els.incidentTimeline.append(item);
    }
    if (!els.incidentTimeline.children.length) {
      const empty = document.createElement("li");
      empty.className = "empty-state";
      empty.textContent = "Sin entradas en la línea de tiempo.";
      els.incidentTimeline.append(empty);
    }

    const nextByStatus = {
      open: "investigating",
      investigating: "resolved",
      resolved: "closed",
      closed: "open",
    };
    els.statusNext.value = nextByStatus[incident.status] || "investigating";
  }

  function tdText(text, className) {
    const node = document.createElement("span");
    if (className) node.className = className;
    node.textContent = text;
    return node;
  }

  function filterParams() {
    const params = new URLSearchParams();
    if (els.from.value) {
      const from = new Date(els.from.value);
      if (!Number.isNaN(from.getTime())) params.set("from", from.toISOString());
    }
    if (els.to.value) {
      const to = new Date(els.to.value);
      if (!Number.isNaN(to.getTime())) params.set("to", to.toISOString());
    }
    const codes = [...document.querySelectorAll('input[name="code"]:checked')].map((input) => input.value);
    if (codes.length > 0) params.set("code", codes.join(","));
    if (els.outcome.value) params.set("outcome", els.outcome.value);
    if (els.account.value.trim()) params.set("account", els.account.value.trim());
    if (els.ip.value.trim()) params.set("source_ip", els.ip.value.trim());
    if (els.generation.value.trim()) params.set("generation", els.generation.value.trim());
    params.set("limit", els.limit.value);
    return params;
  }

  function resetFilterInputs() {
    const now = new Date();
    els.to.value = toLocalInput(now);
    els.from.value = toLocalInput(new Date(now.getTime() - 24 * 60 * 60 * 1000));
    for (const input of document.querySelectorAll('input[name="code"]')) input.checked = true;
    els.outcome.value = "";
    els.account.value = "";
    els.ip.value = "";
    els.generation.value = "";
    els.limit.value = "50";
    updateFiltersSummary();
  }

  function describeFilters() {
    const parts = [];
    const codeInputs = document.querySelectorAll('input[name="code"]');
    const codes = [...document.querySelectorAll('input[name="code"]:checked')].map((input) => input.value);
    if (codes.length !== codeInputs.length) parts.push(`códigos ${codes.length ? codes.join(", ") : "ninguno"}`);
    if (els.outcome.value) {
      const labels = { success: "éxito", failure: "fallo", unknown: "desconocido" };
      parts.push(`resultado ${labels[els.outcome.value] || els.outcome.value}`);
    }
    if (els.account.value.trim()) parts.push(`cuenta ${els.account.value.trim()}`);
    if (els.ip.value.trim()) parts.push(`IP ${els.ip.value.trim()}`);
    if (els.generation.value.trim()) parts.push(`generación ${els.generation.value.trim()}`);
    if (els.limit.value !== "50") parts.push(`límite ${els.limit.value}`);
    return parts.length ? parts.join("; ") : "Últimas 24 horas, todos los códigos";
  }

  function updateFiltersSummary() {
    if (els.filtersSummary) els.filtersSummary.textContent = describeFilters();
  }

  function syncFiltersToUrl() {
    const params = new URLSearchParams();
    if (els.from.value) params.set("from", els.from.value);
    if (els.to.value) params.set("to", els.to.value);
    const codes = [...document.querySelectorAll('input[name="code"]:checked')].map((input) => input.value);
    params.set("code", codes.join(","));
    if (els.outcome.value) params.set("outcome", els.outcome.value);
    if (els.account.value.trim()) params.set("account", els.account.value.trim());
    if (els.ip.value.trim()) params.set("source_ip", els.ip.value.trim());
    if (els.generation.value.trim()) params.set("generation", els.generation.value.trim());
    if (els.limit.value) params.set("limit", els.limit.value);
    const query = params.toString();
    history.replaceState(null, "", `${location.pathname}${query ? `?${query}` : ""}`);
    updateFiltersSummary();
  }

  function applyFiltersFromUrl() {
    const params = new URLSearchParams(location.search);
    if (![...params.keys()].length) return;
    if (params.has("from")) els.from.value = params.get("from");
    if (params.has("to")) els.to.value = params.get("to");
    if (params.has("code")) {
      const selected = new Set((params.get("code") || "").split(",").filter(Boolean));
      for (const input of document.querySelectorAll('input[name="code"]')) {
        input.checked = selected.has(input.value);
      }
    }
    if (params.has("outcome") && [...els.outcome.options].some((option) => option.value === params.get("outcome"))) {
      els.outcome.value = params.get("outcome");
    }
    if (params.has("account")) els.account.value = params.get("account");
    if (params.has("source_ip")) els.ip.value = params.get("source_ip");
    if (params.has("generation")) els.generation.value = params.get("generation");
    if (params.has("limit") && [...els.limit.options].some((option) => option.value === params.get("limit"))) {
      els.limit.value = params.get("limit");
    }
    updateFiltersSummary();
  }

  function renderEvents() {
    els.eventsBody.replaceChildren();
    const count = state.items.length;
    els.eventsSummary.textContent =
      count === 0
        ? "0 eventos en esta página."
        : `${count} evento${count === 1 ? "" : "s"} en esta página.${state.nextCursor ? " Hay más resultados." : ""}`;
    els.eventsEmpty.hidden = count > 0 || state.loadingEvents || !els.eventsError.hidden;
    els.eventsMore.hidden = !state.nextCursor;
    els.exportCsv.disabled = count === 0;
    els.exportJson.disabled = count === 0;

    for (const item of state.items) {
      const tr = document.createElement("tr");
      const key = `${item.generation}/${item.record_id}`;
      tr.dataset.key = key;
      tr.className = "is-clickable";
      if (state.selectedKey === key) tr.classList.add("is-selected");

      tr.append(
        cell(fmtUtc(item.received_at), "mono-cell", "Recibido (UTC)"),
        cell(fmtUtc(item.occurred_at), "mono-cell", "Ocurrido (UTC)"),
      );

      const codeBadge = document.createElement("span");
      codeBadge.className = "code-badge";
      codeBadge.textContent = item.code;
      tr.append(cellNode(codeBadge, "", "Código"));

      tr.append(cellNode(badge(item.outcome, outcomeTones[item.outcome]), "", "Resultado"));

      tr.append(
        cell(item.account || "N/D", item.account ? "mono-cell" : "muted-cell", "Cuenta"),
        cell(item.source_ip || "N/D", item.source_ip ? "mono-cell" : "muted-cell", "IP origen"),
        cell(logonLabel(item.logon_type), "mono-cell", "Tipo de logon"),
        cell(item.host || "N/D", item.host ? "mono-cell" : "muted-cell", "Host"),
        cell(item.record_id, "mono-cell", "Registro"),
      );

      const viewButton = document.createElement("button");
      viewButton.type = "button";
      viewButton.className = "row-link";
      viewButton.textContent = "Ver";
      viewButton.setAttribute("aria-label", `Abrir evento ${item.record_id} de ${item.host || "host desconocido"}`);
      const open = () => openDetail(item);
      viewButton.addEventListener("click", (event) => {
        event.stopPropagation();
        open();
      });
      tr.append(cellNode(viewButton, "", "Detalle"));

      tr.addEventListener("click", open);
      els.eventsBody.append(tr);
    }
  }

  async function loadEvents({ append = false } = {}) {
    if (!state.token || state.loadingEvents) return;
    state.loadingEvents = true;
    els.eventsLoading.hidden = false;
    els.eventsEmpty.hidden = true;
    els.eventsError.hidden = true;
    els.eventsError.textContent = "";
    const params = filterParams();
    if (append && state.nextCursor) params.set("cursor", state.nextCursor);
    try {
      const data = await api(`/api/v1/events?${params.toString()}`);
      state.items = append ? state.items.concat(data.items) : data.items;
      state.nextCursor = data.next_cursor || null;
      setBanner("");
      updateFiltersSummary();
    } catch (error) {
      if (error.message !== "unauthorized") {
        els.eventsError.hidden = false;
        els.eventsError.textContent = `No se pudieron cargar los eventos: ${error.message}`;
      }
    } finally {
      state.loadingEvents = false;
      els.eventsLoading.hidden = true;
      renderEvents();
    }
  }

  function detailItem(label, value, mono = false) {
    const item = document.createElement("div");
    item.className = "detail-item";
    const labelEl = document.createElement("dt");
    labelEl.className = "metric-label";
    labelEl.textContent = label;
    const valueEl = document.createElement("dd");
    valueEl.className = `detail-value${mono ? " mono" : ""}`;
    valueEl.textContent = value === null || value === undefined || value === "" ? "N/D" : String(value);
    item.append(labelEl, valueEl);
    return item;
  }

  function setDetailMessage(message, isError = false) {
    if (!message) {
      els.detailMessage.hidden = true;
      els.detailMessage.textContent = "";
      els.detailMessage.className = "banner";
      return;
    }
    els.detailMessage.hidden = false;
    els.detailMessage.className = `banner${isError ? " banner-error" : ""}`;
    els.detailMessage.textContent = message;
  }

  async function openDetail(item) {
    if (state.loadingDetail) return;
    state.loadingDetail = true;
    state.selectedKey = `${item.generation}/${item.record_id}`;
    renderEvents();
    els.detailSummary.replaceChildren();
    els.detailNormalized.textContent = "";
    els.detailRaw.textContent = "";
    setDetailMessage("");
    els.detailLoading.hidden = false;
    if (!els.dialog.open) els.dialog.showModal();

    try {
      const detail = await api(
        `/api/v1/events/${encodeURIComponent(item.generation)}/${encodeURIComponent(item.record_id)}`,
      );
      const summary = detail.summary;
      const fields = [
        ["Event ID", summary.event_id, true],
        ["Generación / registro", `${summary.generation} / ${summary.record_id}`, true],
        ["Código", summary.code, true],
        ["Resultado", summary.outcome, true],
        ["Ocurrió (fuente)", fmtUtc(summary.occurred_at), true],
        ["Recibido (spool)", fmtUtc(summary.received_at), true],
        ["Host", summary.host, true],
        ["Cuenta", summary.account, true],
        ["Account ID", summary.account_id, true],
        ["IP origen", summary.source_ip, true],
        ["Tipo de logon", logonLabel(summary.logon_type), true],
      ];
      els.detailSummary.replaceChildren(...fields.map(([label, value, mono]) => detailItem(label, value, mono)));

      if (detail.raw_expired) {
        setDetailMessage("El XML original expiró por la retención de 30 días. El hecho normalizado se conserva.");
      } else if (!detail.normalized) {
        setDetailMessage("No se pudo normalizar el XML original.", true);
      }

      els.detailNormalized.textContent = detail.normalized
        ? JSON.stringify(detail.normalized, null, 2)
        : "(sin evidencia normalizada)";
      els.detailRaw.textContent = detail.raw_xml || "(XML original no disponible)";
    } catch (error) {
      if (error.message !== "unauthorized") {
        setDetailMessage(`No se pudo abrir el detalle: ${error.message}`, true);
      }
    } finally {
      els.detailLoading.hidden = true;
      state.loadingDetail = false;
    }
  }

  function csvCell(value) {
    const text = value === null || value === undefined ? "" : String(value);
    return `"${text.replaceAll('"', '""')}"`;
  }

  function download(filename, content, type) {
    const blob = new Blob([content], { type });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = filename;
    document.body.append(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);
  }

  function exportCsv() {
    const columns = [
      ["event_id", "event_id"],
      ["received_at", "received_at"],
      ["occurred_at", "occurred_at"],
      ["code", "code"],
      ["outcome", "outcome"],
      ["account", "account"],
      ["account_id", "account_id"],
      ["source_ip", "source_ip"],
      ["logon_type", "logon_type"],
      ["host", "host"],
      ["generation", "generation"],
      ["record_id", "record_id"],
    ];
    const lines = [columns.map(([header]) => csvCell(header)).join(",")];
    for (const item of state.items) {
      lines.push(columns.map(([key]) => csvCell(item[key])).join(","));
    }
    download(`sentinel-events-${Date.now()}.csv`, `${lines.join("\n")}\n`, "text/csv;charset=utf-8");
  }

  function exportJson() {
    download(`sentinel-events-${Date.now()}.json`, JSON.stringify(state.items, null, 2), "application/json");
  }

  /* Suppressions */
  function setSuppressionMessage(message, isError = false) {
    if (!message) {
      els.suppressionsMessage.hidden = true;
      els.suppressionsMessage.textContent = "";
      els.suppressionsMessage.className = "inline-message";
      return;
    }
    els.suppressionsMessage.hidden = false;
    els.suppressionsMessage.className = `inline-message${isError ? " is-error" : ""}`;
    els.suppressionsMessage.textContent = message;
  }

  function setSuppressionFormMessage(message, field) {
    for (const input of [els.suppressionRule, els.suppressionHost, els.suppressionAccount, els.suppressionCreatedBy, els.suppressionExpires, els.suppressionReason]) {
      input.removeAttribute("aria-invalid");
    }
    if (!message) {
      els.suppressionFormMessage.hidden = true;
      els.suppressionFormMessage.textContent = "";
      return;
    }
    els.suppressionFormMessage.hidden = false;
    els.suppressionFormMessage.textContent = message;
    if (field) {
      field.setAttribute("aria-invalid", "true");
      field.focus();
    }
  }

  async function loadSuppressions() {
    if (!state.suppressionsLoaded) els.suppressionsLoading.hidden = false;
    try {
      const data = await api("/api/v1/suppressions");
      state.suppressions = Array.isArray(data.items) ? data.items : [];
      state.suppressionsLoaded = true;
      els.suppressionsLoading.hidden = true;
      els.suppressionsError.hidden = true;
      els.suppressionsError.textContent = "";
      renderSuppressions();
    } catch (error) {
      if (error.message === "unauthorized") throw error;
      els.suppressionsLoading.hidden = true;
      els.suppressionsError.hidden = false;
      els.suppressionsError.textContent = `No se pudieron cargar las supresiones: ${error.message}`;
      els.suppressionsEmpty.hidden = true;
    }
  }

  function renderSuppressions() {
    els.suppressionsBody.replaceChildren();
    els.suppressionsCount.textContent = String(state.suppressions.length);
    els.suppressionsEmpty.hidden = state.suppressions.length > 0;
    for (const suppression of state.suppressions) {
      const row = document.createElement("tr");
      row.append(
        cell(`#${suppression.id}`, "mono-cell", "ID"),
        cell(suppression.rule_id, "mono-cell", "Regla"),
        cell(suppression.host || "Todos", suppression.host ? "mono-cell" : "muted-cell", "Host"),
        cell(suppression.account || "Todas", suppression.account ? "mono-cell" : "muted-cell", "Cuenta"),
        cell(suppression.reason, "wrap-cell", "Motivo"),
        cell(suppression.created_by, "", "Creada por"),
        cell(fmtUtc(suppression.expires_at), "mono-cell", "Vence (UTC)"),
      );

      let stateBadge;
      if (suppression.active) {
        stateBadge = badge("Activa", "ok");
      } else if (suppression.revoked_at) {
        stateBadge = badge("Revocada", "neutral");
      } else {
        stateBadge = badge("Expirada", "warn");
      }
      row.append(cellNode(stateBadge, "", "Estado"));

      if (suppression.active) {
        const revoke = document.createElement("button");
        revoke.type = "button";
        revoke.className = "btn btn-small btn-danger";
        revoke.textContent = "Revocar";
        revoke.setAttribute("aria-label", `Revocar supresión #${suppression.id}`);
        revoke.addEventListener("click", () => revokeSuppression(suppression, revoke));
        row.append(cellNode(revoke, "", "Acción"));
      } else {
        row.append(cell("N/D", "muted-cell", "Acción"));
      }
      els.suppressionsBody.append(row);
    }
  }

  async function revokeSuppression(suppression, button) {
    const confirmed = window.confirm(
      `¿Revocar la supresión #${suppression.id}? Las alertas nuevas volverán a evaluarse sin esta exclusión.`,
    );
    if (!confirmed) return;
    button.disabled = true;
    try {
      await api(`/api/v1/suppressions/${suppression.id}`, { method: "DELETE" });
      setSuppressionMessage(`Supresión #${suppression.id} revocada.`);
      await loadSuppressions();
    } catch (error) {
      if (error.message !== "unauthorized") {
        setSuppressionMessage(`No se pudo revocar la supresión: ${error.message}`, true);
      }
    } finally {
      if (button.isConnected) button.disabled = false;
    }
  }

  function openSuppressionDialog() {
    els.suppressionForm.reset();
    populateRuleOptions();
    if (!els.suppressionCreatedBy.value.trim()) els.suppressionCreatedBy.value = "analyst";
    const defaultExpiry = new Date(Date.now() + 60 * 60 * 1000);
    els.suppressionExpires.value = toLocalInput(defaultExpiry);
    setSuppressionFormMessage("");
    if (!els.suppressionDialog.open) els.suppressionDialog.showModal();
    els.suppressionRule.focus();
  }

  function closeSuppressionDialog() {
    setSuppressionFormMessage("");
    if (els.suppressionDialog.open) els.suppressionDialog.close();
  }

  async function refreshAll() {
    if (!state.token) return;
    setBanner("");
    const tasks = [
      loadHealth(),
      loadGaps(),
      loadIncidents(),
      loadRules(),
      loadSuppressions(),
      loadEvents(),
    ];
    try {
      await Promise.all(tasks);
    } catch (error) {
      if (error.message !== "unauthorized") setBanner(`Error de conexión: ${error.message}`);
      if (error.message === "unauthorized") showGate("Token inválido o expirado. Vuelve a pegar el token.");
    }
  }

  async function poll() {
    if (!state.token || document.hidden || !els.autoRefresh.checked) return;
    const tasks = [loadHealth(), loadGaps(), loadIncidents()];
    if (!els.suppressionDialog.open) tasks.push(loadSuppressions());
    try {
      await Promise.all(tasks);
      if (els.connStatus.classList.contains("status-error")) setConnStatus("Conectado", "ok");
    } catch (error) {
      if (error.message !== "unauthorized") {
        setConnStatus("Sin conexión", "error");
        setBanner(`No se pudo contactar la API: ${error.message}`);
      }
    }
  }

  function bindEvents() {
    els.tokenForm.addEventListener("submit", (event) => {
      event.preventDefault();
      const token = els.tokenInput.value.trim();
      if (!token) return;
      state.token = token;
      sessionStorage.setItem(TOKEN_KEY, token);
      els.tokenInput.value = "";
      hideGate();
      refreshAll();
    });

    els.refreshButton.addEventListener("click", () => refreshAll());
    els.filters.addEventListener("submit", (event) => {
      event.preventDefault();
      state.nextCursor = null;
      state.selectedKey = null;
      syncFiltersToUrl();
      loadEvents();
    });
    els.resetFilters.addEventListener("click", () => {
      resetFilterInputs();
      state.nextCursor = null;
      state.selectedKey = null;
      syncFiltersToUrl();
      loadEvents();
    });
    els.loadMore.addEventListener("click", () => loadEvents({ append: true }));
    els.exportCsv.addEventListener("click", exportCsv);
    els.exportJson.addEventListener("click", exportJson);
    els.detailClose.addEventListener("click", () => els.dialog.close());
    els.dialog.addEventListener("click", (event) => {
      const rect = els.dialog.getBoundingClientRect();
      const inside =
        event.clientX >= rect.left &&
        event.clientX <= rect.right &&
        event.clientY >= rect.top &&
        event.clientY <= rect.bottom;
      if (!inside) els.dialog.close();
    });

    els.incidentClose.addEventListener("click", () => els.incidentDialog.close());
    els.incidentDialog.addEventListener("click", (event) => {
      const rect = els.incidentDialog.getBoundingClientRect();
      const inside =
        event.clientX >= rect.left &&
        event.clientX <= rect.right &&
        event.clientY >= rect.top &&
        event.clientY <= rect.bottom;
      if (!inside) els.incidentDialog.close();
    });

    els.newSuppression.addEventListener("click", openSuppressionDialog);
    els.suppressionClose.addEventListener("click", closeSuppressionDialog);
    els.suppressionCancel.addEventListener("click", closeSuppressionDialog);
    els.suppressionDialog.addEventListener("click", (event) => {
      const rect = els.suppressionDialog.getBoundingClientRect();
      const inside =
        event.clientX >= rect.left &&
        event.clientX <= rect.right &&
        event.clientY >= rect.top &&
        event.clientY <= rect.bottom;
      if (!inside) closeSuppressionDialog();
    });
    for (const input of [els.suppressionRule, els.suppressionHost, els.suppressionAccount, els.suppressionCreatedBy, els.suppressionExpires, els.suppressionReason]) {
      input.addEventListener("input", () => {
        input.removeAttribute("aria-invalid");
        if (!els.suppressionFormMessage.hidden) setSuppressionFormMessage("");
      });
    }

    els.suppressionForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      setSuppressionFormMessage("");
      if (!els.suppressionForm.reportValidity()) return;
      const reason = els.suppressionReason.value.trim();
      if (!reason) {
        setSuppressionFormMessage("La nota debe explicar el motivo de la supresión.", els.suppressionReason);
        return;
      }
      const expiresRaw = els.suppressionExpires.value;
      const expiresDate = new Date(expiresRaw);
      if (!expiresRaw || Number.isNaN(expiresDate.getTime())) {
        setSuppressionFormMessage("Escribe una fecha de vencimiento válida.", els.suppressionExpires);
        return;
      }
      if (expiresDate.getTime() <= Date.now()) {
        setSuppressionFormMessage("La fecha de vencimiento debe estar en el futuro.", els.suppressionExpires);
        return;
      }
      const body = {
        rule_id: els.suppressionRule.value,
        reason,
        created_by: els.suppressionCreatedBy.value.trim() || "analyst",
        expires_at: expiresDate.toISOString(),
      };
      if (els.suppressionHost.value.trim()) body.host = els.suppressionHost.value.trim();
      if (els.suppressionAccount.value.trim()) body.account = els.suppressionAccount.value.trim();
      els.suppressionSubmit.disabled = true;
      els.suppressionSubmit.setAttribute("aria-busy", "true");
      try {
        const created = await api("/api/v1/suppressions", { method: "POST", body });
        els.suppressionDialog.close();
        setSuppressionMessage(`Supresión #${created.id} creada. Activa hasta ${fmtUtc(created.expires_at)}.`);
        await loadSuppressions();
      } catch (error) {
        if (error.message !== "unauthorized") {
          setSuppressionFormMessage(`No se pudo crear la supresión: ${error.message}`);
        }
      } finally {
        els.suppressionSubmit.disabled = false;
        els.suppressionSubmit.removeAttribute("aria-busy");
      }
    });

    els.statusForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      const detail = state.activeIncidentDetail;
      if (!detail) return;
      const reason = els.statusReason.value.trim();
      const body = {
        expected_revision: detail.incident.revision,
        status: els.statusNext.value,
        actor: els.statusActor.value.trim(),
      };
      if (reason) body.reason = reason;
      try {
        const updated = await api(`/api/v1/incidents/${detail.incident.id}`, {
          method: "PATCH",
          body,
        });
        state.activeIncidentDetail = updated;
        renderIncidentDetail(updated);
        els.statusReason.value = "";
        setIncidentMessage("");
        await loadIncidents();
      } catch (error) {
        if (error.message !== "unauthorized") {
          setIncidentMessage(`No se pudo actualizar el incidente: ${error.message}`);
        }
      }
    });

    els.noteForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      const detail = state.activeIncidentDetail;
      if (!detail) return;
      const note = els.noteBody.value.trim();
      if (!note) {
        setIncidentMessage("La nota no puede estar vacía.");
        return;
      }
      try {
        const updated = await api(`/api/v1/incidents/${detail.incident.id}/notes`, {
          method: "POST",
          body: {
            expected_revision: detail.incident.revision,
            actor: els.noteActor.value.trim(),
            note,
          },
        });
        state.activeIncidentDetail = updated;
        renderIncidentDetail(updated);
        els.noteBody.value = "";
        setIncidentMessage("");
        await loadIncidents();
      } catch (error) {
        if (error.message !== "unauthorized") {
          setIncidentMessage(`No se pudo agregar la nota: ${error.message}`);
        }
      }
    });
  }

  function init() {
    resetFilterInputs();
    applyFiltersFromUrl();
    els.filtersDisclosure.open = window.matchMedia("(min-width: 48rem)").matches;
    bindEvents();
    const fromHash = readHashToken();
    if (fromHash) {
      state.token = fromHash;
      sessionStorage.setItem(TOKEN_KEY, fromHash);
    } else {
      state.token = sessionStorage.getItem(TOKEN_KEY) || "";
    }
    if (!state.token) {
      showGate("");
      return;
    }
    hideGate();
    refreshAll();
    window.setInterval(poll, 5000);
  }

  init();
})();
