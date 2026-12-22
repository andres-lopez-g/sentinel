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
    activeIncident: null,
    loadingIncident: false,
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
    gapsBody: $("gaps-body"),
    gapsCount: $("gaps-count"),
    gapsEmpty: $("gaps-empty"),
    filters: $("filters"),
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
    eventsLoading: $("events-loading"),
    eventsSummary: $("events-summary"),
    eventsMore: $("events-more"),
    loadMore: $("load-more"),
    exportCsv: $("export-csv"),
    exportJson: $("export-json"),
    dialog: $("detail-dialog"),
    detailClose: $("detail-close"),
    detailMessage: $("detail-message"),
    detailSummary: $("detail-summary"),
    detailNormalized: $("detail-normalized"),
    detailRaw: $("detail-raw"),
    rulesMeta: $("rules-meta"),
    incidentsBody: $("incidents-body"),
    incidentsEmpty: $("incidents-empty"),
    incidentDialog: $("incident-dialog"),
    incidentClose: $("incident-close"),
    incidentMessage: $("incident-message"),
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
  };

  const pad = (value) => String(value).padStart(2, "0");

  function toLocalInput(date) {
    return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
  }

  function fmtUtc(value) {
    if (!value) return "—";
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
    if (value === null || value === undefined) return "—";
    const name = logonNames[value];
    return name ? `${value} · ${name}` : String(value);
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

  function card(label, value, hint, tone, mono) {
    const node = document.createElement("article");
    node.className = `card${tone ? ` card-${tone}` : ""}`;
    const labelEl = document.createElement("p");
    labelEl.className = "card-label";
    labelEl.textContent = label;
    const valueEl = document.createElement("p");
    valueEl.className = `card-value${mono ? " mono" : ""}`;
    valueEl.textContent = value;
    node.append(labelEl, valueEl);
    if (hint) {
      const hintEl = document.createElement("p");
      hintEl.className = "card-hint";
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
      card(
        "Estado del colector",
        degraded ? "Degradado" : "Saludable",
        degraded ? health.degraded_reason : "Sin degradación reportada",
        tone,
      ),
      card("Fuente", health.source || "—", "namespace de origen", "", true),
      card("Generación activa", health.generation || "—", "cambia tras reinicio de canal", "", true),
      card("Último record ID", health.last_record_id === null ? "—" : String(health.last_record_id), "bookmark persistido", "", true),
      card("Hechos almacenados", Number(health.fact_count || 0).toLocaleString("es-CO"), "retención de 12 meses"),
      card("XML crudo (comprimido)", fmtBytes(health.raw_bytes), "retención de 30 días"),
      card(
        "Brechas abiertas",
        String(health.open_gaps || 0),
        health.open_gaps > 0 ? "revisar cobertura" : "cobertura completa",
        health.open_gaps > 0 ? "warn" : "",
      ),
      card("API", `v${health.version}`, `servidor ${fmtUtc(health.server_time)}`, "", true),
    ];
    els.healthCards.replaceChildren(...cards);
    els.healthMeta.textContent = `Actualizado ${fmtUtc(health.server_time)} · servidor v${health.version}`;
    if (degraded || Number(health.open_gaps) > 0) {
      setConnStatus(degraded ? "Conectado · degradado" : "Conectado · brechas", "warn");
    } else {
      setConnStatus("Conectado · saludable", "ok");
    }
  }

  async function loadGaps() {
    const data = await api("/api/v1/gaps");
    const gaps = Array.isArray(data.items) ? data.items : [];
    els.gapsCount.textContent = String(gaps.length);
    els.gapsBody.replaceChildren();
    els.gapsEmpty.hidden = gaps.length > 0;
    const rows = [...gaps].reverse().slice(0, 20);
    for (const gap of rows) {
      const tr = document.createElement("tr");
      const cells = [
        fmtUtc(gap.observed_at),
        gap.reason,
        gap.generation,
        gap.last_good_record_id === null || gap.last_good_record_id === undefined ? "—" : String(gap.last_good_record_id),
        gap.lower_bound === null || gap.lower_bound === undefined ? "desconocido" : `≥ ${gap.lower_bound}`,
        gap.recovered_at ? fmtUtc(gap.recovered_at) : "Abierta",
      ];
      for (const [index, text] of cells.entries()) {
        const td = document.createElement("td");
        td.textContent = String(text);
        if (index !== 1) td.className = "mono-cell";
        if (index === 5 && !gap.recovered_at) td.className = "muted-cell";
        tr.append(td);
      }
      els.gapsBody.append(tr);
    }
  }

  const severityLabels = {
    low: "Baja",
    medium: "Media",
    high: "Alta",
    critical: "Crítica",
  };

  const statusLabels = {
    open: "Abierto",
    investigating: "Investigando",
    resolved: "Resuelto",
    closed: "Cerrado",
  };

  function pill(text, tone) {
    const span = document.createElement("span");
    span.className = `badge badge-${tone}`;
    span.textContent = text;
    return span;
  }

  function setIncidentMessage(message) {
    if (!message) {
      els.incidentMessage.hidden = true;
      els.incidentMessage.textContent = "";
      return;
    }
    els.incidentMessage.hidden = false;
    els.incidentMessage.textContent = message;
  }

  async function loadRules() {
    try {
      const data = await api("/api/v1/rules");
      const rules = Array.isArray(data.items) ? data.items : [];
      els.rulesMeta.textContent = rules.length
        ? rules.map((rule) => `${rule.id} v${rule.version} · ${rule.title}`).join(" | ")
        : "Sin reglas activas";
    } catch (error) {
      if (error.message !== "unauthorized") els.rulesMeta.textContent = "Reglas no disponibles";
    }
  }

  async function loadIncidents() {
    const data = await api("/api/v1/incidents?limit=100");
    state.incidents = Array.isArray(data.items) ? data.items : [];
    renderIncidents();
  }

  function renderIncidents() {
    els.incidentsBody.replaceChildren();
    els.incidentsEmpty.hidden = state.incidents.length > 0;
    for (const incident of state.incidents) {
      const row = document.createElement("tr");
      row.className = "incident-row";
      row.tabIndex = 0;
      row.setAttribute("role", "button");
      row.setAttribute("aria-label", `Abrir incidente ${incident.id}`);
      row.append(
        td(`#${incident.id}`, "mono-cell"),
      );
      const severityCell = document.createElement("td");
      severityCell.append(pill(severityLabels[incident.severity] || incident.severity, incident.severity));
      row.append(severityCell);
      row.append(td(String(incident.risk_score), "mono-cell"));
      const statusCell = document.createElement("td");
      statusCell.append(pill(statusLabels[incident.status] || incident.status, `status-${incident.status}`));
      row.append(statusCell);
      row.append(
        td(incident.host, "mono-cell"),
        td(incident.account, "mono-cell"),
        td(String(incident.alert_count), "mono-cell"),
        td(fmtUtc(incident.updated_at), "mono-cell"),
      );
      const open = () => openIncident(incident.id);
      row.addEventListener("click", open);
      row.addEventListener("keydown", (event) => {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          open();
        }
      });
      els.incidentsBody.append(row);
    }
  }

  async function openIncident(id) {
    if (state.loadingIncident) return;
    state.loadingIncident = true;
    state.activeIncidentDetail = null;
    setIncidentMessage("");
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
    els.incidentSummary.replaceChildren(
      ...fields.map(([label, value, mono]) => detailItem(label, value, mono)),
    );

    els.incidentAlerts.replaceChildren();
    for (const alert of detail.alerts) {
      const card = document.createElement("article");
      card.className = "alert-card";
      const head = document.createElement("div");
      head.className = "alert-head";
      const title = document.createElement("p");
      title.className = "alert-title";
      title.textContent = `${alert.rule_id} v${alert.rule_version}`;
      head.append(
        title,
        pill(severityLabels[alert.risk_level] || alert.risk_level, alert.risk_level),
        pill(`${alert.risk_score}/100`, "risk"),
      );
      const meta = document.createElement("p");
      meta.className = "meta";
      meta.textContent =
        `Ventana ${fmtUtc(alert.window_start)} → ${fmtUtc(alert.window_end)} · ` +
        `componentes base ${alert.score.base_rule_impact} + corroboración ${alert.score.corroboration} + criticidad ${alert.score.asset_criticality} · ` +
        `huella ${alert.fingerprint}`;
      const evidenceList = document.createElement("div");
      evidenceList.className = "evidence-list";
      for (const item of alert.evidence) {
        const button = document.createElement("button");
        button.type = "button";
        button.className = "evidence-link";
        const role = item.role === "trigger" ? "Disparador" : "Fallo";
        button.textContent = `${role} · ${fmtUtc(item.occurred_at)} · ${item.generation}/${item.record_id}`;
        button.addEventListener("click", () => {
          els.incidentDialog.close();
          openDetail({ generation: item.generation, record_id: item.record_id });
        });
        evidenceList.append(button);
      }
      card.append(head, meta, evidenceList);
      els.incidentAlerts.append(card);
    }

    els.incidentTimeline.replaceChildren();
    for (const entry of detail.timeline) {
      const item = document.createElement("li");
      item.className = "timeline-item";
      const top = document.createElement("div");
      top.className = "timeline-top";
      const dot = document.createElement("span");
      dot.className = `timeline-kind timeline-kind-${entry.kind}`;
      dot.textContent = entry.kind;
      top.append(
        dot,
        tdText(entry.actor, "timeline-actor"),
        tdText(fmtUtc(entry.at), "timeline-time mono-cell"),
      );
      item.append(top);
      let bodyText = entry.body || "";
      if (entry.kind === "status") {
        const transition = `${entry.old_value || "—"} → ${entry.new_value || "—"}`;
        bodyText = bodyText ? `${transition} · ${bodyText}` : transition;
      }
      if (entry.alert_id !== null && entry.alert_id !== undefined) {
        bodyText = `${bodyText} · alerta #${entry.alert_id}`;
      }
      if (bodyText) item.append(tdText(bodyText, "timeline-body"));
      els.incidentTimeline.append(item);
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
  }

  function td(text, className) {
    const cell = document.createElement("td");
    cell.textContent = text;
    if (className) cell.className = className;
    return cell;
  }

  function badge(text, outcome) {
    const span = document.createElement("span");
    const tone = outcome === "success" || outcome === "failure" ? outcome : "unknown";
    span.className = `badge badge-${tone}`;
    span.textContent = text;
    return span;
  }

  function renderEvents() {
    els.eventsBody.replaceChildren();
    const count = state.items.length;
    els.eventsSummary.textContent =
      count === 0
        ? "0 eventos en esta página"
        : `${count} evento${count === 1 ? "" : "s"} en esta página${state.nextCursor ? " · hay más" : ""}`;
    els.eventsEmpty.hidden = count > 0 || state.loadingEvents;
    els.eventsMore.hidden = !state.nextCursor;
    els.exportCsv.disabled = count === 0;
    els.exportJson.disabled = count === 0;

    for (const item of state.items) {
      const tr = document.createElement("tr");
      const key = `${item.generation}/${item.record_id}`;
      tr.dataset.key = key;
      tr.tabIndex = 0;
      tr.setAttribute("role", "button");
      tr.setAttribute("aria-label", `Abrir evento ${item.record_id}`);
      if (state.selectedKey === key) tr.classList.add("is-selected");

      tr.append(
        td(fmtUtc(item.received_at), "mono-cell"),
        td(fmtUtc(item.occurred_at), "mono-cell"),
      );

      const codeCell = document.createElement("td");
      const codeBadge = document.createElement("span");
      codeBadge.className = "code-badge";
      codeBadge.textContent = item.code;
      codeCell.append(codeBadge);
      tr.append(codeCell);

      const outcomeCell = document.createElement("td");
      outcomeCell.append(badge(item.outcome, item.outcome));
      tr.append(outcomeCell);

      tr.append(
        td(item.account || "—", item.account ? "mono-cell" : "muted-cell"),
        td(item.source_ip || "—", item.source_ip ? "mono-cell" : "muted-cell"),
        td(logonLabel(item.logon_type), "mono-cell"),
        td(item.host || "—", item.host ? "mono-cell" : "muted-cell"),
        td(item.record_id, "mono-cell"),
      );

      const open = () => openDetail(item);
      tr.addEventListener("click", open);
      tr.addEventListener("keydown", (event) => {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          open();
        }
      });
      els.eventsBody.append(tr);
    }
  }

  async function loadEvents({ append = false } = {}) {
    if (!state.token || state.loadingEvents) return;
    state.loadingEvents = true;
    els.eventsLoading.hidden = false;
    els.eventsEmpty.hidden = true;
    const params = filterParams();
    if (append && state.nextCursor) params.set("cursor", state.nextCursor);
    try {
      const data = await api(`/api/v1/events?${params.toString()}`);
      state.items = append ? state.items.concat(data.items) : data.items;
      state.nextCursor = data.next_cursor || null;
      setBanner("");
    } catch (error) {
      if (error.message !== "unauthorized") setBanner(`No se pudieron cargar los eventos: ${error.message}`);
    } finally {
      state.loadingEvents = false;
      els.eventsLoading.hidden = true;
      renderEvents();
    }
  }

  function detailItem(label, value, mono = false) {
    const item = document.createElement("div");
    item.className = "detail-item";
    const labelEl = document.createElement("p");
    labelEl.className = "card-label";
    labelEl.textContent = label;
    const valueEl = document.createElement("p");
    valueEl.className = `card-value${mono ? " mono" : ""}`;
    valueEl.textContent = value === null || value === undefined || value === "" ? "—" : String(value);
    item.append(labelEl, valueEl);
    return item;
  }

  async function openDetail(item) {
    if (state.loadingDetail) return;
    state.loadingDetail = true;
    state.selectedKey = `${item.generation}/${item.record_id}`;
    renderEvents();
    els.detailSummary.replaceChildren();
    els.detailNormalized.textContent = "";
    els.detailRaw.textContent = "";
    els.detailMessage.hidden = true;
    els.detailMessage.textContent = "";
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
        ["Logon type", logonLabel(summary.logon_type), true],
      ];
      els.detailSummary.replaceChildren(...fields.map(([label, value, mono]) => detailItem(label, value, mono)));

      if (detail.raw_expired) {
        els.detailMessage.hidden = false;
        els.detailMessage.textContent =
          "El XML original expiró por la retención de 30 días; el hecho normalizado se conserva.";
      } else if (!detail.normalized) {
        els.detailMessage.hidden = false;
        els.detailMessage.textContent = "No se pudo normalizar el XML original.";
      }

      els.detailNormalized.textContent = detail.normalized
        ? JSON.stringify(detail.normalized, null, 2)
        : "(sin evidencia normalizada)";
      els.detailRaw.textContent = detail.raw_xml || "(XML original no disponible)";
    } catch (error) {
      if (error.message !== "unauthorized") {
        els.detailMessage.hidden = false;
        els.detailMessage.textContent = `No se pudo abrir el detalle: ${error.message}`;
      }
    } finally {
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

  async function refreshAll() {
    if (!state.token) return;
    setBanner("");
    const tasks = [loadHealth(), loadGaps(), loadIncidents(), loadRules(), loadEvents()];
    try {
      await Promise.all(tasks);
    } catch (error) {
      if (error.message !== "unauthorized") setBanner(`Error de conexión: ${error.message}`);
      if (error.message === "unauthorized") showGate("Token inválido o expirado. Vuelve a pegar el token.");
    }
  }

  async function poll() {
    if (!state.token || document.hidden || !els.autoRefresh.checked) return;
    try {
      await Promise.all([loadHealth(), loadGaps(), loadIncidents()]);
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
      loadEvents();
    });
    els.resetFilters.addEventListener("click", () => {
      resetFilterInputs();
      state.nextCursor = null;
      state.selectedKey = null;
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
