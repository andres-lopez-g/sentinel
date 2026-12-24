//! Application state, background refresh wiring and deterministic demo scenes.

use chrono::{Duration as ChronoDuration, Utc};
use rune::{Latest, TextEdit, Tx};

use crate::client::{ApiError, BaseUrl, Client};
use crate::demo;
use crate::model::{
    CODE_FILTERS, EventDetail, EventFilters, EventPage, EventSummary, Gap, Health, Incident,
    IncidentDetail, NewSuppression, RuleInfo, Suppression,
};
use crate::theme::status_label;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Gate,
    Connected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Incidents,
    Events,
    Suppressions,
}

impl Tab {
    pub fn label(self) -> &'static str {
        match self {
            Self::Incidents => "Incidentes",
            Self::Events => "Eventos",
            Self::Suppressions => "Supresiones",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutcomeFilter {
    All,
    Success,
    Failure,
}

impl OutcomeFilter {
    pub fn api_value(self) -> Option<&'static str> {
        match self {
            Self::All => None,
            Self::Success => Some("success"),
            Self::Failure => Some("failure"),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::All => "Todos",
            Self::Success => "Éxito",
            Self::Failure => "Fallo",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventKey {
    pub generation: String,
    pub record_id: String,
}

/// Startup configuration derived from CLI flags, environment and token file.
#[derive(Clone, Default)]
pub struct LaunchConfig {
    pub url: String,
    pub token: Option<String>,
    pub gate_notice: Option<String>,
}

impl std::fmt::Debug for LaunchConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LaunchConfig")
            .field("url", &self.url)
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .field("gate_notice", &self.gate_notice)
            .finish()
    }
}

pub struct RefreshBundle {
    pub health: Health,
    pub gaps: Vec<Gap>,
    pub incidents: Vec<Incident>,
    pub rules: Vec<RuleInfo>,
    pub suppressions: Vec<Suppression>,
}

pub struct EventsOutcome {
    pub append: bool,
    pub result: Result<EventPage, ApiError>,
}

pub enum MutationOutcome {
    Note {
        id: i64,
        result: Result<IncidentDetail, ApiError>,
    },
    Transition {
        id: i64,
        result: Result<IncidentDetail, ApiError>,
    },
    CreateSuppression(Result<Suppression, ApiError>),
    RevokeSuppression {
        id: i64,
        result: Result<(), ApiError>,
    },
}

pub struct State {
    pub demo: bool,
    pub screen: Screen,
    pub tab: Tab,
    pub base_url: String,
    pub token: Option<String>,
    pub url_field: TextEdit,
    pub token_field: TextEdit,
    pub gate_error: Option<String>,
    pub gate_notice: Option<String>,
    pub auto_refresh: bool,
    pub refreshing: bool,
    pub next_refresh_at: Option<f64>,
    pub last_refresh_error: Option<String>,
    pub health: Option<Health>,
    pub gaps: Vec<Gap>,
    pub incidents: Vec<Incident>,
    pub selected_incident: Option<i64>,
    pub incident_detail: Option<IncidentDetail>,
    pub incident_loading: bool,
    pub incident_error: Option<String>,
    pub note_input: TextEdit,
    pub transition_reason: TextEdit,
    pub action_error: Option<String>,
    pub action_notice: Option<String>,
    pub action_busy: bool,
    pub code_filters: [bool; CODE_FILTERS.len()],
    pub outcome_filter: OutcomeFilter,
    pub account_filter: TextEdit,
    pub source_ip_filter: TextEdit,
    pub generation_filter: TextEdit,
    pub limit_filter: TextEdit,
    pub events: Vec<EventSummary>,
    pub events_next_cursor: Option<String>,
    pub events_loaded: bool,
    pub events_loading: bool,
    pub events_error: Option<String>,
    pub selected_event: Option<EventKey>,
    pub event_detail: Option<EventDetail>,
    pub event_detail_loading: bool,
    pub event_detail_error: Option<String>,
    pub suppressions: Vec<Suppression>,
    pub suppressions_loading: bool,
    pub suppressions_error: Option<String>,
    pub rules: Vec<RuleInfo>,
    pub sup_rule_idx: usize,
    pub sup_host: TextEdit,
    pub sup_account: TextEdit,
    pub sup_reason: TextEdit,
    pub sup_created_by: TextEdit,
    pub sup_expires: TextEdit,
    pub sup_form_error: Option<String>,
    pub sup_notice: Option<String>,
    pub sup_busy: bool,
    pub refresh_latest: Latest<Result<RefreshBundle, ApiError>>,
    pub incident_latest: Latest<Result<IncidentDetail, ApiError>>,
    pub events_latest: Latest<EventsOutcome>,
    pub event_detail_latest: Latest<Result<EventDetail, ApiError>>,
    pub mutation_latest: Latest<MutationOutcome>,
}

fn empty_state() -> State {
    State {
        demo: false,
        screen: Screen::Gate,
        tab: Tab::Incidents,
        base_url: demo::DEMO_URL.to_string(),
        token: None,
        url_field: TextEdit::new(demo::DEMO_URL),
        token_field: TextEdit::default(),
        gate_error: None,
        gate_notice: Some(
            "Introduce la URL loopback y el token Bearer de sentinel-api.".to_string(),
        ),
        auto_refresh: true,
        refreshing: false,
        next_refresh_at: None,
        last_refresh_error: None,
        health: None,
        gaps: Vec::new(),
        incidents: Vec::new(),
        selected_incident: None,
        incident_detail: None,
        incident_loading: false,
        incident_error: None,
        note_input: TextEdit::default(),
        transition_reason: TextEdit::default(),
        action_error: None,
        action_notice: None,
        action_busy: false,
        code_filters: [false; CODE_FILTERS.len()],
        outcome_filter: OutcomeFilter::All,
        account_filter: TextEdit::default(),
        source_ip_filter: TextEdit::default(),
        generation_filter: TextEdit::default(),
        limit_filter: TextEdit::new("50"),
        events: Vec::new(),
        events_next_cursor: None,
        events_loaded: false,
        events_loading: false,
        events_error: None,
        selected_event: None,
        event_detail: None,
        event_detail_loading: false,
        event_detail_error: None,
        suppressions: Vec::new(),
        suppressions_loading: false,
        suppressions_error: None,
        rules: Vec::new(),
        sup_rule_idx: 0,
        sup_host: TextEdit::default(),
        sup_account: TextEdit::default(),
        sup_reason: TextEdit::default(),
        sup_created_by: TextEdit::default(),
        sup_expires: TextEdit::new(default_expiry()),
        sup_form_error: None,
        sup_notice: None,
        sup_busy: false,
        refresh_latest: Latest::default(),
        incident_latest: Latest::default(),
        events_latest: Latest::default(),
        event_detail_latest: Latest::default(),
        mutation_latest: Latest::default(),
    }
}

pub fn default_expiry() -> String {
    (Utc::now() + ChronoDuration::hours(24))
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string()
}

impl State {
    pub fn new(config: LaunchConfig) -> Self {
        let mut state = empty_state();
        let url = if config.url.trim().is_empty() {
            demo::DEMO_URL.to_string()
        } else {
            config.url.trim().to_string()
        };
        state.url_field.replace_text(&url);
        state.base_url = url;
        state.gate_notice = config
            .gate_notice
            .or_else(|| Some(state.gate_notice.clone().unwrap_or_default()));
        if let Some(token) = config.token.filter(|value| !value.trim().is_empty()) {
            let token = token.trim().to_string();
            state.token_field.replace_text(&token);
            state.token = Some(token);
            state.screen = Screen::Connected;
            state.gate_notice = None;
            state.expires_default_now();
        }
        state
    }

    pub fn setup(s: &mut State, waker: rune::Waker) {
        s.refresh_latest.set_waker(waker.clone());
        s.incident_latest.set_waker(waker.clone());
        s.events_latest.set_waker(waker.clone());
        s.event_detail_latest.set_waker(waker.clone());
        s.mutation_latest.set_waker(waker);
    }

    /// Runs once after the first frame; starts the initial refresh only for live sessions.
    pub fn on_ready(&mut self) {
        if self.demo {
            return;
        }
        if self.screen == Screen::Connected && self.token.is_some() {
            self.refresh();
        }
    }

    pub fn expires_default_now(&mut self) {
        self.sup_expires.replace_text(default_expiry());
    }

    // ---------- connection ----------

    pub fn connect_from_gate(&mut self) {
        let raw_url = self.url_field.text.clone();
        let base = match BaseUrl::parse(&raw_url) {
            Ok(base) => base,
            Err(error) => {
                self.gate_error = Some(error.message());
                return;
            }
        };
        let token = self.token_field.text.trim().to_string();
        if token.is_empty() {
            self.gate_error = Some("Introduce el token Bearer de la API.".to_string());
            return;
        }
        if token.contains(['\r', '\n', '\0']) {
            self.gate_error = Some("El token contiene caracteres no permitidos.".to_string());
            return;
        }
        if self.demo {
            self.gate_error =
                Some("Escena de demostración: no se realizan conexiones a la API.".to_string());
            return;
        }
        self.base_url = base.as_string();
        self.url_field.replace_text(&self.base_url);
        self.token = Some(token);
        self.screen = Screen::Connected;
        self.gate_error = None;
        self.gate_notice = None;
        self.last_refresh_error = None;
        self.next_refresh_at = None;
        self.health = None;
        self.gaps.clear();
        self.incidents.clear();
        self.selected_incident = None;
        self.incident_detail = None;
        self.incident_error = None;
        self.events.clear();
        self.events_loaded = false;
        self.events_next_cursor = None;
        self.events_error = None;
        self.selected_event = None;
        self.event_detail = None;
        self.event_detail_error = None;
        self.suppressions.clear();
        self.suppressions_error = None;
        self.action_error = None;
        self.action_notice = None;
        self.sup_form_error = None;
        self.sup_notice = None;
        self.refresh();
    }

    pub fn disconnect(&mut self) {
        self.refresh_latest.cancel();
        self.incident_latest.cancel();
        self.events_latest.cancel();
        self.event_detail_latest.cancel();
        self.mutation_latest.cancel();
        self.screen = Screen::Gate;
        self.token = None;
        self.token_field.replace_text("");
        self.gate_error = None;
        self.gate_notice =
            Some("Introduce la URL loopback y el token Bearer de sentinel-api.".to_string());
        self.refreshing = false;
        self.next_refresh_at = None;
        self.last_refresh_error = None;
        self.incident_loading = false;
        self.events_loading = false;
        self.event_detail_loading = false;
        self.action_busy = false;
        self.sup_busy = false;
    }

    pub fn refresh(&mut self) {
        if self.demo || self.screen != Screen::Connected {
            return;
        }
        let Some(token) = self.token.clone() else {
            return;
        };
        let base = self.base_url.clone();
        self.refreshing = true;
        self.last_refresh_error = None;
        self.refresh_latest.request((), move |_| {
            let client = Client::new(&base, &token)?;
            let health = client.health()?;
            let gaps = client.open_gaps()?;
            let incidents = client.incidents(50)?;
            let rules = client.rules()?;
            let suppressions = client.suppressions()?;
            Ok(RefreshBundle {
                health,
                gaps,
                incidents,
                rules,
                suppressions,
            })
        });
    }

    fn handle_auth_loss(&mut self, error: &ApiError) -> bool {
        if !error.is_unauthorized() {
            return false;
        }
        self.refresh_latest.cancel();
        self.incident_latest.cancel();
        self.events_latest.cancel();
        self.event_detail_latest.cancel();
        self.mutation_latest.cancel();
        self.screen = Screen::Gate;
        self.token = None;
        self.gate_error = Some(error.message());
        self.gate_notice = None;
        self.refreshing = false;
        self.next_refresh_at = None;
        self.incident_loading = false;
        self.events_loading = false;
        self.event_detail_loading = false;
        self.action_busy = false;
        self.sup_busy = false;
        self.last_refresh_error = None;
        true
    }

    // ---------- tabs and selection ----------

    pub fn set_tab(&mut self, tab: Tab) {
        self.tab = tab;
        if tab == Tab::Events && !self.events_loaded && !self.events_loading {
            self.apply_filters();
        }
    }

    pub fn select_incident(&mut self, id: i64) {
        self.selected_incident = Some(id);
        self.incident_error = None;
        self.action_error = None;
        self.action_notice = None;
        self.note_input.replace_text("");
        self.transition_reason.replace_text("");
        if self.demo {
            let detail = if id == 1 {
                Some(demo::incident_detail())
            } else {
                None
            };
            match detail {
                Some(detail) => {
                    self.incident_detail = Some(detail);
                    self.incident_loading = false;
                }
                None => {
                    self.incident_detail = None;
                    self.incident_error =
                        Some("Incidente no disponible en la escena de demostración.".to_string());
                }
            }
            return;
        }
        let Some(token) = self.token.clone() else {
            return;
        };
        let base = self.base_url.clone();
        self.incident_loading = true;
        self.incident_detail = None;
        self.incident_latest.request((), move |_| {
            let client = Client::new(&base, &token)?;
            client.incident_detail(id)
        });
    }

    pub fn open_evidence(&mut self, generation: &str, record_id: &str) {
        self.tab = Tab::Events;
        if !self.events_loaded && !self.demo {
            self.apply_filters();
        }
        self.select_event(generation, record_id);
    }

    pub fn select_event(&mut self, generation: &str, record_id: &str) {
        let key = EventKey {
            generation: generation.to_string(),
            record_id: record_id.to_string(),
        };
        self.selected_event = Some(key.clone());
        self.event_detail_error = None;
        if self.demo {
            let summary = demo::events().into_iter().find(|event| {
                event.generation == key.generation && event.record_id == key.record_id
            });
            self.event_detail = summary.as_ref().map(demo::event_detail);
            if self.event_detail.is_none() {
                self.event_detail_error =
                    Some("Evento no disponible en la escena de demostración.".to_string());
            }
            self.event_detail_loading = false;
            return;
        }
        let Some(token) = self.token.clone() else {
            return;
        };
        let base = self.base_url.clone();
        self.event_detail_loading = true;
        self.event_detail = None;
        self.event_detail_latest.request((), move |_| {
            let client = Client::new(&base, &token)?;
            client.event_detail(&key.generation, &key.record_id)
        });
    }

    // ---------- incident workflow ----------

    pub fn add_note(&mut self) {
        self.action_error = None;
        self.action_notice = None;
        let Some(detail) = &self.incident_detail else {
            return;
        };
        let note = self.note_input.text.trim().to_string();
        if note.is_empty() {
            self.action_error = Some("La nota no puede estar vacía.".to_string());
            return;
        }
        let id = detail.incident.id;
        let revision = detail.incident.revision;
        if self.demo {
            self.action_error = Some(
                "Escena de demostración: las acciones de triage no se envían a la API.".to_string(),
            );
            return;
        }
        let Some(token) = self.token.clone() else {
            return;
        };
        let base = self.base_url.clone();
        self.action_busy = true;
        self.mutation_latest.request((), move |_| {
            let result = Client::new(&base, &token)
                .and_then(|client| client.add_note(id, revision, &note, None));
            MutationOutcome::Note { id, result }
        });
    }

    pub fn transition_incident(&mut self, status: &'static str) {
        self.action_error = None;
        self.action_notice = None;
        let Some(detail) = &self.incident_detail else {
            return;
        };
        let current = detail.incident.status.clone();
        let id = detail.incident.id;
        let revision = detail.incident.revision;
        let reason = self.transition_reason.text.trim().to_string();
        if matches!(current.as_str(), "resolved" | "closed")
            && status == "open"
            && reason.is_empty()
        {
            self.action_error = Some("Reabrir un incidente requiere un motivo.".to_string());
            return;
        }
        if self.demo {
            self.action_error = Some(
                "Escena de demostración: las acciones de triage no se envían a la API.".to_string(),
            );
            return;
        }
        let Some(token) = self.token.clone() else {
            return;
        };
        let base = self.base_url.clone();
        self.action_busy = true;
        self.mutation_latest.request((), move |_| {
            let reason_opt = (!reason.is_empty()).then_some(reason.as_str());
            let result = Client::new(&base, &token).and_then(|client| {
                client.transition_incident(id, revision, status, None, reason_opt)
            });
            MutationOutcome::Transition { id, result }
        });
    }

    // ---------- event filters and pagination ----------

    pub fn current_filters(&self, append: bool) -> EventFilters {
        let codes = CODE_FILTERS
            .iter()
            .enumerate()
            .filter(|(index, _)| self.code_filters[*index])
            .map(|(_, (code, _))| (*code).to_string())
            .collect();
        EventFilters {
            codes,
            outcome: self.outcome_filter.api_value().map(str::to_string),
            account: self.account_filter.text.clone(),
            source_ip: self.source_ip_filter.text.clone(),
            generation: self.generation_filter.text.clone(),
            limit: self.limit_filter.text.clone(),
            cursor: if append {
                self.events_next_cursor.clone()
            } else {
                None
            },
        }
    }

    pub fn toggle_code(&mut self, index: usize) {
        if let Some(slot) = self.code_filters.get_mut(index) {
            *slot = !*slot;
        }
    }

    pub fn set_outcome(&mut self, outcome: OutcomeFilter) {
        self.outcome_filter = outcome;
    }

    pub fn clear_filters(&mut self) {
        self.code_filters = [false; CODE_FILTERS.len()];
        self.outcome_filter = OutcomeFilter::All;
        self.account_filter.replace_text("");
        self.source_ip_filter.replace_text("");
        self.generation_filter.replace_text("");
        self.limit_filter.replace_text("50");
        self.apply_filters();
    }

    pub fn apply_filters(&mut self) {
        if self.demo {
            self.apply_demo_filters();
            return;
        }
        let Some(token) = self.token.clone() else {
            return;
        };
        let filters = self.current_filters(false);
        let base = self.base_url.clone();
        self.events_loading = true;
        self.events_error = None;
        self.events_latest.request(false, move |append| {
            let result = Client::new(&base, &token).and_then(|client| client.events(&filters));
            EventsOutcome { append, result }
        });
    }

    pub fn load_more_events(&mut self) {
        if self.demo {
            return;
        }
        let Some(cursor) = self.events_next_cursor.clone() else {
            return;
        };
        if cursor.is_empty() {
            return;
        }
        let Some(token) = self.token.clone() else {
            return;
        };
        let filters = self.current_filters(true);
        let base = self.base_url.clone();
        self.events_loading = true;
        self.events_error = None;
        self.events_latest.request(true, move |append| {
            let result = Client::new(&base, &token).and_then(|client| client.events(&filters));
            EventsOutcome { append, result }
        });
    }

    fn apply_demo_filters(&mut self) {
        let mut error = None;
        let limit = match self.limit_filter.text.trim() {
            "" => 50usize,
            raw => match raw.parse::<usize>() {
                Ok(value) if (1..=200).contains(&value) => value,
                _ => {
                    error = Some("limit debe estar entre 1 y 200.".to_string());
                    50
                }
            },
        };
        if let Some(message) = error {
            self.events_error = Some(message);
            return;
        }
        let codes: Vec<String> = CODE_FILTERS
            .iter()
            .enumerate()
            .filter(|(index, _)| self.code_filters[*index])
            .map(|(_, (code, _))| (*code).to_string())
            .collect();
        let outcome = self.outcome_filter.api_value();
        let account = self.account_filter.text.trim().to_ascii_lowercase();
        let source_ip = self.source_ip_filter.text.trim();
        let generation = self.generation_filter.text.trim();
        let filtered: Vec<EventSummary> = demo::events()
            .into_iter()
            .filter(|event| codes.is_empty() || codes.contains(&event.code))
            .filter(|event| outcome.is_none_or(|value| event.outcome == value))
            .filter(|event| {
                account.is_empty()
                    || event
                        .account
                        .as_deref()
                        .is_some_and(|value| value.to_ascii_lowercase() == account)
            })
            .filter(|event| {
                source_ip.is_empty()
                    || event
                        .source_ip
                        .as_deref()
                        .is_some_and(|value| value == source_ip)
            })
            .filter(|event| generation.is_empty() || event.generation == generation)
            .take(limit)
            .collect();
        self.events = filtered;
        self.events_next_cursor = None;
        self.events_loaded = true;
        self.events_loading = false;
        self.events_error = None;
    }

    // ---------- suppressions ----------

    pub fn select_rule(&mut self, index: usize) {
        if index < self.rules.len() {
            self.sup_rule_idx = index;
        }
    }

    fn optional_field(&self, edit: &TextEdit) -> Option<String> {
        let trimmed = edit.text.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_string())
    }

    pub fn create_suppression(&mut self) {
        self.sup_form_error = None;
        self.sup_notice = None;
        let Some(rule) = self.rules.get(self.sup_rule_idx) else {
            self.sup_form_error =
                Some("No hay reglas de detección cargadas; actualiza la conexión.".to_string());
            return;
        };
        let reason = self.sup_reason.text.trim().to_string();
        if reason.is_empty() {
            self.sup_form_error = Some("El motivo de la supresión es obligatorio.".to_string());
            return;
        }
        let expires_raw = self.sup_expires.text.trim();
        let expires = match chrono::DateTime::parse_from_rfc3339(expires_raw) {
            Ok(value) => value.with_timezone(&Utc),
            Err(_) => {
                self.sup_form_error = Some(
                    "expires_at debe ser una fecha RFC 3339 UTC, por ejemplo 2026-12-23T20:00:00Z."
                        .to_string(),
                );
                return;
            }
        };
        if expires <= Utc::now() {
            self.sup_form_error = Some("expires_at debe ser una fecha futura.".to_string());
            return;
        }
        let input = NewSuppression {
            rule_id: rule.id.clone(),
            host: self.optional_field(&self.sup_host),
            account: self.optional_field(&self.sup_account),
            reason,
            created_by: self.optional_field(&self.sup_created_by),
            expires_at: expires.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        };
        if self.demo {
            self.sup_notice = Some(
                "Escena de demostración: no se ha enviado ninguna solicitud a la API.".to_string(),
            );
            return;
        }
        let Some(token) = self.token.clone() else {
            return;
        };
        let base = self.base_url.clone();
        self.sup_busy = true;
        self.mutation_latest.request((), move |_| {
            let result =
                Client::new(&base, &token).and_then(|client| client.create_suppression(&input));
            MutationOutcome::CreateSuppression(result)
        });
    }

    pub fn revoke_suppression(&mut self, id: i64) {
        self.sup_form_error = None;
        self.sup_notice = None;
        if self.demo {
            self.sup_notice = Some(
                "Escena de demostración: no se ha enviado ninguna solicitud a la API.".to_string(),
            );
            return;
        }
        let Some(token) = self.token.clone() else {
            return;
        };
        let base = self.base_url.clone();
        self.sup_busy = true;
        self.mutation_latest.request((), move |_| {
            let result =
                Client::new(&base, &token).and_then(|client| client.delete_suppression(id));
            MutationOutcome::RevokeSuppression { id, result }
        });
    }

    // ---------- result application ----------

    fn merge_incident(&mut self, incident: &Incident) {
        if let Some(existing) = self
            .incidents
            .iter_mut()
            .find(|item| item.id == incident.id)
        {
            *existing = incident.clone();
        } else {
            self.incidents.insert(0, incident.clone());
        }
    }

    fn apply_detail(&mut self, id: i64, result: Result<IncidentDetail, ApiError>) {
        self.action_busy = false;
        match result {
            Ok(detail) => {
                self.merge_incident(&detail.incident);
                if self.selected_incident == Some(id) {
                    self.incident_detail = Some(detail);
                }
                self.action_error = None;
            }
            Err(error) => {
                if self.handle_auth_loss(&error) {
                    return;
                }
                self.action_error = Some(error.message());
                if matches!(error, ApiError::Conflict(_)) {
                    // Reload the detail so the next attempt uses the current revision.
                    self.select_incident(id);
                    self.action_error = Some(error.message());
                }
            }
        }
    }

    fn apply_refresh(&mut self, result: Result<RefreshBundle, ApiError>) {
        self.refreshing = false;
        match result {
            Ok(bundle) => {
                self.last_refresh_error = None;
                self.health = Some(bundle.health);
                self.gaps = bundle.gaps;
                self.incidents = bundle.incidents;
                if !bundle.rules.is_empty() {
                    self.rules = bundle.rules;
                    if self.sup_rule_idx >= self.rules.len() {
                        self.sup_rule_idx = 0;
                    }
                }
                self.suppressions = bundle.suppressions;
                self.suppressions_loading = false;
                self.suppressions_error = None;
            }
            Err(error) => {
                if self.handle_auth_loss(&error) {
                    return;
                }
                let message = error.message();
                if self.health.is_none() {
                    self.screen = Screen::Gate;
                    self.gate_error = Some(message);
                    self.gate_notice = None;
                    self.token = None;
                } else {
                    self.last_refresh_error = Some(message);
                }
            }
        }
    }

    fn apply_incident_result(&mut self, result: Result<IncidentDetail, ApiError>) {
        self.incident_loading = false;
        match result {
            Ok(detail) => {
                if self.selected_incident == Some(detail.incident.id) {
                    self.incident_detail = Some(detail);
                    self.incident_error = None;
                }
            }
            Err(error) => {
                if self.handle_auth_loss(&error) {
                    return;
                }
                self.incident_error = Some(error.message());
            }
        }
    }

    fn apply_events_outcome(&mut self, outcome: EventsOutcome) {
        self.events_loading = false;
        match outcome.result {
            Ok(page) => {
                if outcome.append {
                    self.events.extend(page.items);
                } else {
                    self.events = page.items;
                }
                self.events_next_cursor = page.next_cursor;
                self.events_loaded = true;
                self.events_error = None;
            }
            Err(error) => {
                if self.handle_auth_loss(&error) {
                    return;
                }
                self.events_error = Some(error.message());
            }
        }
    }

    fn apply_event_detail(&mut self, result: Result<EventDetail, ApiError>) {
        self.event_detail_loading = false;
        match result {
            Ok(detail) => {
                let matches = self.selected_event.as_ref().is_some_and(|key| {
                    key.generation == detail.summary.generation
                        && key.record_id == detail.summary.record_id
                });
                if matches {
                    self.event_detail = Some(detail);
                    self.event_detail_error = None;
                }
            }
            Err(error) => {
                if self.handle_auth_loss(&error) {
                    return;
                }
                self.event_detail_error = Some(error.message());
            }
        }
    }

    fn apply_mutation(&mut self, outcome: MutationOutcome) {
        match outcome {
            MutationOutcome::Note { id, result } => {
                self.action_busy = false;
                match result {
                    Ok(detail) => {
                        self.note_input.replace_text("");
                        self.action_error = None;
                        self.action_notice = Some(format!(
                            "Nota añadida (revisión {}).",
                            detail.incident.revision
                        ));
                        self.merge_incident(&detail.incident);
                        if self.selected_incident == Some(id) {
                            self.incident_detail = Some(detail);
                        }
                    }
                    Err(error) => self.apply_detail(id, Err(error)),
                }
            }
            MutationOutcome::Transition { id, result } => {
                self.action_busy = false;
                match result {
                    Ok(detail) => {
                        self.transition_reason.replace_text("");
                        self.action_error = None;
                        self.action_notice = Some(format!(
                            "Estado actualizado a {} (revisión {}).",
                            status_label(&detail.incident.status),
                            detail.incident.revision
                        ));
                        self.merge_incident(&detail.incident);
                        if self.selected_incident == Some(id) {
                            self.incident_detail = Some(detail);
                        }
                    }
                    Err(error) => self.apply_detail(id, Err(error)),
                }
            }
            MutationOutcome::CreateSuppression(result) => {
                self.sup_busy = false;
                match result {
                    Ok(created) => {
                        self.suppressions.retain(|item| item.id != created.id);
                        self.suppressions.insert(0, created.clone());
                        self.sup_notice = Some(format!("Supresión #{} creada.", created.id));
                        self.sup_form_error = None;
                        self.sup_reason.replace_text("");
                        self.sup_host.replace_text("");
                        self.sup_account.replace_text("");
                        self.expires_default_now();
                    }
                    Err(error) => {
                        if self.handle_auth_loss(&error) {
                            return;
                        }
                        self.sup_form_error = Some(error.message());
                    }
                }
            }
            MutationOutcome::RevokeSuppression { id, result } => {
                self.sup_busy = false;
                match result {
                    Ok(()) => {
                        if let Some(item) = self.suppressions.iter_mut().find(|s| s.id == id) {
                            item.active = false;
                            item.revoked_at = Some(Utc::now());
                        }
                        self.sup_notice = Some(format!("Supresión #{id} revocada."));
                        self.sup_form_error = None;
                        self.refresh();
                    }
                    Err(error) => {
                        if self.handle_auth_loss(&error) {
                            return;
                        }
                        self.sup_form_error = Some(error.message());
                    }
                }
            }
        }
    }

    /// Drains background results and schedules the 5-second refresh. Returns true when state changed.
    pub fn poll(s: &mut State, now: f64, tx: &mut Tx) -> bool {
        let mut changed = false;
        if let Some(result) = s.refresh_latest.take() {
            s.apply_refresh(result);
            changed = true;
        }
        if let Some(result) = s.incident_latest.take() {
            s.apply_incident_result(result);
            changed = true;
        }
        if let Some(outcome) = s.events_latest.take() {
            s.apply_events_outcome(outcome);
            changed = true;
        }
        if let Some(result) = s.event_detail_latest.take() {
            s.apply_event_detail(result);
            changed = true;
        }
        if let Some(outcome) = s.mutation_latest.take() {
            s.apply_mutation(outcome);
            changed = true;
        }
        if s.screen == Screen::Connected && !s.demo {
            if s.auto_refresh {
                let due = *s.next_refresh_at.get_or_insert(now + 5.0);
                if now >= due {
                    s.next_refresh_at = Some(now + 5.0);
                    if !s.refreshing {
                        s.refresh();
                        changed = true;
                    }
                }
                if let Some(due) = s.next_refresh_at {
                    tx.wake_at(due);
                }
            } else {
                s.next_refresh_at = None;
            }
        }
        if changed {
            tx.instant();
        }
        changed
    }

    // ---------- demo scenes ----------

    pub fn load_demo(&mut self) {
        self.demo = true;
        self.screen = Screen::Connected;
        self.tab = Tab::Incidents;
        self.base_url = demo::DEMO_URL.to_string();
        self.url_field.replace_text(demo::DEMO_URL);
        self.token = None;
        self.token_field.replace_text("");
        self.gate_error = None;
        self.gate_notice = None;
        self.auto_refresh = false;
        self.refreshing = false;
        self.next_refresh_at = None;
        self.last_refresh_error = None;
        self.health = Some(demo::health());
        self.gaps.clear();
        self.incidents = demo::incidents();
        self.rules = demo::rules();
        self.suppressions = demo::suppressions();
        self.suppressions_loading = false;
        self.suppressions_error = None;
        self.selected_incident = None;
        self.incident_detail = None;
        self.incident_loading = false;
        self.incident_error = None;
        self.note_input.replace_text("");
        self.transition_reason.replace_text("");
        self.action_error = None;
        self.action_notice = None;
        self.action_busy = false;
        self.code_filters = [false; CODE_FILTERS.len()];
        self.outcome_filter = OutcomeFilter::All;
        self.account_filter.replace_text("");
        self.source_ip_filter.replace_text("");
        self.generation_filter.replace_text("");
        self.limit_filter.replace_text("50");
        self.events = demo::events();
        self.events_next_cursor = None;
        self.events_loaded = true;
        self.events_loading = false;
        self.events_error = None;
        self.selected_event = None;
        self.event_detail = None;
        self.event_detail_loading = false;
        self.event_detail_error = None;
        self.sup_rule_idx = 0;
        self.sup_host.replace_text("");
        self.sup_account.replace_text("");
        self.sup_reason.replace_text("");
        self.sup_created_by.replace_text("");
        self.sup_expires.replace_text(demo::DEMO_EXPIRES_DEFAULT);
        self.sup_form_error = None;
        self.sup_notice = None;
        self.sup_busy = false;
        self.refresh_latest.cancel();
        self.incident_latest.cancel();
        self.events_latest.cancel();
        self.event_detail_latest.cancel();
        self.mutation_latest.cancel();
    }

    fn select_first_incident_demo(&mut self) {
        self.selected_incident = Some(1);
        self.incident_detail = Some(demo::incident_detail());
    }
}

pub fn scene_dashboard(s: &mut State) {
    s.load_demo();
    s.select_first_incident_demo();
}

pub fn scene_incident(s: &mut State) {
    s.load_demo();
    let detail = demo::incident_detail_investigating();
    s.incidents = vec![detail.incident.clone()];
    s.selected_incident = Some(1);
    s.incident_detail = Some(detail);
}

pub fn scene_events(s: &mut State) {
    s.load_demo();
    s.tab = Tab::Events;
}

pub fn scene_event_detail(s: &mut State) {
    s.load_demo();
    s.tab = Tab::Events;
    s.select_event("linux-1", "21");
}

pub fn scene_suppressions(s: &mut State) {
    s.load_demo();
    s.tab = Tab::Suppressions;
}

pub fn scene_degraded(s: &mut State) {
    s.load_demo();
    s.health = Some(demo::degraded_health());
    s.gaps = demo::gaps();
    s.selected_incident = Some(1);
    s.incident_detail = Some(demo::incident_detail_investigating());
    s.incidents = vec![demo::incident_detail_investigating().incident];
}

pub fn scene_token(s: &mut State) {
    s.load_demo();
    s.screen = Screen::Gate;
    s.health = None;
    s.gate_error = None;
    s.gate_notice = Some(
        "Pega el token Bearer de sentinel-api. La URL debe apuntar a loopback; el token no se guarda en disco."
            .to_string(),
    );
}

pub fn scene_connection_error(s: &mut State) {
    s.load_demo();
    s.screen = Screen::Gate;
    s.health = None;
    s.gate_notice = None;
    s.gate_error = Some(
        "No se pudo conectar con la API: 127.0.0.1:8787: Connection refused. Verifica que sentinel-api esté en marcha y que la URL sea loopback."
            .to_string(),
    );
}
