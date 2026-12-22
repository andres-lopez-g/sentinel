//! Loopback HTTP API and embedded analyst explorer for Sentinel.
//!
//! The listener refuses non-loopback bind addresses. Every `/api/v1` route
//! requires `Authorization: Bearer <token>`; the token is stored in a
//! user-only file and can be handed to the embedded UI through the URL
//! fragment (`#token=...`), which is never sent to the server.

pub mod query;

use std::fs;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path as AxumPath, Query, Request, State};
use axum::http::{header, HeaderName, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use sentinel_agent_core::{
    rules, Alert, AlertDetail, EventPage, EventSummary, Gap, Health, Incident, IncidentDetail,
    IncidentStatus, NewSuppression, Store, StoreError, Suppression,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use query::{encode_cursor, EventsParams};

const INDEX_HTML: &str = include_str!("../../web/index.html");
const APP_JS: &str = include_str!("../../web/app.js");
const STYLES_CSS: &str = include_str!("../../web/styles.css");

const SECURITY_HEADERS: &str = "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

pub struct AppState {
    pub store: Mutex<Store>,
    pub token: String,
}

#[derive(Debug, thiserror::Error)]
pub enum TokenError {
    #[error("no se pudo leer/escribir el archivo de token: {0}")]
    Io(#[from] std::io::Error),
    #[error("el archivo de token {0} esta vacio o es demasiado corto")]
    Invalid(PathBuf),
}

#[derive(Debug)]
pub enum ApiError {
    BadRequest(String),
    Unauthorized,
    NotFound,
    Conflict(String),
    Internal(String),
}

impl From<StoreError> for ApiError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::NotFound(_) => ApiError::NotFound,
            StoreError::Conflict(message) => ApiError::Conflict(message),
            StoreError::InvalidInput(message) => ApiError::BadRequest(message),
            error => {
                eprintln!(
                    "{}",
                    json!({"component": "store", "level": "error", "error": error.to_string()})
                );
                ApiError::Internal("no se pudo consultar la base local".to_string())
            }
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code, message): (StatusCode, &'static str, String) = match self {
            ApiError::BadRequest(message) => (StatusCode::BAD_REQUEST, "invalid_query", message),
            ApiError::Unauthorized => (
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "falta el token o es invalido".to_string(),
            ),
            ApiError::NotFound => (
                StatusCode::NOT_FOUND,
                "not_found",
                "el recurso no existe o expiro".to_string(),
            ),
            ApiError::Conflict(message) => (StatusCode::CONFLICT, "revision_conflict", message),
            ApiError::Internal(detail) => {
                eprintln!(
                    "{}",
                    json!({"component": "api", "level": "error", "error": detail})
                );
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "error interno del servidor".to_string(),
                )
            }
        };
        (
            status,
            Json(json!({"error": {"code": code, "message": message}})),
        )
            .into_response()
    }
}

/// Generate or load the API token. New files are created with mode 0600 on
/// Unix and existing files are restricted to the same mode on startup.
pub fn load_or_create_token(path: &Path) -> Result<String, TokenError> {
    if path.exists() {
        return read_token(path);
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(path) {
        Ok(mut file) => {
            writeln!(file, "{token}")?;
            restrict_permissions(path)?;
            Ok(token)
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => read_token(path),
        Err(error) => Err(error.into()),
    }
}

fn read_token(path: &Path) -> Result<String, TokenError> {
    let token = fs::read_to_string(path)?.trim().to_string();
    if token.len() < 32 {
        return Err(TokenError::Invalid(path.to_path_buf()));
    }
    restrict_permissions(path)?;
    Ok(token)
}

#[cfg(unix)]
fn restrict_permissions(path: &Path) -> Result<(), std::io::Error> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn restrict_permissions(_path: &Path) -> Result<(), std::io::Error> {
    Ok(())
}

/// The local profile is loopback-only by contract.
pub fn validate_bind(value: &str) -> Result<SocketAddr, String> {
    let address: SocketAddr = value
        .trim()
        .parse()
        .map_err(|_| format!("bind invalido '{value}' (usa IP:puerto)"))?;
    if !address.ip().is_loopback() {
        return Err(format!(
            "sentinel-api solo puede escuchar en loopback; {address} no es loopback"
        ));
    }
    Ok(address)
}

pub fn build_router(state: Arc<AppState>) -> Router {
    let api = Router::new()
        .route("/health", get(health))
        .route("/events", get(events))
        .route("/events/{generation}/{record_id}", get(event_detail))
        .route("/gaps", get(gaps))
        .route("/rules", get(list_rules))
        .route("/incidents", get(list_incidents))
        .route(
            "/incidents/{id}",
            get(incident_detail).patch(update_incident),
        )
        .route("/incidents/{id}/notes", post(add_note))
        .route("/alerts", get(list_alerts))
        .route("/alerts/{id}", get(alert_detail))
        .route(
            "/suppressions",
            get(list_suppressions).post(create_suppression),
        )
        .route("/suppressions/{id}", delete(delete_suppression))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_token))
        .with_state(state);

    Router::new()
        .route("/", get(index))
        .route("/app.js", get(app_js))
        .route("/styles.css", get(styles_css))
        .nest("/api/v1", api)
        .layer(middleware::from_fn(request_id))
}

#[derive(Serialize)]
struct EventsResponse {
    items: Vec<EventSummary>,
    next_cursor: Option<String>,
}

#[derive(Serialize)]
struct HealthResponse {
    #[serde(flatten)]
    health: Health,
    server_time: DateTime<Utc>,
    version: &'static str,
}

#[derive(Deserialize, Default)]
struct GapsParams {
    open: Option<String>,
}

#[derive(Deserialize, Default)]
struct LimitParams {
    limit: Option<String>,
}

#[derive(Deserialize, Default)]
struct AlertsParams {
    incident_id: Option<String>,
    limit: Option<String>,
}

#[derive(Deserialize)]
struct IncidentUpdateBody {
    expected_revision: i64,
    status: String,
    actor: Option<String>,
    reason: Option<String>,
}

#[derive(Deserialize)]
struct NoteBody {
    expected_revision: i64,
    note: String,
    actor: Option<String>,
}

#[derive(Deserialize)]
struct SuppressionBody {
    rule_id: String,
    host: Option<String>,
    account: Option<String>,
    reason: String,
    created_by: Option<String>,
    expires_at: String,
}

async fn index() -> Response {
    static_response(INDEX_HTML, "text/html; charset=utf-8")
}

async fn app_js() -> Response {
    static_response(APP_JS, "application/javascript; charset=utf-8")
}

async fn styles_css() -> Response {
    static_response(STYLES_CSS, "text/css; charset=utf-8")
}

fn static_response(body: &'static str, content_type: &'static str) -> Response {
    let mut response = body.into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static(SECURITY_HEADERS),
    );
    response
}

async fn health(State(state): State<Arc<AppState>>) -> Result<Json<HealthResponse>, ApiError> {
    let health = run_db(state, |store| store.health()).await?;
    Ok(Json(HealthResponse {
        health,
        server_time: Utc::now(),
        version: env!("CARGO_PKG_VERSION"),
    }))
}

async fn events(
    State(state): State<Arc<AppState>>,
    params: Result<Query<EventsParams>, QueryRejection>,
) -> Result<Json<EventsResponse>, ApiError> {
    let Query(params) =
        params.map_err(|_| ApiError::BadRequest("query string invalida".to_string()))?;
    let query = params
        .into_event_query(Utc::now())
        .map_err(ApiError::BadRequest)?;
    let page = run_db(state, move |store| store.query_events(&query)).await?;
    let EventPage { items, next_cursor } = page;
    let next_cursor = next_cursor
        .as_ref()
        .map(encode_cursor)
        .transpose()
        .map_err(ApiError::Internal)?;
    Ok(Json(EventsResponse { items, next_cursor }))
}

async fn event_detail(
    State(state): State<Arc<AppState>>,
    AxumPath((generation, record_id)): AxumPath<(String, String)>,
) -> Result<Response, ApiError> {
    let detail = run_db(state, move |store| {
        store.event_detail(&generation, &record_id)
    })
    .await?;
    detail
        .map(|value| Json(value).into_response())
        .ok_or(ApiError::NotFound)
}

async fn gaps(
    State(state): State<Arc<AppState>>,
    params: Result<Query<GapsParams>, QueryRejection>,
) -> Result<Response, ApiError> {
    let Query(params) =
        params.map_err(|_| ApiError::BadRequest("query string invalida".to_string()))?;
    let only_open = match params.open.as_deref().map(str::trim) {
        None | Some("") | Some("0") | Some("false") => false,
        Some("1") | Some("true") => true,
        Some(_) => {
            return Err(ApiError::BadRequest(
                "open debe ser 0/1 o true/false".to_string(),
            ))
        }
    };
    let gaps: Vec<Gap> = run_db(state, move |store| store.gaps(only_open)).await?;
    Ok(Json(json!({ "items": gaps })).into_response())
}

fn parse_limit(value: Option<&str>) -> Result<usize, ApiError> {
    let Some(raw) = value.map(str::trim).filter(|item| !item.is_empty()) else {
        return Ok(50);
    };
    let limit = raw
        .parse::<usize>()
        .map_err(|_| ApiError::BadRequest("limit debe ser un entero".to_string()))?;
    if !(1..=200).contains(&limit) {
        return Err(ApiError::BadRequest(
            "limit debe estar entre 1 y 200".to_string(),
        ));
    }
    Ok(limit)
}

fn parse_id(kind: &str, raw: &str) -> Result<i64, ApiError> {
    raw.trim()
        .parse::<i64>()
        .ok()
        .filter(|value| *value > 0)
        .ok_or_else(|| ApiError::BadRequest(format!("{kind} invalido")))
}

async fn list_rules() -> Json<serde_json::Value> {
    Json(json!({ "items": rules() }))
}

async fn list_incidents(
    State(state): State<Arc<AppState>>,
    params: Result<Query<LimitParams>, QueryRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let Query(params) =
        params.map_err(|_| ApiError::BadRequest("query string invalida".to_string()))?;
    let limit = parse_limit(params.limit.as_deref())?;
    let incidents: Vec<Incident> = run_db(state, move |store| store.incidents(limit)).await?;
    Ok(Json(json!({ "items": incidents })))
}

async fn incident_detail(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<IncidentDetail>, ApiError> {
    let id = parse_id("id de incidente", &id)?;
    let detail = run_db(state, move |store| store.incident_detail(id)).await?;
    detail.map(Json).ok_or(ApiError::NotFound)
}

async fn update_incident(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    payload: Result<Json<IncidentUpdateBody>, JsonRejection>,
) -> Result<Json<IncidentDetail>, ApiError> {
    let id = parse_id("id de incidente", &id)?;
    let Json(body) = payload
        .map_err(|rejection| ApiError::BadRequest(format!("cuerpo JSON invalido: {rejection}")))?;
    let status = IncidentStatus::parse(body.status.trim()).ok_or_else(|| {
        ApiError::BadRequest(format!(
            "status invalido '{}' (usa open, investigating, resolved o closed)",
            body.status
        ))
    })?;
    let actor = body.actor.unwrap_or_else(|| "analyst".to_string());
    let reason = body.reason;
    let at = Utc::now();
    let detail = run_db(state, move |store| {
        store.transition_incident(
            id,
            body.expected_revision,
            status,
            &actor,
            reason.as_deref(),
            at,
        )
    })
    .await?;
    Ok(Json(detail))
}

async fn add_note(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    payload: Result<Json<NoteBody>, JsonRejection>,
) -> Result<Json<IncidentDetail>, ApiError> {
    let id = parse_id("id de incidente", &id)?;
    let Json(body) = payload
        .map_err(|rejection| ApiError::BadRequest(format!("cuerpo JSON invalido: {rejection}")))?;
    let actor = body.actor.unwrap_or_else(|| "analyst".to_string());
    let at = Utc::now();
    let detail = run_db(state, move |store| {
        store.add_note(id, body.expected_revision, &actor, &body.note, at)
    })
    .await?;
    Ok(Json(detail))
}

async fn list_alerts(
    State(state): State<Arc<AppState>>,
    params: Result<Query<AlertsParams>, QueryRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let Query(params) =
        params.map_err(|_| ApiError::BadRequest("query string invalida".to_string()))?;
    let limit = parse_limit(params.limit.as_deref())?;
    let incident_id = params
        .incident_id
        .as_deref()
        .map(|value| parse_id("incident_id", value))
        .transpose()?;
    let alerts: Vec<Alert> = run_db(state, move |store| store.alerts(incident_id, limit)).await?;
    Ok(Json(json!({ "items": alerts })))
}

async fn alert_detail(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<AlertDetail>, ApiError> {
    let id = parse_id("id de alerta", &id)?;
    let detail = run_db(state, move |store| store.alert_detail(id)).await?;
    detail.map(Json).ok_or(ApiError::NotFound)
}

async fn list_suppressions(
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let now = Utc::now();
    let items: Vec<Suppression> = run_db(state, move |store| store.list_suppressions(now)).await?;
    Ok(Json(json!({ "items": items })))
}

async fn create_suppression(
    State(state): State<Arc<AppState>>,
    payload: Result<Json<SuppressionBody>, JsonRejection>,
) -> Result<(StatusCode, Json<Suppression>), ApiError> {
    let Json(body) = payload
        .map_err(|rejection| ApiError::BadRequest(format!("cuerpo JSON invalido: {rejection}")))?;
    let expires_at = DateTime::parse_from_rfc3339(body.expires_at.trim())
        .map(|moment| moment.with_timezone(&Utc))
        .map_err(|_| {
            ApiError::BadRequest("expires_at debe ser una fecha RFC 3339 valida".to_string())
        })?;
    let created_by = body.created_by.unwrap_or_else(|| "analyst".to_string());
    let input = NewSuppression {
        rule_id: body.rule_id,
        host: body.host,
        account: body.account,
        reason: body.reason,
        created_by,
        expires_at,
    };
    let at = Utc::now();
    let created = run_db(state, move |store| store.create_suppression(input, at)).await?;
    Ok((StatusCode::CREATED, Json(created)))
}

async fn delete_suppression(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> Result<StatusCode, ApiError> {
    let id = parse_id("id de supresion", &id)?;
    let at = Utc::now();
    let removed = run_db(state, move |store| store.revoke_suppression(id, at)).await?;
    if removed {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::NotFound)
    }
}

async fn run_db<T, F>(state: Arc<AppState>, operation: F) -> Result<T, ApiError>
where
    T: Send + 'static,
    F: FnOnce(&mut Store) -> Result<T, StoreError> + Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        let mut store = state
            .store
            .lock()
            .map_err(|_| ApiError::Internal("store lock poisoned".to_string()))?;
        operation(&mut store).map_err(ApiError::from)
    })
    .await
    .map_err(|error| ApiError::Internal(format!("blocking task failed: {error}")))?
}

async fn require_token(
    State(state): State<Arc<AppState>>,
    request: Request,
    next: Next,
) -> Response {
    let authorized = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .is_some_and(|provided| {
            constant_time_eq(provided.trim().as_bytes(), state.token.as_bytes())
        });
    if !authorized {
        return ApiError::Unauthorized.into_response();
    }
    next.run(request).await
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (a, b) in left.iter().zip(right) {
        difference |= a ^ b;
    }
    difference == 0
}

async fn request_id(request: Request, next: Next) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_string();
    let id = Uuid::new_v4().to_string();
    let started = Instant::now();
    let mut response = next.run(request).await;
    if let Ok(value) = HeaderValue::from_str(&id) {
        response
            .headers_mut()
            .insert(HeaderName::from_static("x-request-id"), value);
    }
    eprintln!(
        "{}",
        json!({
            "request_id": id,
            "method": method.as_str(),
            "path": path,
            "status": response.status().as_u16(),
            "duration_ms": started.elapsed().as_millis() as u64,
        })
    );
    response
}
