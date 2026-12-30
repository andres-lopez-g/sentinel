use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::{to_bytes, Body};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::Router;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use sentinel_agent_core::Store;
use sentinel_api::{build_router, load_or_create_token, validate_bind, AppState};
use sentinel_protocol::parse_event_xml;
use serde_json::Value;
use tower::ServiceExt;

struct TempDb {
    path: PathBuf,
}

static NEXT_DB: AtomicU64 = AtomicU64::new(0);

impl TempDb {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sequence = NEXT_DB.fetch_add(1, Ordering::Relaxed);
        Self {
            path: std::env::temp_dir().join(format!(
                "sentinel-api-{}-{nanos}-{sequence}.db",
                std::process::id()
            )),
        }
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        for suffix in ["", "-wal", "-shm", ".token"] {
            let mut path = self.path.clone().into_os_string();
            path.push(suffix);
            let _ = std::fs::remove_file(PathBuf::from(path));
        }
    }
}

fn fixture(name: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/../../crates/protocol/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn make_event(
    template: &str,
    record_id: &str,
    time: &str,
    user: &str,
    ip: &str,
) -> (sentinel_protocol::NormalizedEvent, String) {
    let xml = template
        .replace(
            "<EventRecordID>1729</EventRecordID>",
            &format!("<EventRecordID>{record_id}</EventRecordID>"),
        )
        .replace(
            "<EventRecordID>1730</EventRecordID>",
            &format!("<EventRecordID>{record_id}</EventRecordID>"),
        )
        .replace("2026-01-10T15:04:05.123456700Z", time)
        .replace("2026-01-10T15:06:11.5000000Z", time)
        .replace("sample-user", user)
        .replace("bad-user", user)
        .replace("192.0.2.14", ip);
    let event = parse_event_xml(&xml, "lab-1").unwrap();
    (event, xml)
}

fn make_logon(
    success: bool,
    record_id: &str,
    time: &str,
    user: &str,
    ip: &str,
) -> (sentinel_protocol::NormalizedEvent, String) {
    let xml = if success {
        fixture("4624.xml")
            .replace(
                "<EventRecordID>1729</EventRecordID>",
                &format!("<EventRecordID>{record_id}</EventRecordID>"),
            )
            .replace("2026-01-10T15:04:05.123456700Z", time)
            .replace("sample-user", user)
            .replace(
                "<Data Name=\"IpAddress\">192.0.2.14</Data>",
                &format!("<Data Name=\"IpAddress\">{ip}</Data>"),
            )
    } else {
        fixture("4625.xml")
            .replace(
                "<EventRecordID>1730</EventRecordID>",
                &format!("<EventRecordID>{record_id}</EventRecordID>"),
            )
            .replace("2026-01-10T15:06:11.5000000Z", time)
            .replace("bad-user", user)
            .replace(
                "<Data Name=\"IpAddress\">-</Data>",
                &format!("<Data Name=\"IpAddress\">{ip}</Data>"),
            )
    };
    let event = parse_event_xml(&xml, "lab-1").unwrap();
    (event, xml)
}

fn seeded_detection_state() -> (TempDb, Arc<AppState>) {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    let base = "2026-01-10T15:00:00Z".parse::<DateTime<Utc>>().unwrap();
    for offset in 1..=5 {
        let occurred = base + Duration::minutes(offset);
        let time = occurred.to_rfc3339_opts(SecondsFormat::Millis, true);
        let (event, xml) = make_logon(
            false,
            &(100 + offset as u64).to_string(),
            &time,
            "j.doe",
            "203.0.113.45",
        );
        store
            .admit(&event, &xml, occurred + Duration::seconds(1))
            .unwrap();
    }
    let success_time = base + Duration::minutes(10);
    let time = success_time.to_rfc3339_opts(SecondsFormat::Millis, true);
    let (event, xml) = make_logon(true, "110", &time, "j.doe", "203.0.113.45");
    store
        .admit(&event, &xml, success_time + Duration::seconds(1))
        .unwrap();
    let state = Arc::new(AppState {
        store: Mutex::new(store),
        token: "test-token-0123456789abcdef0123456789abcdef".to_string(),
    });
    (db, state)
}

fn seeded_state() -> (TempDb, Arc<AppState>) {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    let t0 = "2026-01-10T15:00:00Z".parse::<DateTime<Utc>>().unwrap();
    let (first, first_xml) = make_event(
        &fixture("4624.xml"),
        "10",
        "2026-01-10T15:00:00Z",
        "alice",
        "192.0.2.14",
    );
    let (second, second_xml) = make_event(
        &fixture("4625.xml"),
        "11",
        "2026-01-10T15:05:00Z",
        "bad-user",
        "-",
    );
    store.admit(&first, &first_xml, t0).unwrap();
    store
        .admit(&second, &second_xml, t0 + chrono::Duration::minutes(5))
        .unwrap();
    let state = Arc::new(AppState {
        store: Mutex::new(store),
        token: "test-token-0123456789abcdef0123456789abcdef".to_string(),
    });
    (db, state)
}

async fn call(
    app: &Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    if body.is_some() {
        builder = builder.header("content-type", "application/json");
    }
    let request = builder
        .body(Body::from(
            body.map(|value| value.to_string()).unwrap_or_default(),
        ))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, headers, bytes.to_vec())
}

fn json(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap()
}

#[tokio::test]
async fn static_ui_is_served_with_security_headers() {
    let (_db, state) = seeded_state();
    let app = build_router(state);

    let (status, headers, body) = call(&app, Method::GET, "/", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers.get("content-type").unwrap(),
        "text/html; charset=utf-8"
    );
    assert_eq!(headers.get("x-frame-options").unwrap(), "DENY");
    assert!(headers
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("default-src 'self'"));
    assert!(headers.contains_key("x-request-id"));
    let html = String::from_utf8_lossy(&body);
    assert!(html.contains("Sentinel"));
    assert!(html.contains("incident-dialog"));
    assert!(html.contains("incidents-body"));

    let (status, headers, body) = call(&app, Method::GET, "/app.js", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(headers
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("javascript"));
    let js = String::from_utf8_lossy(&body);
    assert!(js.contains("api/v1/events"));
    assert!(js.contains("/api/v1/incidents"));

    let (status, _, body) = call(&app, Method::GET, "/styles.css", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(String::from_utf8_lossy(&body).contains("--accent"));
}

#[tokio::test]
async fn api_requires_bearer_token_and_reports_health() {
    let (_db, state) = seeded_state();
    let app = build_router(state.clone());

    let (status, headers, body) = call(&app, Method::GET, "/api/v1/health", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(headers.contains_key("x-request-id"));
    assert_eq!(json(&body)["error"]["code"], "unauthorized");

    let (status, _, _) = call(&app, Method::GET, "/api/v1/health", Some("wrong"), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _, body) = call(
        &app,
        Method::GET,
        "/api/v1/health",
        Some(&state.token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let health = json(&body);
    assert_eq!(health["source"], "windows.security");
    assert_eq!(health["generation"], "lab-1");
    assert_eq!(health["fact_count"], 2);
    assert_eq!(health["open_gaps"], 0);
    assert_eq!(health["version"], env!("CARGO_PKG_VERSION"));
    assert!(health["server_time"].is_string());
}

#[tokio::test]
async fn events_support_filters_keyset_pagination_and_detail() {
    let (_db, state) = seeded_state();
    let app = build_router(state.clone());
    let token = Some(state.token.as_str());
    let base = "/api/v1/events?from=2026-01-10T00:00:00Z&to=2026-01-11T00:00:00Z";

    let (status, _, body) = call(&app, Method::GET, &format!("{base}&limit=1"), token, None).await;
    assert_eq!(status, StatusCode::OK);
    let page = json(&body);
    assert_eq!(page["items"].as_array().unwrap().len(), 1);
    assert_eq!(page["items"][0]["record_id"], "11");
    assert_eq!(page["items"][0]["outcome"], "failure");
    assert_eq!(page["items"][0]["host"], "lab-win-01");
    let cursor = page["next_cursor"].as_str().unwrap().to_string();

    let (status, _, body) = call(
        &app,
        Method::GET,
        &format!("{base}&limit=1&cursor={cursor}"),
        token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let page = json(&body);
    assert_eq!(page["items"][0]["record_id"], "10");
    assert_eq!(page["items"][0]["account"], "alice");
    assert_eq!(page["items"][0]["source_ip"], "192.0.2.14");
    assert!(page["next_cursor"].is_null());

    let (status, _, body) = call(
        &app,
        Method::GET,
        &format!("{base}&outcome=failure"),
        token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json(&body)["items"].as_array().unwrap().len(), 1);

    let (status, _, body) = call(
        &app,
        Method::GET,
        &format!("{base}&account=ALICE&code=4624"),
        token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json(&body)["items"][0]["record_id"], "10");

    let (status, _, body) = call(
        &app,
        Method::GET,
        &format!("{base}&outcome=maybe"),
        token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(json(&body)["error"]["code"], "invalid_query");

    let (status, _, _) = call(&app, Method::GET, &format!("{base}&limit=500"), token, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _, _) = call(
        &app,
        Method::GET,
        "/api/v1/events?from=2025-01-01T00:00:00Z&to=2026-01-01T00:00:00Z",
        token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _, body) = call(&app, Method::GET, "/api/v1/events/lab-1/10", token, None).await;
    assert_eq!(status, StatusCode::OK);
    let detail = json(&body);
    assert_eq!(detail["raw_expired"], false);
    assert_eq!(detail["summary"]["record_id"], "10");
    assert_eq!(detail["normalized"]["host"]["name"], "lab-win-01");
    assert!(detail["raw_xml"].as_str().unwrap().contains("alice"));

    let (status, _, body) = call(&app, Method::GET, "/api/v1/events/lab-1/999", token, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(json(&body)["error"]["code"], "not_found");
}

#[tokio::test]
async fn gaps_endpoint_and_open_filter_work() {
    let (_db, state) = seeded_state();
    let at = "2026-01-10T15:06:00Z".parse::<DateTime<Utc>>().unwrap();
    let gap_id = {
        let mut store = state.store.lock().unwrap();
        store
            .record_gap("channel_below_floor", Some(11), None, at)
            .unwrap()
    };
    let app = build_router(state.clone());
    let token = Some(state.token.as_str());

    let (status, _, body) = call(&app, Method::GET, "/api/v1/gaps?open=1", token, None).await;
    assert_eq!(status, StatusCode::OK);
    let gaps = json(&body);
    assert_eq!(gaps["items"].as_array().unwrap().len(), 1);
    assert_eq!(gaps["items"][0]["reason"], "channel_below_floor");
    assert!(gaps["items"][0]["lower_bound"].is_null());

    let (status, _, _) = call(&app, Method::GET, "/api/v1/gaps?open=maybe", token, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    state
        .store
        .lock()
        .unwrap()
        .resolve_gap(gap_id, at + chrono::Duration::seconds(30))
        .unwrap();
    let (status, _, body) = call(&app, Method::GET, "/api/v1/gaps?open=1", token, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json(&body)["items"].as_array().unwrap().len(), 0);
    let (status, _, body) = call(&app, Method::GET, "/api/v1/gaps", token, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json(&body)["items"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn detection_api_exposes_rules_incidents_alerts_and_workflow() {
    let (_db, state) = seeded_detection_state();
    let app = build_router(state.clone());
    let token = Some(state.token.as_str());

    let (status, _, body) = call(&app, Method::GET, "/api/v1/rules", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(json(&body)["error"]["code"], "unauthorized");

    let (status, _, body) = call(&app, Method::GET, "/api/v1/rules", token, None).await;
    assert_eq!(status, StatusCode::OK);
    let rules = json(&body);
    assert_eq!(rules["items"].as_array().unwrap().len(), 5);
    assert_eq!(rules["items"][0]["id"], "auth_failure_burst_then_success");
    assert_eq!(rules["items"][0]["version"], "1.0.0");
    assert_eq!(rules["items"][0]["base_impact"], 70);
    assert_eq!(rules["items"][1]["id"], "auth_failure_burst");
    assert_eq!(rules["items"][1]["version"], "1.0.0");
    assert_eq!(rules["items"][1]["base_impact"], 50);
    assert_eq!(rules["items"][2]["id"], "sensitive_command_execution");
    assert_eq!(rules["items"][2]["version"], "1.0.0");
    assert_eq!(rules["items"][2]["family"], "execution");
    assert_eq!(rules["items"][2]["base_impact"], 50);
    assert_eq!(rules["items"][3]["id"], "protected_file_change");
    assert_eq!(rules["items"][3]["version"], "1.0.0");
    assert_eq!(rules["items"][3]["family"], "filesystem");
    assert_eq!(rules["items"][3]["base_impact"], 50);
    assert_eq!(rules["items"][4]["id"], "elevation_to_protected_file");
    assert_eq!(rules["items"][4]["version"], "1.0.0");
    assert_eq!(rules["items"][4]["family"], "filesystem");
    assert_eq!(rules["items"][4]["base_impact"], 50);

    let (status, _, body) = call(&app, Method::GET, "/api/v1/incidents", token, None).await;
    assert_eq!(status, StatusCode::OK);
    let incidents = json(&body);
    assert_eq!(incidents["items"].as_array().unwrap().len(), 1);
    let incident = &incidents["items"][0];
    let incident_id = incident["id"].as_i64().unwrap();
    assert_eq!(incident["status"], "open");
    assert_eq!(incident["severity"], "critical");
    assert_eq!(incident["risk_score"], 85);
    assert_eq!(incident["revision"], 1);
    assert_eq!(incident["alert_count"], 1);

    let (status, _, body) = call(
        &app,
        Method::GET,
        &format!("/api/v1/incidents/{incident_id}"),
        token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let detail = json(&body);
    assert_eq!(detail["incident"]["id"], incident_id);
    assert_eq!(detail["alerts"][0]["rule_version"], "1.0.0");
    assert_eq!(detail["alerts"][0]["evidence"].as_array().unwrap().len(), 6);
    assert_eq!(detail["alerts"][0]["evidence"][0]["role"], "trigger");
    assert_eq!(detail["timeline"][0]["kind"], "alert");
    let alert_id = detail["alerts"][0]["id"].as_i64().unwrap();

    let (status, _, body) = call(
        &app,
        Method::GET,
        &format!("/api/v1/alerts?incident_id={incident_id}"),
        token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json(&body)["items"].as_array().unwrap().len(), 1);

    let (status, _, body) = call(
        &app,
        Method::GET,
        &format!("/api/v1/alerts/{alert_id}"),
        token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json(&body)["evidence"].as_array().unwrap().len(), 6);

    let (status, _, body) = call(&app, Method::GET, "/api/v1/alerts/9999", token, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(json(&body)["error"]["code"], "not_found");
    let (status, _, _) = call(&app, Method::GET, "/api/v1/alerts/abc", token, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _, _) = call(&app, Method::GET, "/api/v1/alerts?limit=201", token, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _, _) = call(
        &app,
        Method::GET,
        "/api/v1/alerts?incident_id=abc",
        token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Notes: append note, optimistic concurrency conflict and validation.
    let (status, _, body) = call(
        &app,
        Method::POST,
        &format!("/api/v1/incidents/{incident_id}/notes"),
        token,
        Some(serde_json::json!({"expected_revision": 1, "actor": "analista", "note": "revisando"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let noted = json(&body);
    assert_eq!(noted["incident"]["revision"], 2);
    assert_eq!(noted["timeline"].as_array().unwrap().len(), 2);
    assert_eq!(noted["timeline"][1]["kind"], "note");
    assert_eq!(noted["timeline"][1]["actor"], "analista");

    let (status, _, body) = call(
        &app,
        Method::POST,
        &format!("/api/v1/incidents/{incident_id}/notes"),
        token,
        Some(serde_json::json!({"expected_revision": 1, "note": "stale"})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(json(&body)["error"]["code"], "revision_conflict");

    let (status, _, _) = call(
        &app,
        Method::POST,
        &format!("/api/v1/incidents/{incident_id}/notes"),
        token,
        Some(serde_json::json!({"expected_revision": 2})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Status transitions with expected revision, reason on reopen.
    let (status, _, _) = call(
        &app,
        Method::PATCH,
        &format!("/api/v1/incidents/{incident_id}"),
        token,
        Some(serde_json::json!({"expected_revision": 2, "status": "weird"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _, _) = call(
        &app,
        Method::PATCH,
        &format!("/api/v1/incidents/{incident_id}"),
        token,
        Some(serde_json::json!({"expected_revision": 1, "status": "investigating"})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    let (status, _, body) = call(
        &app,
        Method::PATCH,
        &format!("/api/v1/incidents/{incident_id}"),
        token,
        Some(serde_json::json!({"expected_revision": 2, "status": "investigating", "actor": "analista"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json(&body)["incident"]["status"], "investigating");
    assert_eq!(json(&body)["incident"]["revision"], 3);

    let (status, _, _) = call(
        &app,
        Method::PATCH,
        &format!("/api/v1/incidents/{incident_id}"),
        token,
        Some(serde_json::json!({"expected_revision": 3, "status": "closed"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _, body) = call(
        &app,
        Method::PATCH,
        &format!("/api/v1/incidents/{incident_id}"),
        token,
        Some(serde_json::json!({"expected_revision": 3, "status": "resolved", "reason": "contenido"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json(&body)["incident"]["revision"], 4);

    let (status, _, _) = call(
        &app,
        Method::PATCH,
        &format!("/api/v1/incidents/{incident_id}"),
        token,
        Some(serde_json::json!({"expected_revision": 4, "status": "open"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _, body) = call(
        &app,
        Method::PATCH,
        &format!("/api/v1/incidents/{incident_id}"),
        token,
        Some(serde_json::json!({"expected_revision": 4, "status": "open", "reason": "nueva evidencia"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json(&body)["incident"]["status"], "open");
    assert_eq!(json(&body)["incident"]["revision"], 5);

    let (status, _, _) = call(&app, Method::GET, "/api/v1/incidents/abc", token, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _, _) = call(&app, Method::GET, "/api/v1/incidents/9999", token, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = call(&app, Method::GET, "/api/v1/incidents?limit=0", token, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _, _) = call(
        &app,
        Method::PATCH,
        "/api/v1/incidents/9999",
        token,
        Some(serde_json::json!({"expected_revision": 1, "status": "investigating"})),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Suppressions: create, list and revoke.
    let (status, _, body) = call(&app, Method::GET, "/api/v1/suppressions", token, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json(&body)["items"].as_array().unwrap().len(), 0);

    let (status, _, _) = call(
        &app,
        Method::POST,
        "/api/v1/suppressions",
        token,
        Some(serde_json::json!({
            "rule_id": "unknown",
            "reason": "x",
            "expires_at": "2030-01-01T00:00:00Z"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _, _) = call(
        &app,
        Method::POST,
        "/api/v1/suppressions",
        token,
        Some(serde_json::json!({
            "rule_id": "auth_failure_burst_then_success",
            "reason": "x",
            "expires_at": "no-es-fecha"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _, body) = call(
        &app,
        Method::POST,
        "/api/v1/suppressions",
        token,
        Some(serde_json::json!({
            "rule_id": "auth_failure_burst_then_success",
            "host": "lab-win-01",
            "account": "j.doe",
            "reason": "prueba controlada",
            "created_by": "analista",
            "expires_at": "2030-01-01T00:00:00Z"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let created = json(&body);
    let suppression_id = created["id"].as_i64().unwrap();
    assert_eq!(created["rule_id"], "auth_failure_burst_then_success");
    assert_eq!(created["active"], true);

    let (status, _, body) = call(&app, Method::GET, "/api/v1/suppressions", token, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json(&body)["items"].as_array().unwrap().len(), 1);

    let (status, _, body) = call(
        &app,
        Method::DELETE,
        &format!("/api/v1/suppressions/{suppression_id}"),
        token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(body.is_empty());

    let (status, _, _) = call(
        &app,
        Method::DELETE,
        &format!("/api/v1/suppressions/{suppression_id}"),
        token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, _, body) = call(&app, Method::GET, "/api/v1/suppressions", token, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json(&body)["items"][0]["active"], false);
    assert!(!json(&body)["items"][0]["revoked_at"].is_null());
}

#[test]
fn token_file_is_private_and_bind_must_be_loopback() {
    let db = TempDb::new();
    let token_path = PathBuf::from(format!("{}.token", db.path.display()));
    let first = load_or_create_token(&token_path).unwrap();
    assert!(first.len() >= 32);
    let second = load_or_create_token(&token_path).unwrap();
    assert_eq!(first, second);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&token_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    assert!(validate_bind("127.0.0.1:8787").is_ok());
    assert!(validate_bind("[::1]:8787").is_ok());
    assert!(validate_bind("0.0.0.0:8787").is_err());
    assert!(validate_bind("192.168.1.20:8787").is_err());
    assert!(validate_bind("not-an-address").is_err());
}
