//! Live loopback API integration test (skipped unless explicitly configured).
//!
//! Run against a real `sentinel-api` with:
//!   SENTINEL_TEST_API_URL=http://127.0.0.1:PORT \
//!   SENTINEL_TEST_TOKEN_FILE=/path/to/sentinel.db.token \
//!   cargo test --manifest-path apps/ui/Cargo.toml --test live_api -- --nocapture
//!
//! Without those variables the test prints a skip line and succeeds, so offline
//! `cargo test` never needs network or a display.

use chrono::{Duration, Utc};
use sentinel_ui::client::{ApiError, Client};
use sentinel_ui::model::{EventFilters, NewSuppression};

fn configured_client() -> Option<Client> {
    let url = std::env::var("SENTINEL_TEST_API_URL").ok()?;
    let token = match std::env::var("SENTINEL_TEST_TOKEN") {
        Ok(token) if !token.trim().is_empty() => token,
        _ => {
            let path = std::env::var("SENTINEL_TEST_TOKEN_FILE").ok()?;
            std::fs::read_to_string(&path)
                .unwrap_or_else(|error| panic!("cannot read token file {path}: {error}"))
                .trim()
                .to_string()
        }
    };
    let client = Client::new(&url, token).expect("valid loopback client");
    Some(client)
}

#[test]
fn live_loopback_api_round_trip() {
    let Some(client) = configured_client() else {
        eprintln!(
            "skipping live API test: set SENTINEL_TEST_API_URL and SENTINEL_TEST_TOKEN_FILE (or SENTINEL_TEST_TOKEN)"
        );
        return;
    };

    // Wrong token must fail closed with the typed 401 error.
    let unauthorized = Client::new(&client.base_url(), "wrong-token").unwrap();
    assert_eq!(unauthorized.health().unwrap_err(), ApiError::Unauthorized);

    let health = client.health().expect("health");
    assert!(!health.source.is_empty());
    assert!(!health.generation.is_empty());
    assert!(health.fact_count > 0, "demo database should contain facts");
    assert_eq!(health.version, env!("CARGO_PKG_VERSION"));

    // Gaps, rules and incidents list endpoints decode.
    let _gaps = client.open_gaps().expect("open gaps");
    let rules = client.rules().expect("rules");
    assert!(rules.iter().any(|rule| rule.id == "auth_failure_burst"));
    let incidents = client.incidents(50).expect("incidents");
    let incident = incidents
        .iter()
        .find(|item| item.host == "edge-01")
        .or_else(|| incidents.first())
        .expect("demo incident");
    let detail = client
        .incident_detail(incident.id)
        .expect("incident detail");
    assert!(!detail.alerts.is_empty());
    assert!(!detail.timeline.is_empty());
    let evidence = detail
        .alerts
        .iter()
        .flat_map(|alert| alert.evidence.iter())
        .next()
        .expect("evidence link");

    // Evidence link resolves through the event detail endpoint.
    let event = client
        .event_detail(&evidence.generation, &evidence.record_id)
        .expect("event detail");
    assert_eq!(event.summary.record_id, evidence.record_id);
    assert_eq!(event.summary.generation, evidence.generation);
    assert!(event.normalized.is_some());
    assert!(!event.raw_expired);
    assert!(event.raw_xml.is_some());

    // Event filters and cursor pagination.
    let failures = client
        .events(&EventFilters {
            codes: vec!["1002".into()],
            outcome: Some("failure".into()),
            account: "j.doe".into(),
            limit: "50".into(),
            ..EventFilters::default()
        })
        .expect("filtered events");
    assert_eq!(
        failures.items.len(),
        5,
        "linux demo has five j.doe failures"
    );
    assert!(
        failures
            .items
            .iter()
            .all(|item| item.code == "1002" && item.outcome == "failure")
    );

    let first_page = client
        .events(&EventFilters {
            codes: vec!["1002".into()],
            limit: "2".into(),
            ..EventFilters::default()
        })
        .expect("first page");
    assert_eq!(first_page.items.len(), 2);
    let cursor = first_page.next_cursor.clone().expect("next cursor");
    let second_page = client
        .events(&EventFilters {
            codes: vec!["1002".into()],
            limit: "2".into(),
            cursor: Some(cursor),
            ..EventFilters::default()
        })
        .expect("second page");
    assert_eq!(second_page.items.len(), 2);
    for item in &second_page.items {
        assert!(
            !first_page
                .items
                .iter()
                .any(|prior| prior.record_id == item.record_id)
        );
    }

    // PATCH path: a stale expected_revision must return typed Conflict (409).
    let conflict = client
        .transition_incident(
            detail.incident.id,
            detail.incident.revision + 99,
            "investigating",
            None,
            None,
        )
        .unwrap_err();
    assert!(matches!(conflict, ApiError::Conflict(_)), "{conflict:?}");
    assert!(conflict.message().contains("409"));

    // Suppression create -> list -> revoke -> delete again (404).
    let expires_at = (Utc::now() + Duration::hours(1))
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    let input = NewSuppression {
        rule_id: "auth_failure_burst".into(),
        host: Some("edge-01".into()),
        account: None,
        reason: "rune-ui live integration test".into(),
        created_by: Some("sentinel-ui-test".into()),
        expires_at,
    };
    let created = client
        .create_suppression(&input)
        .expect("create suppression");
    let listed = client.suppressions().expect("list suppressions");
    let present_and_active = listed.iter().any(|item| {
        item.id == created.id && item.active && item.host.as_deref() == Some("edge-01")
    });
    client
        .delete_suppression(created.id)
        .expect("revoke suppression");
    let after = client
        .suppressions()
        .expect("list suppressions after revoke");
    let gone_or_inactive = after
        .iter()
        .all(|item| item.id != created.id || !item.active);
    let again = client.delete_suppression(created.id).unwrap_err();

    assert!(created.active);
    assert_eq!(created.rule_id, "auth_failure_burst");
    assert!(
        present_and_active,
        "created suppression should be listed as active"
    );
    assert!(
        gone_or_inactive,
        "revoked suppression must not remain active"
    );
    assert!(matches!(again, ApiError::NotFound(_)), "{again:?}");
    eprintln!(
        "live API ok: source={} facts={} incidents={} event={}:{}",
        health.source,
        health.fact_count,
        incidents.len(),
        event.summary.generation,
        event.summary.record_id
    );
}
