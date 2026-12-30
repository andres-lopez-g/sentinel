//! Headless Runtime tests for the Sentinel Rune console (no display or network).

use rune::{Env, Runtime};
use sentinel_ui::model::CODE_FILTERS;
use sentinel_ui::state::{
    LaunchConfig, OutcomeFilter, Screen, State, Tab, scene_dashboard, scene_token,
};
use sentinel_ui::view::{SCENES, view};

const SIZE: (f32, f32) = (1440.0, 900.0);

fn runtime(state: State) -> Runtime<State> {
    let mut rt = Runtime::new(state, view, SIZE, Env::new(true, 1.0));
    rt.frame(0.0);
    rt
}

#[test]
fn every_scene_renders_with_unique_keys() {
    for (name, scene) in SCENES {
        let mut state = State::new(LaunchConfig::default());
        scene(&mut state);
        let mut rt = Runtime::new(state, view, SIZE, Env::new(true, 1.0));
        rt.frame(0.0);
        assert!(
            rt.duplicate_keys().is_empty(),
            "scene {name} has duplicate keys: {:?}",
            rt.duplicate_keys()
        );
        assert!(rt.find("top-bar").is_some(), "scene {name} missing top bar");
        if *name == "dashboard" || *name == "incident" {
            assert!(
                rt.find("incident-detail-scroll").is_some(),
                "scene {name} missing incident detail"
            );
            assert!(rt.find("evidence-linux-1-21").is_some());
        }
        if *name == "events" {
            assert!(rt.find("filter-code-1002").is_some());
            assert!(rt.find("filter-code-1003").is_some());
            assert!(rt.find("filter-code-1004").is_some());
            assert!(rt.find("filter-code-4663").is_some());
            assert!(rt.find("filter-code-4688").is_some());
            assert!(rt.find("event-row-linux-1-16").is_some());
        }
        if *name == "event-detail" {
            assert!(rt.find("event-normalized").is_some());
            assert!(rt.find("event-raw").is_some());
        }
        if *name == "suppressions" {
            assert!(rt.find("create-suppression").is_some());
            assert!(rt.find("suppression-1").is_some());
        }
        if *name == "degraded" {
            assert!(rt.find("gaps-panel").is_some());
        }
    }
}

#[test]
fn selecting_an_incident_opens_detail_and_evidence_opens_the_event() {
    let mut state = State::new(LaunchConfig::default());
    state.load_demo();
    state.selected_incident = None;
    state.incident_detail = None;
    let mut rt = runtime(state);
    assert!(rt.find("incident-row-1").is_some());
    assert!(rt.find("incident-detail-empty").is_some());

    rt.click("incident-row-1");
    assert_eq!(rt.state.selected_incident, Some(1));
    let detail = rt.state.incident_detail.as_ref().expect("incident detail");
    assert_eq!(detail.incident.id, 1);
    assert_eq!(detail.alerts.len(), 1);
    assert_eq!(detail.alerts[0].evidence.len(), 6);
    assert!(rt.find("alert-1").is_some());
    assert!(rt.find("timeline-1").is_some());
    assert!(rt.find("note-input").is_some());

    // Evidence link switches to the Events tab and loads the linked event detail.
    rt.click("evidence-linux-1-21");
    assert_eq!(rt.state.tab, Tab::Events);
    let key = rt.state.selected_event.as_ref().expect("selected event");
    assert_eq!(key.generation, "linux-1");
    assert_eq!(key.record_id, "21");
    let detail = rt.state.event_detail.as_ref().expect("event detail");
    assert_eq!(detail.summary.record_id, "21");
    assert!(!detail.raw_expired);
    assert!(rt.find("event-normalized").is_some());
    assert!(rt.find("event-raw").is_some());
    assert!(rt.duplicate_keys().is_empty());
}

#[test]
fn event_filters_toggle_and_apply_in_demo_mode() {
    let mut state = State::new(LaunchConfig::default());
    state.load_demo();
    state.tab = Tab::Events;
    let mut rt = runtime(state);
    assert_eq!(rt.state.events.len(), 21);

    rt.click("filter-code-1002");
    let mut expected_filters = [false; CODE_FILTERS.len()];
    expected_filters[1] = true;
    assert_eq!(rt.state.code_filters, expected_filters);
    rt.click("apply-filters");
    assert_eq!(rt.state.events.len(), 5);
    assert!(rt.state.events.iter().all(|event| event.code == "1002"));
    assert!(rt.find("event-row-linux-1-16").is_some());
    assert!(rt.find("event-row-linux-1-1").is_none());

    // Selecting an event in the filtered list loads its detail pane.
    rt.click("event-row-linux-1-16");
    assert_eq!(
        rt.state
            .selected_event
            .as_ref()
            .map(|key| key.record_id.as_str()),
        Some("16")
    );
    assert!(rt.find("event-detail-scroll").is_some());
    assert!(rt.find("event-normalized").is_some());

    // A contradictory outcome filter yields the empty state with no invented rows.
    rt.click("filter-outcome-success");
    assert_eq!(rt.state.outcome_filter, OutcomeFilter::Success);
    rt.click("apply-filters");
    assert!(rt.state.events.is_empty());
    assert!(rt.find("events-empty").is_some());

    rt.click("clear-filters");
    assert_eq!(rt.state.events.len(), 21);
    assert_eq!(rt.state.outcome_filter, OutcomeFilter::All);
    assert_eq!(rt.state.code_filters, [false; CODE_FILTERS.len()]);

    // Invalid limit is reported instead of being silently accepted.
    rt.state.limit_filter.replace_text("999");
    rt.click("apply-filters");
    assert!(rt.state.events_error.as_deref().unwrap().contains("limit"));
    assert!(rt.find("events-error").is_some());
}

#[test]
fn token_gate_validates_inputs_and_disconnect_returns_to_gate() {
    let state = State::new(LaunchConfig {
        url: "http://127.0.0.1:8787".into(),
        token: None,
        gate_notice: Some("Introduce el token.".into()),
    });
    let mut rt = runtime(state);
    assert_eq!(rt.state.screen, Screen::Gate);
    assert!(rt.find("gate-token").is_some());
    assert!(rt.find("refresh").is_none());

    rt.click("gate-connect");
    assert!(rt.state.gate_error.as_deref().unwrap().contains("token"));
    assert!(rt.find("gate-error").is_some());

    // Non-loopback URLs are rejected before any socket is opened.
    rt.update(|s, _| {
        s.url_field.replace_text("http://192.0.2.10:8787");
        s.token_field.replace_text("not-a-real-token");
    });
    rt.click("gate-connect");
    assert_eq!(rt.state.screen, Screen::Gate);
    assert!(rt.state.gate_error.as_deref().unwrap().contains("loopback"));

    // Demo console can return to the gate without persisting anything.
    let mut state = State::new(LaunchConfig::default());
    scene_dashboard(&mut state);
    let mut rt = runtime(state);
    rt.click("disconnect");
    assert_eq!(rt.state.screen, Screen::Gate);
    assert!(rt.state.token.is_none());
    assert!(rt.find("gate-card").is_some());

    let mut token_state = State::new(LaunchConfig::default());
    scene_token(&mut token_state);
    let rt = runtime(token_state);
    assert_eq!(rt.state.screen, Screen::Gate);
    assert!(rt.find("gate-notice").is_some());
}

#[test]
fn suppression_form_validates_and_never_fakes_api_success_in_demo() {
    let mut state = State::new(LaunchConfig::default());
    state.load_demo();
    state.tab = Tab::Suppressions;
    let mut rt = runtime(state);
    assert!(rt.find("suppression-1").is_some());
    assert!(rt.find("suppression-2").is_some());

    rt.click("sup-rule-1");
    assert_eq!(rt.state.sup_rule_idx, 1);
    assert_eq!(rt.state.rules[1].id, "auth_failure_burst");

    // Empty reason is rejected locally.
    rt.click("create-suppression");
    assert!(
        rt.state
            .sup_form_error
            .as_deref()
            .unwrap()
            .contains("motivo")
    );
    assert!(rt.find("sup-error").is_some());

    // Invalid expiry is rejected locally.
    rt.update(|s, _| {
        s.sup_reason.replace_text("Ventana de parcheo");
        s.sup_expires.replace_text("no-es-una-fecha");
    });
    rt.click("create-suppression");
    assert!(
        rt.state
            .sup_form_error
            .as_deref()
            .unwrap()
            .contains("RFC 3339")
    );

    // Valid input in a demo scene shows a notice and leaves the list untouched.
    rt.update(|s, _| s.sup_expires.replace_text("2030-01-01T00:00:00Z"));
    rt.click("create-suppression");
    assert!(rt.state.sup_form_error.is_none());
    assert!(
        rt.state
            .sup_notice
            .as_deref()
            .unwrap()
            .contains("demostración")
    );
    assert_eq!(rt.state.suppressions.len(), 2);
    assert!(rt.find("sup-notice").is_some());

    // Revoking in a demo scene is likewise not sent.
    rt.click("revoke-1");
    assert!(rt.state.suppressions[0].active);
    assert!(rt.find("sup-notice").is_some());
}
