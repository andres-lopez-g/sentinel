//! Deterministic scene fixtures for headless `--snap` renders and tests.
//!
//! Values match the shape of the synthetic `sentinel-replay --linux-demo`
//! dataset (21 OpenSSH authentication events and one critical incident) so the
//! scenes stay representative without contacting a live API.

use chrono::{DateTime, Utc};
use serde_json::json;

use crate::model::{
    Alert, AlertDetail, AlertEvidence, CaseEntry, EventDetail, EventSummary, Gap, Health, Incident,
    IncidentDetail, RiskBreakdown, RuleInfo, Suppression,
};

pub const DEMO_URL: &str = "http://127.0.0.1:8787";
pub const DEMO_SERVER_TIME: &str = "2026-12-22T20:05:45Z";
pub const DEMO_EXPIRES_DEFAULT: &str = "2026-12-23T20:00:00Z";

fn ts(value: &str) -> DateTime<Utc> {
    value
        .parse()
        .unwrap_or_else(|_| panic!("invalid demo timestamp {value}"))
}

pub fn health() -> Health {
    Health {
        source: "linux.journal".into(),
        generation: "linux-1".into(),
        last_record_id: Some(21),
        degraded_reason: None,
        open_gaps: 0,
        raw_bytes: 5427,
        fact_count: 21,
        server_time: ts(DEMO_SERVER_TIME),
        version: env!("CARGO_PKG_VERSION").into(),
    }
}

pub fn degraded_health() -> Health {
    Health {
        degraded_reason: Some("journal_silence".into()),
        open_gaps: 1,
        ..health()
    }
}

pub fn gaps() -> Vec<Gap> {
    vec![Gap {
        id: 1,
        observed_at: ts("2026-12-22T19:55:00Z"),
        generation: "linux-1".into(),
        reason: "journal_silence".into(),
        last_good_record_id: Some(21),
        lower_bound: None,
        recovered_at: None,
    }]
}

pub fn rules() -> Vec<RuleInfo> {
    vec![
        RuleInfo {
            id: "auth_failure_burst_then_success".into(),
            family: "authentication".into(),
            version: "1.0.0".into(),
            title: "Ráfaga de fallos seguida de éxito".into(),
            description: "Al menos 5 fallos en 5 minutos seguidos de un éxito en 10 minutos para el mismo host, cuenta e IP origen.".into(),
            base_impact: 70,
        },
        RuleInfo {
            id: "auth_failure_burst".into(),
            family: "authentication".into(),
            version: "1.0.0".into(),
            title: "Ráfaga sostenida de fallos de inicio de sesión".into(),
            description: "Al menos 10 fallos en 5 minutos para el mismo host, cuenta e IP origen, sin requerir un éxito posterior.".into(),
            base_impact: 50,
        },
    ]
}

pub fn incidents() -> Vec<Incident> {
    vec![Incident {
        id: 1,
        rule_family: "authentication".into(),
        host: "edge-01".into(),
        account: "j.doe".into(),
        status: "open".into(),
        severity: "critical".into(),
        risk_score: 85,
        revision: 1,
        alert_count: 1,
        created_at: ts("2026-12-22T19:16:39.408Z"),
        updated_at: ts("2026-12-22T19:16:39.408Z"),
    }]
}

/// Builds the synthetic 21-event Linux authentication timeline.
pub fn events() -> Vec<EventSummary> {
    let mut items = Vec::new();
    let baseline_accounts = ["m.lopez", "a.garcia", "s.ops"];
    for index in 0..15u32 {
        let record = index + 1;
        let minute = 50 + index * 2 / 3;
        let second = (index * 37) % 60;
        let occurred = format!("2026-12-22T18:{:02}:{second:02}.120Z", minute.min(59));
        let received = format!("2026-12-22T18:{:02}:{second:02}.371Z", minute.min(59));
        let account = baseline_accounts[index as usize % baseline_accounts.len()];
        items.push(EventSummary {
            event_id: format!("6f1c2a00-0000-4000-8000-{:012}", record),
            generation: "linux-1".into(),
            record_id: record.to_string(),
            host: Some("bastion-01".into()),
            occurred_at: ts(&occurred),
            received_at: ts(&received),
            code: "1001".into(),
            outcome: "success".into(),
            account: Some(account.into()),
            account_id: None,
            logon_type: None,
            source_ip: Some("198.51.100.24".into()),
        });
    }
    let failure_base = ts("2026-12-22T19:07:39.140Z");
    for index in 0..5u32 {
        let record = 16 + index;
        let occurred = failure_base + chrono::Duration::seconds(i64::from(index) * 60);
        let received = occurred + chrono::Duration::milliseconds(262);
        items.push(EventSummary {
            event_id: format!("6f1c2a00-0000-4000-8000-{:012}", record),
            generation: "linux-1".into(),
            record_id: record.to_string(),
            host: Some("edge-01".into()),
            occurred_at: occurred,
            received_at: received,
            code: "1002".into(),
            outcome: "failure".into(),
            account: Some("j.doe".into()),
            account_id: None,
            logon_type: None,
            source_ip: Some("203.0.113.45".into()),
        });
    }
    items.push(EventSummary {
        event_id: "6f1c2a00-0000-4000-8000-000000000021".into(),
        generation: "linux-1".into(),
        record_id: "21".into(),
        host: Some("edge-01".into()),
        occurred_at: ts("2026-12-22T19:16:39.155Z"),
        received_at: ts("2026-12-22T19:16:39.408Z"),
        code: "1001".into(),
        outcome: "success".into(),
        account: Some("j.doe".into()),
        account_id: None,
        logon_type: None,
        source_ip: Some("203.0.113.45".into()),
    });
    items
}

fn alert_evidence() -> Vec<AlertEvidence> {
    let mut evidence = Vec::new();
    let failure_base = ts("2026-12-22T19:07:39.140Z");
    for index in 0..5u32 {
        let record = 16 + index;
        evidence.push(AlertEvidence {
            alert_id: 1,
            generation: "linux-1".into(),
            record_id: record.to_string(),
            role: "failure".into(),
            occurred_at: failure_base + chrono::Duration::seconds(i64::from(index) * 60),
        });
    }
    evidence.push(AlertEvidence {
        alert_id: 1,
        generation: "linux-1".into(),
        record_id: "21".into(),
        role: "trigger".into(),
        occurred_at: ts("2026-12-22T19:16:39.155Z"),
    });
    evidence
}

fn alert() -> Alert {
    Alert {
        id: 1,
        fingerprint: "auth_failure_burst_then_success:v1.0.0:linux-1:21".into(),
        rule_id: "auth_failure_burst_then_success".into(),
        rule_version: "1.0.0".into(),
        rule_family: "authentication".into(),
        host: "edge-01".into(),
        account: "j.doe".into(),
        source_ip: "203.0.113.45".into(),
        trigger_generation: "linux-1".into(),
        trigger_record_id: "21".into(),
        incident_id: 1,
        risk_score: 85,
        risk_level: "critical".into(),
        score: RiskBreakdown {
            base_rule_impact: 70,
            corroboration: 15,
            asset_criticality: 0,
            total: 85,
            level: "critical".into(),
        },
        matched_count: 5,
        window_start: ts("2026-12-22T19:07:39.140Z"),
        window_end: ts("2026-12-22T19:16:39.155Z"),
        created_at: ts("2026-12-22T19:16:39.408Z"),
    }
}

pub fn incident_detail() -> IncidentDetail {
    IncidentDetail {
        incident: incidents().remove(0),
        alerts: vec![AlertDetail {
            alert: alert(),
            evidence: alert_evidence(),
        }],
        timeline: vec![CaseEntry {
            id: 1,
            incident_id: 1,
            at: ts("2026-12-22T19:16:39.408Z"),
            kind: "created".into(),
            actor: "system".into(),
            body: Some("Incidente abierto por la regla auth_failure_burst_then_success.".into()),
            alert_id: Some(1),
            old_value: None,
            new_value: None,
        }],
    }
}

/// Scene variant with an analyst note and an in-progress status transition.
pub fn incident_detail_investigating() -> IncidentDetail {
    let mut detail = incident_detail();
    detail.incident.status = "investigating".into();
    detail.incident.revision = 2;
    detail.incident.updated_at = ts("2026-12-22T19:42:10Z");
    detail.timeline.push(CaseEntry {
        id: 2,
        incident_id: 1,
        at: ts("2026-12-22T19:44:12Z"),
        kind: "status".into(),
        actor: "analyst".into(),
        body: Some("Revisando el origen de la ráfaga y la sesión aceptada.".into()),
        alert_id: None,
        old_value: Some("open".into()),
        new_value: Some("investigating".into()),
    });
    detail.timeline.push(CaseEntry {
        id: 3,
        incident_id: 1,
        at: ts("2026-12-22T19:46:03Z"),
        kind: "note".into(),
        actor: "analyst".into(),
        body: Some("La IP 203.0.113.45 no pertenece a la red corporativa; correlacionar con el firewall perimetral.".into()),
        alert_id: None,
        old_value: None,
        new_value: None,
    });
    detail
}

pub fn suppressions() -> Vec<Suppression> {
    vec![
        Suppression {
            id: 1,
            rule_id: "auth_failure_burst".into(),
            host: Some("edge-01".into()),
            account: None,
            reason: "Mantenimiento de ventana de parcheo".into(),
            created_by: "analyst".into(),
            created_at: ts("2026-12-22T18:30:00Z"),
            expires_at: ts("2026-12-23T02:00:00Z"),
            revoked_at: None,
            active: true,
        },
        Suppression {
            id: 2,
            rule_id: "auth_failure_burst_then_success".into(),
            host: None,
            account: Some("root".into()),
            reason: "Rotación programada de credenciales".into(),
            created_by: "analyst".into(),
            created_at: ts("2026-12-20T10:00:00Z"),
            expires_at: ts("2026-12-21T10:00:00Z"),
            revoked_at: Some(ts("2026-12-21T09:30:00Z")),
            active: false,
        },
    ]
}

pub fn event_detail(summary: &EventSummary) -> EventDetail {
    let accepted = summary.code == "1001";
    let action = if accepted {
        "Accepted password"
    } else {
        "Failed password"
    };
    let account = summary.account.as_deref().unwrap_or("unknown");
    let source_ip = summary.source_ip.as_deref().unwrap_or("0.0.0.0");
    let host = summary.host.as_deref().unwrap_or("unknown");
    let recorded = summary
        .occurred_at
        .format("%Y-%m-%dT%H:%M:%S%.3fZ")
        .to_string();
    let message = format!("{action} for {account} from {source_ip} port 51234 ssh2");
    let raw_xml = json!({
        "__CURSOR": format!("s=1a2b3c4d;i={};b=9f8e7d;m={};t=6a5b4c;x=1f2e3d", summary.record_id, summary.received_at.timestamp_micros()),
        "SYSLOG_IDENTIFIER": "sshd",
        "_HOSTNAME": host,
        "_SYSTEMD_UNIT": "sshd.service",
        "PRIORITY": "6",
        "__REALTIME_TIMESTAMP": summary.occurred_at.timestamp_micros().to_string(),
        "MESSAGE": message,
    });
    let normalized = json!({
        "schema_version": 1,
        "@timestamp": recorded,
        "event": {
            "id": summary.event_id,
            "kind": "event",
            "category": ["authentication"],
            "code": summary.code,
            "outcome": summary.outcome,
        },
        "host": {"name": host, "os": "linux"},
        "user": {"name": account},
        "source": {"ip": source_ip},
        "sentinel": {
            "source_generation": summary.generation,
            "record_id": summary.record_id,
        },
    });
    EventDetail {
        summary: summary.clone(),
        normalized: Some(normalized),
        raw_xml: Some(raw_xml.to_string()),
        raw_expired: false,
    }
}

pub fn event_detail_expired(summary: &EventSummary) -> EventDetail {
    let mut detail = event_detail(summary);
    detail.raw_xml = None;
    detail.raw_expired = true;
    detail
}
