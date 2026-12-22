use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use sentinel_agent_core::{
    Admission, IncidentStatus, NewSuppression, RiskLevel, Store, StoreError,
};
use sentinel_protocol::model::HostOs;
use sentinel_protocol::{
    parse_event_xml, EventCategory, EventFields, EventKind, HostFields, LogonType, NormalizedEvent,
    OsType, Outcome, SentinelFields, SourceFields, UserFields, PARSER_VERSION, SCHEMA_VERSION,
};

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
                "sentinel-detection-{}-{nanos}-{sequence}.db",
                std::process::id()
            )),
        }
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        for suffix in ["", "-wal", "-shm"] {
            let mut path = self.path.clone().into_os_string();
            path.push(suffix);
            let _ = std::fs::remove_file(PathBuf::from(path));
        }
    }
}

fn at(value: &str) -> DateTime<Utc> {
    value.parse().unwrap()
}

fn fixture(name: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/../protocol/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn xml(
    success: bool,
    record_id: &str,
    time: DateTime<Utc>,
    user: &str,
    ip: &str,
    host: &str,
) -> String {
    let timestamp = time.to_rfc3339_opts(SecondsFormat::Millis, true);
    if success {
        fixture("4624.xml")
            .replace(
                "<EventRecordID>1729</EventRecordID>",
                &format!("<EventRecordID>{record_id}</EventRecordID>"),
            )
            .replace("2026-01-10T15:04:05.123456700Z", &timestamp)
            .replace("sample-user", user)
            .replace(
                "<Data Name=\"IpAddress\">192.0.2.14</Data>",
                &format!("<Data Name=\"IpAddress\">{ip}</Data>"),
            )
            .replace(
                "<Computer>lab-win-01</Computer>",
                &format!("<Computer>{host}</Computer>"),
            )
    } else {
        fixture("4625.xml")
            .replace(
                "<EventRecordID>1730</EventRecordID>",
                &format!("<EventRecordID>{record_id}</EventRecordID>"),
            )
            .replace("2026-01-10T15:06:11.5000000Z", &timestamp)
            .replace("bad-user", user)
            .replace(
                "<Data Name=\"IpAddress\">-</Data>",
                &format!("<Data Name=\"IpAddress\">{ip}</Data>"),
            )
            .replace(
                "<Computer>lab-win-01</Computer>",
                &format!("<Computer>{host}</Computer>"),
            )
    }
}

#[allow(clippy::too_many_arguments)]
fn admit(
    store: &mut Store,
    generation: &str,
    success: bool,
    record_id: &str,
    occurred: DateTime<Utc>,
    received: DateTime<Utc>,
    user: &str,
    ip: &str,
    host: &str,
) -> Admission {
    let body = xml(success, record_id, occurred, user, ip, host);
    let event = parse_event_xml(&body, generation).unwrap();
    store.admit(&event, &body, received).unwrap()
}

fn admit_burst(
    store: &mut Store,
    generation: &str,
    start_id: u64,
    user: &str,
    ip: &str,
    host: &str,
) -> DateTime<Utc> {
    // Five failures at 12:01..12:05 and a success at 12:10.
    let base = at("2026-12-22T12:00:00Z");
    for offset in 1..=5 {
        let occurred = base + Duration::minutes(offset);
        admit(
            store,
            generation,
            false,
            &(start_id + offset as u64).to_string(),
            occurred,
            occurred + Duration::seconds(1),
            user,
            ip,
            host,
        );
    }
    let success_time = base + Duration::minutes(10);
    admit(
        store,
        generation,
        true,
        &(start_id + 10).to_string(),
        success_time,
        success_time + Duration::seconds(1),
        user,
        ip,
        host,
    );
    success_time
}

#[test]
fn auth_burst_creates_critical_alert_incident_and_is_idempotent() {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    admit_burst(
        &mut store,
        "lab-1",
        100,
        "j.doe",
        "203.0.113.45",
        "lab-win-01",
    );

    let incidents = store.incidents(50).unwrap();
    assert_eq!(incidents.len(), 1);
    let incident = &incidents[0];
    assert_eq!(incident.status, IncidentStatus::Open);
    assert_eq!(incident.severity, RiskLevel::Critical);
    assert_eq!(incident.risk_score, 85);
    assert_eq!(incident.revision, 1);
    assert_eq!(incident.alert_count, 1);
    assert_eq!(incident.host, "lab-win-01");
    assert_eq!(incident.account, "j.doe");

    let alerts = store.alerts(None, 50).unwrap();
    assert_eq!(alerts.len(), 1);
    let alert = &alerts[0];
    assert_eq!(alert.rule_id, "auth_failure_burst_then_success");
    assert_eq!(alert.rule_version, "1.0.0");
    assert_eq!(alert.rule_family, "authentication");
    assert_eq!(alert.matched_count, 5);
    assert_eq!(alert.risk_score, 85);
    assert_eq!(alert.risk_level, RiskLevel::Critical);
    assert_eq!(alert.score.base_rule_impact, 70);
    assert_eq!(alert.score.corroboration, 15);
    assert_eq!(alert.score.asset_criticality, 0);
    assert_eq!(alert.score.total, 85);
    assert!(alert
        .fingerprint
        .starts_with("auth_failure_burst_then_success:v1.0.0:lab-1:110"));

    let detail = store.incident_detail(incident.id).unwrap().unwrap();
    assert_eq!(detail.alerts.len(), 1);
    assert_eq!(detail.alerts[0].evidence.len(), 6);
    assert_eq!(detail.alerts[0].evidence[0].role, "trigger");
    assert_eq!(detail.alerts[0].evidence[0].record_id, "110");
    assert!(detail.alerts[0].evidence[1..]
        .iter()
        .all(|item| item.role == "failure"));
    assert_eq!(detail.timeline.len(), 1);
    assert_eq!(detail.timeline[0].kind, "alert");
    assert_eq!(detail.timeline[0].actor, "system");

    let rules = sentinel_agent_core::rules();
    assert_eq!(rules[0].id, alert.rule_id);
    assert_eq!(rules[0].version, "1.0.0");

    // Replaying the identical success record must not duplicate alerts,
    // evidence or timeline entries.
    let success_time = at("2026-12-22T12:10:00Z");
    let duplicate = admit(
        &mut store,
        "lab-1",
        true,
        "110",
        success_time,
        success_time + Duration::seconds(1),
        "j.doe",
        "203.0.113.45",
        "lab-win-01",
    );
    assert_eq!(duplicate, Admission::Duplicate);
    assert_eq!(store.alerts(None, 50).unwrap().len(), 1);
    assert_eq!(store.incidents(50).unwrap().len(), 1);
    let detail = store.incident_detail(incident.id).unwrap().unwrap();
    assert_eq!(detail.alerts[0].evidence.len(), 6);
    assert_eq!(detail.timeline.len(), 1);

    assert!(store.alert_detail(9999).unwrap().is_none());
    assert!(store.incident_detail(9999).unwrap().is_none());
}

#[test]
fn ordinary_and_incomplete_activity_does_not_alert() {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    let base = at("2026-12-22T12:00:00Z");

    // Only four failures before a success.
    for offset in 1..=4 {
        let occurred = base + Duration::minutes(offset);
        admit(
            &mut store,
            "lab-1",
            false,
            &offset.to_string(),
            occurred,
            occurred,
            "alice",
            "192.0.2.14",
            "lab-win-01",
        );
    }
    admit(
        &mut store,
        "lab-1",
        true,
        "10",
        base + Duration::minutes(6),
        base + Duration::minutes(6),
        "alice",
        "192.0.2.14",
        "lab-win-01",
    );

    // Six failures spread across more than five minutes.
    for (index, offset) in [20, 22, 24, 26, 28, 30].into_iter().enumerate() {
        let occurred = base + Duration::minutes(offset);
        admit(
            &mut store,
            "lab-2",
            false,
            &(100 + index as u64).to_string(),
            occurred,
            occurred,
            "bob",
            "198.51.100.7",
            "lab-win-01",
        );
    }
    admit(
        &mut store,
        "lab-2",
        true,
        "200",
        base + Duration::minutes(35),
        base + Duration::minutes(35),
        "bob",
        "198.51.100.7",
        "lab-win-01",
    );

    // Missing source IPs are excluded from the chain.
    for offset in 1..=5 {
        let occurred = base + Duration::minutes(offset);
        admit(
            &mut store,
            "lab-3",
            false,
            &(300 + offset as u64).to_string(),
            occurred,
            occurred,
            "guest",
            "-",
            "lab-win-01",
        );
    }
    admit(
        &mut store,
        "lab-3",
        true,
        "400",
        base + Duration::minutes(6),
        base + Duration::minutes(6),
        "guest",
        "-",
        "lab-win-01",
    );

    // Five failures spread across source IPs or hosts do not share a key.
    for (index, (ip, host)) in [
        ("203.0.113.10", "lab-win-01"),
        ("203.0.113.11", "lab-win-01"),
        ("203.0.113.12", "lab-win-01"),
        ("203.0.113.13", "lab-win-01"),
        ("203.0.113.14", "lab-win-01"),
    ]
    .into_iter()
    .enumerate()
    {
        let occurred = base + Duration::minutes(40 + index as i64);
        admit(
            &mut store,
            "lab-4",
            false,
            &(500 + index as u64).to_string(),
            occurred,
            occurred,
            "carol",
            ip,
            host,
        );
    }
    admit(
        &mut store,
        "lab-4",
        true,
        "600",
        base + Duration::minutes(46),
        base + Duration::minutes(46),
        "carol",
        "203.0.113.10",
        "lab-win-01",
    );
    admit(
        &mut store,
        "lab-4",
        true,
        "601",
        base + Duration::minutes(46),
        base + Duration::minutes(46),
        "carol",
        "203.0.113.14",
        "lab-win-01",
    );

    assert!(store.alerts(None, 50).unwrap().is_empty());
    assert!(store.incidents(50).unwrap().is_empty());
    assert!(store.alert_detail(1).unwrap().is_none());
}

#[test]
fn late_failures_re_evaluate_success_and_expand_evidence() {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    let base = at("2026-12-22T12:00:00Z");

    // Success arrives first and has nothing to match yet.
    admit(
        &mut store,
        "lab-1",
        true,
        "10",
        base + Duration::minutes(10),
        base + Duration::minutes(10),
        "j.doe",
        "203.0.113.45",
        "lab-win-01",
    );
    assert!(store.alerts(None, 50).unwrap().is_empty());

    // Four late failures still leave the burst below threshold.
    for offset in 1..=4 {
        let occurred = base + Duration::minutes(offset);
        admit(
            &mut store,
            "lab-1",
            false,
            &(100 + offset as u64).to_string(),
            occurred,
            base + Duration::minutes(11) + Duration::seconds(offset),
            "J.DOE",
            "203.0.113.45",
            "lab-win-01",
        );
    }
    assert!(store.alerts(None, 50).unwrap().is_empty());

    // The fifth late failure triggers re-evaluation of the earlier success.
    admit(
        &mut store,
        "lab-1",
        false,
        "105",
        base + Duration::minutes(5),
        base + Duration::minutes(12),
        "j.doe",
        "203.0.113.45",
        "lab-win-01",
    );
    let alerts = store.alerts(None, 50).unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].created_at, base + Duration::minutes(12));
    let detail = store
        .incident_detail(alerts[0].incident_id)
        .unwrap()
        .unwrap();
    assert_eq!(detail.alerts[0].evidence.len(), 6);

    // A sixth failure inside the same burst adds evidence without a new alert
    // or timeline alert entry.
    admit(
        &mut store,
        "lab-1",
        false,
        "106",
        base + Duration::minutes(6),
        base + Duration::minutes(13),
        "j.doe",
        "203.0.113.45",
        "lab-win-01",
    );
    let alerts = store.alerts(None, 50).unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].matched_count, 6);
    let detail = store
        .incident_detail(alerts[0].incident_id)
        .unwrap()
        .unwrap();
    assert_eq!(detail.alerts[0].evidence.len(), 7);
    assert_eq!(detail.timeline.len(), 1);
}

#[test]
fn incidents_group_within_rolling_gap_and_closed_stays_closed() {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    admit_burst(
        &mut store,
        "lab-1",
        100,
        "j.doe",
        "203.0.113.45",
        "lab-win-01",
    );
    let incident = store.incidents(50).unwrap()[0].clone();

    // Second matching success within 30 minutes joins the same open incident.
    admit(
        &mut store,
        "lab-1",
        true,
        "111",
        at("2026-12-22T12:09:00Z"),
        at("2026-12-22T12:11:00Z"),
        "j.doe",
        "203.0.113.45",
        "lab-win-01",
    );
    let incident = store
        .incident_detail(incident.id)
        .unwrap()
        .unwrap()
        .incident;
    assert_eq!(incident.alert_count, 2);
    assert_eq!(incident.revision, 2);

    // Close it through the supported state machine.
    let detail = store
        .transition_incident(
            incident.id,
            incident.revision,
            IncidentStatus::Investigating,
            "analista",
            None,
            at("2026-12-22T12:12:00Z"),
        )
        .unwrap();
    let detail = store
        .transition_incident(
            incident.id,
            detail.incident.revision,
            IncidentStatus::Resolved,
            "analista",
            None,
            at("2026-12-22T12:13:00Z"),
        )
        .unwrap();
    let detail = store
        .transition_incident(
            incident.id,
            detail.incident.revision,
            IncidentStatus::Closed,
            "analista",
            Some("cerrado tras revisión"),
            at("2026-12-22T12:14:00Z"),
        )
        .unwrap();
    assert_eq!(detail.incident.status, IncidentStatus::Closed);
    let closed_revision = detail.incident.revision;

    // Subsequent activity within the rolling gap links to the closed incident
    // but never reopens it.
    admit(
        &mut store,
        "lab-1",
        true,
        "112",
        at("2026-12-22T12:08:00Z"),
        at("2026-12-22T12:15:00Z"),
        "j.doe",
        "203.0.113.45",
        "lab-win-01",
    );
    let detail = store.incident_detail(incident.id).unwrap().unwrap();
    assert_eq!(detail.incident.status, IncidentStatus::Closed);
    assert_eq!(detail.incident.alert_count, 3);
    assert_eq!(detail.incident.revision, closed_revision + 1);

    // A separate burst more than 30 minutes later opens a new incident.
    let base = at("2026-12-22T13:00:00Z");
    for offset in 1..=5 {
        let occurred = base + Duration::minutes(offset);
        admit(
            &mut store,
            "lab-2",
            false,
            &(200 + offset as u64).to_string(),
            occurred,
            occurred,
            "j.doe",
            "203.0.113.45",
            "lab-win-01",
        );
    }
    admit(
        &mut store,
        "lab-2",
        true,
        "300",
        base + Duration::minutes(10),
        base + Duration::minutes(10),
        "j.doe",
        "203.0.113.45",
        "lab-win-01",
    );
    let incidents = store.incidents(50).unwrap();
    assert_eq!(incidents.len(), 2);
    assert_eq!(incidents[0].status, IncidentStatus::Open);
    assert_ne!(incidents[0].id, incident.id);
    let old = store.incident_detail(incident.id).unwrap().unwrap();
    assert_eq!(old.incident.status, IncidentStatus::Closed);
}

#[test]
fn analyst_notes_and_status_transitions_enforce_revision_and_history() {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    admit_burst(
        &mut store,
        "lab-1",
        100,
        "j.doe",
        "203.0.113.45",
        "lab-win-01",
    );
    let incident_id = store.incidents(50).unwrap()[0].id;
    let t = at("2026-12-22T12:11:00Z");

    let detail = store
        .add_note(incident_id, 1, "analista", "  revisando 203.0.113.45  ", t)
        .unwrap();
    assert_eq!(detail.incident.revision, 2);
    assert_eq!(detail.timeline.len(), 2);
    assert_eq!(detail.timeline[1].kind, "note");
    assert_eq!(detail.timeline[1].actor, "analista");
    assert_eq!(
        detail.timeline[1].body.as_deref(),
        Some("revisando 203.0.113.45")
    );

    assert!(matches!(
        store.add_note(incident_id, 1, "analista", "stale", t),
        Err(StoreError::Conflict(_))
    ));
    assert!(matches!(
        store.add_note(incident_id, 2, "analista", "   ", t),
        Err(StoreError::InvalidInput(_))
    ));
    assert!(matches!(
        store.add_note(incident_id, 2, "  ", "note", t),
        Err(StoreError::InvalidInput(_))
    ));
    assert!(matches!(
        store.add_note(9999, 1, "analista", "note", t),
        Err(StoreError::NotFound(_))
    ));

    // Cannot skip lifecycle states.
    assert!(matches!(
        store.transition_incident(incident_id, 2, IncidentStatus::Closed, "analista", None, t,),
        Err(StoreError::InvalidInput(_))
    ));

    let detail = store
        .transition_incident(
            incident_id,
            2,
            IncidentStatus::Investigating,
            "analista",
            None,
            t + Duration::minutes(1),
        )
        .unwrap();
    assert_eq!(detail.incident.revision, 3);
    assert_eq!(detail.timeline.last().unwrap().kind, "status");
    assert_eq!(
        detail.timeline.last().unwrap().old_value.as_deref(),
        Some("open")
    );
    assert_eq!(
        detail.timeline.last().unwrap().new_value.as_deref(),
        Some("investigating")
    );

    let detail = store
        .transition_incident(
            incident_id,
            3,
            IncidentStatus::Resolved,
            "analista",
            Some("contenido"),
            t + Duration::minutes(2),
        )
        .unwrap();
    assert_eq!(detail.incident.revision, 4);

    // Stale revision conflicts and reopening requires a reason.
    assert!(matches!(
        store.transition_incident(
            incident_id,
            3,
            IncidentStatus::Closed,
            "analista",
            None,
            t + Duration::minutes(3),
        ),
        Err(StoreError::Conflict(_))
    ));
    assert!(matches!(
        store.transition_incident(
            incident_id,
            4,
            IncidentStatus::Open,
            "analista",
            None,
            t + Duration::minutes(3),
        ),
        Err(StoreError::InvalidInput(_))
    ));
    let detail = store
        .transition_incident(
            incident_id,
            4,
            IncidentStatus::Open,
            "analista",
            Some("nueva evidencia"),
            t + Duration::minutes(3),
        )
        .unwrap();
    assert_eq!(detail.incident.status, IncidentStatus::Open);
    assert_eq!(detail.incident.revision, 5);
    assert_eq!(detail.timeline.last().unwrap().kind, "status");
    assert_eq!(
        detail.timeline.last().unwrap().body.as_deref(),
        Some("nueva evidencia")
    );
    assert!(matches!(
        store.transition_incident(9999, 1, IncidentStatus::Investigating, "analista", None, t,),
        Err(StoreError::NotFound(_))
    ));
}

#[test]
fn suppressions_are_recorded_scoped_expiring_and_audited() {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    let now = at("2026-12-22T12:00:00Z");

    assert!(matches!(
        store.create_suppression(
            NewSuppression {
                rule_id: "unknown".to_string(),
                host: None,
                account: None,
                reason: "x".to_string(),
                created_by: "analista".to_string(),
                expires_at: now + Duration::hours(1),
            },
            now,
        ),
        Err(StoreError::InvalidInput(_))
    ));
    assert!(matches!(
        store.create_suppression(
            NewSuppression {
                rule_id: "auth_failure_burst_then_success".to_string(),
                host: None,
                account: None,
                reason: " ".to_string(),
                created_by: "analista".to_string(),
                expires_at: now + Duration::hours(1),
            },
            now,
        ),
        Err(StoreError::InvalidInput(_))
    ));
    assert!(matches!(
        store.create_suppression(
            NewSuppression {
                rule_id: "auth_failure_burst_then_success".to_string(),
                host: None,
                account: None,
                reason: "maintenance".to_string(),
                created_by: "analista".to_string(),
                expires_at: now,
            },
            now,
        ),
        Err(StoreError::InvalidInput(_))
    ));

    let suppression = store
        .create_suppression(
            NewSuppression {
                rule_id: "auth_failure_burst_then_success".to_string(),
                host: Some("lab-win-01".to_string()),
                account: Some("J.Doe".to_string()),
                reason: "prueba controlada".to_string(),
                created_by: "analista".to_string(),
                expires_at: now + Duration::hours(1),
            },
            now,
        )
        .unwrap();
    assert!(suppression.active);
    assert_eq!(suppression.host.as_deref(), Some("lab-win-01"));

    let listed = store.list_suppressions(now).unwrap();
    assert_eq!(listed.len(), 1);
    assert!(listed[0].active);
    let audit_before = store.audit_count().unwrap();

    // Matching burst is suppressed: no alert, incident or new evidence.
    admit_burst(
        &mut store,
        "lab-1",
        100,
        "j.doe",
        "203.0.113.45",
        "lab-win-01",
    );
    assert!(store.alerts(None, 50).unwrap().is_empty());
    assert!(store.incidents(50).unwrap().is_empty());
    assert!(store.audit_count().unwrap() > audit_before);

    assert!(store
        .revoke_suppression(suppression.id, now + Duration::minutes(1))
        .unwrap());
    assert!(!store
        .revoke_suppression(suppression.id, now + Duration::minutes(1))
        .unwrap());
    assert!(!store.list_suppressions(now + Duration::minutes(1)).unwrap()[0].active);

    // A different successful logon now produces an alert from the retained failures.
    admit(
        &mut store,
        "lab-1",
        true,
        "120",
        at("2026-12-22T12:09:00Z"),
        at("2026-12-22T12:15:00Z"),
        "j.doe",
        "203.0.113.45",
        "lab-win-01",
    );
    assert_eq!(store.alerts(None, 50).unwrap().len(), 1);

    // Expired/wildcard suppressions no longer apply and show inactive state.
    let expiring = store
        .create_suppression(
            NewSuppression {
                rule_id: "auth_failure_burst_then_success".to_string(),
                host: None,
                account: None,
                reason: "ventana corta".to_string(),
                created_by: "analista".to_string(),
                expires_at: now + Duration::minutes(3),
            },
            now + Duration::minutes(2),
        )
        .unwrap();
    let later = now + Duration::minutes(5);
    let listed = store.list_suppressions(later).unwrap();
    assert_eq!(listed.len(), 2);
    assert!(listed
        .iter()
        .any(|item| item.id == expiring.id && !item.active));
    assert!(listed
        .iter()
        .map(|item| item.id)
        .eq([expiring.id, suppression.id]));

    admit(
        &mut store,
        "lab-1",
        true,
        "121",
        at("2026-12-22T12:08:00Z"),
        at("2026-12-22T12:16:00Z"),
        "j.doe",
        "203.0.113.45",
        "lab-win-01",
    );
    assert_eq!(store.alerts(None, 50).unwrap().len(), 2);
}

fn linux_event(
    success: bool,
    sequence: u64,
    record_id: &str,
    occurred: DateTime<Utc>,
    user: &str,
    ip: &str,
    host: &str,
) -> NormalizedEvent {
    let outcome = if success {
        Outcome::Success
    } else {
        Outcome::Failure
    };
    NormalizedEvent {
        schema_version: SCHEMA_VERSION,
        timestamp: occurred,
        event: EventFields {
            id: format!("00000000-0000-5000-8000-{sequence:012}")
                .parse()
                .unwrap(),
            kind: EventKind::Event,
            category: vec![EventCategory::Authentication],
            code: if success { "1001" } else { "1002" }.to_string(),
            outcome,
        },
        host: HostFields {
            name: host.to_string(),
            os: HostOs {
                os_type: OsType::Linux,
            },
        },
        user: UserFields {
            name: Some(user.to_string()),
            id: None,
        },
        source: SourceFields {
            ip: Some(ip.parse().unwrap()),
            logon_type: Some(LogonType::NETWORK),
        },
        sentinel: SentinelFields {
            source: "linux.journal".to_string(),
            provider: "sshd".to_string(),
            record_id: record_id.to_string(),
            source_generation: "linux-1".to_string(),
            parser_version: PARSER_VERSION.to_string(),
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn admit_linux(
    store: &mut Store,
    success: bool,
    sequence: u64,
    record_id: &str,
    occurred: DateTime<Utc>,
    received: DateTime<Utc>,
    user: &str,
    ip: &str,
    host: &str,
) -> Admission {
    let event = linux_event(success, sequence, record_id, occurred, user, ip, host);
    let raw = serde_json::json!({
        "__CURSOR": record_id,
        "SYSLOG_IDENTIFIER": "sshd",
        "MESSAGE": if success {
            format!("Accepted password for {user} from {ip} port 40000 ssh2")
        } else {
            format!("Failed password for {user} from {ip} port 40000 ssh2")
        }
    })
    .to_string();
    store.admit(&event, &raw, received).unwrap()
}

#[test]
fn linux_ssh_burst_creates_the_same_alert_and_incident() {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    let base = at("2026-12-22T12:00:00Z");
    for offset in 1..=5 {
        let occurred = base + Duration::minutes(offset);
        admit_linux(
            &mut store,
            false,
            100 + offset as u64,
            &format!("s=demo;i={};b=demo", 100 + offset),
            occurred,
            occurred + Duration::seconds(1),
            "j.doe",
            "203.0.113.45",
            "edge-01",
        );
    }
    let success_time = base + Duration::minutes(10);
    admit_linux(
        &mut store,
        true,
        200,
        "s=demo;i=200;b=demo",
        success_time,
        success_time + Duration::seconds(1),
        "j.doe",
        "203.0.113.45",
        "edge-01",
    );

    let incidents = store.incidents(50).unwrap();
    assert_eq!(incidents.len(), 1);
    assert_eq!(incidents[0].host, "edge-01");
    assert_eq!(incidents[0].account, "j.doe");
    assert_eq!(incidents[0].severity, RiskLevel::Critical);
    assert_eq!(incidents[0].risk_score, 85);
    let alerts = store.alerts(None, 50).unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].rule_id, "auth_failure_burst_then_success");
    assert_eq!(alerts[0].trigger_generation, "linux-1");
    assert_eq!(alerts[0].trigger_record_id, "s=demo;i=200;b=demo");
    assert_eq!(alerts[0].matched_count, 5);
    let detail = store.incident_detail(incidents[0].id).unwrap().unwrap();
    assert_eq!(detail.alerts[0].evidence.len(), 6);
    assert!(detail.alerts[0]
        .evidence
        .iter()
        .any(|link| link.role == "trigger" && link.record_id == "s=demo;i=200;b=demo"));
}
