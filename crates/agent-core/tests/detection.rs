use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use sentinel_agent_core::{
    Admission, IncidentStatus, NewSuppression, RiskLevel, Store, StoreError,
};
use sentinel_protocol::model::HostOs;
use sentinel_protocol::{
    parse_event_xml, EventCategory, EventFields, EventKind, FileFields, FileOperation, HostFields,
    LogonType, NormalizedEvent, OsType, Outcome, ProcessFields, SentinelFields, SourceFields,
    UserFields, PARSER_VERSION, SCHEMA_VERSION,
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
        process: None,
        file: None,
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

#[test]
fn sustained_failure_burst_creates_high_alert_incident_and_is_idempotent() {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    let base = at("2026-12-22T12:00:00Z");
    for offset in 1..=9u64 {
        let occurred = base + Duration::seconds((offset * 20) as i64);
        admit(
            &mut store,
            "lab-1",
            false,
            &(100 + offset).to_string(),
            occurred,
            occurred + Duration::seconds(1),
            "j.doe",
            "203.0.113.45",
            "lab-win-01",
        );
    }
    assert!(store.alerts(None, 50).unwrap().is_empty());
    assert!(store.incidents(50).unwrap().is_empty());

    let last_time = base + Duration::seconds(200);
    admit(
        &mut store,
        "lab-1",
        false,
        "110",
        last_time,
        last_time + Duration::seconds(1),
        "j.doe",
        "203.0.113.45",
        "lab-win-01",
    );

    let alerts = store.alerts(None, 50).unwrap();
    assert_eq!(alerts.len(), 1);
    let alert = &alerts[0];
    assert_eq!(alert.rule_id, "auth_failure_burst");
    assert_eq!(alert.rule_version, "1.0.0");
    assert_eq!(alert.rule_family, "authentication");
    assert_eq!(alert.fingerprint, "auth_failure_burst:v1.0.0:lab-1:110");
    assert_eq!(alert.trigger_record_id, "110");
    assert_eq!(alert.matched_count, 10);
    assert_eq!(alert.risk_score, 65);
    assert_eq!(alert.risk_level, RiskLevel::High);
    assert_eq!(alert.score.base_rule_impact, 50);
    assert_eq!(alert.score.corroboration, 15);
    assert_eq!(alert.score.asset_criticality, 0);
    assert_eq!(alert.score.total, 65);
    assert_eq!(alert.window_start, base + Duration::seconds(20));
    assert_eq!(alert.window_end, last_time);

    let incidents = store.incidents(50).unwrap();
    assert_eq!(incidents.len(), 1);
    let incident = &incidents[0];
    assert_eq!(incident.host, "lab-win-01");
    assert_eq!(incident.account, "j.doe");
    assert_eq!(incident.severity, RiskLevel::High);
    assert_eq!(incident.risk_score, 65);
    assert_eq!(incident.alert_count, 1);
    assert_eq!(incident.revision, 1);

    let detail = store.incident_detail(incident.id).unwrap().unwrap();
    assert_eq!(detail.alerts.len(), 1);
    let evidence = &detail.alerts[0].evidence;
    assert_eq!(evidence.len(), 10);
    assert_eq!(evidence[0].role, "trigger");
    assert_eq!(evidence[0].record_id, "110");
    assert_eq!(evidence[0].occurred_at, last_time);
    let failure_ids: Vec<&str> = evidence[1..]
        .iter()
        .map(|item| item.record_id.as_str())
        .collect();
    assert_eq!(
        failure_ids,
        ["101", "102", "103", "104", "105", "106", "107", "108", "109"]
    );
    assert!(evidence[1..].iter().all(|item| item.role == "failure"));
    assert_eq!(detail.timeline.len(), 1);
    assert_eq!(detail.timeline[0].kind, "alert");
    assert_eq!(
        detail.timeline[0].body.as_deref(),
        Some("auth_failure_burst v1.0.0 · score 65 (high)")
    );

    // Replaying the identical trigger record is a duplicate admission and must
    // not duplicate alerts, evidence or timeline entries.
    let duplicate = admit(
        &mut store,
        "lab-1",
        false,
        "110",
        last_time,
        last_time + Duration::seconds(1),
        "j.doe",
        "203.0.113.45",
        "lab-win-01",
    );
    assert_eq!(duplicate, Admission::Duplicate);
    assert_eq!(store.alerts(None, 50).unwrap().len(), 1);
    assert_eq!(store.incidents(50).unwrap().len(), 1);
    let detail = store.incident_detail(incident.id).unwrap().unwrap();
    assert_eq!(detail.alerts[0].evidence.len(), 10);
    assert_eq!(detail.timeline.len(), 1);
}

#[test]
fn sustained_failure_burst_requires_ten_failures_within_five_minutes() {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    let base = at("2026-12-22T12:00:00Z");

    // Nine failures in a five-minute window stay below the threshold.
    for offset in 1..=9u64 {
        let occurred = base + Duration::seconds((offset * 20) as i64);
        admit(
            &mut store,
            "lab-1",
            false,
            &(300 + offset).to_string(),
            occurred,
            occurred + Duration::seconds(1),
            "j.doe",
            "203.0.113.45",
            "lab-win-01",
        );
    }

    // Ten failures spread across more than five minutes never fill a window.
    for index in 0..10u64 {
        let occurred = base + Duration::seconds((index * 40) as i64);
        admit(
            &mut store,
            "lab-2",
            false,
            &(400 + index).to_string(),
            occurred,
            occurred + Duration::seconds(1),
            "alice",
            "192.0.2.14",
            "lab-win-02",
        );
    }

    // Missing source IPs never form a matching key.
    for offset in 1..=10u64 {
        let occurred = base + Duration::seconds((offset * 10) as i64);
        admit(
            &mut store,
            "lab-3",
            false,
            &(500 + offset).to_string(),
            occurred,
            occurred + Duration::seconds(1),
            "guest",
            "-",
            "lab-win-03",
        );
    }

    assert!(store.alerts(None, 50).unwrap().is_empty());
    assert!(store.incidents(50).unwrap().is_empty());
}

#[test]
fn linux_sustained_failure_burst_creates_alert_and_incident() {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    let base = at("2026-12-22T12:00:00Z");
    for offset in 1..=12u64 {
        let occurred = base + Duration::seconds((offset * 15) as i64);
        let record_id = format!("s=demo;i={};b=demo", 100 + offset);
        admit_linux(
            &mut store,
            false,
            100 + offset,
            &record_id,
            occurred,
            occurred + Duration::seconds(1),
            "j.doe",
            "203.0.113.45",
            "edge-01",
        );
    }

    let incidents = store.incidents(50).unwrap();
    assert_eq!(incidents.len(), 1);
    assert_eq!(incidents[0].host, "edge-01");
    assert_eq!(incidents[0].severity, RiskLevel::High);
    assert_eq!(incidents[0].risk_score, 65);
    assert_eq!(incidents[0].alert_count, 1);
    let alerts = store.alerts(None, 50).unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].rule_id, "auth_failure_burst");
    assert_eq!(alerts[0].trigger_generation, "linux-1");
    // The original 10th failure stays the trigger after #111 and #112 expand
    // the same alert.
    assert_eq!(alerts[0].trigger_record_id, "s=demo;i=110;b=demo");
    assert_eq!(alerts[0].matched_count, 12);
    assert_eq!(alerts[0].risk_level, RiskLevel::High);
    assert_eq!(alerts[0].window_start, base + Duration::seconds(15));
    assert_eq!(alerts[0].window_end, base + Duration::seconds(180));
    let detail = store.incident_detail(incidents[0].id).unwrap().unwrap();
    assert_eq!(detail.alerts[0].evidence.len(), 12);
    assert_eq!(detail.alerts[0].evidence[0].role, "trigger");
    assert_eq!(
        detail.alerts[0].evidence[0].record_id,
        "s=demo;i=110;b=demo"
    );
    assert!(detail.alerts[0].evidence[1..]
        .iter()
        .all(|link| link.role == "failure"));
}

#[test]
fn sustained_failure_burst_suppression_is_scoped_and_audited() {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    let now = at("2026-12-22T12:00:00Z");
    let suppression = store
        .create_suppression(
            NewSuppression {
                rule_id: "auth_failure_burst".to_string(),
                host: Some("lab-win-01".to_string()),
                account: Some("J.DOE".to_string()),
                reason: "mantenimiento".to_string(),
                created_by: "analista".to_string(),
                expires_at: now + Duration::hours(1),
            },
            now,
        )
        .unwrap();
    let audit_before = store.audit_count().unwrap();

    for offset in 1..=12u64 {
        let occurred = now + Duration::seconds((offset * 20) as i64);
        admit(
            &mut store,
            "lab-1",
            false,
            &(600 + offset).to_string(),
            occurred,
            occurred + Duration::seconds(1),
            "j.doe",
            "203.0.113.45",
            "lab-win-01",
        );
    }
    assert!(store.alerts(None, 50).unwrap().is_empty());
    assert!(store.incidents(50).unwrap().is_empty());
    assert!(store.audit_count().unwrap() > audit_before);

    assert!(store
        .revoke_suppression(suppression.id, now + Duration::seconds(241))
        .unwrap());
    let occurred = now + Duration::seconds(250);
    admit(
        &mut store,
        "lab-1",
        false,
        "613",
        occurred,
        occurred + Duration::seconds(1),
        "j.doe",
        "203.0.113.45",
        "lab-win-01",
    );
    let alerts = store.alerts(None, 50).unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].rule_id, "auth_failure_burst");
    assert_eq!(alerts[0].matched_count, 13);
}

#[test]
fn sustained_failure_burst_and_later_success_group_in_one_incident() {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    let base = at("2026-12-22T12:00:00Z");
    for offset in 1..=10u64 {
        let occurred = base + Duration::seconds((offset * 20) as i64);
        admit(
            &mut store,
            "lab-1",
            false,
            &(700 + offset).to_string(),
            occurred,
            occurred + Duration::seconds(1),
            "j.doe",
            "203.0.113.45",
            "lab-win-01",
        );
    }
    let burst_alert = store.alerts(None, 50).unwrap()[0].clone();
    assert_eq!(burst_alert.rule_id, "auth_failure_burst");

    let success_time = base + Duration::seconds(300);
    admit(
        &mut store,
        "lab-1",
        true,
        "720",
        success_time,
        success_time + Duration::seconds(1),
        "j.doe",
        "203.0.113.45",
        "lab-win-01",
    );

    let alerts = store.alerts(None, 50).unwrap();
    assert_eq!(alerts.len(), 2);
    let chain_alert = alerts
        .iter()
        .find(|alert| alert.rule_id == "auth_failure_burst_then_success")
        .expect("chain rule alert");
    assert_eq!(chain_alert.matched_count, 10);
    assert_eq!(chain_alert.risk_score, 85);
    assert_eq!(chain_alert.risk_level, RiskLevel::Critical);
    assert_eq!(chain_alert.incident_id, burst_alert.incident_id);

    let incidents = store.incidents(50).unwrap();
    assert_eq!(incidents.len(), 1);
    assert_eq!(incidents[0].alert_count, 2);
    assert_eq!(incidents[0].severity, RiskLevel::Critical);
    assert_eq!(incidents[0].risk_score, 85);
    assert_eq!(incidents[0].revision, 2);

    let detail = store.incident_detail(incidents[0].id).unwrap().unwrap();
    assert_eq!(detail.alerts.len(), 2);
    assert_eq!(detail.timeline.len(), 2);
    let chained = detail
        .alerts
        .iter()
        .find(|alert| alert.alert.rule_id == "auth_failure_burst_then_success")
        .unwrap();
    assert_eq!(chained.evidence.len(), 11);
    let burst = detail
        .alerts
        .iter()
        .find(|alert| alert.alert.rule_id == "auth_failure_burst")
        .unwrap();
    assert_eq!(burst.evidence.len(), 10);
}

#[test]
fn five_failures_then_success_only_triggers_the_chain_rule() {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    admit_burst(
        &mut store,
        "lab-1",
        800,
        "j.doe",
        "203.0.113.45",
        "lab-win-01",
    );
    let alerts = store.alerts(None, 50).unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].rule_id, "auth_failure_burst_then_success");
    assert!(alerts
        .iter()
        .all(|alert| alert.rule_id != "auth_failure_burst"));
    let incidents = store.incidents(50).unwrap();
    assert_eq!(incidents.len(), 1);
    assert_eq!(incidents[0].alert_count, 1);
}

#[test]
fn late_failure_re_evaluates_later_trigger_and_expands_existing_evidence() {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    let base = at("2026-12-22T12:00:00Z");

    // Nine failures #2..#10 arrive normally: no trigger reaches ten yet.
    for k in 2..=10u64 {
        let occurred = base + Duration::seconds((k * 20) as i64);
        admit(
            &mut store,
            "lab-1",
            false,
            &k.to_string(),
            occurred,
            occurred + Duration::seconds(1),
            "j.doe",
            "203.0.113.45",
            "lab-win-01",
        );
    }
    assert!(store.alerts(None, 50).unwrap().is_empty());

    // Late failure #1 is admitted after all of them; re-evaluation of later
    // triggers in [occurred, occurred + 5 minutes] fires trigger #10.
    admit(
        &mut store,
        "lab-1",
        false,
        "1",
        base + Duration::seconds(20),
        base + Duration::seconds(250),
        "j.doe",
        "203.0.113.45",
        "lab-win-01",
    );
    let alerts = store.alerts(None, 50).unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].rule_id, "auth_failure_burst");
    assert_eq!(alerts[0].trigger_record_id, "10");
    assert_eq!(alerts[0].matched_count, 10);
    assert_eq!(alerts[0].window_start, base + Duration::seconds(20));
    assert_eq!(alerts[0].window_end, base + Duration::seconds(200));
    assert_eq!(alerts[0].created_at, base + Duration::seconds(250));

    // Another earlier late failure expands trigger #10's existing alert
    // without duplicating its alert or timeline entry. Trigger #9 is
    // re-evaluated too, but it aggregates into the same overlapping alert
    // instead of creating a second one, and trigger #10 keeps the sole
    // `trigger` role.
    admit(
        &mut store,
        "lab-1",
        false,
        "0",
        base,
        base + Duration::seconds(260),
        "j.doe",
        "203.0.113.45",
        "lab-win-01",
    );
    let alerts = store.alerts(None, 50).unwrap();
    assert_eq!(alerts.len(), 1);
    let trigger_10 = &alerts[0];
    assert_eq!(trigger_10.trigger_record_id, "10");
    assert_eq!(trigger_10.matched_count, 11);
    assert_eq!(trigger_10.window_start, base);
    assert_eq!(trigger_10.window_end, base + Duration::seconds(200));

    let incidents = store.incidents(50).unwrap();
    assert_eq!(incidents.len(), 1);
    assert_eq!(incidents[0].alert_count, 1);
    let detail = store.incident_detail(incidents[0].id).unwrap().unwrap();
    assert_eq!(detail.timeline.len(), 1);
    let expanded = store
        .alert_detail(trigger_10.id)
        .unwrap()
        .expect("expanded alert");
    assert_eq!(expanded.evidence.len(), 11);
    assert_eq!(
        expanded
            .evidence
            .iter()
            .filter(|item| item.role == "trigger")
            .count(),
        1
    );
    assert_eq!(expanded.evidence[0].role, "trigger");
    assert_eq!(expanded.evidence[0].record_id, "10");
    let failure_ids: Vec<&str> = expanded.evidence[1..]
        .iter()
        .map(|item| item.record_id.as_str())
        .collect();
    assert_eq!(
        failure_ids,
        ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9"]
    );
}

fn admit_failure_run(
    store: &mut Store,
    base: DateTime<Utc>,
    start_id: u64,
    count: u64,
    step_seconds: i64,
) {
    for offset in 1..=count {
        let occurred = base + Duration::seconds((offset as i64) * step_seconds);
        admit(
            store,
            "lab-1",
            false,
            &(start_id + offset).to_string(),
            occurred,
            occurred + Duration::seconds(1),
            "j.doe",
            "203.0.113.45",
            "lab-win-01",
        );
    }
}

#[test]
fn sustained_failure_burst_episode_aggregates_fifteen_failures_into_one_alert() {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    let base = at("2026-12-22T12:00:00Z");
    admit_failure_run(&mut store, base, 100, 15, 20);

    let alerts = store.alerts(None, 50).unwrap();
    assert_eq!(alerts.len(), 1);
    let alert = &alerts[0];
    assert_eq!(alert.rule_id, "auth_failure_burst");
    assert_eq!(alert.fingerprint, "auth_failure_burst:v1.0.0:lab-1:110");
    assert_eq!(alert.trigger_record_id, "110");
    assert_eq!(alert.matched_count, 15);
    assert_eq!(alert.risk_score, 65);
    assert_eq!(alert.risk_level, RiskLevel::High);
    assert_eq!(alert.window_start, base + Duration::seconds(20));
    assert_eq!(alert.window_end, base + Duration::seconds(300));

    let incidents = store.incidents(50).unwrap();
    assert_eq!(incidents.len(), 1);
    assert_eq!(incidents[0].alert_count, 1);
    assert_eq!(incidents[0].revision, 1);
    let detail = store.incident_detail(incidents[0].id).unwrap().unwrap();
    assert_eq!(detail.alerts.len(), 1);
    assert_eq!(detail.timeline.len(), 1);
    assert_eq!(detail.timeline[0].kind, "alert");
    assert_eq!(detail.timeline[0].alert_id, Some(alert.id));

    let evidence = &detail.alerts[0].evidence;
    assert_eq!(evidence.len(), 15);
    assert_eq!(
        evidence
            .iter()
            .filter(|item| item.role == "trigger")
            .count(),
        1
    );
    assert_eq!(evidence[0].role, "trigger");
    assert_eq!(evidence[0].record_id, "110");
    let failure_ids: Vec<&str> = evidence[1..]
        .iter()
        .map(|item| item.record_id.as_str())
        .collect();
    let expected: Vec<String> = (101..=109)
        .chain(111..=115)
        .map(|id| id.to_string())
        .collect();
    assert_eq!(failure_ids, expected);
    assert!(evidence[1..].iter().all(|item| item.role == "failure"));

    // Re-admitting a later record is a duplicate and does not change counts,
    // evidence or timeline.
    let duplicate = admit(
        &mut store,
        "lab-1",
        false,
        "115",
        base + Duration::seconds(300),
        base + Duration::seconds(301),
        "j.doe",
        "203.0.113.45",
        "lab-win-01",
    );
    assert_eq!(duplicate, Admission::Duplicate);
    assert_eq!(store.alerts(None, 50).unwrap().len(), 1);
    let detail = store.incident_detail(incidents[0].id).unwrap().unwrap();
    assert_eq!(detail.alerts[0].alert.matched_count, 15);
    assert_eq!(detail.alerts[0].evidence.len(), 15);
    assert_eq!(detail.timeline.len(), 1);
}

#[test]
fn sustained_failure_burst_separate_episodes_group_into_one_incident_within_gap() {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    admit_failure_run(&mut store, at("2026-12-22T12:00:00Z"), 100, 10, 20);
    admit_failure_run(&mut store, at("2026-12-22T12:20:00Z"), 200, 10, 20);

    let alerts = store.alerts(None, 50).unwrap();
    assert_eq!(alerts.len(), 2);
    assert!(alerts
        .iter()
        .all(|alert| alert.rule_id == "auth_failure_burst"));
    let first = alerts
        .iter()
        .find(|alert| alert.trigger_record_id == "110")
        .unwrap();
    let second = alerts
        .iter()
        .find(|alert| alert.trigger_record_id == "210")
        .unwrap();
    assert_eq!(first.matched_count, 10);
    assert_eq!(first.window_start, at("2026-12-22T12:00:20Z"));
    assert_eq!(first.window_end, at("2026-12-22T12:03:20Z"));
    assert_eq!(second.matched_count, 10);
    assert_eq!(second.window_start, at("2026-12-22T12:20:20Z"));
    assert_eq!(second.window_end, at("2026-12-22T12:23:20Z"));
    assert_eq!(first.incident_id, second.incident_id);

    let incidents = store.incidents(50).unwrap();
    assert_eq!(incidents.len(), 1);
    assert_eq!(incidents[0].alert_count, 2);
    assert_eq!(incidents[0].revision, 2);
}

#[test]
fn sustained_failure_burst_separate_episodes_after_thirty_minutes_open_new_incident() {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    admit_failure_run(&mut store, at("2026-12-22T12:00:00Z"), 100, 10, 20);
    admit_failure_run(&mut store, at("2026-12-22T12:40:00Z"), 200, 10, 20);

    let alerts = store.alerts(None, 50).unwrap();
    assert_eq!(alerts.len(), 2);
    assert_ne!(alerts[0].incident_id, alerts[1].incident_id);
    let incidents = store.incidents(50).unwrap();
    assert_eq!(incidents.len(), 2);
    assert!(incidents.iter().all(|incident| incident.alert_count == 1));
}

static NEXT_PROCESS_EVENT: AtomicU64 = AtomicU64::new(1);

fn process_event(
    record_id: &str,
    occurred: DateTime<Utc>,
    host: &str,
    user: &str,
    process: Option<ProcessFields>,
) -> NormalizedEvent {
    let sequence = NEXT_PROCESS_EVENT.fetch_add(1, Ordering::Relaxed);
    NormalizedEvent {
        schema_version: SCHEMA_VERSION,
        timestamp: occurred,
        event: EventFields {
            id: format!("00000000-0000-5000-8000-{sequence:012}")
                .parse()
                .unwrap(),
            kind: EventKind::Event,
            category: vec![EventCategory::Process],
            code: "1003".to_string(),
            outcome: Outcome::Success,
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
        source: SourceFields::default(),
        process,
        file: None,
        sentinel: SentinelFields {
            source: "linux.journal".to_string(),
            provider: "sudo".to_string(),
            record_id: record_id.to_string(),
            source_generation: "linux-1".to_string(),
            parser_version: PARSER_VERSION.to_string(),
        },
    }
}

fn process_fields(
    name: Option<&str>,
    executable: Option<&str>,
    elevated: Option<bool>,
    effective_user: Option<&str>,
) -> ProcessFields {
    ProcessFields {
        name: name.map(str::to_string),
        executable: executable.map(str::to_string),
        command_line: None,
        parent_name: None,
        pid: Some(2000),
        elevated,
        effective_user: effective_user.map(str::to_string),
    }
}

fn sensitive_fields(name: &str) -> ProcessFields {
    process_fields(
        Some(name),
        Some(&format!("/usr/bin/{name}")),
        Some(true),
        Some("root"),
    )
}

fn admit_process(store: &mut Store, event: &NormalizedEvent, received: DateTime<Utc>) -> Admission {
    let raw = serde_json::json!({
        "__CURSOR": event.sentinel.record_id,
        "SYSLOG_IDENTIFIER": "sudo",
    })
    .to_string();
    store.admit(event, &raw, received).unwrap()
}

#[test]
fn sensitive_elevated_command_creates_high_incident_and_is_idempotent() {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    let occurred = at("2026-12-22T12:00:00Z");
    let received = occurred + Duration::seconds(1);
    let event = process_event(
        "s=demo-exec;i=8002;b=demo",
        occurred,
        "edge-01",
        "andresl",
        Some(sensitive_fields("nmap")),
    );

    assert_eq!(
        admit_process(&mut store, &event, received),
        Admission::Inserted
    );

    let alerts = store.alerts(None, 50).unwrap();
    assert_eq!(alerts.len(), 1);
    let alert = &alerts[0];
    assert_eq!(alert.rule_id, "sensitive_command_execution");
    assert_eq!(alert.rule_version, "1.0.0");
    assert_eq!(alert.rule_family, "execution");
    assert_eq!(
        alert.fingerprint,
        "sensitive_command_execution:v1.0.0:linux-1:s=demo-exec;i=8002;b=demo"
    );
    assert_eq!(alert.host, "edge-01");
    assert_eq!(alert.account, "andresl");
    assert_eq!(alert.source_ip, "");
    assert_eq!(alert.trigger_record_id, "s=demo-exec;i=8002;b=demo");
    assert_eq!(alert.matched_count, 1);
    assert_eq!(alert.risk_score, 65);
    assert_eq!(alert.risk_level, RiskLevel::High);
    assert_eq!(alert.score.base_rule_impact, 50);
    assert_eq!(alert.score.corroboration, 15);
    assert_eq!(alert.score.asset_criticality, 0);
    assert_eq!(alert.score.total, 65);
    assert_eq!(alert.window_start, occurred);
    assert_eq!(alert.window_end, occurred);
    assert_eq!(alert.created_at, received);

    let incidents = store.incidents(50).unwrap();
    assert_eq!(incidents.len(), 1);
    let incident = &incidents[0];
    assert_eq!(incident.host, "edge-01");
    assert_eq!(incident.account, "andresl");
    assert_eq!(incident.rule_family, "execution");
    assert_eq!(incident.severity, RiskLevel::High);
    assert_eq!(incident.risk_score, 65);
    assert_eq!(incident.alert_count, 1);

    let detail = store.incident_detail(incident.id).unwrap().unwrap();
    assert_eq!(detail.alerts.len(), 1);
    assert_eq!(detail.alerts[0].evidence.len(), 1);
    let evidence = &detail.alerts[0].evidence[0];
    assert_eq!(evidence.role, "trigger");
    assert_eq!(evidence.record_id, "s=demo-exec;i=8002;b=demo");
    assert_eq!(evidence.occurred_at, occurred);
    assert_eq!(detail.timeline.len(), 1);
    assert_eq!(detail.timeline[0].kind, "alert");
    assert_eq!(
        detail.timeline[0].body.as_deref(),
        Some("sensitive_command_execution v1.0.0 · score 65 (high)")
    );

    // Re-admitting the same record is a duplicate and creates nothing new.
    assert_eq!(
        admit_process(&mut store, &event, received),
        Admission::Duplicate
    );
    assert_eq!(store.alerts(None, 50).unwrap().len(), 1);
    assert_eq!(store.incidents(50).unwrap().len(), 1);
    let detail = store.incident_detail(incident.id).unwrap().unwrap();
    assert_eq!(detail.alerts[0].evidence.len(), 1);
    assert_eq!(detail.timeline.len(), 1);
}

#[test]
fn sensitive_command_uses_executable_fallback_for_process_name() {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    let occurred = at("2026-12-22T12:00:00Z");
    let event = process_event(
        "fallback-exec",
        occurred,
        "edge-01",
        "andresl",
        Some(process_fields(
            None,
            Some("C:\\Tools\\NMAP.EXE"),
            Some(true),
            Some("root"),
        )),
    );
    admit_process(&mut store, &event, occurred + Duration::seconds(1));
    let alerts = store.alerts(None, 50).unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].rule_id, "sensitive_command_execution");
    assert_eq!(alerts[0].risk_score, 65);
    assert_eq!(alerts[0].risk_level, RiskLevel::High);
}

#[test]
fn sensitive_unelevated_command_scores_medium() {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    let occurred = at("2026-12-22T12:00:00Z");
    let event = process_event(
        "plain-exec",
        occurred,
        "edge-01",
        "andresl",
        Some(process_fields(
            Some("crontab"),
            Some("/usr/bin/crontab"),
            Some(false),
            Some("andresl"),
        )),
    );
    admit_process(&mut store, &event, occurred + Duration::seconds(1));

    let alerts = store.alerts(None, 50).unwrap();
    assert_eq!(alerts.len(), 1);
    let alert = &alerts[0];
    assert_eq!(alert.risk_score, 50);
    assert_eq!(alert.risk_level, RiskLevel::Medium);
    assert_eq!(alert.score.base_rule_impact, 50);
    assert_eq!(alert.score.corroboration, 0);
    assert_eq!(alert.score.total, 50);
    let incidents = store.incidents(50).unwrap();
    assert_eq!(incidents.len(), 1);
    assert_eq!(incidents[0].severity, RiskLevel::Medium);
    assert_eq!(incidents[0].risk_score, 50);
}

#[test]
fn benign_and_failed_processes_do_not_alert() {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    let base = at("2026-12-22T12:00:00Z");
    for (index, name) in ["systemctl", "id", "apt", "ls"].iter().enumerate() {
        let occurred = base + Duration::seconds(index as i64);
        let event = process_event(
            &format!("benign-{index}"),
            occurred,
            "edge-01",
            "andresl",
            Some(sensitive_fields(name)),
        );
        admit_process(&mut store, &event, occurred + Duration::seconds(1));
    }

    let mut failed = process_event(
        "sudo-failure",
        base + Duration::seconds(20),
        "edge-01",
        "andresl",
        Some(sensitive_fields("nmap")),
    );
    failed.event.code = "1004".to_string();
    failed.event.outcome = Outcome::Failure;
    admit_process(&mut store, &failed, base + Duration::seconds(21));

    assert!(store.alerts(None, 50).unwrap().is_empty());
    assert!(store.incidents(50).unwrap().is_empty());
}

#[test]
fn sensitive_commands_group_by_host_account_and_window() {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    let base = at("2026-12-22T12:00:00Z");

    // Two sensitive commands for the same host/account inside 30 minutes share
    // one execution incident with two alerts at the elevated risk score.
    for (index, name) in ["nmap", "crontab"].iter().enumerate() {
        let occurred = base + Duration::minutes(index as i64 * 10);
        let event = process_event(
            &format!("group-{index}"),
            occurred,
            "edge-01",
            "andresl",
            Some(sensitive_fields(name)),
        );
        admit_process(&mut store, &event, occurred + Duration::seconds(1));
    }
    let incidents = store.incidents(50).unwrap();
    assert_eq!(incidents.len(), 1);
    assert_eq!(incidents[0].alert_count, 2);
    assert_eq!(incidents[0].risk_score, 65);
    assert_eq!(incidents[0].severity, RiskLevel::High);

    // A different account opens its own incident.
    let alice_time = base + Duration::minutes(5);
    let alice = process_event(
        "alice-exec",
        alice_time,
        "edge-01",
        "alice",
        Some(sensitive_fields("curl")),
    );
    admit_process(&mut store, &alice, alice_time + Duration::seconds(1));
    let incidents = store.incidents(50).unwrap();
    assert_eq!(incidents.len(), 2);
    assert!(incidents.iter().any(|item| item.account == "alice"));

    // More than 30 minutes after the previous andresl alert opens a new one.
    let later = base + Duration::minutes(60);
    let late_event = process_event(
        "late-exec",
        later,
        "edge-01",
        "andresl",
        Some(sensitive_fields("nmap")),
    );
    admit_process(&mut store, &late_event, later + Duration::seconds(1));
    let alerts = store.alerts(None, 50).unwrap();
    assert_eq!(alerts.len(), 4);
    let incidents = store.incidents(50).unwrap();
    assert_eq!(incidents.len(), 3);
    let andresl_incidents: Vec<_> = incidents
        .iter()
        .filter(|item| item.account == "andresl")
        .collect();
    assert_eq!(andresl_incidents.len(), 2);
    assert!(andresl_incidents.iter().any(|item| item.alert_count == 2));
    assert!(andresl_incidents.iter().any(|item| item.alert_count == 1));
}

#[test]
fn sensitive_command_suppression_is_scoped_and_expires() {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    let base = at("2026-12-22T12:00:00Z");
    let suppression = store
        .create_suppression(
            NewSuppression {
                rule_id: "sensitive_command_execution".to_string(),
                host: Some("edge-01".to_string()),
                account: Some("andresl".to_string()),
                reason: "mantenimiento".to_string(),
                created_by: "analista".to_string(),
                expires_at: base + Duration::hours(1),
            },
            base,
        )
        .unwrap();
    let audit_before = store.audit_count().unwrap();

    let suppressed = process_event(
        "suppressed-exec",
        base + Duration::minutes(1),
        "edge-01",
        "andresl",
        Some(sensitive_fields("nmap")),
    );
    admit_process(&mut store, &suppressed, base + Duration::minutes(1));
    assert!(store.alerts(None, 50).unwrap().is_empty());
    assert!(store.incidents(50).unwrap().is_empty());
    assert_eq!(store.audit_count().unwrap(), audit_before + 1);

    // A different host is outside the suppression scope.
    let other_host = process_event(
        "other-host-exec",
        base + Duration::minutes(2),
        "edge-02",
        "andresl",
        Some(sensitive_fields("nmap")),
    );
    admit_process(&mut store, &other_host, base + Duration::minutes(2));
    assert_eq!(store.alerts(None, 50).unwrap().len(), 1);

    // Revoking the suppression lets the matching scope alert again.
    store
        .revoke_suppression(suppression.id, base + Duration::minutes(3))
        .unwrap();
    let revoked = process_event(
        "after-revoke-exec",
        base + Duration::minutes(4),
        "edge-01",
        "andresl",
        Some(sensitive_fields("crontab")),
    );
    admit_process(&mut store, &revoked, base + Duration::minutes(4));
    assert_eq!(store.alerts(None, 50).unwrap().len(), 2);

    // An expired suppression no longer blocks alerts.
    store
        .create_suppression(
            NewSuppression {
                rule_id: "sensitive_command_execution".to_string(),
                host: Some("edge-01".to_string()),
                account: Some("andresl".to_string()),
                reason: "ventana corta".to_string(),
                created_by: "analista".to_string(),
                expires_at: base + Duration::minutes(5),
            },
            base + Duration::minutes(4),
        )
        .unwrap();
    let expired = process_event(
        "after-expiry-exec",
        base + Duration::minutes(6),
        "edge-01",
        "andresl",
        Some(sensitive_fields("passwd")),
    );
    admit_process(&mut store, &expired, base + Duration::minutes(6));
    assert_eq!(store.alerts(None, 50).unwrap().len(), 3);
}

#[test]
fn process_events_without_required_fields_are_ignored() {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    let base = at("2026-12-22T12:00:00Z");

    let mut no_process = process_event("no-process", base, "edge-01", "andresl", None);
    no_process.event.category = vec![EventCategory::Process];
    let no_name = process_event(
        "no-name",
        base + Duration::seconds(1),
        "edge-01",
        "andresl",
        Some(process_fields(None, None, Some(true), Some("root"))),
    );
    let mut no_account = process_event(
        "no-account",
        base + Duration::seconds(2),
        "edge-01",
        "andresl",
        Some(sensitive_fields("nmap")),
    );
    no_account.user.name = Some("  ".to_string());
    let empty_host = process_event(
        "empty-host",
        base + Duration::seconds(3),
        "  ",
        "andresl",
        Some(sensitive_fields("nmap")),
    );

    for (index, event) in [no_process, no_name, no_account, empty_host]
        .iter()
        .enumerate()
    {
        admit_process(
            &mut store,
            event,
            base + Duration::seconds(index as i64 + 10),
        );
    }
    assert!(store.alerts(None, 50).unwrap().is_empty());
    assert!(store.incidents(50).unwrap().is_empty());
}

#[test]
fn windows_4688_process_creation_feeds_sensitive_execution_rule() {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    let base = "2026-12-22T12:00:00.000Z".parse::<DateTime<Utc>>().unwrap();
    let elevated_xml = fixture("4688.xml");
    let elevated = parse_event_xml(&elevated_xml, "win-1").unwrap();
    assert_eq!(elevated.event.code, "4688");
    assert_eq!(
        store
            .admit(&elevated, &elevated_xml, base + Duration::seconds(1))
            .unwrap(),
        Admission::Inserted
    );

    let limited_xml = elevated_xml
        .replace(
            "<EventRecordID>1732</EventRecordID>",
            "<EventRecordID>1733</EventRecordID>",
        )
        .replace(
            "2026-01-10T15:08:22.2500000Z",
            "2026-12-22T12:05:00.0000000Z",
        )
        .replace("0x1f40", "0x1f41")
        .replace("%%1937", "%%1938")
        .replace(r"C:\Tools\nmap.exe", r"C:\Windows\System32\curl.exe")
        .replace("-sS 198.51.100.0/24", "https://example.invalid/health");
    let limited = parse_event_xml(&limited_xml, "win-1").unwrap();
    assert_eq!(
        store
            .admit(&limited, &limited_xml, base + Duration::minutes(5))
            .unwrap(),
        Admission::Inserted
    );

    let alerts = store.alerts(None, 50).unwrap();
    assert_eq!(alerts.len(), 2);
    let elevated_alert = alerts
        .iter()
        .find(|alert| alert.trigger_record_id == "1732")
        .unwrap();
    assert_eq!(elevated_alert.rule_id, "sensitive_command_execution");
    assert_eq!(
        elevated_alert.fingerprint,
        "sensitive_command_execution:v1.0.0:win-1:1732"
    );
    assert_eq!(elevated_alert.host, "lab-win-01");
    assert_eq!(elevated_alert.account, "j.doe");
    assert_eq!(elevated_alert.source_ip, "");
    assert_eq!(elevated_alert.risk_score, 65);
    assert_eq!(elevated_alert.risk_level, RiskLevel::High);

    let limited_alert = alerts
        .iter()
        .find(|alert| alert.trigger_record_id == "1733")
        .unwrap();
    assert_eq!(limited_alert.risk_score, 50);
    assert_eq!(limited_alert.risk_level, RiskLevel::Medium);

    let incidents = store.incidents(50).unwrap();
    assert_eq!(incidents.len(), 1);
    assert_eq!(incidents[0].host, "lab-win-01");
    assert_eq!(incidents[0].account, "j.doe");
    assert_eq!(incidents[0].rule_family, "execution");
    assert_eq!(incidents[0].severity, RiskLevel::High);
    assert_eq!(incidents[0].risk_score, 65);
    assert_eq!(incidents[0].alert_count, 2);
}

static NEXT_FILE_EVENT: AtomicU64 = AtomicU64::new(1);

#[allow(clippy::too_many_arguments)]
fn file_event(
    record_id: &str,
    occurred: DateTime<Utc>,
    host: &str,
    user: &str,
    path: &str,
    operation: FileOperation,
    process_name: Option<&str>,
    pid: Option<u32>,
    generation: &str,
) -> NormalizedEvent {
    let sequence = NEXT_FILE_EVENT.fetch_add(1, Ordering::Relaxed);
    NormalizedEvent {
        schema_version: SCHEMA_VERSION,
        timestamp: occurred,
        event: EventFields {
            id: format!("00000000-0000-5000-9000-{sequence:012}")
                .parse()
                .unwrap(),
            kind: EventKind::Event,
            category: vec![EventCategory::File],
            code: "4663".to_string(),
            outcome: Outcome::Success,
        },
        host: HostFields {
            name: host.to_string(),
            os: HostOs {
                os_type: OsType::Windows,
            },
        },
        user: UserFields {
            name: Some(user.to_string()),
            id: None,
        },
        source: SourceFields::default(),
        process: None,
        file: Some(FileFields {
            path: Some(path.to_string()),
            operation: Some(operation),
            process_name: process_name.map(str::to_string),
            pid,
        }),
        sentinel: SentinelFields {
            source: "windows.security".to_string(),
            provider: "Microsoft-Windows-Security-Auditing".to_string(),
            record_id: record_id.to_string(),
            source_generation: generation.to_string(),
            parser_version: PARSER_VERSION.to_string(),
        },
    }
}

fn admit_normalized(
    store: &mut Store,
    event: &NormalizedEvent,
    received: DateTime<Utc>,
) -> Admission {
    let raw = serde_json::to_string(event).unwrap();
    store.admit(event, &raw, received).unwrap()
}

#[test]
fn protected_file_change_creates_medium_alert_and_is_idempotent() {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    let occurred = at("2026-12-22T12:00:00Z");
    let event = file_event(
        "7001",
        occurred,
        "lab-win-01",
        "j.doe",
        r"C:\Windows\System32\config\SAM",
        FileOperation::Write,
        Some("powershell.exe"),
        Some(10768),
        "win-file-1",
    );
    assert_eq!(
        admit_normalized(&mut store, &event, occurred + Duration::seconds(1)),
        Admission::Inserted
    );
    assert_eq!(
        admit_normalized(&mut store, &event, occurred + Duration::seconds(2)),
        Admission::Duplicate
    );

    let alerts = store.alerts(None, 50).unwrap();
    assert_eq!(alerts.len(), 1);
    let alert = &alerts[0];
    assert_eq!(alert.rule_id, "protected_file_change");
    assert_eq!(alert.rule_family, "filesystem");
    assert_eq!(
        alert.fingerprint,
        "protected_file_change:v1.0.0:win-file-1:7001"
    );
    assert_eq!(alert.host, "lab-win-01");
    assert_eq!(alert.account, "j.doe");
    assert_eq!(alert.source_ip, "");
    assert_eq!(alert.trigger_generation, "win-file-1");
    assert_eq!(alert.trigger_record_id, "7001");
    assert_eq!(alert.risk_score, 50);
    assert_eq!(alert.risk_level, RiskLevel::Medium);
    assert_eq!(alert.score.base_rule_impact, 50);
    assert_eq!(alert.score.corroboration, 0);
    assert_eq!(alert.matched_count, 1);
    assert_eq!(alert.window_start, occurred);
    assert_eq!(alert.window_end, occurred);

    let detail = store.alert_detail(alert.id).unwrap().unwrap();
    assert_eq!(detail.evidence.len(), 1);
    assert_eq!(detail.evidence[0].role, "trigger");
    assert_eq!(detail.evidence[0].generation, "win-file-1");
    assert_eq!(detail.evidence[0].record_id, "7001");

    let incidents = store.incidents(50).unwrap();
    assert_eq!(incidents.len(), 1);
    assert_eq!(incidents[0].rule_family, "filesystem");
    assert_eq!(incidents[0].severity, RiskLevel::Medium);
    assert_eq!(incidents[0].risk_score, 50);
    assert_eq!(incidents[0].alert_count, 1);
}

#[test]
fn read_non_protected_and_unknown_file_operations_do_not_alert() {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    let base = at("2026-12-22T12:00:00Z");
    let cases = [
        (
            "7101",
            r"C:\Windows\System32\config\SAM",
            FileOperation::Read,
        ),
        (
            "7102",
            r"C:\Windows\System32\config\SAM",
            FileOperation::Other,
        ),
        (
            "7103",
            r"C:\Users\j.doe\Documents\notes.txt",
            FileOperation::Write,
        ),
        ("7104", "/etc/shadow-", FileOperation::Write),
    ];
    for (index, (record_id, path, operation)) in cases.into_iter().enumerate() {
        let event = file_event(
            record_id,
            base + Duration::seconds(index as i64),
            "lab-win-01",
            "j.doe",
            path,
            operation,
            Some("notepad.exe"),
            Some(100),
            "win-file-1",
        );
        admit_normalized(
            &mut store,
            &event,
            base + Duration::seconds(index as i64 + 1),
        );
    }
    assert!(store.alerts(None, 50).unwrap().is_empty());
    assert!(store.incidents(50).unwrap().is_empty());
}

#[test]
fn elevated_process_then_protected_file_creates_chain_alert_in_same_incident() {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    let process_time = at("2026-12-22T11:55:00Z");
    let file_time = at("2026-12-22T12:00:00Z");
    let process = process_event(
        "3001",
        process_time,
        "edge-01",
        "andresl",
        Some(process_fields(
            Some("bash"),
            Some("/usr/bin/bash"),
            Some(true),
            Some("root"),
        )),
    );
    admit_process(&mut store, &process, process_time + Duration::seconds(1));

    let file = file_event(
        "7002",
        file_time,
        "edge-01",
        "andresl",
        "/etc/shadow",
        FileOperation::Write,
        Some("bash"),
        Some(2000),
        "linux-file-1",
    );
    assert_eq!(
        admit_normalized(&mut store, &file, file_time + Duration::seconds(1)),
        Admission::Inserted
    );
    assert_eq!(
        admit_normalized(&mut store, &file, file_time + Duration::seconds(2)),
        Admission::Duplicate
    );

    let alerts = store.alerts(None, 50).unwrap();
    assert_eq!(alerts.len(), 2);
    let standalone = alerts
        .iter()
        .find(|alert| alert.rule_id == "protected_file_change")
        .unwrap();
    assert_eq!(standalone.risk_score, 50);
    assert_eq!(standalone.risk_level, RiskLevel::Medium);
    assert_eq!(standalone.matched_count, 1);

    let chain = alerts
        .iter()
        .find(|alert| alert.rule_id == "elevation_to_protected_file")
        .unwrap();
    assert_eq!(chain.rule_family, "filesystem");
    assert_eq!(
        chain.fingerprint,
        "elevation_to_protected_file:v1.0.0:linux-file-1:7002"
    );
    assert_eq!(chain.risk_score, 65);
    assert_eq!(chain.risk_level, RiskLevel::High);
    assert_eq!(chain.score.base_rule_impact, 50);
    assert_eq!(chain.score.corroboration, 15);
    assert_eq!(chain.matched_count, 2);
    assert_eq!(chain.window_start, process_time);
    assert_eq!(chain.window_end, file_time);
    assert_eq!(chain.incident_id, standalone.incident_id);

    let detail = store.alert_detail(chain.id).unwrap().unwrap();
    assert_eq!(detail.evidence.len(), 2);
    let trigger = detail
        .evidence
        .iter()
        .find(|item| item.role == "trigger")
        .unwrap();
    assert_eq!(trigger.generation, "linux-file-1");
    assert_eq!(trigger.record_id, "7002");
    let precursor = detail
        .evidence
        .iter()
        .find(|item| item.role == "precursor")
        .unwrap();
    assert_eq!(precursor.generation, "linux-1");
    assert_eq!(precursor.record_id, "3001");
    assert_eq!(precursor.occurred_at, process_time);

    let incidents = store.incidents(50).unwrap();
    assert_eq!(incidents.len(), 1);
    assert_eq!(incidents[0].rule_family, "filesystem");
    assert_eq!(incidents[0].severity, RiskLevel::High);
    assert_eq!(incidents[0].risk_score, 65);
    assert_eq!(incidents[0].alert_count, 2);
}

#[test]
fn out_of_order_process_re_evaluates_existing_file_event_and_links_chain() {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    let process_time = at("2026-12-22T11:55:00Z");
    let file_time = at("2026-12-22T12:00:00Z");
    let file = file_event(
        "7003",
        file_time,
        "edge-01",
        "andresl",
        "/etc/sudoers",
        FileOperation::Permissions,
        Some("bash"),
        Some(2000),
        "linux-file-1",
    );
    admit_normalized(&mut store, &file, file_time + Duration::seconds(1));
    assert_eq!(store.alerts(None, 50).unwrap().len(), 1);

    let process = process_event(
        "3002",
        process_time,
        "edge-01",
        "andresl",
        Some(process_fields(
            Some("bash"),
            Some("/usr/bin/bash"),
            Some(true),
            Some("root"),
        )),
    );
    admit_process(&mut store, &process, file_time + Duration::seconds(5));

    let alerts = store.alerts(None, 50).unwrap();
    assert_eq!(alerts.len(), 2);
    let chain = alerts
        .iter()
        .find(|alert| alert.rule_id == "elevation_to_protected_file")
        .unwrap();
    assert_eq!(chain.risk_score, 65);
    assert_eq!(chain.risk_level, RiskLevel::High);
    assert_eq!(chain.matched_count, 2);
    let detail = store.alert_detail(chain.id).unwrap().unwrap();
    assert!(detail
        .evidence
        .iter()
        .any(|item| item.role == "precursor" && item.record_id == "3002"));

    let incidents = store.incidents(50).unwrap();
    assert_eq!(incidents.len(), 1);
    assert_eq!(incidents[0].alert_count, 2);
    assert_eq!(incidents[0].severity, RiskLevel::High);
}

#[test]
fn chain_requires_elevated_same_process_within_window() {
    struct Case {
        label: &'static str,
        process_time: DateTime<Utc>,
        elevated: bool,
        effective_user: &'static str,
        process_name: &'static str,
        file_name: &'static str,
        file_pid: Option<u32>,
    }
    let cases = [
        Case {
            label: "non-elevated",
            process_time: at("2026-12-22T11:55:00Z"),
            elevated: false,
            effective_user: "andresl",
            process_name: "bash",
            file_name: "bash",
            file_pid: Some(2000),
        },
        Case {
            label: "different-pid",
            process_time: at("2026-12-22T11:55:00Z"),
            elevated: true,
            effective_user: "root",
            process_name: "bash",
            file_name: "bash",
            file_pid: Some(9999),
        },
        Case {
            label: "different-name",
            process_time: at("2026-12-22T11:55:00Z"),
            elevated: true,
            effective_user: "root",
            process_name: "zsh",
            file_name: "bash",
            file_pid: None,
        },
        Case {
            label: "too-old",
            process_time: at("2026-12-22T11:49:59Z"),
            elevated: true,
            effective_user: "root",
            process_name: "bash",
            file_name: "bash",
            file_pid: Some(2000),
        },
        Case {
            label: "after-file",
            process_time: at("2026-12-22T12:00:01Z"),
            elevated: true,
            effective_user: "root",
            process_name: "bash",
            file_name: "bash",
            file_pid: Some(2000),
        },
    ];
    for case in cases {
        let db = TempDb::new();
        let mut store = Store::open(&db.path).unwrap();
        let file_time = at("2026-12-22T12:00:00Z");
        let executable = format!("/usr/bin/{}", case.process_name);
        let process = process_event(
            "3100",
            case.process_time,
            "edge-01",
            "andresl",
            Some(process_fields(
                Some(case.process_name),
                Some(&executable),
                Some(case.elevated),
                Some(case.effective_user),
            )),
        );
        admit_process(
            &mut store,
            &process,
            case.process_time + Duration::seconds(1),
        );
        let file = file_event(
            "7010",
            file_time,
            "edge-01",
            "andresl",
            "/etc/shadow",
            FileOperation::Write,
            Some(case.file_name),
            case.file_pid,
            "linux-file-1",
        );
        admit_normalized(&mut store, &file, file_time + Duration::seconds(1));
        let alerts = store.alerts(None, 50).unwrap();
        assert_eq!(alerts.len(), 1, "{}", case.label);
        assert_eq!(alerts[0].rule_id, "protected_file_change", "{}", case.label);
        assert_eq!(alerts[0].risk_score, 50, "{}", case.label);
    }
}

#[test]
fn protected_file_rule_suppression_is_scoped_and_audited() {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    let now = at("2026-12-22T12:00:00Z");
    store
        .create_suppression(
            NewSuppression {
                rule_id: "protected_file_change".to_string(),
                host: Some("lab-win-01".to_string()),
                account: Some("j.doe".to_string()),
                reason: "mantenimiento".to_string(),
                created_by: "analista".to_string(),
                expires_at: now + Duration::hours(1),
            },
            now,
        )
        .unwrap();
    let audit_before = store.audit_count().unwrap();
    let file = file_event(
        "7020",
        now,
        "lab-win-01",
        "j.doe",
        r"C:\Windows\System32\drivers\etc\hosts",
        FileOperation::Write,
        Some("notepad.exe"),
        None,
        "win-file-1",
    );
    admit_normalized(&mut store, &file, now + Duration::seconds(1));
    assert!(store.alerts(None, 50).unwrap().is_empty());
    assert!(store.audit_count().unwrap() > audit_before);
    assert!(store
        .audit_count()
        .is_ok_and(|count| count >= audit_before + 1));
}

#[test]
fn windows_4663_and_4688_feed_protected_file_rules() {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    let file_xml = fixture("4663.xml");
    let file = parse_event_xml(&file_xml, "win-1").unwrap();
    let process_xml = fixture("4688.xml")
        .replace(
            "<EventRecordID>1732</EventRecordID>",
            "<EventRecordID>1745</EventRecordID>",
        )
        .replace(
            "2026-01-10T15:08:22.2500000Z",
            "2026-01-10T15:07:22.2500000Z",
        )
        .replace("0x1f40", "0x2a10")
        .replace(
            r"C:\Tools\nmap.exe",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        )
        .replace(
            "C:\\Tools\\nmap.exe -sS 198.51.100.0/24",
            r#""C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile"#,
        );
    let process = parse_event_xml(&process_xml, "win-1").unwrap();
    store
        .admit(&process, &process_xml, at("2026-01-10T15:07:23Z"))
        .unwrap();
    store
        .admit(&file, &file_xml, at("2026-01-10T15:09:45Z"))
        .unwrap();

    let alerts = store.alerts(None, 50).unwrap();
    assert_eq!(alerts.len(), 2);
    let standalone = alerts
        .iter()
        .find(|alert| alert.rule_id == "protected_file_change")
        .unwrap();
    assert_eq!(standalone.risk_score, 50);
    assert_eq!(standalone.risk_level, RiskLevel::Medium);
    let chain = alerts
        .iter()
        .find(|alert| alert.rule_id == "elevation_to_protected_file")
        .unwrap();
    assert_eq!(chain.risk_score, 65);
    assert_eq!(chain.risk_level, RiskLevel::High);
    assert_eq!(chain.matched_count, 2);
    let detail = store.alert_detail(chain.id).unwrap().unwrap();
    assert!(detail
        .evidence
        .iter()
        .any(|item| item.role == "precursor" && item.record_id == "1745"));
    assert!(detail
        .evidence
        .iter()
        .any(|item| item.role == "trigger" && item.record_id == "1740"));

    let incidents = store.incidents(50).unwrap();
    assert_eq!(incidents.len(), 1);
    assert_eq!(incidents[0].rule_family, "filesystem");
    assert_eq!(incidents[0].severity, RiskLevel::High);
    assert_eq!(incidents[0].alert_count, 2);
}

#[test]
fn legacy_alert_evidence_table_is_migrated_for_precursor_role() {
    let db = TempDb::new();
    {
        let _store = Store::open(&db.path).unwrap();
    }
    let connection = rusqlite::Connection::open(&db.path).unwrap();
    connection
        .execute_batch(
            "PRAGMA foreign_keys = OFF;
             ALTER TABLE alert_evidence RENAME TO alert_evidence_current;
             CREATE TABLE alert_evidence (
                 alert_id INTEGER NOT NULL,
                 generation TEXT NOT NULL,
                 record_id TEXT NOT NULL,
                 role TEXT NOT NULL CHECK (role IN ('trigger', 'failure')),
                 occurred_at TEXT NOT NULL,
                 PRIMARY KEY (alert_id, generation, record_id, role),
                 FOREIGN KEY (alert_id) REFERENCES alert (id) ON DELETE CASCADE
             );
             INSERT INTO alert_evidence SELECT * FROM alert_evidence_current;
             DROP TABLE alert_evidence_current;
             PRAGMA foreign_keys = ON;",
        )
        .unwrap();
    drop(connection);

    let mut store = Store::open(&db.path).unwrap();
    let process_time = at("2026-12-22T11:55:00Z");
    let file_time = at("2026-12-22T12:00:00Z");
    let process = process_event(
        "3200",
        process_time,
        "edge-01",
        "andresl",
        Some(process_fields(
            Some("bash"),
            Some("/usr/bin/bash"),
            Some(true),
            Some("root"),
        )),
    );
    admit_process(&mut store, &process, process_time + Duration::seconds(1));
    let file = file_event(
        "7030",
        file_time,
        "edge-01",
        "andresl",
        "/etc/shadow",
        FileOperation::Write,
        Some("bash"),
        Some(2000),
        "linux-file-1",
    );
    admit_normalized(&mut store, &file, file_time + Duration::seconds(1));
    let alerts = store.alerts(None, 50).unwrap();
    assert!(alerts
        .iter()
        .any(|alert| alert.rule_id == "elevation_to_protected_file"));
    let chain = alerts
        .iter()
        .find(|alert| alert.rule_id == "elevation_to_protected_file")
        .unwrap();
    let detail = store.alert_detail(chain.id).unwrap().unwrap();
    assert!(detail
        .evidence
        .iter()
        .any(|item| item.role == "precursor" && item.record_id == "3200"));
}
