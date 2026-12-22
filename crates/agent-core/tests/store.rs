use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Duration, Utc};
use sentinel_agent_core::{Admission, Store, StoreError, FACT_RETENTION_DAYS};
use sentinel_protocol::parse_event_xml;

struct TempDb {
    path: PathBuf,
}

impl TempDb {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        Self {
            path: std::env::temp_dir()
                .join(format!("sentinel-store-{}-{nanos}.db", std::process::id())),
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

fn fixture() -> String {
    std::fs::read_to_string(format!(
        "{}/../protocol/tests/fixtures/4624.xml",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn event_at(
    received_at: DateTime<Utc>,
    record_id: &str,
) -> (sentinel_protocol::NormalizedEvent, String) {
    let xml = fixture().replace(
        "<EventRecordID>1729</EventRecordID>",
        &format!("<EventRecordID>{record_id}</EventRecordID>"),
    );
    let mut event = parse_event_xml(&xml, "lab-1").unwrap();
    event.timestamp = received_at;
    (event, xml)
}

#[test]
fn admit_commits_fact_raw_and_bookmark_together() {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    let received = "2026-01-10T15:04:06Z".parse::<DateTime<Utc>>().unwrap();
    let (event, xml) = event_at(received, "1729");

    assert_eq!(
        store.admit(&event, &xml, received).unwrap(),
        Admission::Inserted
    );

    let state = store.source_state().unwrap().unwrap();
    assert_eq!(state.source, "windows.security");
    assert_eq!(state.generation, "lab-1");
    assert_eq!(state.last_record_id, Some(1729));
    assert_eq!(
        store.raw_event("lab-1", "1729").unwrap().as_deref(),
        Some(xml.as_str())
    );

    let health = store.health().unwrap();
    assert_eq!(health.fact_count, 1);
    assert!(health.raw_bytes > 0);
    assert_eq!(health.open_gaps, 0);
    assert_eq!(health.degraded_reason, None);
}

#[test]
fn retries_are_idempotent_and_conflicts_do_not_overwrite() {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    let received = "2026-01-10T15:04:06Z".parse::<DateTime<Utc>>().unwrap();
    let (event, xml) = event_at(received, "1729");

    assert_eq!(
        store.admit(&event, &xml, received).unwrap(),
        Admission::Inserted
    );
    assert_eq!(
        store.admit(&event, &xml, received).unwrap(),
        Admission::Duplicate
    );

    let mut changed = event.clone();
    changed.user.name = Some("different-account".to_string());
    assert_eq!(
        store.admit(&changed, &xml, received).unwrap(),
        Admission::Conflict
    );
    assert_eq!(
        store.admit(&event, &xml, received).unwrap(),
        Admission::Duplicate
    );
    assert_eq!(store.health().unwrap().fact_count, 1);
}

#[test]
fn ensure_source_state_creates_missing_state_without_overwriting_existing() {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    assert!(store.source_state().unwrap().is_none());
    let at = "2026-01-10T15:04:06Z".parse::<DateTime<Utc>>().unwrap();

    store
        .ensure_source_state("linux.journal", "local-1", at)
        .unwrap();
    let state = store.source_state().unwrap().unwrap();
    assert_eq!(state.source, "linux.journal");
    assert_eq!(state.generation, "local-1");
    assert_eq!(state.last_record_id, None);
    assert_eq!(state.bookmark_xml, None);
    assert_eq!(state.degraded_reason, None);
    let health = store.health().unwrap();
    assert_eq!(health.source, "linux.journal");
    assert_eq!(health.generation, "local-1");
    assert_eq!(health.fact_count, 0);

    // Once a record with a bookmark has been admitted, ensuring again must not
    // reset the generation, bookmark or record id.
    let (event, xml) = event_at(at, "1729");
    store
        .admit_with_bookmark(&event, &xml, Some("c6"), at)
        .unwrap();
    store
        .ensure_source_state(
            "linux.journal",
            "other-generation",
            at + Duration::seconds(5),
        )
        .unwrap();
    let state = store.source_state().unwrap().unwrap();
    assert_eq!(state.source, "linux.journal");
    assert_eq!(state.generation, "lab-1");
    assert_eq!(state.last_record_id, Some(1729));
    assert_eq!(state.bookmark_xml.as_deref(), Some("c6"));
    assert_eq!(state.updated_at, at);
}

#[test]
fn bookmark_never_moves_backwards_within_a_generation() {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    let at = "2026-01-10T15:04:06Z".parse::<DateTime<Utc>>().unwrap();
    let (first, first_xml) = event_at(at, "1729");
    let (older, older_xml) = event_at(at, "100");

    store.admit(&first, &first_xml, at).unwrap();
    store.admit(&older, &older_xml, at).unwrap();
    assert_eq!(
        store.source_state().unwrap().unwrap().last_record_id,
        Some(1729)
    );

    let later = at + Duration::seconds(1);
    store.begin_generation("lab-2", later).unwrap();
    assert_eq!(store.source_state().unwrap().unwrap().last_record_id, None);
    let mut newer_generation = older.clone();
    newer_generation.sentinel.source_generation = "lab-2".to_string();
    store.admit(&newer_generation, &older_xml, later).unwrap();
    assert_eq!(
        store.source_state().unwrap().unwrap().last_record_id,
        Some(100)
    );
    assert_eq!(store.source_state().unwrap().unwrap().generation, "lab-2");
}

#[test]
fn gaps_record_a_lower_bound_and_a_recovery_time() {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    let at = "2026-01-10T15:04:06Z".parse::<DateTime<Utc>>().unwrap();
    let (event, xml) = event_at(at, "1729");
    store.admit(&event, &xml, at).unwrap();

    let id = store
        .record_gap("stale_bookmark", Some(1729), Some(5), at)
        .unwrap();
    let open = store.gaps(true).unwrap();
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].id, id);
    assert_eq!(open[0].lower_bound, Some(5));
    assert_eq!(store.health().unwrap().open_gaps, 1);
    assert_eq!(
        store.health().unwrap().degraded_reason.as_deref(),
        Some("stale_bookmark")
    );

    store.resolve_gap(id, at + Duration::minutes(2)).unwrap();
    assert_eq!(store.gaps(true).unwrap().len(), 0);
    assert_eq!(
        store.gaps(false).unwrap()[0].recovered_at,
        Some(at + Duration::minutes(2))
    );
    assert_eq!(store.health().unwrap().degraded_reason, None);
    assert_eq!(store.audit_count().unwrap(), 2);
}

#[test]
fn resolving_one_gap_keeps_another_open_reason_as_degraded() {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    let at = "2026-01-10T15:04:06Z".parse::<DateTime<Utc>>().unwrap();
    store
        .ensure_source_state("linux.journal", "local-1", at)
        .unwrap();
    let first = store.record_gap("journal_silence", None, None, at).unwrap();
    let second = store
        .record_gap("journal_coverage_low", None, None, at)
        .unwrap();
    assert_eq!(
        store.health().unwrap().degraded_reason.as_deref(),
        Some("journal_coverage_low")
    );

    store
        .resolve_gap(second, at + Duration::seconds(1))
        .unwrap();
    assert_eq!(
        store.health().unwrap().degraded_reason.as_deref(),
        Some("journal_silence")
    );
    assert_eq!(store.health().unwrap().open_gaps, 1);

    store.resolve_gap(first, at + Duration::seconds(2)).unwrap();
    assert_eq!(store.health().unwrap().degraded_reason, None);
    assert_eq!(store.health().unwrap().open_gaps, 0);
}

#[test]
fn retention_keeps_daily_counts_and_audits_deletion() {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    let now = "2026-01-10T15:04:06Z".parse::<DateTime<Utc>>().unwrap();
    let old = now - Duration::days(FACT_RETENTION_DAYS + 1);
    let (old_event, old_xml) = event_at(old, "100");
    let (recent_event, recent_xml) = event_at(now, "1729");

    store.admit(&old_event, &old_xml, old).unwrap();
    store.admit(&recent_event, &recent_xml, now).unwrap();
    assert!(store.health().unwrap().raw_bytes > 0);

    let report = store.apply_retention(now).unwrap();
    assert_eq!(report.raw_deleted, 1);
    assert_eq!(report.facts_rolled_up, 1);
    assert_eq!(
        store
            .daily_count(&old.format("%Y-%m-%d").to_string(), "4624", "success")
            .unwrap(),
        1
    );
    assert_eq!(store.raw_event("lab-1", "100").unwrap(), None);
    assert!(store.raw_event("lab-1", "1729").unwrap().is_some());
    assert_eq!(store.health().unwrap().fact_count, 1);
    assert_eq!(store.audit_count().unwrap(), 1);
}

#[test]
fn bookmark_is_persisted_with_the_admitted_record() {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    let received = "2026-01-10T15:04:06Z".parse::<DateTime<Utc>>().unwrap();
    let (event, xml) = event_at(received, "1729");
    let bookmark = "<BookmarkList>lab-1:1729</BookmarkList>";

    assert_eq!(store.bookmark().unwrap(), None);
    assert_eq!(
        store
            .admit_with_bookmark(&event, &xml, Some(bookmark), received)
            .unwrap(),
        Admission::Inserted
    );
    assert_eq!(store.bookmark().unwrap().as_deref(), Some(bookmark));

    let mut changed = event.clone();
    changed.user.name = Some("other".to_string());
    assert_eq!(
        store
            .admit_with_bookmark(&changed, &xml, Some("other bookmark"), received)
            .unwrap(),
        Admission::Conflict
    );
    assert_eq!(store.bookmark().unwrap().as_deref(), Some(bookmark));

    store
        .begin_generation("lab-2", received + Duration::seconds(1))
        .unwrap();
    assert_eq!(store.bookmark().unwrap(), None);
}

#[test]
fn opening_an_older_database_adds_fact_columns() {
    let db = TempDb::new();
    {
        let connection = rusqlite::Connection::open(&db.path).unwrap();
        connection
            .execute_batch(
                "PRAGMA journal_mode = WAL;
                 CREATE TABLE fact (
                     generation TEXT NOT NULL,
                     record_id TEXT NOT NULL,
                     event_id TEXT NOT NULL,
                     occurred_at TEXT NOT NULL,
                     received_at TEXT NOT NULL,
                     code TEXT NOT NULL,
                     outcome TEXT NOT NULL,
                     account TEXT,
                     account_id TEXT,
                     logon_type INTEGER,
                     source_ip TEXT,
                     digest TEXT NOT NULL,
                     PRIMARY KEY (generation, record_id)
                 );",
            )
            .unwrap();
    }
    let mut store = Store::open(&db.path).unwrap();
    let received = "2026-01-10T15:04:06Z".parse::<DateTime<Utc>>().unwrap();
    let (event, xml) = event_at(received, "1729");
    store.admit(&event, &xml, received).unwrap();

    let detail = store.event_detail("lab-1", "1729").unwrap().unwrap();
    assert_eq!(detail.summary.host.as_deref(), Some("lab-win-01"));
    assert_eq!(
        detail.normalized.unwrap().user.name.as_deref(),
        Some("sample-user")
    );
}

fn burst_xml(
    success: bool,
    record_id: u64,
    occurred: DateTime<Utc>,
    user: &str,
    ip: &str,
) -> String {
    let timestamp = occurred.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    if success {
        fixture()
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
    } else {
        std::fs::read_to_string(format!(
            "{}/../protocol/tests/fixtures/4625.xml",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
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
    }
}

#[test]
fn backup_creates_independent_consistent_snapshot() {
    let db = TempDb::new();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let backup_dir = std::env::temp_dir().join(format!(
        "sentinel-store-backup-{}-{nanos}",
        std::process::id()
    ));
    let destination = backup_dir.join("nested").join("sentinel-backup.db");
    let cleanup = DirCleanup(backup_dir.clone());

    let mut store = Store::open(&db.path).unwrap();
    let base = "2026-01-10T15:00:00Z".parse::<DateTime<Utc>>().unwrap();
    for step in 0..5 {
        let occurred = base + Duration::seconds(step);
        let xml = burst_xml(false, 100 + step as u64, occurred, "j.doe", "203.0.113.45");
        let event = parse_event_xml(&xml, "lab-1").unwrap();
        assert_eq!(
            store.admit(&event, &xml, occurred).unwrap(),
            Admission::Inserted
        );
    }
    let success_at = base + Duration::minutes(9);
    let xml = burst_xml(true, 200, success_at, "j.doe", "203.0.113.45");
    let event = parse_event_xml(&xml, "lab-1").unwrap();
    store.admit(&event, &xml, success_at).unwrap();
    let gap_id = store
        .record_gap("stale_bookmark", Some(200), Some(3), success_at)
        .unwrap();
    store
        .resolve_gap(gap_id, success_at + Duration::seconds(1))
        .unwrap();

    let before = store.health().unwrap();
    let incidents_before = store.incidents(10).unwrap();
    let alerts_before = store.alerts(None, 10).unwrap();
    assert_eq!(before.fact_count, 6);
    assert_eq!(incidents_before.len(), 1);
    assert_eq!(alerts_before.len(), 1);

    store.backup_to(&destination).unwrap();

    let connection = rusqlite::Connection::open(&destination).unwrap();
    let integrity: String = connection
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .unwrap();
    assert_eq!(integrity, "ok");
    drop(connection);

    let duplicate = store.backup_to(&destination).unwrap_err();
    assert!(matches!(duplicate, StoreError::Conflict(_)));
    let same_file = store.backup_to(&db.path).unwrap_err();
    assert!(matches!(same_file, StoreError::InvalidInput(_)));
    drop(store);

    // The snapshot must stand on its own after the original database is gone.
    std::fs::remove_file(&db.path).unwrap();
    for suffix in ["-wal", "-shm"] {
        let mut path = db.path.clone().into_os_string();
        path.push(suffix);
        let _ = std::fs::remove_file(PathBuf::from(path));
    }
    assert!(!db.path.exists());

    let restored = Store::open(&destination).unwrap();
    let after = restored.health().unwrap();
    assert_eq!(after, before);
    let incidents_after = restored.incidents(10).unwrap();
    assert_eq!(incidents_after.len(), incidents_before.len());
    assert_eq!(incidents_after[0].id, incidents_before[0].id);
    assert_eq!(incidents_after[0].account, "j.doe");
    let alerts_after = restored.alerts(None, 10).unwrap();
    assert_eq!(alerts_after.len(), alerts_before.len());
    assert_eq!(
        restored.raw_event("lab-1", "200").unwrap().as_deref(),
        Some(xml.as_str())
    );
    assert_eq!(restored.bookmark().unwrap(), None);
    drop(restored);
    drop(cleanup);
}

struct DirCleanup(PathBuf);

impl Drop for DirCleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
