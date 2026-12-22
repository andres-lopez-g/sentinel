use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Duration, Utc};
use sentinel_agent_core::{EventCursor, EventQuery, Store};
use sentinel_protocol::parse_event_xml;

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
                "sentinel-query-{}-{nanos}-{sequence}.db",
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

fn fixture(name: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/../protocol/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn xml_with(
    template: &str,
    record_id: &str,
    system_time: &str,
    user: &str,
    account_id: &str,
    ip: &str,
) -> String {
    template
        .replace(
            "<EventRecordID>1729</EventRecordID>",
            &format!("<EventRecordID>{record_id}</EventRecordID>"),
        )
        .replace(
            "<EventRecordID>1730</EventRecordID>",
            &format!("<EventRecordID>{record_id}</EventRecordID>"),
        )
        .replace(
            "<EventRecordID>1731</EventRecordID>",
            &format!("<EventRecordID>{record_id}</EventRecordID>"),
        )
        .replace("2026-01-10T15:04:05.123456700Z", system_time)
        .replace("2026-01-10T15:06:11.5000000Z", system_time)
        .replace("2026-01-10T15:10:00Z", system_time)
        .replace("sample-user", user)
        .replace("bad-user", user)
        .replace("usuario", user)
        .replace("S-1-5-21-100-200-300-1001", account_id)
        .replace("S-1-5-21-100-200-300-1002", account_id)
        .replace("192.0.2.14", ip)
        .replace("198.51.100.7", ip)
}

fn seed(store: &mut Store) {
    let ok_template = fixture("4624.xml");
    let fail_template = fixture("4625.xml");
    let variant_template = fixture("variant_locale.xml");
    let t0 = "2026-01-10T15:00:00Z".parse::<DateTime<Utc>>().unwrap();

    let rows = [
        (
            &ok_template,
            "10",
            "2026-01-10T15:00:00Z",
            "alice",
            "S-1-5-21-100-200-300-1001",
            "192.0.2.14",
            t0,
        ),
        (
            &fail_template,
            "11",
            "2026-01-10T15:05:00Z",
            "bad-user",
            "-",
            "192.0.2.14",
            t0 + Duration::minutes(5),
        ),
        (
            &variant_template,
            "12",
            "2026-01-10T15:10:00Z",
            "usuario",
            "S-1-5-21-100-200-300-1002",
            "198.51.100.7",
            t0 + Duration::minutes(5),
        ),
    ];
    for (template, record_id, time, user, sid, ip, received) in rows {
        let xml = xml_with(template, record_id, time, user, sid, ip);
        let event = parse_event_xml(&xml, "lab-1").unwrap();
        store.admit(&event, &xml, received).unwrap();
    }
}

#[test]
fn query_orders_by_receipt_then_generation_and_record() {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    seed(&mut store);

    let page = store.query_events(&EventQuery::default()).unwrap();
    let ids: Vec<&str> = page
        .items
        .iter()
        .map(|item| item.record_id.as_str())
        .collect();
    assert_eq!(ids, ["12", "11", "10"]);
    assert_eq!(
        page.items[0].host.as_deref(),
        Some("lab-win-02.lab.example")
    );
    assert_eq!(page.items[1].outcome, "failure");
    assert_eq!(page.items[1].source_ip, None);
    assert!(page.next_cursor.is_none());
}

#[test]
fn query_filters_and_paginates_with_a_keyset_cursor() {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    seed(&mut store);

    let failures = store
        .query_events(&EventQuery {
            outcome: Some("failure".to_string()),
            ..EventQuery::default()
        })
        .unwrap();
    assert_eq!(failures.items.len(), 1);
    assert_eq!(failures.items[0].account.as_deref(), Some("bad-user"));

    let by_account = store
        .query_events(&EventQuery {
            account: Some("ALICE".to_string()),
            ..EventQuery::default()
        })
        .unwrap();
    assert_eq!(by_account.items.len(), 1);
    assert_eq!(by_account.items[0].record_id, "10");

    let by_code = store
        .query_events(&EventQuery {
            codes: vec!["4624".to_string()],
            ..EventQuery::default()
        })
        .unwrap();
    assert_eq!(by_code.items.len(), 2);

    let by_ip = store
        .query_events(&EventQuery {
            source_ip: Some("198.51.100.7".to_string()),
            ..EventQuery::default()
        })
        .unwrap();
    assert_eq!(by_ip.items.len(), 1);
    assert_eq!(by_ip.items[0].account.as_deref(), Some("usuario"));

    let from = "2026-01-10T15:04:00Z".parse::<DateTime<Utc>>().unwrap();
    let window = store
        .query_events(&EventQuery {
            occurred_from: Some(from),
            ..EventQuery::default()
        })
        .unwrap();
    assert_eq!(window.items.len(), 2);

    let mut page = store
        .query_events(&EventQuery {
            limit: 1,
            ..EventQuery::default()
        })
        .unwrap();
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].record_id, "12");
    let mut seen = vec![page.items[0].record_id.clone()];
    while let Some(cursor) = page.next_cursor.clone() {
        assert_eq!(
            cursor,
            EventCursor {
                received_at: page.items[0].received_at,
                generation: "lab-1".to_string(),
                record_id: page.items[0].record_id.clone(),
            }
        );
        page = store
            .query_events(&EventQuery {
                limit: 1,
                cursor: Some(cursor),
                ..EventQuery::default()
            })
            .unwrap();
        if let Some(item) = page.items.first() {
            seen.push(item.record_id.clone());
        }
    }
    assert_eq!(seen, ["12", "11", "10"]);
}

#[test]
fn detail_keeps_fact_after_raw_expiry() {
    let db = TempDb::new();
    let mut store = Store::open(&db.path).unwrap();
    seed(&mut store);

    let detail = store.event_detail("lab-1", "10").unwrap().unwrap();
    assert!(!detail.raw_expired);
    assert!(detail.raw_xml.as_deref().unwrap().contains("alice"));
    let normalized = detail.normalized.unwrap();
    assert_eq!(normalized.host.name, "lab-win-01");
    assert_eq!(normalized.user.name.as_deref(), Some("alice"));

    assert!(store.event_detail("lab-1", "999").unwrap().is_none());

    let later = "2026-02-15T00:00:00Z".parse::<DateTime<Utc>>().unwrap();
    store.apply_retention(later).unwrap();
    let expired = store.event_detail("lab-1", "10").unwrap().unwrap();
    assert!(expired.raw_expired);
    assert!(expired.raw_xml.is_none());
    assert_eq!(
        expired.normalized.unwrap().user.name.as_deref(),
        Some("alice")
    );
    assert_eq!(expired.summary.record_id, "10");
}
