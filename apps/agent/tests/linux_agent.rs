#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::{Duration, Utc};
use sentinel_agent_core::{EventQuery, Store};
use sentinel_linux_source::{normalize_journal_entry, JournalEntry};
use serde_json::json;

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sequence = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "sentinel-agent-linux-{}-{nanos}-{sequence}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn entry_line(cursor: &str, micros: i64, identifier: &str, message: &str) -> String {
    json!({
        "__CURSOR": cursor,
        "__REALTIME_TIMESTAMP": micros.to_string(),
        "_HOSTNAME": "edge-01",
        "SYSLOG_IDENTIFIER": identifier,
        "MESSAGE": message,
        "_BOOT_ID": "boot-test",
        "__SEQNUM": cursor,
        "_PID": "4242",
    })
    .to_string()
}

fn burst_lines() -> Vec<String> {
    let base = Utc::now() - Duration::minutes(6);
    let mut lines = Vec::new();
    for index in 0..5 {
        let micros = (base + Duration::seconds(index * 30)).timestamp_micros();
        let identifier = if index % 2 == 0 {
            "sshd"
        } else {
            "sshd-session"
        };
        lines.push(entry_line(
            &format!("c{}", index + 1),
            micros,
            identifier,
            &format!(
                "Failed password for j.doe from 203.0.113.45 port {} ssh2",
                40001 + index
            ),
        ));
    }
    let success_micros = (base + Duration::seconds(180)).timestamp_micros();
    lines.push(entry_line(
        "c6",
        success_micros,
        "sshd-session",
        "Accepted password for j.doe from 203.0.113.45 port 40006 ssh2",
    ));
    lines
}

fn write_fake_journalctl(dir: &Path, lines: &[String]) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;

    let tail = entry_line(
        "tail-cursor",
        (Utc::now() - Duration::minutes(7)).timestamp_micros(),
        "sshd",
        "Accepted publickey for bootstrap from 192.0.2.1 port 22 ssh2",
    );
    let batch = lines
        .iter()
        .map(|line| format!("  printf '%s\\n' '{line}'\n"))
        .collect::<String>();
    let script = format!(
        r#"#!/bin/sh
lines0=0
lines1=0
lines200=0
after=""
for arg in "$@"; do
  case "$arg" in
    --lines=0) lines0=1 ;;
    --lines=1) lines1=1 ;;
    --lines=200) lines200=1 ;;
    --after-cursor=*) after="${{arg#--after-cursor=}}" ;;
  esac
done
if [ "$lines0" = 1 ] && [ "$after" = "stale" ]; then
  echo "Failed to seek to cursor: Invalid argument" >&2
  exit 1
fi
if [ "$lines0" = 1 ]; then
  exit 0
fi
if [ "$lines1" = 1 ]; then
  printf '%s\n' '{tail}'
  exit 0
fi
if [ "$lines200" = 1 ]; then
  if [ "$after" = "c6" ]; then
    exit 0
  fi
{batch}  exit 0
fi
exit 0
"#
    );
    let path = dir.join("fake-journalctl.sh");
    std::fs::write(&path, script).unwrap();
    let mut permissions = std::fs::metadata(&path).unwrap().permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(&path, permissions).unwrap();
    path
}

fn run_agent(database: &Path, journalctl: &Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_sentinel-agent"))
        .arg("--database")
        .arg(database)
        .arg("--once")
        .arg("--journalctl")
        .arg(journalctl)
        .output()
        .unwrap()
}

fn count_by_code(store: &Store) -> (usize, usize, usize) {
    let page = store
        .query_events(&EventQuery {
            limit: 100,
            ..EventQuery::default()
        })
        .unwrap();
    let failures = page.items.iter().filter(|item| item.code == "1002").count();
    let successes = page.items.iter().filter(|item| item.code == "1001").count();
    (page.items.len(), failures, successes)
}

#[test]
fn once_admits_ssh_burst_creates_alert_and_resumes_with_bookmark() {
    let dir = TempDir::new();
    let fake = write_fake_journalctl(&dir.path, &burst_lines());
    let database = dir.path.join("agent.db");

    let output = run_agent(&database, &fake);
    assert!(
        output.status.success(),
        "agent failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    {
        let store = Store::open(&database).unwrap();
        let (facts, failures, successes) = count_by_code(&store);
        assert_eq!((facts, failures, successes), (6, 5, 1));
        assert_eq!(store.alerts(None, 50).unwrap().len(), 1);
        assert_eq!(store.incidents(50).unwrap().len(), 1);
        let state = store.source_state().unwrap().unwrap();
        assert_eq!(state.source, "linux.journal");
        assert_eq!(state.generation, "local-1");
        assert_eq!(state.bookmark_xml.as_deref(), Some("c6"));
    }

    // Re-running resumes from the persisted cursor; the fake returns an empty
    // batch for `--after-cursor=c6`, so facts and alerts stay unchanged.
    let output = run_agent(&database, &fake);
    assert!(
        output.status.success(),
        "resumed agent failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let store = Store::open(&database).unwrap();
    let (facts, failures, successes) = count_by_code(&store);
    assert_eq!((facts, failures, successes), (6, 5, 1));
    assert_eq!(store.alerts(None, 50).unwrap().len(), 1);
    assert_eq!(store.bookmark().unwrap().as_deref(), Some("c6"));
}

#[test]
fn stale_bookmark_starts_new_generation_and_records_gap() {
    let dir = TempDir::new();
    let fake = write_fake_journalctl(&dir.path, &burst_lines());
    let database = dir.path.join("agent.db");

    {
        let mut store = Store::open(&database).unwrap();
        let dummy = JournalEntry {
            cursor: "old-cursor".to_string(),
            realtime_timestamp: (Utc::now() - Duration::days(1))
                .timestamp_micros()
                .to_string(),
            hostname: Some("edge-01".to_string()),
            identifier: Some("sshd".to_string()),
            message: Some(json!(
                "Accepted publickey for alice from 198.51.100.1 port 22 ssh2"
            )),
            boot_id: Some("boot-old".to_string()),
            seqnum: Some("1".to_string()),
            pid: Some("999".to_string()),
        };
        let event = normalize_journal_entry(&dummy, "local-1").unwrap().unwrap();
        let raw = serde_json::to_string(&dummy).unwrap();
        store
            .admit_with_bookmark(&event, &raw, Some("stale"), Utc::now())
            .unwrap();
    }

    let output = run_agent(&database, &fake);
    assert!(
        output.status.success(),
        "agent failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let store = Store::open(&database).unwrap();
    let (facts, failures, successes) = count_by_code(&store);
    // One pre-seeded success plus the five failures and one success from the
    // new generation.
    assert_eq!((facts, failures, successes), (7, 5, 2));
    assert_eq!(store.alerts(None, 50).unwrap().len(), 1);
    assert_eq!(store.incidents(50).unwrap().len(), 1);

    let state = store.source_state().unwrap().unwrap();
    assert_ne!(state.generation, "local-1");
    assert!(state.generation.starts_with("local-1-"));
    assert_eq!(state.bookmark_xml.as_deref(), Some("c6"));

    let gaps = store.gaps(true).unwrap();
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0].reason, "stale_bookmark");
    assert_eq!(gaps[0].generation, state.generation);
    assert_eq!(gaps[0].lower_bound, None);
}

fn write_failing_journalctl(dir: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;

    let tail = entry_line(
        "tail-cursor",
        (Utc::now() - Duration::minutes(7)).timestamp_micros(),
        "sshd",
        "Accepted publickey for bootstrap from 192.0.2.1 port 22 ssh2",
    );
    let script = format!(
        r#"#!/bin/sh
for arg in "$@"; do
  case "$arg" in
    --lines=1) printf '%s\n' '{tail}'; exit 0 ;;
    --lines=200) echo "Permission denied" >&2; exit 1 ;;
  esac
done
exit 0
"#
    );
    let path = dir.join("failing-journalctl.sh");
    std::fs::write(&path, script).unwrap();
    let mut permissions = std::fs::metadata(&path).unwrap().permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(&path, permissions).unwrap();
    path
}

#[test]
fn journal_failure_records_gap_and_recovers_on_next_run() {
    let dir = TempDir::new();
    let failing_dir = dir.path.join("failing");
    std::fs::create_dir_all(&failing_dir).unwrap();
    let failing = write_failing_journalctl(&failing_dir);
    let database = dir.path.join("agent.db");

    let output = run_agent(&database, &failing);
    assert!(
        !output.status.success(),
        "failing agent should exit nonzero"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Permission denied"),
        "stderr should report the journal failure: {stderr}"
    );
    {
        let store = Store::open(&database).unwrap();
        let health = store.health().unwrap();
        assert_eq!(health.source, "linux.journal");
        assert_eq!(health.generation, "local-1");
        assert_eq!(health.fact_count, 0);
        assert_eq!(
            health.degraded_reason.as_deref(),
            Some("journal_unavailable")
        );
        let gaps = store.gaps(true).unwrap();
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].reason, "journal_unavailable");
        assert_eq!(gaps[0].generation, "local-1");
        assert!(store.source_state().unwrap().is_some());
    }

    // A second failed process reuses the open gap instead of duplicating it.
    let output = run_agent(&database, &failing);
    assert!(!output.status.success());
    {
        let store = Store::open(&database).unwrap();
        assert_eq!(store.gaps(false).unwrap().len(), 1);
        assert_eq!(store.gaps(true).unwrap().len(), 1);
    }

    // Once the journal is readable again, the same database resumes and the
    // open gap is resolved before admitting the batch.
    let good = write_fake_journalctl(&dir.path, &burst_lines());
    let output = run_agent(&database, &good);
    assert!(
        output.status.success(),
        "recovered agent failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let store = Store::open(&database).unwrap();
    let (facts, failures, successes) = count_by_code(&store);
    assert_eq!((facts, failures, successes), (6, 5, 1));
    let health = store.health().unwrap();
    assert_eq!(health.degraded_reason, None);
    assert_eq!(health.open_gaps, 0);
    assert!(store.gaps(true).unwrap().is_empty());
    let all_gaps = store.gaps(false).unwrap();
    assert_eq!(all_gaps.len(), 1);
    assert!(all_gaps[0].recovered_at.is_some());
    let state = store.source_state().unwrap().unwrap();
    assert_eq!(state.source, "linux.journal");
    assert_eq!(state.generation, "local-1");
    assert_eq!(state.bookmark_xml.as_deref(), Some("c6"));
}
