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

fn shell_path(path: &Path) -> String {
    path.to_string_lossy().replace('\'', "'\\''")
}

fn write_healthy_health_entries(dir: &Path) {
    let newest = entry_line(
        "health-newest",
        (Utc::now() - Duration::minutes(2)).timestamp_micros(),
        "systemd",
        "Started Journal Service",
    );
    let old = entry_line(
        "health-old",
        (Utc::now() - Duration::hours(48)).timestamp_micros(),
        "systemd",
        "Boot old entry",
    );
    std::fs::write(dir.join("health_newest.txt"), format!("{newest}\n")).unwrap();
    std::fs::write(dir.join("health_until.txt"), format!("{old}\n")).unwrap();
}

fn install_script(path: &Path, script: &str) {
    use std::os::unix::fs::PermissionsExt;

    std::fs::write(path, script).unwrap();
    let mut permissions = std::fs::metadata(path).unwrap().permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(path, permissions).unwrap();
}

fn write_fake_journalctl(dir: &Path, lines: &[String]) -> PathBuf {
    write_healthy_health_entries(dir);
    let dir_text = shell_path(dir);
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
dir='{dir_text}'
printf '%s\n' "$*" >> "$dir/journalctl-args.log"
has_id=0
lines0=0
lines1=0
lines200=0
until=0
after=""
for arg in "$@"; do
  case "$arg" in
    --identifier=*) has_id=1 ;;
    --lines=0) lines0=1 ;;
    --lines=1) lines1=1 ;;
    --lines=200) lines200=1 ;;
    --until=*) until=1 ;;
    --after-cursor=*) after="${{arg#--after-cursor=}}" ;;
  esac
done
if [ "$until" = 1 ]; then
  if [ "$has_id" = 1 ]; then
    echo "health query must not filter identifiers" >&2
    exit 1
  fi
  if [ -f "$dir/health_fail" ]; then
    echo "health command failed" >&2
    exit 1
  fi
  if [ -f "$dir/health_until.txt" ]; then
    cat "$dir/health_until.txt"
  fi
  exit 0
fi
if [ "$lines1" = 1 ] && [ "$has_id" = 0 ]; then
  if [ -f "$dir/health_fail" ]; then
    echo "health command failed" >&2
    exit 1
  fi
  if [ -f "$dir/health_newest.txt" ]; then
    cat "$dir/health_newest.txt"
  fi
  exit 0
fi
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
    install_script(&path, &script);
    path
}

fn run_agent_with_args(
    database: &Path,
    journalctl: &Path,
    extra_args: &[&str],
) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_sentinel-agent"));
    command
        .arg("--database")
        .arg(database)
        .arg("--once")
        .arg("--journalctl")
        .arg(journalctl);
    command.args(extra_args);
    command.output().unwrap()
}

fn run_agent(database: &Path, journalctl: &Path) -> std::process::Output {
    run_agent_with_args(database, journalctl, &[])
}

fn is_health_query(line: &str) -> bool {
    line.contains("--until") || (line.contains("--lines=1") && !line.contains("--identifier"))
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
        assert!(store.gaps(false).unwrap().is_empty());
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
    write_healthy_health_entries(dir);
    let dir_text = shell_path(dir);
    let tail = entry_line(
        "tail-cursor",
        (Utc::now() - Duration::minutes(7)).timestamp_micros(),
        "sshd",
        "Accepted publickey for bootstrap from 192.0.2.1 port 22 ssh2",
    );
    let script = format!(
        r#"#!/bin/sh
dir='{dir_text}'
printf '%s\n' "$*" >> "$dir/journalctl-args.log"
has_id=0
lines1=0
until=0
for arg in "$@"; do
  case "$arg" in
    --identifier=*) has_id=1 ;;
    --lines=1) lines1=1 ;;
    --until=*) until=1 ;;
  esac
done
if [ "$until" = 1 ]; then
  if [ "$has_id" = 1 ]; then
    echo "health query must not filter identifiers" >&2
    exit 1
  fi
  if [ -f "$dir/health_until.txt" ]; then
    cat "$dir/health_until.txt"
  fi
  exit 0
fi
if [ "$lines1" = 1 ] && [ "$has_id" = 0 ]; then
  if [ -f "$dir/health_newest.txt" ]; then
    cat "$dir/health_newest.txt"
  fi
  exit 0
fi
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
    install_script(&path, &script);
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

#[test]
fn journal_health_coverage_gap_opens_and_resolves_when_history_returns() {
    let dir = TempDir::new();
    let fake = write_fake_journalctl(&dir.path, &burst_lines());
    let database = dir.path.join("agent.db");
    let coverage_path = dir.path.join("health_until.txt");
    let coverage = std::fs::read_to_string(&coverage_path).unwrap();

    std::fs::remove_file(&coverage_path).unwrap();
    let output = run_agent(&database, &fake);
    assert!(
        output.status.success(),
        "agent failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    {
        let store = Store::open(&database).unwrap();
        let health = store.health().unwrap();
        assert_eq!(
            health.degraded_reason.as_deref(),
            Some("journal_coverage_low")
        );
        assert_eq!(health.open_gaps, 1);
        let gaps = store.gaps(true).unwrap();
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].reason, "journal_coverage_low");
        assert_eq!(count_by_code(&store), (6, 5, 1));
    }

    std::fs::write(&coverage_path, coverage).unwrap();
    let output = run_agent(&database, &fake);
    assert!(
        output.status.success(),
        "recovered agent failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let store = Store::open(&database).unwrap();
    let health = store.health().unwrap();
    assert_eq!(health.degraded_reason, None);
    assert_eq!(health.open_gaps, 0);
    assert!(store.gaps(true).unwrap().is_empty());
    let all_gaps = store.gaps(false).unwrap();
    assert_eq!(all_gaps.len(), 1);
    assert_eq!(all_gaps[0].reason, "journal_coverage_low");
    assert!(all_gaps[0].recovered_at.is_some());
    assert_eq!(count_by_code(&store), (6, 5, 1));
}

#[test]
fn journal_health_silence_gap_is_deduplicated_and_resolves_on_new_entries() {
    let dir = TempDir::new();
    let fake = write_fake_journalctl(&dir.path, &burst_lines());
    let database = dir.path.join("agent.db");
    let newest_path = dir.path.join("health_newest.txt");
    let old = entry_line(
        "health-old-newest",
        (Utc::now() - Duration::hours(25)).timestamp_micros(),
        "systemd",
        "Old newest entry",
    );
    std::fs::write(&newest_path, format!("{old}\n")).unwrap();

    let output = run_agent(&database, &fake);
    assert!(
        output.status.success(),
        "agent failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    {
        let store = Store::open(&database).unwrap();
        let health = store.health().unwrap();
        assert_eq!(health.degraded_reason.as_deref(), Some("journal_silence"));
        assert_eq!(health.open_gaps, 1);
        let gaps = store.gaps(true).unwrap();
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].reason, "journal_silence");
    }

    // An empty newest query is still silent but must not duplicate the gap.
    std::fs::remove_file(&newest_path).unwrap();
    let output = run_agent(&database, &fake);
    assert!(
        output.status.success(),
        "agent failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    {
        let store = Store::open(&database).unwrap();
        let gaps = store.gaps(true).unwrap();
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].reason, "journal_silence");
        assert_eq!(store.gaps(false).unwrap().len(), 1);
    }

    let recent = entry_line(
        "health-newest-recovered",
        (Utc::now() - Duration::minutes(1)).timestamp_micros(),
        "systemd",
        "Fresh entry",
    );
    std::fs::write(&newest_path, format!("{recent}\n")).unwrap();
    let output = run_agent(&database, &fake);
    assert!(
        output.status.success(),
        "recovered agent failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let store = Store::open(&database).unwrap();
    let health = store.health().unwrap();
    assert_eq!(health.degraded_reason, None);
    assert_eq!(health.open_gaps, 0);
    assert!(store.gaps(true).unwrap().is_empty());
    let all_gaps = store.gaps(false).unwrap();
    assert_eq!(all_gaps.len(), 1);
    assert!(all_gaps[0].recovered_at.is_some());
    assert_eq!(count_by_code(&store), (6, 5, 1));
}

#[test]
fn disabled_health_flags_skip_health_queries_and_gaps() {
    let dir = TempDir::new();
    let fake = write_fake_journalctl(&dir.path, &burst_lines());
    let database = dir.path.join("agent.db");
    let log_path = dir.path.join("journalctl-args.log");
    std::fs::remove_file(dir.path.join("health_until.txt")).unwrap();
    std::fs::remove_file(dir.path.join("health_newest.txt")).unwrap();

    let output = run_agent_with_args(
        &database,
        &fake,
        &["--min-coverage-hours", "0", "--max-silence-hours", "0"],
    );
    assert!(
        output.status.success(),
        "agent failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let store = Store::open(&database).unwrap();
    let health = store.health().unwrap();
    assert_eq!(health.degraded_reason, None);
    assert_eq!(health.open_gaps, 0);
    assert!(store.gaps(false).unwrap().is_empty());
    assert_eq!(count_by_code(&store), (6, 5, 1));

    let log = std::fs::read_to_string(&log_path).unwrap();
    assert!(!log.trim().is_empty());
    assert!(
        !log.lines().any(is_health_query),
        "health queries were executed with checks disabled: {log}"
    );
}

#[test]
fn health_checks_respect_interval_in_continuous_mode() {
    let dir = TempDir::new();
    let fake = write_fake_journalctl(&dir.path, &burst_lines());
    let database = dir.path.join("agent.db");
    let log_path = dir.path.join("journalctl-args.log");

    let mut child = Command::new(env!("CARGO_BIN_EXE_sentinel-agent"))
        .arg("--database")
        .arg(&database)
        .arg("--timeout-ms")
        .arg("100")
        .arg("--health-interval-seconds")
        .arg("3600")
        .arg("--journalctl")
        .arg(&fake)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let log = std::fs::read_to_string(&log_path).unwrap_or_default();
        let polled = log.lines().any(|line| line.contains("--lines=200"));
        let checked = log.lines().any(is_health_query);
        if polled && checked {
            break;
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("agent did not perform initial health check and poll: {log}");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    std::thread::sleep(std::time::Duration::from_millis(350));
    let _ = child.kill();
    let _ = child.wait();

    let log = std::fs::read_to_string(&log_path).unwrap();
    let coverage_queries = log.lines().filter(|line| line.contains("--until")).count();
    let newest_queries = log
        .lines()
        .filter(|line| {
            line.contains("--lines=1")
                && !line.contains("--identifier")
                && !line.contains("--until")
        })
        .count();
    let polls = log
        .lines()
        .filter(|line| line.contains("--lines=200"))
        .count();
    assert_eq!(
        coverage_queries, 1,
        "coverage health query must run once per interval: {log}"
    );
    assert_eq!(
        newest_queries, 1,
        "silence health query must run once per interval: {log}"
    );
    assert!(
        polls >= 2,
        "expected repeated polls during the interval: {log}"
    );
}

#[test]
fn health_interval_must_be_positive() {
    let dir = TempDir::new();
    let database = dir.path.join("agent.db");
    let output = Command::new(env!("CARGO_BIN_EXE_sentinel-agent"))
        .arg("--database")
        .arg(&database)
        .arg("--once")
        .arg("--health-interval-seconds")
        .arg("0")
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--health-interval-seconds must be positive"),
        "unexpected stderr: {stderr}"
    );
}
