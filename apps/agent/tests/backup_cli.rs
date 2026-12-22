use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Utc};
use sentinel_agent_core::{Admission, Store};
use sentinel_protocol::parse_event_xml;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "sentinel-backup-cli-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn seed_database(path: &Path) {
    let xml = std::fs::read_to_string(format!(
        "{}/../../crates/protocol/tests/fixtures/4624.xml",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let event = parse_event_xml(&xml, "cli-test").unwrap();
    let received = "2026-01-10T15:04:06Z".parse::<DateTime<Utc>>().unwrap();
    let mut store = Store::open(path).unwrap();
    assert_eq!(
        store.admit(&event, &xml, received).unwrap(),
        Admission::Inserted
    );
}

fn binary() -> Command {
    Command::new(env!("CARGO_BIN_EXE_sentinel-backup"))
}

#[test]
fn backup_cli_copies_database_and_reports_summary() {
    let dir = TempDir::new();
    let database = dir.0.join("sentinel.db");
    let output = dir.0.join("exports").join("nested").join("backup.db");
    seed_database(&database);

    let run = binary()
        .arg("--database")
        .arg(&database)
        .arg("--output")
        .arg(&output)
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&run.stderr)
    );
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(stdout.contains(&format!("backup={}", output.display())));
    assert!(stdout.contains("facts=1 incidents=0"));
    assert!(stdout.contains("raw_bytes="));
    assert!(output.is_file());

    let original = Store::open(&database).unwrap().health().unwrap();
    let copy = Store::open(&output).unwrap().health().unwrap();
    assert_eq!(copy, original);

    // The copy remains usable after the source file is removed.
    std::fs::remove_file(&database).unwrap();
    let copy_store = Store::open(&output).unwrap();
    assert_eq!(copy_store.health().unwrap().fact_count, 1);
    assert!(copy_store.raw_event("cli-test", "1729").unwrap().is_some());

    let again = binary()
        .arg("--database")
        .arg(&database)
        .arg("--output")
        .arg(&output)
        .output()
        .unwrap();
    assert!(!again.status.success());
    let stderr = String::from_utf8_lossy(&again.stderr);
    assert!(stderr.contains("does not exist"), "stderr: {stderr}");
}

#[test]
fn backup_cli_fails_for_missing_database_and_existing_output() {
    let dir = TempDir::new();
    let missing = dir.0.join("missing.db");
    let output = dir.0.join("backup.db");
    let run = binary()
        .arg("--database")
        .arg(&missing)
        .arg("--output")
        .arg(&output)
        .output()
        .unwrap();
    assert!(!run.status.success());
    assert!(!missing.exists());
    assert!(!output.exists());
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(
        stderr.contains("database does not exist"),
        "stderr: {stderr}"
    );

    let database = dir.0.join("sentinel.db");
    seed_database(&database);
    std::fs::write(&output, b"existing").unwrap();
    let run = binary()
        .arg("--database")
        .arg(&database)
        .arg("--output")
        .arg(&output)
        .output()
        .unwrap();
    assert!(!run.status.success());
    assert_eq!(std::fs::read(&output).unwrap(), b"existing");
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(stderr.contains("already exists"), "stderr: {stderr}");
}
