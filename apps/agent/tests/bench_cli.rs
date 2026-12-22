use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

struct TempDir(PathBuf);

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

impl TempDir {
    fn new() -> Self {
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("sentinel-bench-cli-{}-{id}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn binary() -> Command {
    Command::new(env!("CARGO_BIN_EXE_sentinel-bench"))
}

fn run_json(database: &Path, events: &str, iterations: &str) -> std::process::Output {
    binary()
        .arg("--database")
        .arg(database)
        .arg("--events")
        .arg(events)
        .arg("--query-iterations")
        .arg(iterations)
        .arg("--json")
        .output()
        .unwrap()
}

#[test]
fn bench_cli_prints_single_json_summary_for_small_run() {
    let dir = TempDir::new();
    let database = dir.0.join("bench.db");

    let run = run_json(&database, "100", "5");
    assert!(
        run.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&run.stderr)
    );
    let stdout = String::from_utf8_lossy(&run.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 1, "expected one JSON line, got: {stdout}");
    let value: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(value["events"], 100);
    assert_eq!(value["fact_count"], 100);
    assert_eq!(value["query_iterations"], 5);
    assert_eq!(value["alerts"], 0);
    assert_eq!(value["incidents"], 0);
    assert_eq!(value["open_gaps"], 0);
    assert!(value["raw_bytes"].as_i64().unwrap() > 0);
    assert!(value["db_bytes"].as_u64().unwrap() > 0);
    assert!(value["events_per_second"].as_f64().unwrap() > 0.0);
    assert!(value["query_p50_ms"].as_f64().unwrap() >= 0.0);
    assert!(value["query_p95_ms"].as_f64().unwrap() >= 0.0);
    assert!(database.is_file());
}

#[test]
fn bench_cli_refuses_existing_database_and_help_succeeds() {
    let dir = TempDir::new();
    let database = dir.0.join("existing.db");
    std::fs::write(&database, b"keep-me").unwrap();

    let run = run_json(&database, "10", "1");
    assert!(!run.status.success());
    assert!(run.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(stderr.contains("already exists"), "stderr: {stderr}");
    assert_eq!(std::fs::read(&database).unwrap(), b"keep-me");

    let help = binary().arg("--help").output().unwrap();
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("usage: sentinel-bench"));
    assert!(help.stderr.is_empty());

    let bad = binary().arg("--events").arg("0").output().unwrap();
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("between 1"));
}
