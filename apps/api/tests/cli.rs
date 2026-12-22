use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sequence = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "sentinel-api-cli-{}-{nanos}-{sequence}",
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

fn binary() -> Command {
    Command::new(env!("CARGO_BIN_EXE_sentinel-api"))
}

#[test]
fn version_and_help_succeed_on_stdout_without_opening_database_or_token() {
    let dir = TempDir::new();
    for flag in ["--version", "-V"] {
        let output = binary().arg(flag).current_dir(&dir.0).output().unwrap();
        assert!(
            output.status.success(),
            "{flag} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).trim(),
            format!("sentinel-api {}", env!("CARGO_PKG_VERSION"))
        );
        assert!(output.stderr.is_empty());
    }
    for flag in ["--help", "-h"] {
        let output = binary().arg(flag).current_dir(&dir.0).output().unwrap();
        assert!(
            output.status.success(),
            "{flag} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("usage: sentinel-api"), "stdout: {stdout}");
        assert!(stdout.contains("--version"), "stdout: {stdout}");
        assert!(output.stderr.is_empty());
    }
    assert_eq!(
        std::fs::read_dir(&dir.0).unwrap().count(),
        0,
        "help/version created database or token files"
    );

    let bad = binary()
        .arg("--definitely-not-an-option")
        .current_dir(&dir.0)
        .output()
        .unwrap();
    assert!(!bad.status.success());
    assert!(bad.stdout.is_empty());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("unknown option"));
    assert_eq!(std::fs::read_dir(&dir.0).unwrap().count(), 0);
}
