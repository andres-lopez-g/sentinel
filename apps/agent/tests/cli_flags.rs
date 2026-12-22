use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const BINARIES: [(&str, &str); 4] = [
    ("sentinel-agent", env!("CARGO_BIN_EXE_sentinel-agent")),
    ("sentinel-replay", env!("CARGO_BIN_EXE_sentinel-replay")),
    ("sentinel-backup", env!("CARGO_BIN_EXE_sentinel-backup")),
    ("sentinel-bench", env!("CARGO_BIN_EXE_sentinel-bench")),
];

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
            "sentinel-cli-flags-{}-{nanos}-{sequence}",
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

#[test]
fn binaries_print_version_to_stdout_without_side_effects() {
    for (name, binary) in BINARIES {
        let dir = TempDir::new();
        for flag in ["--version", "-V"] {
            let output = Command::new(binary)
                .arg(flag)
                .current_dir(&dir.0)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{name} {flag} failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(
                String::from_utf8_lossy(&output.stdout).trim(),
                format!("{name} {}", env!("CARGO_PKG_VERSION"))
            );
            assert!(
                output.stderr.is_empty(),
                "{name} {flag} wrote stderr: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        assert_eq!(
            std::fs::read_dir(&dir.0).unwrap().count(),
            0,
            "{name} created files while printing version"
        );
    }
}

#[test]
fn binaries_print_help_to_stdout_without_side_effects() {
    for (name, binary) in BINARIES {
        let dir = TempDir::new();
        for flag in ["--help", "-h"] {
            let output = Command::new(binary)
                .arg(flag)
                .current_dir(&dir.0)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{name} {flag} failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                stdout.contains(&format!("usage: {name}")),
                "{name} {flag} stdout: {stdout}"
            );
            assert!(stdout.contains("--version"), "{name} {flag}: {stdout}");
            assert!(
                output.stderr.is_empty(),
                "{name} {flag} wrote stderr: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        assert_eq!(
            std::fs::read_dir(&dir.0).unwrap().count(),
            0,
            "{name} created files while printing help"
        );
    }
}

#[test]
fn unknown_options_fail_on_stderr() {
    for (name, binary) in BINARIES {
        let dir = TempDir::new();
        let output = Command::new(binary)
            .arg("--definitely-not-an-option")
            .current_dir(&dir.0)
            .output()
            .unwrap();
        assert!(
            !output.status.success(),
            "{name} accepted an unknown option"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("unknown option"), "{name} stderr: {stderr}");
        assert!(output.stdout.is_empty(), "{name} wrote to stdout on error");
        assert_eq!(
            std::fs::read_dir(&dir.0).unwrap().count(),
            0,
            "{name} created files on CLI error"
        );
    }
}
