//! `journalctl -o json` runner with cursor bookmarks.

use std::path::PathBuf;
use std::process::Command;

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::health::{assess_journal_health, JournalHealth, JournalHealthThresholds};
use crate::parser::LinuxParseError;
use crate::JOURNAL_IDENTIFIERS;

#[derive(Debug, Error)]
pub enum SourceError {
    #[error("journalctl: {0}")]
    Io(#[from] std::io::Error),
    #[error("journalctl failed: {0}")]
    Command(String),
    #[error("stale journal cursor: {0}")]
    StaleBookmark(String),
    #[error("journal output: {0}")]
    Parse(#[from] LinuxParseError),
}

/// One `journalctl -o json` record. Unknown fields are ignored.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
pub struct JournalEntry {
    #[serde(rename = "__CURSOR")]
    pub cursor: String,
    #[serde(rename = "__REALTIME_TIMESTAMP")]
    pub realtime_timestamp: String,
    #[serde(rename = "_HOSTNAME", default)]
    pub hostname: Option<String>,
    #[serde(rename = "SYSLOG_IDENTIFIER", default)]
    pub identifier: Option<String>,
    #[serde(rename = "MESSAGE", default)]
    pub message: Option<Value>,
    #[serde(rename = "_BOOT_ID", default)]
    pub boot_id: Option<String>,
    #[serde(rename = "__SEQNUM", default)]
    pub seqnum: Option<String>,
    #[serde(rename = "_PID", default)]
    pub pid: Option<String>,
}

impl JournalEntry {
    pub fn cursor(&self) -> &str {
        &self.cursor
    }
}

/// Parse newline-delimited JSON emitted by `journalctl -o json`.
pub fn parse_entries(stdout: &str) -> Result<Vec<JournalEntry>, SourceError> {
    let mut entries = Vec::new();
    for line in stdout.lines() {
        if line.trim().is_empty() {
            continue;
        }
        entries.push(
            serde_json::from_str::<JournalEntry>(line)
                .map_err(|error| SourceError::Parse(LinuxParseError::Json(error.to_string())))?,
        );
    }
    Ok(entries)
}

/// A pull source over the systemd journal.
///
/// With a bookmark, collection resumes after the stored cursor. Without one,
/// collection starts at the current tail so a fresh install does not replay
/// the entire journal.
pub struct JournalSource {
    command: PathBuf,
    identifiers: Vec<String>,
    cursor: Option<String>,
    batch_size: usize,
}

impl JournalSource {
    pub fn open(bookmark: Option<&str>) -> Result<Self, SourceError> {
        Self::with_command(PathBuf::from("journalctl"), bookmark)
    }

    pub fn with_command(command: PathBuf, bookmark: Option<&str>) -> Result<Self, SourceError> {
        let mut source = Self {
            command,
            identifiers: JOURNAL_IDENTIFIERS
                .iter()
                .map(|value| value.to_string())
                .collect(),
            cursor: None,
            batch_size: 200,
        };
        match bookmark.map(str::trim).filter(|value| !value.is_empty()) {
            Some(cursor) => {
                source.validate_cursor(cursor)?;
                source.cursor = Some(cursor.to_string());
            }
            None => source.cursor = source.tail_cursor()?,
        }
        Ok(source)
    }

    pub fn bookmark(&self) -> Option<String> {
        self.cursor.clone()
    }

    /// Fetch entries after the current cursor. The cursor advances only after
    /// a successful parse, so a failed call can be retried safely.
    pub fn next_batch(&mut self) -> Result<Vec<JournalEntry>, SourceError> {
        let mut args = self.base_args();
        if let Some(cursor) = &self.cursor {
            args.push(format!("--after-cursor={cursor}"));
        }
        args.push(format!("--lines={}", self.batch_size));
        let output = self.run(&args)?;
        let entries = parse_entries(&output)?;
        if let Some(last) = entries.last() {
            self.cursor = Some(last.cursor.clone());
        }
        Ok(entries)
    }

    /// Assess global journal coverage and silence health.
    ///
    /// Health queries intentionally omit the `--identifier` filter so hosts
    /// without SSH traffic are not marked degraded by an empty sshd slice.
    /// Each disabled threshold (`0`) skips its corresponding query. Command,
    /// I/O and JSON parse failures are returned as `SourceError`.
    pub fn health(
        &self,
        now: DateTime<Utc>,
        thresholds: &JournalHealthThresholds,
    ) -> Result<JournalHealth, SourceError> {
        let newest = if thresholds.max_silence_hours > 0 {
            self.global_newest_timestamp()?
        } else {
            None
        };
        let has_history = if thresholds.min_coverage_hours > 0 {
            let cutoff = now - Duration::hours(i64::from(thresholds.min_coverage_hours));
            self.has_entry_before(cutoff)?
        } else {
            false
        };
        Ok(assess_journal_health(newest, has_history, now, thresholds))
    }

    fn base_args(&self) -> Vec<String> {
        let mut args = vec!["--no-pager".to_string(), "--output=json".to_string()];
        for identifier in &self.identifiers {
            args.push(format!("--identifier={identifier}"));
        }
        args
    }

    fn global_args(&self, extra: &[String]) -> Vec<String> {
        let mut args = vec!["--no-pager".to_string(), "--output=json".to_string()];
        args.extend(extra.iter().cloned());
        args
    }

    fn global_newest_timestamp(&self) -> Result<Option<DateTime<Utc>>, SourceError> {
        let args = self.global_args(&["--lines=1".to_string()]);
        let output = self.run(&args)?;
        let entries = parse_entries(&output)?;
        entries.last().map(entry_timestamp).transpose()
    }

    fn has_entry_before(&self, cutoff: DateTime<Utc>) -> Result<bool, SourceError> {
        let until = cutoff.to_rfc3339_opts(SecondsFormat::Secs, true);
        let args = self.global_args(&["--lines=1".to_string(), format!("--until={until}")]);
        let output = self.run(&args)?;
        Ok(!parse_entries(&output)?.is_empty())
    }

    fn validate_cursor(&self, cursor: &str) -> Result<(), SourceError> {
        let mut args = self.base_args();
        args.push("--lines=0".to_string());
        args.push(format!("--after-cursor={cursor}"));
        match self.run(&args) {
            Ok(_) => Ok(()),
            Err(error) => Err(SourceError::StaleBookmark(error.to_string())),
        }
    }

    fn tail_cursor(&self) -> Result<Option<String>, SourceError> {
        let mut args = self.base_args();
        args.push("--lines=1".to_string());
        let output = self.run(&args)?;
        Ok(parse_entries(&output)?
            .last()
            .map(|entry| entry.cursor.clone()))
    }

    fn run(&self, args: &[String]) -> Result<String, SourceError> {
        let output = Command::new(&self.command).args(args).output()?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(SourceError::Command(if stderr.is_empty() {
                format!("exit status {}", output.status)
            } else {
                stderr
            }));
        }
        String::from_utf8(output.stdout)
            .map_err(|error| SourceError::Command(format!("invalid utf-8 output: {error}")))
    }
}

fn entry_timestamp(entry: &JournalEntry) -> Result<DateTime<Utc>, SourceError> {
    let micros = entry.realtime_timestamp.parse::<i64>().map_err(|_| {
        SourceError::Parse(LinuxParseError::InvalidTimestamp(
            entry.realtime_timestamp.clone(),
        ))
    })?;
    DateTime::<Utc>::from_timestamp_micros(micros).ok_or_else(|| {
        SourceError::Parse(LinuxParseError::InvalidTimestamp(
            entry.realtime_timestamp.clone(),
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ndjson_and_ignores_blank_lines() {
        let stdout = concat!(
            "{\"__CURSOR\":\"c1\",\"__REALTIME_TIMESTAMP\":\"1797970295178416\",",
            "\"_HOSTNAME\":\"host-1\",\"SYSLOG_IDENTIFIER\":\"sshd\",",
            "\"MESSAGE\":\"Accepted publickey for alice from 203.0.113.45 port 50000 ssh2\"}\n\n",
            "{\"__CURSOR\":\"c2\",\"__REALTIME_TIMESTAMP\":\"1797970296178416\",",
            "\"SYSLOG_IDENTIFIER\":\"sshd-session\",\"MESSAGE\":\"Failed password for invalid user root from 198.51.100.7 port 40000 ssh2\"}\n"
        );
        let entries = parse_entries(stdout).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].cursor(), "c1");
        assert_eq!(entries[1].identifier.as_deref(), Some("sshd-session"));
    }

    #[test]
    fn base_args_query_every_journal_identifier() {
        let source = JournalSource {
            command: PathBuf::from("journalctl"),
            identifiers: crate::JOURNAL_IDENTIFIERS
                .iter()
                .map(|value| value.to_string())
                .collect(),
            cursor: None,
            batch_size: 200,
        };
        let args = source.base_args();
        let identifiers = args
            .iter()
            .filter_map(|arg| arg.strip_prefix("--identifier="))
            .collect::<Vec<_>>();
        assert_eq!(identifiers, vec!["sshd", "sshd-session", "sudo"]);
    }

    #[test]
    fn rejects_malformed_json() {
        assert!(matches!(
            parse_entries("not json"),
            Err(SourceError::Parse(LinuxParseError::Json(_)))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn starts_at_tail_resumes_and_detects_stale_cursor() {
        use std::os::unix::fs::PermissionsExt;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let script = std::env::temp_dir().join(format!(
            "sentinel-fake-journalctl-{}-{nanos}.sh",
            std::process::id()
        ));
        std::fs::write(
            &script,
            r#"#!/bin/sh
for arg in "$@"; do
  case "$arg" in
    --after-cursor=stale) echo "Failed to seek to cursor: Invalid argument" >&2; exit 1;;
    --lines=1) printf '%s
' '{"__CURSOR":"c2","__REALTIME_TIMESTAMP":"1797970295178416","SYSLOG_IDENTIFIER":"sshd","MESSAGE":"Accepted publickey for alice from 203.0.113.45 port 1 ssh2"}'; exit 0;;
    --lines=200) printf '%s
' '{"__CURSOR":"c3","__REALTIME_TIMESTAMP":"1797970295178416","SYSLOG_IDENTIFIER":"sshd","MESSAGE":"Accepted publickey for alice from 203.0.113.45 port 1 ssh2"}' '{"__CURSOR":"c4","__REALTIME_TIMESTAMP":"1797970296178416","SYSLOG_IDENTIFIER":"sshd","MESSAGE":"Failed password for alice from 203.0.113.45 port 2 ssh2"}'; exit 0;;
  esac
done
exit 0
"#,
        )
        .unwrap();
        let mut permissions = std::fs::metadata(&script).unwrap().permissions();
        permissions.set_mode(0o755);
        std::fs::set_permissions(&script, permissions).unwrap();

        let mut source = JournalSource::with_command(script.clone(), None).unwrap();
        assert_eq!(source.bookmark().as_deref(), Some("c2"));
        let batch = source.next_batch().unwrap();
        assert_eq!(batch.len(), 2);
        assert_eq!(source.bookmark().as_deref(), Some("c4"));

        let error = JournalSource::with_command(script.clone(), Some("stale")).err();
        assert!(matches!(error, Some(SourceError::StaleBookmark(_))));
        let resumed = JournalSource::with_command(script.clone(), Some("c2")).unwrap();
        assert_eq!(resumed.bookmark().as_deref(), Some("c2"));

        let _ = std::fs::remove_file(script);
    }

    #[cfg(unix)]
    struct FakeJournal {
        dir: PathBuf,
        script: PathBuf,
        log: PathBuf,
    }

    #[cfg(unix)]
    impl FakeJournal {
        fn new(now: DateTime<Utc>) -> Self {
            use std::os::unix::fs::PermissionsExt;
            use std::sync::atomic::{AtomicU64, Ordering};
            use std::time::{SystemTime, UNIX_EPOCH};

            static NEXT: AtomicU64 = AtomicU64::new(0);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "sentinel-health-journalctl-{}-{nanos}-{sequence}",
                std::process::id()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let script = dir.join("fake-journalctl.sh");
            let log = dir.join("args.log");
            let dir_text = dir.to_string_lossy().replace('\'', "'\\''");
            let tail_line = serde_json::json!({
                "__CURSOR": "tail-cursor",
                "__REALTIME_TIMESTAMP": (now - Duration::minutes(5)).timestamp_micros().to_string(),
                "SYSLOG_IDENTIFIER": "sshd",
                "MESSAGE": "Accepted publickey for tail from 192.0.2.1 port 22 ssh2",
            })
            .to_string();
            let script_text = format!(
                r#"#!/bin/sh
dir='{dir_text}'
printf '%s\n' "$*" >> "$dir/args.log"
has_id=0
lines0=0
lines1=0
until=0
for arg in "$@"; do
  case "$arg" in
    --identifier=*) has_id=1 ;;
    --lines=0) lines0=1 ;;
    --lines=1) lines1=1 ;;
    --until=*) until=1 ;;
  esac
done
if [ "$until" = 1 ]; then
  if [ "$has_id" = 1 ]; then echo "health query must not filter identifiers" >&2; exit 1; fi
  if [ -f "$dir/fail_health" ]; then echo "health command failed" >&2; exit 1; fi
  if [ -f "$dir/malformed_health" ]; then echo "not json"; exit 0; fi
  if [ -f "$dir/coverage_entry" ]; then cat "$dir/coverage_entry"; fi
  exit 0
fi
if [ "$lines1" = 1 ] && [ "$has_id" = 0 ]; then
  if [ -f "$dir/fail_health" ]; then echo "health command failed" >&2; exit 1; fi
  if [ -f "$dir/malformed_health" ]; then echo "not json"; exit 0; fi
  if [ -f "$dir/newest_entry" ]; then cat "$dir/newest_entry"; fi
  exit 0
fi
if [ "$lines0" = 1 ]; then exit 0; fi
if [ "$lines1" = 1 ]; then printf '%s\n' '{tail_line}'; exit 0; fi
exit 0
"#
            );
            std::fs::write(&script, script_text).unwrap();
            let mut permissions = std::fs::metadata(&script).unwrap().permissions();
            permissions.set_mode(0o755);
            std::fs::set_permissions(&script, permissions).unwrap();

            let fake = Self { dir, script, log };
            fake.write_entry("newest_entry", now - Duration::minutes(2));
            fake.write_entry("coverage_entry", now - Duration::hours(48));
            fake
        }

        fn write_entry(&self, name: &str, at: DateTime<Utc>) {
            let line = serde_json::json!({
                "__CURSOR": format!("cursor-{name}"),
                "__REALTIME_TIMESTAMP": at.timestamp_micros().to_string(),
                "SYSLOG_IDENTIFIER": "systemd",
                "MESSAGE": "global journal entry",
            })
            .to_string();
            std::fs::write(self.dir.join(name), format!("{line}\n")).unwrap();
        }

        fn remove(&self, name: &str) {
            let _ = std::fs::remove_file(self.dir.join(name));
        }

        fn touch(&self, name: &str) {
            std::fs::write(self.dir.join(name), "").unwrap();
        }

        fn clear_log(&self) {
            let _ = std::fs::remove_file(&self.log);
        }

        fn log_lines(&self) -> Vec<String> {
            std::fs::read_to_string(&self.log)
                .unwrap_or_default()
                .lines()
                .map(str::to_string)
                .collect()
        }
    }

    #[cfg(unix)]
    impl Drop for FakeJournal {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[cfg(unix)]
    fn health_now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-22T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    #[cfg(unix)]
    #[test]
    fn health_reports_healthy_global_journal_without_identifier_filter() {
        let at = health_now();
        let fake = FakeJournal::new(at);
        let source = JournalSource::with_command(fake.script.clone(), None).unwrap();
        let bookmark = source.bookmark();
        fake.clear_log();

        let health = source
            .health(
                at,
                &JournalHealthThresholds {
                    min_coverage_hours: 24,
                    max_silence_hours: 24,
                },
            )
            .unwrap();
        assert!(!health.degraded);
        assert!(health.reasons.is_empty());
        assert_eq!(source.bookmark(), bookmark);

        let lines = fake.log_lines();
        assert_eq!(lines.len(), 2);
        assert!(
            lines.iter().all(|line| !line.contains("--identifier")),
            "health queries must not filter by identifier: {lines:?}"
        );
        assert!(lines.iter().any(|line| line.contains("--lines=1")));
        assert!(lines
            .iter()
            .any(|line| line.contains("--until=2026-12-21T12:00:00Z")));
    }

    #[cfg(unix)]
    #[test]
    fn health_reports_missing_coverage_history() {
        let at = health_now();
        let fake = FakeJournal::new(at);
        fake.remove("coverage_entry");
        let source = JournalSource::with_command(fake.script.clone(), None).unwrap();

        let health = source
            .health(
                at,
                &JournalHealthThresholds {
                    min_coverage_hours: 24,
                    max_silence_hours: 24,
                },
            )
            .unwrap();
        assert!(health.degraded);
        assert_eq!(health.reasons, vec![crate::JOURNAL_COVERAGE_LOW]);
    }

    #[cfg(unix)]
    #[test]
    fn health_reports_silence_for_stale_or_missing_newest_entry() {
        let at = health_now();
        let fake = FakeJournal::new(at);
        let source = JournalSource::with_command(fake.script.clone(), None).unwrap();
        let thresholds = JournalHealthThresholds {
            min_coverage_hours: 24,
            max_silence_hours: 24,
        };

        fake.write_entry("newest_entry", at - Duration::hours(25));
        let stale = source.health(at, &thresholds).unwrap();
        assert_eq!(stale.reasons, vec![crate::JOURNAL_SILENCE]);

        fake.remove("newest_entry");
        let empty = source.health(at, &thresholds).unwrap();
        assert_eq!(empty.reasons, vec![crate::JOURNAL_SILENCE]);
    }

    #[cfg(unix)]
    #[test]
    fn health_propagates_command_and_parse_errors() {
        let at = health_now();
        let fake = FakeJournal::new(at);
        let source = JournalSource::with_command(fake.script.clone(), None).unwrap();
        let thresholds = JournalHealthThresholds {
            min_coverage_hours: 24,
            max_silence_hours: 24,
        };

        fake.touch("fail_health");
        assert!(matches!(
            source.health(at, &thresholds),
            Err(SourceError::Command(message)) if message.contains("health command failed")
        ));

        fake.remove("fail_health");
        fake.touch("malformed_health");
        assert!(matches!(
            source.health(at, &thresholds),
            Err(SourceError::Parse(LinuxParseError::Json(_)))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn health_skips_queries_for_disabled_checks() {
        let at = health_now();
        let fake = FakeJournal::new(at);
        let source = JournalSource::with_command(fake.script.clone(), None).unwrap();

        fake.clear_log();
        let disabled = source
            .health(
                at,
                &JournalHealthThresholds {
                    min_coverage_hours: 0,
                    max_silence_hours: 0,
                },
            )
            .unwrap();
        assert!(!disabled.degraded);
        assert!(fake.log_lines().is_empty());

        let silence_only = source
            .health(
                at,
                &JournalHealthThresholds {
                    min_coverage_hours: 0,
                    max_silence_hours: 24,
                },
            )
            .unwrap();
        assert!(!silence_only.degraded);
        let lines = fake.log_lines();
        assert_eq!(lines.len(), 1);
        assert!(!lines[0].contains("--until"));
        assert!(lines[0].contains("--lines=1"));
    }
}
