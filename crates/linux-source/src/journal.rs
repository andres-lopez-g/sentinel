//! `journalctl -o json` runner with cursor bookmarks.

use std::path::PathBuf;
use std::process::Command;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::parser::LinuxParseError;
use crate::SSH_IDENTIFIERS;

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
            identifiers: SSH_IDENTIFIERS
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

    fn base_args(&self) -> Vec<String> {
        let mut args = vec!["--no-pager".to_string(), "--output=json".to_string()];
        for identifier in &self.identifiers {
            args.push(format!("--identifier={identifier}"));
        }
        args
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
}
