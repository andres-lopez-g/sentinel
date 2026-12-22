//! Pure normalization of OpenSSH authentication journal lines.

use std::net::IpAddr;

use chrono::{DateTime, Utc};
use sentinel_protocol::model::HostOs;
use sentinel_protocol::{
    validate, EventCategory, EventFields, EventKind, HostFields, LogonType, NormalizedEvent,
    OsType, Outcome, SentinelFields, SourceFields, UserFields, PARSER_VERSION, SCHEMA_VERSION,
};
use serde_json::Value;
use thiserror::Error;
use uuid::Uuid;

use crate::journal::JournalEntry;

/// Source namespace for journal records.
pub const LINUX_JOURNAL_SOURCE: &str = "linux.journal";
/// Deterministic UUID namespace for local Linux records.
pub const LINUX_NAMESPACE: Uuid = Uuid::from_u128(0x9d0e4a2f6b7c4c11a3f2e8d1c5b7a903);
/// Event code for a successful SSH authentication.
pub const SUCCESS_CODE: &str = "1001";
/// Event code for a failed SSH authentication.
pub const FAILURE_CODE: &str = "1002";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum LinuxParseError {
    #[error("malformed journal line: {0}")]
    Json(String),
    #[error("missing required journal field: {0}")]
    MissingField(&'static str),
    #[error("invalid journal timestamp: {0}")]
    InvalidTimestamp(String),
    #[error("unsupported journal identifier: {0}")]
    UnsupportedIdentifier(String),
    #[error("event failed validation: {0}")]
    Validation(#[from] sentinel_protocol::ValidationError),
}

/// One parsed SSH authentication outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshAuth {
    pub success: bool,
    pub user: String,
    pub ip: IpAddr,
    pub method: String,
    pub invalid_user: bool,
}

/// Recognize OpenSSH `Accepted` and `Failed` authentication log messages.
///
/// Other messages (`Connection closed`, `Disconnected`, banners, etc.) return
/// `None` so they never become authentication facts.
pub fn parse_ssh_message(message: &str) -> Option<SshAuth> {
    let message = strip_sshd_prefix(message.trim());
    let (success, rest) = if let Some(rest) = message.strip_prefix("Accepted ") {
        (true, rest)
    } else {
        (false, message.strip_prefix("Failed ")?)
    };

    let (method, rest) = rest.split_once(" for ")?;
    let (user_part, rest) = rest.split_once(" from ")?;
    let mut parts = rest.split_whitespace();
    let ip_text = parts.next()?;
    // Expect `port <number>`; SSH always logs a port for these lines.
    if parts.next()? != "port" {
        return None;
    }
    let _port = parts.next()?;
    let ip = ip_text.parse::<IpAddr>().ok()?;

    let (invalid_user, user) = match user_part.strip_prefix("invalid user ") {
        Some(name) => (true, name.trim()),
        None => (false, user_part.trim()),
    };
    if user.is_empty() {
        return None;
    }

    Some(SshAuth {
        success,
        user: user.to_string(),
        ip,
        method: method.trim().to_string(),
        invalid_user,
    })
}

fn strip_sshd_prefix(message: &str) -> &str {
    for prefix in ["sshd-session[", "sshd["] {
        if let Some(rest) = message.strip_prefix(prefix) {
            if let Some((_, tail)) = rest.split_once("]: ") {
                return tail.trim();
            }
        }
    }
    message
}

/// Turn one journal entry into a normalized authentication event.
///
/// Returns `Ok(None)` for entries that are not SSH authentication outcomes.
pub fn normalize_journal_entry(
    entry: &JournalEntry,
    generation: &str,
) -> Result<Option<NormalizedEvent>, LinuxParseError> {
    let identifier = entry
        .identifier
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .ok_or(LinuxParseError::MissingField("SYSLOG_IDENTIFIER"))?;
    if !matches!(identifier, "sshd" | "sshd-session") {
        return Err(LinuxParseError::UnsupportedIdentifier(
            identifier.to_string(),
        ));
    }
    if entry.cursor.trim().is_empty() {
        return Err(LinuxParseError::MissingField("__CURSOR"));
    }
    let message = entry
        .message_text()
        .ok_or(LinuxParseError::MissingField("MESSAGE"))?;
    let Some(auth) = parse_ssh_message(&message) else {
        return Ok(None);
    };

    let micros = entry
        .realtime_timestamp
        .parse::<i64>()
        .map_err(|_| LinuxParseError::InvalidTimestamp(entry.realtime_timestamp.clone()))?;
    let timestamp = DateTime::<Utc>::from_timestamp_micros(micros)
        .ok_or_else(|| LinuxParseError::InvalidTimestamp(entry.realtime_timestamp.clone()))?;

    let host = entry
        .hostname
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("localhost")
        .to_string();
    let generation = generation.trim().to_string();
    let record_id = entry.cursor.trim().to_string();
    let id = Uuid::new_v5(
        &LINUX_NAMESPACE,
        format!("{generation}:{record_id}").as_bytes(),
    );
    let (code, outcome) = if auth.success {
        (SUCCESS_CODE, Outcome::Success)
    } else {
        (FAILURE_CODE, Outcome::Failure)
    };

    let event = NormalizedEvent {
        schema_version: SCHEMA_VERSION,
        timestamp,
        event: EventFields {
            id,
            kind: EventKind::Event,
            category: vec![EventCategory::Authentication],
            code: code.to_string(),
            outcome,
        },
        host: HostFields {
            name: host,
            os: HostOs {
                os_type: OsType::Linux,
            },
        },
        user: UserFields {
            name: Some(auth.user),
            id: None,
        },
        source: SourceFields {
            ip: Some(auth.ip),
            logon_type: Some(LogonType::NETWORK),
        },
        sentinel: SentinelFields {
            source: LINUX_JOURNAL_SOURCE.to_string(),
            provider: identifier.to_string(),
            record_id,
            source_generation: generation,
            parser_version: PARSER_VERSION.to_string(),
        },
    };
    validate(&event)?;
    Ok(Some(event))
}

impl JournalEntry {
    /// `MESSAGE` is usually a string, but `journalctl -o json` emits a byte
    /// array for values that are not valid UTF-8.
    pub(crate) fn message_text(&self) -> Option<String> {
        match self.message.as_ref()? {
            Value::String(text) => Some(text.clone()),
            Value::Array(values) => {
                let bytes = values
                    .iter()
                    .filter_map(Value::as_u64)
                    .map(|value| value as u8)
                    .collect::<Vec<_>>();
                String::from_utf8(bytes).ok()
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn entry(identifier: &str, message: Value) -> JournalEntry {
        JournalEntry {
            cursor: "s=abc;i=42;b=boot".to_string(),
            realtime_timestamp: "1797970295178416".to_string(),
            hostname: Some("edge-01".to_string()),
            identifier: Some(identifier.to_string()),
            message: Some(message),
            boot_id: Some("boot".to_string()),
            seqnum: Some("42".to_string()),
            pid: Some("123".to_string()),
        }
    }

    #[test]
    fn parses_accepted_publickey() {
        let auth = parse_ssh_message(
            "Accepted publickey for alice from 203.0.113.45 port 50000 ssh2: RSA SHA256:abc",
        )
        .unwrap();
        assert!(auth.success);
        assert_eq!(auth.user, "alice");
        assert_eq!(auth.ip, "203.0.113.45".parse::<IpAddr>().unwrap());
        assert_eq!(auth.method, "publickey");
        assert!(!auth.invalid_user);
    }

    #[test]
    fn parses_failed_invalid_user_with_prefix() {
        let auth = parse_ssh_message(
            "sshd-session[1234]: Failed password for invalid user root from 198.51.100.7 port 40000 ssh2",
        )
        .unwrap();
        assert!(!auth.success);
        assert_eq!(auth.user, "root");
        assert_eq!(auth.ip, "198.51.100.7".parse::<IpAddr>().unwrap());
        assert_eq!(auth.method, "password");
        assert!(auth.invalid_user);
    }

    #[test]
    fn ignores_non_authentication_messages() {
        assert!(
            parse_ssh_message("Accepted publickey for alice from not-an-ip port 22 ssh2").is_none()
        );
        assert!(parse_ssh_message("Invalid user root from 198.51.100.7 port 40000").is_none());
        assert!(parse_ssh_message("Connection closed by 203.0.113.45 port 50000").is_none());
        assert!(parse_ssh_message("Accepted publickey for alice from 203.0.113.45").is_none());
    }

    #[test]
    fn normalizes_successful_login() {
        let raw = entry(
            "sshd",
            json!("Accepted publickey for alice from 203.0.113.45 port 50000 ssh2"),
        );
        let event = normalize_journal_entry(&raw, "local-1").unwrap().unwrap();
        assert_eq!(event.event.code, SUCCESS_CODE);
        assert_eq!(event.event.outcome, Outcome::Success);
        assert_eq!(event.host.name, "edge-01");
        assert_eq!(event.host.os.os_type, OsType::Linux);
        assert_eq!(event.user.name.as_deref(), Some("alice"));
        assert_eq!(event.source.ip, Some("203.0.113.45".parse().unwrap()));
        assert_eq!(event.source.logon_type, Some(LogonType::NETWORK));
        assert_eq!(event.sentinel.source, LINUX_JOURNAL_SOURCE);
        assert_eq!(event.sentinel.provider, "sshd");
        assert_eq!(event.sentinel.record_id, "s=abc;i=42;b=boot");
        assert_eq!(event.sentinel.source_generation, "local-1");
        assert_eq!(event.timestamp.timestamp_micros(), 1797970295178416);

        let again = normalize_journal_entry(&raw, "local-1").unwrap().unwrap();
        assert_eq!(event.event.id, again.event.id);
        assert_ne!(
            event.event.id,
            normalize_journal_entry(&raw, "local-2")
                .unwrap()
                .unwrap()
                .event
                .id
        );
    }

    #[test]
    fn normalizes_failed_login_with_byte_array_message() {
        let message = b"Failed password for invalid user root from 198.51.100.7 port 40000 ssh2";
        let bytes = message.iter().map(|byte| json!(byte)).collect::<Vec<_>>();
        let raw = entry("sshd-session", Value::Array(bytes));
        let event = normalize_journal_entry(&raw, "local-1").unwrap().unwrap();
        assert_eq!(event.event.code, FAILURE_CODE);
        assert_eq!(event.event.outcome, Outcome::Failure);
        assert_eq!(event.user.name.as_deref(), Some("root"));
        assert_eq!(event.sentinel.provider, "sshd-session");
    }

    #[test]
    fn ignores_non_auth_entries_and_rejects_bad_records() {
        let closed = entry(
            "sshd",
            json!("Connection closed by 203.0.113.45 port 50000"),
        );
        assert!(normalize_journal_entry(&closed, "local-1")
            .unwrap()
            .is_none());

        let unsupported = entry(
            "sudo",
            json!("Accepted publickey for alice from 203.0.113.45 port 1 ssh2"),
        );
        assert_eq!(
            normalize_journal_entry(&unsupported, "local-1"),
            Err(LinuxParseError::UnsupportedIdentifier("sudo".to_string()))
        );

        let mut missing_cursor = entry(
            "sshd",
            json!("Accepted publickey for alice from 203.0.113.45 port 1 ssh2"),
        );
        missing_cursor.cursor = " ".to_string();
        assert_eq!(
            normalize_journal_entry(&missing_cursor, "local-1"),
            Err(LinuxParseError::MissingField("__CURSOR"))
        );

        let mut bad_time = entry(
            "sshd",
            json!("Accepted publickey for alice from 203.0.113.45 port 1 ssh2"),
        );
        bad_time.realtime_timestamp = "nanoseconds".to_string();
        assert_eq!(
            normalize_journal_entry(&bad_time, "local-1"),
            Err(LinuxParseError::InvalidTimestamp("nanoseconds".to_string()))
        );
    }
}
