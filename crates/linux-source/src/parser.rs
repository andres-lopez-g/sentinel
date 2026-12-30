//! Pure normalization of OpenSSH authentication journal lines.

use std::net::IpAddr;

use chrono::{DateTime, Utc};
use sentinel_protocol::model::HostOs;
use sentinel_protocol::{
    validate, EventCategory, EventFields, EventKind, HostFields, LogonType, NormalizedEvent,
    OsType, Outcome, ProcessFields, SentinelFields, SourceFields, UserFields, PARSER_VERSION,
    SCHEMA_VERSION,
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
/// Journal identifier emitted by sudo.
pub const SUDO_IDENTIFIER: &str = "sudo";
/// Event code for a sudo command accepted and executed.
pub const COMMAND_SUCCESS_CODE: &str = "1003";
/// Event code for a sudo command denied or failed.
pub const COMMAND_FAILURE_CODE: &str = "1004";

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

/// One parsed sudo command attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SudoCommand {
    pub user: String,
    pub target_user: String,
    pub command_line: String,
    pub success: bool,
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

/// Recognize sudo command audit messages.
///
/// Format: `<user> : TTY=<tty> ; PWD=<dir> ; USER=<target> ; COMMAND=<cmd>`
/// (or `NOTTY` in place of `TTY=...`). A leading denial/requirement segment
/// such as `a password is required` marks the attempt as failed. Session and
/// PAM messages do not carry `USER=` and `COMMAND=` and return `None`.
pub fn parse_sudo_message(message: &str) -> Option<SudoCommand> {
    let message = strip_sudo_prefix(message.trim());
    let (user, rest) = message.split_once(" : ")?;
    let user = user.trim();
    if user.is_empty() {
        return None;
    }

    let success = rest
        .split(" ; ")
        .map(str::trim)
        .find_map(|segment| {
            if segment.starts_with("TTY=") || segment == "NOTTY" {
                Some(true)
            } else if is_metadata_segment(segment) {
                None
            } else {
                Some(false)
            }
        })
        .unwrap_or(false);

    let target_user = segment_after(rest, "USER=")?
        .split(" ; ")
        .next()
        .map(str::trim)
        .filter(|value| !value.is_empty())?;
    let command_line = segment_after(rest, "COMMAND=")?.trim().to_string();
    if command_line.is_empty() {
        return None;
    }
    let executable = command_token(&command_line)?;
    if executable.is_empty() {
        return None;
    }

    Some(SudoCommand {
        user: user.to_string(),
        target_user: target_user.to_string(),
        command_line,
        success,
    })
}

fn is_metadata_segment(segment: &str) -> bool {
    let Some((key, _)) = segment.split_once('=') else {
        return false;
    };
    !key.is_empty()
        && key
            .chars()
            .all(|ch| ch.is_ascii_uppercase() || ch.is_ascii_digit() || ch == '_')
}

fn strip_sudo_prefix(message: &str) -> &str {
    if let Some(rest) = message.strip_prefix("sudo[") {
        if let Some((_, tail)) = rest.split_once("]: ") {
            return tail.trim();
        }
    }
    if let Some(rest) = message.strip_prefix("sudo: ") {
        return rest.trim();
    }
    message
}

/// Value following `key` at the start of a segment or after ` ; `, including
/// everything to the end of the string (used for `COMMAND=`).
fn segment_after<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    if let Some(rest) = text.strip_prefix(key) {
        return Some(rest);
    }
    let needle = format!(" ; {key}");
    let index = text.find(&needle)?;
    Some(&text[index + needle.len()..])
}

/// First token of a command line, respecting a leading single or double quote.
fn command_token(command_line: &str) -> Option<&str> {
    let trimmed = command_line.trim();
    if let Some(rest) = trimmed.strip_prefix('\'') {
        return rest.split('\'').next();
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        return rest.split('"').next();
    }
    trimmed.split_whitespace().next()
}

fn executable_basename(executable: &str) -> Option<&str> {
    executable
        .rsplit(['/', '\\'])
        .next()
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

/// Turn one journal entry into a normalized event.
///
/// Returns `Ok(None)` for entries that are not authentication outcomes or
/// sudo command attempts.
pub fn normalize_journal_entry(
    entry: &JournalEntry,
    generation: &str,
) -> Result<Option<NormalizedEvent>, LinuxParseError> {
    let identifier = entry
        .identifier
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or(LinuxParseError::MissingField("SYSLOG_IDENTIFIER"))?;
    if !matches!(identifier, "sshd" | "sshd-session" | SUDO_IDENTIFIER) {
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
    let parsed = if identifier == SUDO_IDENTIFIER {
        match parse_sudo_message(&message) {
            Some(command) => ParsedEntry::Sudo(command),
            None => return Ok(None),
        }
    } else {
        match parse_ssh_message(&message) {
            Some(auth) => ParsedEntry::Ssh(auth),
            None => return Ok(None),
        }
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

    let event = match parsed {
        ParsedEntry::Ssh(auth) => {
            let (code, outcome) = if auth.success {
                (SUCCESS_CODE, Outcome::Success)
            } else {
                (FAILURE_CODE, Outcome::Failure)
            };
            NormalizedEvent {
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
                process: None,
                file: None,
                sentinel: SentinelFields {
                    source: LINUX_JOURNAL_SOURCE.to_string(),
                    provider: identifier.to_string(),
                    record_id,
                    source_generation: generation,
                    parser_version: PARSER_VERSION.to_string(),
                },
            }
        }
        ParsedEntry::Sudo(command) => {
            let (code, outcome) = if command.success {
                (COMMAND_SUCCESS_CODE, Outcome::Success)
            } else {
                (COMMAND_FAILURE_CODE, Outcome::Failure)
            };
            let Some(executable) = command_token(&command.command_line) else {
                return Ok(None);
            };
            let Some(name) = executable_basename(executable) else {
                return Ok(None);
            };
            let elevated = command.target_user.eq_ignore_ascii_case("root");
            let pid = entry
                .pid
                .as_deref()
                .map(str::trim)
                .and_then(|value| value.parse::<u32>().ok());
            NormalizedEvent {
                schema_version: SCHEMA_VERSION,
                timestamp,
                event: EventFields {
                    id,
                    kind: EventKind::Event,
                    category: vec![EventCategory::Process],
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
                    name: Some(command.user),
                    id: None,
                },
                source: SourceFields::default(),
                process: Some(ProcessFields {
                    name: Some(name.to_string()),
                    executable: Some(executable.to_string()),
                    command_line: Some(command.command_line),
                    parent_name: None,
                    pid,
                    elevated: Some(elevated),
                    effective_user: Some(command.target_user),
                }),
                file: None,
                sentinel: SentinelFields {
                    source: LINUX_JOURNAL_SOURCE.to_string(),
                    provider: identifier.to_string(),
                    record_id,
                    source_generation: generation,
                    parser_version: PARSER_VERSION.to_string(),
                },
            }
        }
    };
    validate(&event)?;
    Ok(Some(event))
}

enum ParsedEntry {
    Ssh(SshAuth),
    Sudo(SudoCommand),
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
            "cron",
            json!("Accepted publickey for alice from 203.0.113.45 port 1 ssh2"),
        );
        assert_eq!(
            normalize_journal_entry(&unsupported, "local-1"),
            Err(LinuxParseError::UnsupportedIdentifier("cron".to_string()))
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

    #[test]
    fn parses_sudo_success_with_arguments_and_spaces() {
        let command = parse_sudo_message(
            "andresl : TTY=pts/0 ; PWD=/home/andresl ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx service",
        )
        .unwrap();
        assert!(command.success);
        assert_eq!(command.user, "andresl");
        assert_eq!(command.target_user, "root");
        assert_eq!(
            command.command_line,
            "/usr/bin/systemctl restart nginx service"
        );
    }

    #[test]
    fn parses_sudo_notty_and_extra_segments() {
        let command = parse_sudo_message(
            "alice : TSID=123 ; NOTTY ; PWD=/tmp ; USER=root ; COMMAND=/bin/ls -la",
        )
        .unwrap();
        assert!(command.success);

        let command = parse_sudo_message(
            "alice : NOTTY ; PWD=/tmp ; TSID=123 ; USER=root ; COMMAND=/bin/ls -la",
        )
        .unwrap();
        assert!(command.success);
        assert_eq!(command.target_user, "root");
        assert_eq!(command.command_line, "/bin/ls -la");
    }

    #[test]
    fn parses_sudo_failure_variants() {
        let password = parse_sudo_message(
            "andresl : a password is required ; PWD=/home/andresl ; USER=root ; COMMAND=/usr/bin/nmap -sS 198.51.100.0/24",
        )
        .unwrap();
        assert!(!password.success);
        assert_eq!(password.command_line, "/usr/bin/nmap -sS 198.51.100.0/24");

        let sudoers = parse_sudo_message(
            "andresl : user NOT in sudoers ; TTY=pts/0 ; PWD=/home/andresl ; USER=root ; COMMAND=/usr/bin/id",
        )
        .unwrap();
        assert!(!sudoers.success);
        assert_eq!(sudoers.target_user, "root");

        let attempts = parse_sudo_message(
            "andresl : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/andresl ; USER=root ; COMMAND=/usr/bin/id",
        )
        .unwrap();
        assert!(!attempts.success);
    }

    #[test]
    fn parses_sudo_quoted_commands_and_strips_prefix() {
        let quoted = parse_sudo_message(
            "sudo[456]: alice : TTY=pts/1 ; PWD=/srv ; USER=root ; COMMAND='/usr/local/bin/my tool' --flag",
        )
        .unwrap();
        assert!(quoted.success);
        assert_eq!(quoted.user, "alice");
        assert_eq!(quoted.command_line, "'/usr/local/bin/my tool' --flag");
        let executable = command_token(&quoted.command_line).unwrap();
        assert_eq!(executable, "/usr/local/bin/my tool");
        assert_eq!(executable_basename(executable), Some("my tool"));

        let double = parse_sudo_message(
            "alice : NOTTY ; USER=root ; COMMAND=\"/opt/app/run tool\" arg1 arg2",
        )
        .unwrap();
        let executable = command_token(&double.command_line).unwrap();
        assert_eq!(executable, "/opt/app/run tool");
    }

    #[test]
    fn ignores_non_command_sudo_and_malformed_messages() {
        assert!(parse_sudo_message(
            "pam_unix(sudo:session): session opened for user root(uid=0) by alice(uid=1000)"
        )
        .is_none());
        assert!(
            parse_sudo_message("pam_unix(sudo:session): session closed for user root").is_none()
        );
        assert!(parse_sudo_message(
            "pam_unix(sudo:auth): authentication failure; logname=alice uid=1000 euid=0"
        )
        .is_none());
        assert!(parse_sudo_message("andresl : TTY=pts/0 ; PWD=/tmp ; USER=root").is_none());
        assert!(parse_sudo_message("andresl : TTY=pts/0 ; USER= ; COMMAND=/bin/ls").is_none());
        assert!(parse_sudo_message("andresl : TTY=pts/0 ; USER=root ; COMMAND=").is_none());
        assert!(parse_sudo_message(" : TTY=pts/0 ; USER=root ; COMMAND=/bin/ls").is_none());
    }

    #[test]
    fn normalizes_sudo_success_to_process_event() {
        let raw = entry(
            "sudo",
            json!("andresl : TTY=pts/0 ; PWD=/home/andresl ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx"),
        );
        let event = normalize_journal_entry(&raw, "local-1").unwrap().unwrap();
        assert_eq!(event.event.code, COMMAND_SUCCESS_CODE);
        assert_eq!(event.event.outcome, Outcome::Success);
        assert_eq!(event.event.category, vec![EventCategory::Process]);
        assert_eq!(event.host.name, "edge-01");
        assert_eq!(event.host.os.os_type, OsType::Linux);
        assert_eq!(event.user.name.as_deref(), Some("andresl"));
        assert_eq!(event.user.id, None);
        assert_eq!(event.source.ip, None);
        assert_eq!(event.source.logon_type, None);
        let process = event.process.as_ref().unwrap();
        assert_eq!(process.name.as_deref(), Some("systemctl"));
        assert_eq!(process.executable.as_deref(), Some("/usr/bin/systemctl"));
        assert_eq!(
            process.command_line.as_deref(),
            Some("/usr/bin/systemctl restart nginx")
        );
        assert_eq!(process.parent_name, None);
        assert_eq!(process.pid, Some(123));
        assert_eq!(process.elevated, Some(true));
        assert_eq!(process.effective_user.as_deref(), Some("root"));
        assert_eq!(event.sentinel.source, LINUX_JOURNAL_SOURCE);
        assert_eq!(event.sentinel.provider, "sudo");
        assert_eq!(event.sentinel.record_id, "s=abc;i=42;b=boot");
        assert_eq!(event.sentinel.source_generation, "local-1");
        assert_eq!(event.timestamp.timestamp_micros(), 1797970295178416);
    }

    #[test]
    fn normalizes_sudo_failure_and_non_root_target() {
        let mut raw = entry(
            "sudo",
            json!("andresl : a password is required ; PWD=/home/andresl ; USER=deploy ; COMMAND=/usr/bin/id"),
        );
        raw.hostname = None;
        raw.pid = Some("not-a-pid".to_string());
        let event = normalize_journal_entry(&raw, "local-1").unwrap().unwrap();
        assert_eq!(event.event.code, COMMAND_FAILURE_CODE);
        assert_eq!(event.event.outcome, Outcome::Failure);
        assert_eq!(event.event.category, vec![EventCategory::Process]);
        assert_eq!(event.host.name, "localhost");
        let process = event.process.as_ref().unwrap();
        assert_eq!(process.name.as_deref(), Some("id"));
        assert_eq!(process.effective_user.as_deref(), Some("deploy"));
        assert_eq!(process.elevated, Some(false));
        assert_eq!(process.pid, None);

        raw.pid = None;
        let event = normalize_journal_entry(&raw, "local-1").unwrap().unwrap();
        assert_eq!(event.process.unwrap().pid, None);
    }

    #[test]
    fn sudo_event_id_is_deterministic_and_validates() {
        let raw = entry(
            "sudo",
            json!("andresl : NOTTY ; PWD=/tmp ; USER=root ; COMMAND=/bin/echo hello"),
        );
        let event = normalize_journal_entry(&raw, "local-1").unwrap().unwrap();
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
        assert_eq!(validate(&event), Ok(()));

        let long_command = format!(
            "andresl : TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/bin/echo {}",
            "a".repeat(2048)
        );
        let raw = entry("sudo", json!(long_command));
        assert!(matches!(
            normalize_journal_entry(&raw, "local-1"),
            Err(LinuxParseError::Validation(
                sentinel_protocol::ValidationError::TooLong {
                    field: "process.command_line",
                    ..
                }
            ))
        ));
    }

    #[test]
    fn sudo_ignores_non_command_entries_and_ssh_still_works() {
        let session = entry(
            "sudo",
            json!("pam_unix(sudo:session): session opened for user root(uid=0) by alice(uid=1000)"),
        );
        assert!(normalize_journal_entry(&session, "local-1")
            .unwrap()
            .is_none());

        let ssh = entry(
            "sshd",
            json!("Accepted publickey for alice from 203.0.113.45 port 50000 ssh2"),
        );
        let event = normalize_journal_entry(&ssh, "local-1").unwrap().unwrap();
        assert_eq!(event.event.category, vec![EventCategory::Authentication]);
        assert_eq!(event.process, None);

        assert_eq!(crate::JOURNAL_IDENTIFIERS, ["sshd", "sshd-session", "sudo"]);
        assert_eq!(SUDO_IDENTIFIER, "sudo");
        assert!(crate::JOURNAL_IDENTIFIERS.contains(&"sshd"));
        assert!(crate::JOURNAL_IDENTIFIERS.contains(&"sshd-session"));
        assert!(crate::JOURNAL_IDENTIFIERS.contains(&"sudo"));
    }
}
