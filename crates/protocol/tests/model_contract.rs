//! The published example in docs/DATA_MODEL.md is part of the contract.

use sentinel_protocol::validation::validate;
use sentinel_protocol::{EventCategory, NormalizedEvent, Outcome, PARSER_VERSION};

const CANONICAL_EXAMPLE: &str = r#"
{
  "schema_version": 1,
  "@timestamp": "2026-01-10T15:04:05.123Z",
  "event": {
    "id": "41e446fb-1f33-46f0-b972-716905054bd9",
    "kind": "event",
    "category": ["authentication"],
    "code": "4625",
    "outcome": "failure"
  },
  "host": {"name": "lab-win-01", "os": {"type": "windows"}},
  "user": {"name": "sample-user"},
  "source": {"ip": "192.0.2.14"},
  "sentinel": {
    "source": "windows.security",
    "provider": "Microsoft-Windows-Security-Auditing",
    "record_id": "1729",
    "source_generation": "lab-1",
    "parser_version": "1.0.0"
  }
}
"#;

#[test]
fn documented_example_deserializes_and_round_trips() {
    let event: NormalizedEvent = serde_json::from_str(CANONICAL_EXAMPLE).unwrap();

    assert_eq!(event.event.code, "4625");
    assert_eq!(event.event.outcome, Outcome::Failure);
    assert_eq!(event.sentinel.parser_version, PARSER_VERSION);
    assert_eq!(event.user.id, None);
    assert_eq!(event.source.logon_type, None);

    let json = serde_json::to_value(&event).unwrap();
    assert_eq!(json["@timestamp"], "2026-01-10T15:04:05.123Z");
    assert_eq!(json["event"]["outcome"], "failure");
    assert_eq!(json["host"]["os"]["type"], "windows");
    assert!(json["user"].get("id").is_none());
    assert!(json["source"].get("logon_type").is_none());
    assert!(json.get("process").is_none());

    let reparsed: NormalizedEvent = serde_json::from_value(json).unwrap();
    assert_eq!(reparsed, event);
}

#[test]
fn unknown_source_fields_do_not_break_the_contract() {
    let mut json: serde_json::Value = serde_json::from_str(CANONICAL_EXAMPLE).unwrap();
    json["event"]["future_field"] = serde_json::json!(7);
    let event: NormalizedEvent = serde_json::from_value(json).unwrap();
    assert_eq!(event.event.code, "4625");
}

const PROCESS_EXAMPLE: &str = r#"
{
  "schema_version": 1,
  "@timestamp": "2026-01-10T15:04:05.123Z",
  "event": {
    "id": "41e446fb-1f33-46f0-b972-716905054bd9",
    "kind": "event",
    "category": ["process"],
    "code": "1003",
    "outcome": "success"
  },
  "host": {"name": "edge-01", "os": {"type": "linux"}},
  "user": {"name": "andresl"},
  "source": {},
  "process": {
    "name": "systemctl",
    "executable": "/usr/bin/systemctl",
    "command_line": "/usr/bin/systemctl restart nginx",
    "pid": 123,
    "elevated": true,
    "effective_user": "root"
  },
  "sentinel": {
    "source": "linux.journal",
    "provider": "sudo",
    "record_id": "c1",
    "source_generation": "local-1",
    "parser_version": "1.0.0"
  }
}
"#;

#[test]
fn process_event_validates_and_round_trips() {
    let mut event: NormalizedEvent = serde_json::from_str(PROCESS_EXAMPLE).unwrap();
    assert_eq!(event.event.category, vec![EventCategory::Process]);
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
    assert_eq!(validate(&event), Ok(()));

    let json = serde_json::to_value(&event).unwrap();
    assert_eq!(json["event"]["category"][0], "process");
    assert_eq!(json["process"]["name"], "systemctl");
    assert!(json["process"].get("parent_name").is_none());
    let reparsed: NormalizedEvent = serde_json::from_value(json).unwrap();
    assert_eq!(reparsed, event);

    event.process = None;
    let json = serde_json::to_value(&event).unwrap();
    assert!(json.get("process").is_none());
}

#[test]
fn rejects_process_without_process_category_and_unknown_categories() {
    let mut json: serde_json::Value = serde_json::from_str(PROCESS_EXAMPLE).unwrap();
    json["event"]["category"] = serde_json::json!(["authentication"]);
    let event: NormalizedEvent = serde_json::from_value(json).unwrap();
    assert_eq!(
        validate(&event),
        Err(sentinel_protocol::ValidationError::MissingCategory)
    );

    let mut json: serde_json::Value = serde_json::from_str(PROCESS_EXAMPLE).unwrap();
    json["event"]["category"] = serde_json::json!([]);
    let event: NormalizedEvent = serde_json::from_value(json).unwrap();
    assert_eq!(
        validate(&event),
        Err(sentinel_protocol::ValidationError::MissingCategory)
    );

    let mut json: serde_json::Value = serde_json::from_str(PROCESS_EXAMPLE).unwrap();
    json["event"]["category"] = serde_json::json!(["unknown"]);
    assert!(serde_json::from_value::<NormalizedEvent>(json).is_err());
}

const FILE_EXAMPLE: &str = r#"
{
  "schema_version": 1,
  "@timestamp": "2026-01-10T15:09:44.120Z",
  "event": {
    "id": "41e446fb-1f33-46f0-b972-716905054bd9",
    "kind": "event",
    "category": ["file"],
    "code": "4663",
    "outcome": "success"
  },
  "host": {"name": "lab-win-01", "os": {"type": "windows"}},
  "user": {"name": "j.doe", "id": "S-1-5-21-100-200-300-1001"},
  "source": {},
  "file": {
    "path": "C:\\Windows\\System32\\config\\SAM",
    "operation": "write",
    "process_name": "powershell.exe",
    "pid": 10768
  },
  "sentinel": {
    "source": "windows.security",
    "provider": "Microsoft-Windows-Security-Auditing",
    "record_id": "1740",
    "source_generation": "lab-1",
    "parser_version": "1.0.0"
  }
}
"#;

#[test]
fn file_event_validates_and_round_trips() {
    let mut event: NormalizedEvent = serde_json::from_str(FILE_EXAMPLE).unwrap();
    assert_eq!(event.event.category, vec![EventCategory::File]);
    let file = event.file.as_ref().unwrap();
    assert_eq!(
        file.path.as_deref(),
        Some("C:\\Windows\\System32\\config\\SAM")
    );
    assert_eq!(
        file.operation,
        Some(sentinel_protocol::FileOperation::Write)
    );
    assert_eq!(file.process_name.as_deref(), Some("powershell.exe"));
    assert_eq!(file.pid, Some(10768));
    assert_eq!(event.process, None);
    assert_eq!(validate(&event), Ok(()));

    let json = serde_json::to_value(&event).unwrap();
    assert_eq!(json["event"]["category"][0], "file");
    assert_eq!(json["file"]["operation"], "write");
    let reparsed: NormalizedEvent = serde_json::from_value(json).unwrap();
    assert_eq!(reparsed, event);

    event.file = None;
    let json = serde_json::to_value(&event).unwrap();
    assert!(json.get("file").is_none());
    assert_eq!(
        validate(&event),
        Err(sentinel_protocol::ValidationError::MissingField("file"))
    );
}
