use std::net::IpAddr;

use chrono::{DateTime, Utc};
use sentinel_protocol::model::LogonType;
use sentinel_protocol::{
    parse_event_xml, Outcome, ParseError, PARSER_VERSION, SCHEMA_VERSION, WINDOWS_SECURITY_SOURCE,
};

fn fixture(name: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .expect("fixture must be readable")
}

#[test]
fn parses_success_logon_by_field_name() {
    let event = parse_event_xml(&fixture("4624.xml"), "lab-1").expect("valid fixture");

    assert_eq!(event.schema_version, SCHEMA_VERSION);
    assert_eq!(event.event.code, "4624");
    assert_eq!(event.event.outcome, Outcome::Success);
    assert_eq!(event.host.name, "lab-win-01");
    assert_eq!(event.user.name.as_deref(), Some("sample-user"));
    assert_eq!(event.user.id.as_deref(), Some("S-1-5-21-100-200-300-1001"));
    assert_eq!(
        event.source.ip,
        Some("192.0.2.14".parse::<IpAddr>().unwrap())
    );
    assert_eq!(event.source.logon_type, Some(LogonType::INTERACTIVE));
    assert_eq!(event.source.logon_type.unwrap().name(), "interactive");
    assert_eq!(event.sentinel.source, WINDOWS_SECURITY_SOURCE);
    assert_eq!(
        event.sentinel.provider,
        "Microsoft-Windows-Security-Auditing"
    );
    assert_eq!(event.sentinel.record_id, "1729");
    assert_eq!(event.sentinel.source_generation, "lab-1");
    assert_eq!(event.sentinel.parser_version, PARSER_VERSION);
    assert_eq!(
        event.timestamp,
        "2026-01-10T15:04:05.1234567Z"
            .parse::<DateTime<Utc>>()
            .unwrap()
    );
    assert_eq!(event.local_key(), ("lab-1".to_string(), "1729".to_string()));
}

#[test]
fn id_is_stable_for_a_source_record_and_changes_with_generation() {
    let xml = fixture("4624.xml");
    let first = parse_event_xml(&xml, "lab-1").unwrap();
    let retry = parse_event_xml(&xml, "lab-1").unwrap();
    let new_generation = parse_event_xml(&xml, "lab-2").unwrap();

    assert_eq!(first.event.id, retry.event.id);
    assert_ne!(first.event.id, new_generation.event.id);
}

#[test]
fn missing_optional_ip_and_sid_stay_absent() {
    let event = parse_event_xml(&fixture("4625.xml"), "lab-1").unwrap();

    assert_eq!(event.event.code, "4625");
    assert_eq!(event.event.outcome, Outcome::Failure);
    assert_eq!(event.user.name.as_deref(), Some("bad-user"));
    assert_eq!(event.user.id, None);
    assert_eq!(event.source.ip, None);
    assert_eq!(event.source.logon_type, Some(LogonType::NETWORK));
    assert_eq!(
        event.timestamp,
        "2026-01-10T15:06:11.5Z".parse::<DateTime<Utc>>().unwrap()
    );
}

#[test]
fn tolerates_field_reordering_unknown_fields_and_localized_messages() {
    let event = parse_event_xml(&fixture("variant_locale.xml"), "gen-7").unwrap();

    assert_eq!(event.event.code, "4624");
    assert_eq!(event.host.name, "lab-win-02.lab.example");
    assert_eq!(event.user.name.as_deref(), Some("usuario"));
    assert_eq!(event.user.id.as_deref(), Some("S-1-5-21-100-200-300-1002"));
    assert_eq!(
        event.source.ip,
        Some("198.51.100.7".parse::<IpAddr>().unwrap())
    );
    assert_eq!(event.source.logon_type, Some(LogonType::CACHED_INTERACTIVE));
    assert_eq!(event.local_key(), ("gen-7".to_string(), "1731".to_string()));
}

#[test]
fn rejects_unsupported_codes_and_malformed_records() {
    assert_eq!(
        parse_event_xml(&fixture("unsupported_code.xml"), "lab-1").unwrap_err(),
        ParseError::UnsupportedCode("4634".to_string())
    );
    assert!(matches!(
        parse_event_xml("<Event><System>", "lab-1").unwrap_err(),
        ParseError::Xml(_)
    ));
    assert_eq!(
        parse_event_xml(&fixture("4624.xml"), "  ").unwrap_err(),
        ParseError::MissingField("source_generation")
    );
}

#[test]
fn rejects_records_without_a_provider_or_with_a_bad_logon_type() {
    let no_provider = fixture("4624.xml").replace(
        "<Provider Name=\"Microsoft-Windows-Security-Auditing\" Guid=\"{54849625-5478-4994-A5BA-3E3B0328C30D}\" />",
        "",
    );
    assert_eq!(
        parse_event_xml(&no_provider, "lab-1").unwrap_err(),
        ParseError::MissingField("Provider Name")
    );

    let bad_type = fixture("4624.xml").replace(
        "<Data Name=\"LogonType\">2</Data>",
        "<Data Name=\"LogonType\">two</Data>",
    );
    assert_eq!(
        parse_event_xml(&bad_type, "lab-1").unwrap_err(),
        ParseError::InvalidLogonType("two".to_string())
    );
}

#[test]
fn parses_process_creation_4688_by_field_name() {
    let event = parse_event_xml(&fixture("4688.xml"), "lab-1").expect("valid 4688 fixture");

    assert_eq!(event.event.code, "4688");
    assert_eq!(event.event.outcome, Outcome::Success);
    assert_eq!(
        event.event.category,
        vec![sentinel_protocol::EventCategory::Process]
    );
    assert_eq!(event.host.name, "lab-win-01");
    assert_eq!(event.host.os.os_type, sentinel_protocol::OsType::Windows);
    assert_eq!(event.user.name.as_deref(), Some("j.doe"));
    assert_eq!(event.user.id.as_deref(), Some("S-1-5-21-100-200-300-1001"));
    assert_eq!(event.source.ip, None);
    assert_eq!(event.source.logon_type, None);

    let process = event.process.as_ref().expect("process fields");
    assert_eq!(process.name.as_deref(), Some("nmap.exe"));
    assert_eq!(process.executable.as_deref(), Some(r"C:\Tools\nmap.exe"));
    assert_eq!(
        process.command_line.as_deref(),
        Some(r"C:\Tools\nmap.exe -sS 198.51.100.0/24")
    );
    assert_eq!(process.parent_name.as_deref(), Some("cmd.exe"));
    assert_eq!(process.pid, Some(0x1f40));
    assert_eq!(process.elevated, Some(true));
    assert_eq!(process.effective_user, None);

    assert_eq!(event.sentinel.source, WINDOWS_SECURITY_SOURCE);
    assert_eq!(event.sentinel.record_id, "1732");
    assert_eq!(event.local_key(), ("lab-1".to_string(), "1732".to_string()));
    assert_eq!(
        event.timestamp,
        "2026-01-10T15:08:22.25Z".parse::<DateTime<Utc>>().unwrap()
    );
}

#[test]
fn parses_limited_process_token_placeholders_and_stable_id() {
    let xml = fixture("4688.xml")
        .replace("%%1937", "%%1938")
        .replace(r"C:\Tools\nmap.exe -sS 198.51.100.0/24", "-")
        .replace(
            "<Data Name=\"ParentProcessName\">C:\\Windows\\System32\\cmd.exe</Data>",
            "",
        );
    let event = parse_event_xml(&xml, "lab-1").unwrap();
    let process = event.process.as_ref().unwrap();
    assert_eq!(process.name.as_deref(), Some("nmap.exe"));
    assert_eq!(process.command_line, None);
    assert_eq!(process.parent_name, None);
    assert_eq!(process.elevated, Some(false));

    let retry = parse_event_xml(&xml, "lab-1").unwrap();
    let next_generation = parse_event_xml(&xml, "lab-2").unwrap();
    assert_eq!(event.event.id, retry.event.id);
    assert_ne!(event.event.id, next_generation.event.id);
}

#[test]
fn rejects_malformed_process_ids_and_keeps_unknown_elevation_absent() {
    let bad_pid = fixture("4688.xml").replace("0x1f40", "not-a-pid");
    assert_eq!(
        parse_event_xml(&bad_pid, "lab-1").unwrap_err(),
        ParseError::InvalidProcessId("not-a-pid".to_string())
    );

    let unknown_elevation = fixture("4688.xml").replace("%%1937", "%%9999");
    let event = parse_event_xml(&unknown_elevation, "lab-1").unwrap();
    assert_eq!(event.process.unwrap().elevated, None);

    let no_name = fixture("4688.xml").replace(
        "<Data Name=\"NewProcessName\">C:\\Tools\\nmap.exe</Data>",
        "",
    );
    let event = parse_event_xml(&no_name, "lab-1").unwrap();
    let process = event.process.unwrap();
    assert_eq!(process.name, None);
    assert_eq!(process.executable, None);
}

#[test]
fn parses_file_access_4663_by_field_name() {
    let event = parse_event_xml(&fixture("4663.xml"), "lab-1").expect("valid 4663 fixture");

    assert_eq!(event.event.code, "4663");
    assert_eq!(event.event.outcome, Outcome::Success);
    assert_eq!(
        event.event.category,
        vec![sentinel_protocol::EventCategory::File]
    );
    assert_eq!(event.host.name, "lab-win-01");
    assert_eq!(event.user.name.as_deref(), Some("j.doe"));
    assert_eq!(event.user.id.as_deref(), Some("S-1-5-21-100-200-300-1001"));
    assert_eq!(event.source.ip, None);
    assert_eq!(event.process, None);

    let file = event.file.as_ref().expect("file fields");
    assert_eq!(
        file.path.as_deref(),
        Some("C:\\Windows\\System32\\config\\SAM")
    );
    assert_eq!(
        file.operation,
        Some(sentinel_protocol::FileOperation::Write)
    );
    assert_eq!(file.process_name.as_deref(), Some("powershell.exe"));
    assert_eq!(file.pid, Some(0x2a10));

    assert_eq!(event.sentinel.source, WINDOWS_SECURITY_SOURCE);
    assert_eq!(event.sentinel.record_id, "1740");
    assert_eq!(
        event.timestamp,
        "2026-01-10T15:09:44.12Z".parse::<DateTime<Utc>>().unwrap()
    );
}

#[test]
fn maps_4663_access_flags_to_modifying_operations_in_precedence_order() {
    let delete = fixture("4663.xml")
        .replace("%%4417 %%4420", "%%4416 %%4425")
        .replace("0x12", "0x10000");
    let event = parse_event_xml(&delete, "lab-1").unwrap();
    assert_eq!(
        event.file.unwrap().operation,
        Some(sentinel_protocol::FileOperation::Delete)
    );

    let ownership = fixture("4663.xml")
        .replace("%%4417 %%4420", "%%4417 %%4428")
        .replace("0x12", "0x80000");
    let event = parse_event_xml(&ownership, "lab-1").unwrap();
    assert_eq!(
        event.file.unwrap().operation,
        Some(sentinel_protocol::FileOperation::Ownership)
    );

    let permissions = fixture("4663.xml")
        .replace("%%4417 %%4420", "%%4427")
        .replace("0x12", "0x40000");
    let event = parse_event_xml(&permissions, "lab-1").unwrap();
    assert_eq!(
        event.file.unwrap().operation,
        Some(sentinel_protocol::FileOperation::Permissions)
    );

    let read = fixture("4663.xml")
        .replace("%%4417 %%4420", "%%4416")
        .replace("0x12", "0x1");
    let event = parse_event_xml(&read, "lab-1").unwrap();
    assert_eq!(
        event.file.unwrap().operation,
        Some(sentinel_protocol::FileOperation::Read)
    );

    let other = fixture("4663.xml")
        .replace("%%4417 %%4420", "%%4429")
        .replace("0x12", "0x0");
    let event = parse_event_xml(&other, "lab-1").unwrap();
    assert_eq!(
        event.file.unwrap().operation,
        Some(sentinel_protocol::FileOperation::Other)
    );
}

#[test]
fn rejects_non_file_4663_objects_and_keeps_absent_file_fields_absent() {
    let registry = fixture("4663.xml").replace(
        "<Data Name=\"ObjectType\">File</Data>",
        "<Data Name=\"ObjectType\">Key</Data>",
    );
    assert_eq!(
        parse_event_xml(&registry, "lab-1").unwrap_err(),
        ParseError::UnsupportedObjectType("Key".to_string())
    );

    let sparse = fixture("4663.xml")
        .replace("C:\\Windows\\System32\\config\\SAM", "")
        .replace(
            "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "",
        )
        .replace(
            "<Data Name=\"ProcessId\">0x2a10</Data>",
            "<Data Name=\"ProcessId\">-</Data>",
        );
    let event = parse_event_xml(&sparse, "lab-1").unwrap();
    let file = event.file.unwrap();
    assert_eq!(file.path, None);
    assert_eq!(file.process_name, None);
    assert_eq!(file.pid, None);
    assert_eq!(
        file.operation,
        Some(sentinel_protocol::FileOperation::Write)
    );
}
