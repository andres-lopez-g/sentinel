//! Rendered Windows Event Log XML to the normalized v1 event.
//!
//! Values are looked up by `EventData/Data@Name`, never by message text or
//! field position, so fixture versions, extra fields and localized messages
//! do not change the mapping.

use std::collections::HashMap;
use std::net::IpAddr;

use chrono::{DateTime, Utc};
use quick_xml::events::{BytesStart, Event};
use quick_xml::reader::Reader;
use quick_xml::XmlVersion;
use uuid::Uuid;

use crate::error::ParseError;
use crate::model::{
    EventCategory, EventFields, EventKind, FileFields, FileOperation, HostFields, HostOs,
    LogonType, NormalizedEvent, OsType, Outcome, ProcessFields, SentinelFields, SourceFields,
    UserFields, PARSER_VERSION, SCHEMA_VERSION,
};
use crate::validation::{clean_optional, validate};

pub const WINDOWS_SECURITY_SOURCE: &str = "windows.security";

/// Namespace for deterministic event IDs derived from source identity.
///
/// The local profile has no server to allocate UUIDs. Deriving them from the
/// source generation and record ID keeps retries idempotent without making
/// the record number globally unique.
pub const SOURCE_NAMESPACE: Uuid = Uuid::from_u128(0x3f2b7c1d9a644e508b6d2f1c0a7e5d93);

pub fn parse_event_xml(xml: &str, source_generation: &str) -> Result<NormalizedEvent, ParseError> {
    if source_generation.trim().is_empty() {
        return Err(ParseError::MissingField("source_generation"));
    }

    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);

    let mut system: HashMap<String, String> = HashMap::new();
    let mut data: HashMap<String, String> = HashMap::new();
    let mut provider: Option<String> = None;
    let mut stack: Vec<String> = Vec::new();
    let mut data_name: Option<String> = None;
    let mut in_system = false;
    let mut in_event_data = false;
    let mut buf = Vec::new();

    loop {
        let event = reader.read_event_into(&mut buf).map_err(xml_error)?;
        match event {
            Event::Start(element) => {
                let name = local_name(element.name().as_ref());
                match name.as_str() {
                    "System" => in_system = true,
                    "EventData" | "UserData" => in_event_data = true,
                    "Provider" if in_system => {
                        provider = read_attribute(&element, "Name")?;
                    }
                    "TimeCreated" if in_system => {
                        if let Some(value) = read_attribute(&element, "SystemTime")? {
                            system.insert("SystemTime".to_string(), value);
                        }
                    }
                    "Data" if in_event_data => {
                        data_name = read_attribute(&element, "Name")?;
                    }
                    _ => {}
                }
                stack.push(name);
            }
            Event::Empty(element) => {
                let name = local_name(element.name().as_ref());
                match name.as_str() {
                    "Provider" if in_system => {
                        provider = read_attribute(&element, "Name")?;
                    }
                    "TimeCreated" if in_system => {
                        if let Some(value) = read_attribute(&element, "SystemTime")? {
                            system.insert("SystemTime".to_string(), value);
                        }
                    }
                    "Data" if in_event_data => {
                        if let Some(field) = read_attribute(&element, "Name")? {
                            data.insert(field, String::new());
                        }
                    }
                    _ => {}
                }
            }
            Event::Text(text) => {
                let value = text.xml10_content().into_owned();
                record_text(
                    &stack,
                    &value,
                    in_system,
                    in_event_data,
                    &data_name,
                    &mut system,
                    &mut data,
                );
            }
            Event::CData(text) => {
                let value = text.xml10_content().into_owned();
                record_text(
                    &stack,
                    &value,
                    in_system,
                    in_event_data,
                    &data_name,
                    &mut system,
                    &mut data,
                );
            }
            Event::End(element) => {
                let name = local_name(element.name().as_ref());
                match name.as_str() {
                    "Data" => data_name = None,
                    "System" => in_system = false,
                    "EventData" | "UserData" => in_event_data = false,
                    _ => {}
                }
                if stack
                    .last()
                    .map(|current| current == &name)
                    .unwrap_or(false)
                {
                    stack.pop();
                }
            }
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }

    if let Some(unclosed) = stack.last() {
        return Err(ParseError::Xml(format!("unclosed element: {unclosed}")));
    }

    let provider = provider.ok_or(ParseError::MissingField("Provider Name"))?;
    let code = required(&system, "EventID", "EventID")?;
    let record_id = required(&system, "EventRecordID", "EventRecordID")?;
    let computer = required(&system, "Computer", "Computer")?;
    let system_time = required(&system, "SystemTime", "TimeCreated@SystemTime")?;

    let outcome = match code.as_str() {
        "4624" | "4688" | "4663" => Outcome::Success,
        "4625" => Outcome::Failure,
        other => return Err(ParseError::UnsupportedCode(other.to_string())),
    };

    let id = Uuid::new_v5(
        &SOURCE_NAMESPACE,
        format!("{source_generation}:{record_id}").as_bytes(),
    );
    let timestamp = parse_windows_time(&system_time)?;
    let sentinel = SentinelFields {
        source: WINDOWS_SECURITY_SOURCE.to_string(),
        provider,
        record_id,
        source_generation: source_generation.trim().to_string(),
        parser_version: PARSER_VERSION.to_string(),
    };
    let host = HostFields {
        name: computer,
        os: HostOs {
            os_type: OsType::Windows,
        },
    };

    let event = if code == "4688" {
        let user_name = clean_optional(field(&data, "SubjectUserName")).map(str::to_string);
        let user_id = clean_optional(field(&data, "SubjectUserSid")).map(str::to_string);
        let executable = clean_optional(field(&data, "NewProcessName")).map(str::to_string);
        let name = executable
            .as_deref()
            .map(path_basename)
            .filter(|value| !value.is_empty())
            .map(str::to_string);
        let parent_name = clean_optional(field(&data, "ParentProcessName"))
            .map(path_basename)
            .filter(|value| !value.is_empty())
            .map(str::to_string);
        let process = ProcessFields {
            name,
            executable,
            command_line: clean_optional(field(&data, "CommandLine")).map(str::to_string),
            parent_name,
            pid: parse_process_id(clean_optional(field(&data, "NewProcessId")))?,
            elevated: parse_elevation(clean_optional(field(&data, "TokenElevationType"))),
            effective_user: None,
        };
        NormalizedEvent {
            schema_version: SCHEMA_VERSION,
            timestamp,
            event: EventFields {
                id,
                kind: EventKind::Event,
                category: vec![EventCategory::Process],
                code,
                outcome,
            },
            host,
            user: UserFields {
                name: user_name,
                id: user_id,
            },
            source: SourceFields::default(),
            process: Some(process),
            file: None,
            sentinel,
        }
    } else if code == "4663" {
        parse_file_event(id, timestamp, code, host, data, sentinel)?
    } else {
        let user_name = clean_optional(field(&data, "TargetUserName")).map(str::to_string);
        let user_id =
            clean_optional(field(&data, "TargetUserSid").or_else(|| field(&data, "TargetSid")))
                .map(str::to_string);
        let ip = clean_optional(field(&data, "IpAddress"))
            .and_then(|value| value.parse::<IpAddr>().ok());
        let logon_type = match clean_optional(field(&data, "LogonType")) {
            Some(value) => Some(
                value
                    .parse::<i32>()
                    .map(LogonType::new)
                    .map_err(|_| ParseError::InvalidLogonType(value.to_string()))?,
            ),
            None => None,
        };
        NormalizedEvent {
            schema_version: SCHEMA_VERSION,
            timestamp,
            event: EventFields {
                id,
                kind: EventKind::Event,
                category: vec![EventCategory::Authentication],
                code,
                outcome,
            },
            host,
            user: UserFields {
                name: user_name,
                id: user_id,
            },
            source: SourceFields { ip, logon_type },
            process: None,
            file: None,
            sentinel,
        }
    };

    validate(&event)?;
    Ok(event)
}

/// Build a normalized `file` event from Windows Security 4663 (an attempt
/// was made to access an object). Only file-system objects are admitted;
/// registry, process and other object types return an unsupported error.
fn parse_file_event(
    id: Uuid,
    timestamp: DateTime<Utc>,
    code: String,
    host: HostFields,
    data: HashMap<String, String>,
    sentinel: SentinelFields,
) -> Result<NormalizedEvent, ParseError> {
    if let Some(object_type) = clean_optional(field(&data, "ObjectType")) {
        if !object_type.eq_ignore_ascii_case("file")
            && !object_type.eq_ignore_ascii_case("directory")
        {
            return Err(ParseError::UnsupportedObjectType(object_type.to_string()));
        }
    }
    let user_name = clean_optional(field(&data, "SubjectUserName")).map(str::to_string);
    let user_id = clean_optional(field(&data, "SubjectUserSid")).map(str::to_string);
    let path = clean_optional(field(&data, "ObjectName")).map(str::to_string);
    let operation = parse_file_operation(
        clean_optional(field(&data, "AccessList")),
        clean_optional(field(&data, "AccessMask")),
    );
    let process_name = clean_optional(field(&data, "ProcessName"))
        .map(path_basename)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let pid = parse_process_id(clean_optional(field(&data, "ProcessId")))?;
    let file = FileFields {
        path,
        operation: Some(operation),
        process_name,
        pid,
    };
    Ok(NormalizedEvent {
        schema_version: SCHEMA_VERSION,
        timestamp,
        event: EventFields {
            id,
            kind: EventKind::Event,
            category: vec![EventCategory::File],
            code,
            outcome: Outcome::Success,
        },
        host,
        user: UserFields {
            name: user_name,
            id: user_id,
        },
        source: SourceFields::default(),
        process: None,
        file: Some(file),
        sentinel,
    })
}

#[derive(Default)]
struct AccessFlags {
    read: bool,
    write: bool,
    delete: bool,
    permissions: bool,
    ownership: bool,
}

/// Map the 4663 `AccessList` tokens and `AccessMask` bit field to a coarse
/// normalized file operation. Modifying operations take precedence over
/// reads so a combined read/write access is never downgraded to a read.
fn parse_file_operation(access_list: Option<&str>, access_mask: Option<&str>) -> FileOperation {
    let mut flags = AccessFlags::default();
    if let Some(list) = access_list {
        for token in list
            .split(|character: char| character.is_whitespace() || character == ',')
            .filter(|token| !token.is_empty())
        {
            match token.to_ascii_lowercase().as_str() {
                "%%4416" | "readdata" | "read_data" | "read" => flags.read = true,
                "%%4417" | "writedata" | "write_data" | "write" => flags.write = true,
                "%%4418" | "appenddata" | "append_data" => flags.write = true,
                "%%4419" | "readextendedattributes" | "read_extended_attributes" => {
                    flags.read = true;
                }
                "%%4420" | "writeextendedattributes" | "write_extended_attributes" => {
                    flags.write = true;
                }
                "%%4421" | "execute" | "executetraverse" | "execute_traverse" => {
                    flags.read = true;
                }
                "%%4422" | "deletechild" | "delete_child" => flags.delete = true,
                "%%4423" | "readattributes" | "read_attributes" => flags.read = true,
                "%%4424" | "writeattributes" | "write_attributes" => flags.write = true,
                "%%4425" | "delete" => flags.delete = true,
                "%%4426" | "readcontrol" | "read_control" => flags.read = true,
                "%%4427" | "writedac" | "write_dac" | "changepersmissions"
                | "change_permissions" => flags.permissions = true,
                "%%4428" | "writeowner" | "write_owner" | "takeownership" | "take_ownership" => {
                    flags.ownership = true;
                }
                "%%4432" | "genericall" | "generic_all" => {
                    flags.write = true;
                    flags.delete = true;
                    flags.permissions = true;
                    flags.ownership = true;
                }
                "%%4433" | "genericexecute" | "generic_execute" => flags.read = true,
                "%%4434" | "genericwrite" | "generic_write" => flags.write = true,
                "%%4435" | "genericread" | "generic_read" => flags.read = true,
                _ => {}
            }
        }
    }
    if let Some(mask) = access_mask.and_then(parse_access_mask) {
        const DELETE: u32 = 0x0001_0000;
        const READ_CONTROL: u32 = 0x0002_0000;
        const WRITE_DAC: u32 = 0x0004_0000;
        const WRITE_OWNER: u32 = 0x0008_0000;
        const FILE_READ_DATA: u32 = 0x0001;
        const FILE_WRITE_DATA: u32 = 0x0002;
        const FILE_APPEND_DATA: u32 = 0x0004;
        const FILE_READ_EA: u32 = 0x0008;
        const FILE_WRITE_EA: u32 = 0x0010;
        const FILE_EXECUTE: u32 = 0x0020;
        const FILE_DELETE_CHILD: u32 = 0x0040;
        const FILE_READ_ATTRIBUTES: u32 = 0x0080;
        const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
        const ACCESS_SYSTEM_SECURITY: u32 = 0x0100_0000;
        const GENERIC_ALL: u32 = 0x1000_0000;
        const GENERIC_EXECUTE: u32 = 0x2000_0000;
        const GENERIC_WRITE: u32 = 0x4000_0000;
        const GENERIC_READ: u32 = 0x8000_0000;
        if mask & (DELETE | FILE_DELETE_CHILD) != 0 {
            flags.delete = true;
        }
        if mask & WRITE_OWNER != 0 {
            flags.ownership = true;
        }
        if mask & (WRITE_DAC | ACCESS_SYSTEM_SECURITY) != 0 {
            flags.permissions = true;
        }
        if mask
            & (FILE_WRITE_DATA
                | FILE_APPEND_DATA
                | FILE_WRITE_EA
                | FILE_WRITE_ATTRIBUTES
                | GENERIC_WRITE
                | GENERIC_ALL)
            != 0
        {
            flags.write = true;
        }
        if mask
            & (FILE_READ_DATA
                | FILE_READ_EA
                | FILE_EXECUTE
                | FILE_READ_ATTRIBUTES
                | READ_CONTROL
                | GENERIC_READ
                | GENERIC_EXECUTE)
            != 0
        {
            flags.read = true;
        }
        if mask & GENERIC_ALL != 0 {
            flags.delete = true;
            flags.permissions = true;
            flags.ownership = true;
        }
    }
    if flags.delete {
        FileOperation::Delete
    } else if flags.ownership {
        FileOperation::Ownership
    } else if flags.permissions {
        FileOperation::Permissions
    } else if flags.write {
        FileOperation::Write
    } else if flags.read {
        FileOperation::Read
    } else {
        FileOperation::Other
    }
}

fn parse_access_mask(value: &str) -> Option<u32> {
    let value = value.trim();
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).ok()
    } else {
        value.parse::<u32>().ok()
    }
}

/// Basename of a Windows or Unix path, trimmed. Used for `process.name` and
/// `process.parent_name`; the full path stays in `process.executable`.
fn path_basename(value: &str) -> &str {
    value.trim().rsplit(['/', '\\']).next().unwrap_or("").trim()
}

/// Parse the hexadecimal `NewProcessId` reported by 4688. Placeholder values
/// are already absent; an unprefixed number is accepted as decimal.
fn parse_process_id(value: Option<&str>) -> Result<Option<u32>, ParseError> {
    let Some(value) = value else {
        return Ok(None);
    };
    let parsed = match value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        Some(hex) => u32::from_str_radix(hex, 16),
        None => value.parse::<u32>(),
    };
    parsed
        .map(Some)
        .map_err(|_| ParseError::InvalidProcessId(value.to_string()))
}

/// Map `TokenElevationType` to the normalized `process.elevated` flag.
/// `%%1937` (full token) is elevated; `%%1936` (default) and `%%1938`
/// (limited/filtered token) are not. Unknown or absent values stay unknown.
fn parse_elevation(value: Option<&str>) -> Option<bool> {
    match value? {
        "%%1937" | "TokenElevationTypeFull" => Some(true),
        "%%1936" | "TokenElevationTypeDefault" | "%%1938" | "TokenElevationTypeLimited" => {
            Some(false)
        }
        _ => None,
    }
}

fn xml_error(error: impl std::fmt::Display) -> ParseError {
    ParseError::Xml(error.to_string())
}

fn local_name(name: &str) -> String {
    name.rsplit(':').next().unwrap_or(name).to_string()
}

fn read_attribute(element: &BytesStart<'_>, key: &str) -> Result<Option<String>, ParseError> {
    match element.try_get_attribute(key).map_err(xml_error)? {
        Some(attribute) => Ok(Some(
            attribute
                .normalized_value(XmlVersion::Implicit1_0)
                .map_err(xml_error)?
                .into_owned(),
        )),
        None => Ok(None),
    }
}

#[allow(clippy::too_many_arguments)]
fn record_text(
    stack: &[String],
    value: &str,
    in_system: bool,
    in_event_data: bool,
    data_name: &Option<String>,
    system: &mut HashMap<String, String>,
    data: &mut HashMap<String, String>,
) {
    let Some(current) = stack.last() else {
        return;
    };
    if current == "Data" && in_event_data {
        if let Some(field) = data_name {
            data.insert(field.clone(), value.to_string());
        }
    } else if in_system
        && matches!(
            current.as_str(),
            "EventID" | "EventRecordID" | "Computer" | "Channel" | "Version"
        )
    {
        system.insert(current.clone(), value.to_string());
    }
}

fn required(
    map: &HashMap<String, String>,
    key: &str,
    field: &'static str,
) -> Result<String, ParseError> {
    map.get(key)
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .ok_or(ParseError::MissingField(field))
}

fn field<'a>(map: &'a HashMap<String, String>, key: &str) -> Option<&'a str> {
    map.get(key).map(String::as_str)
}

fn parse_windows_time(value: &str) -> Result<DateTime<Utc>, ParseError> {
    let value = value.trim();
    DateTime::parse_from_rfc3339(value)
        .or_else(|_| DateTime::parse_from_rfc3339(&truncate_fraction(value)))
        .map(|moment| moment.with_timezone(&Utc))
        .map_err(|_| ParseError::InvalidTimestamp(value.to_string()))
}

/// Windows writes seven fractional digits; RFC 3339 parsers accept at most
/// nine, but malformed or longer fractions need a bounded retry.
fn truncate_fraction(value: &str) -> String {
    let Some(dot) = value.find('.') else {
        return value.to_string();
    };
    let (head, tail) = value.split_at(dot + 1);
    let fraction: String = tail
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .take(9)
        .collect();
    let suffix: String = tail.chars().skip_while(|c| c.is_ascii_digit()).collect();
    format!("{head}{fraction}{suffix}")
}
