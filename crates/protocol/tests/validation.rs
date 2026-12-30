use sentinel_protocol::validation::{clean_optional, validate, Limit};
use sentinel_protocol::{
    parse_event_xml, FileFields, FileOperation, ParseError, ProcessFields, ValidationError,
};

fn event() -> sentinel_protocol::NormalizedEvent {
    let xml = std::fs::read_to_string(format!(
        "{}/tests/fixtures/4624.xml",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    parse_event_xml(&xml, "lab-1").unwrap()
}

#[test]
fn admits_a_valid_normalized_event() {
    assert_eq!(validate(&event()), Ok(()));
}

#[test]
fn rejects_invalid_envelopes() {
    let mut bad = event();
    bad.schema_version = 2;
    assert_eq!(validate(&bad), Err(ValidationError::SchemaVersion(2)));

    let mut bad = event();
    bad.event.id = uuid::Uuid::nil();
    assert_eq!(validate(&bad), Err(ValidationError::NilEventId));

    let mut bad = event();
    bad.event.code.clear();
    assert_eq!(
        validate(&bad),
        Err(ValidationError::MissingField("event.code"))
    );

    let mut bad = event();
    bad.event.code = "46x4".to_string();
    assert_eq!(validate(&bad), Err(ValidationError::NonNumericCode));

    let mut bad = event();
    bad.event.category.clear();
    assert_eq!(validate(&bad), Err(ValidationError::MissingCategory));

    let mut bad = event();
    bad.user.name = Some("x".repeat(Limit::MaxStringBytes as usize + 1));
    assert_eq!(
        validate(&bad),
        Err(ValidationError::TooLong {
            field: "user.name",
            limit: Limit::MaxStringBytes as usize
        })
    );

    let mut bad = event();
    bad.sentinel.source_generation.clear();
    assert_eq!(
        validate(&bad),
        Err(ValidationError::MissingField("sentinel.source_generation"))
    );
}

#[test]
fn placeholders_are_not_values() {
    assert_eq!(clean_optional(Some(" - ")), None);
    assert_eq!(clean_optional(Some("")), None);
    assert_eq!(clean_optional(Some("N/A")), None);
    assert_eq!(clean_optional(None), None);
    assert_eq!(clean_optional(Some(" sample ")), Some("sample"));
}

#[test]
fn validation_errors_reach_the_parser_as_a_wrapped_error() {
    let xml = std::fs::read_to_string(format!(
        "{}/tests/fixtures/4624.xml",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let long_name = "a".repeat(Limit::MaxStringBytes as usize + 1);
    let changed = xml.replace(">sample-user<", format!(">{long_name}<").as_str());
    assert!(matches!(
        parse_event_xml(&changed, "lab-1").unwrap_err(),
        ParseError::Validation(ValidationError::TooLong { .. })
    ));
}

#[test]
fn process_category_events_validate_and_process_limits_hold() {
    let mut process_event = event();
    process_event.event.category = vec![
        sentinel_protocol::EventCategory::Process,
        sentinel_protocol::EventCategory::Authentication,
    ];
    process_event.process = Some(ProcessFields {
        name: Some("systemctl".to_string()),
        executable: Some("/usr/bin/systemctl".to_string()),
        command_line: Some("/usr/bin/systemctl restart nginx".to_string()),
        parent_name: None,
        pid: Some(123),
        elevated: Some(true),
        effective_user: Some("root".to_string()),
    });
    assert_eq!(validate(&process_event), Ok(()));

    let mut process_only = process_event.clone();
    process_only.event.category = vec![sentinel_protocol::EventCategory::Process];
    assert_eq!(validate(&process_only), Ok(()));

    let mut unknown_category = process_event.clone();
    unknown_category.event.category = vec![sentinel_protocol::EventCategory::Authentication];
    assert_eq!(
        validate(&unknown_category),
        Err(ValidationError::MissingCategory)
    );

    let mut long_command = process_event.clone();
    long_command.process.as_mut().unwrap().command_line =
        Some("a".repeat(Limit::MaxStringBytes as usize + 1));
    assert_eq!(
        validate(&long_command),
        Err(ValidationError::TooLong {
            field: "process.command_line",
            limit: Limit::MaxStringBytes as usize
        })
    );

    let mut placeholder = process_event.clone();
    placeholder.process.as_mut().unwrap().name = Some("-".to_string());
    assert_eq!(
        validate(&placeholder),
        Err(ValidationError::Placeholder {
            field: "process.name"
        })
    );

    let mut empty_category = process_event;
    empty_category.event.category.clear();
    assert_eq!(
        validate(&empty_category),
        Err(ValidationError::MissingCategory)
    );
}

#[test]
fn file_category_events_validate_and_file_limits_hold() {
    let mut file_event = event();
    file_event.event.category = vec![sentinel_protocol::EventCategory::File];
    file_event.file = Some(FileFields {
        path: Some("C:\\Windows\\System32\\config\\SAM".to_string()),
        operation: Some(FileOperation::Write),
        process_name: Some("powershell.exe".to_string()),
        pid: Some(10768),
    });
    assert_eq!(validate(&file_event), Ok(()));

    let mut without_file = file_event.clone();
    without_file.file = None;
    assert_eq!(
        validate(&without_file),
        Err(ValidationError::MissingField("file"))
    );

    let mut wrong_category = file_event.clone();
    wrong_category.event.category = vec![sentinel_protocol::EventCategory::Authentication];
    assert_eq!(
        validate(&wrong_category),
        Err(ValidationError::MissingCategory)
    );

    let mut long_path = file_event.clone();
    long_path.file.as_mut().unwrap().path = Some("a".repeat(Limit::MaxStringBytes as usize + 1));
    assert_eq!(
        validate(&long_path),
        Err(ValidationError::TooLong {
            field: "file.path",
            limit: Limit::MaxStringBytes as usize
        })
    );

    let mut placeholder = file_event;
    placeholder.file.as_mut().unwrap().process_name = Some("-".to_string());
    assert_eq!(
        validate(&placeholder),
        Err(ValidationError::Placeholder {
            field: "file.process_name"
        })
    );
}
