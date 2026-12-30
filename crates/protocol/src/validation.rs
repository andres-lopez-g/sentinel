//! Admission rules for normalized events.
//!
//! These rules are deliberately independent of any parser. A record created
//! by a fixture, a Windows source or a future Linux source must satisfy the
//! same contract before it can be stored.

use crate::error::ValidationError;
use crate::model::{EventCategory, NormalizedEvent, SCHEMA_VERSION};

/// Contract limits shared by validation and the HTTP batch rules.
pub enum Limit {
    MaxStringBytes = 2048,
    MaxCategories = 8,
}

pub fn validate(event: &NormalizedEvent) -> Result<(), ValidationError> {
    if event.schema_version != SCHEMA_VERSION {
        return Err(ValidationError::SchemaVersion(event.schema_version));
    }
    if event.event.id.is_nil() {
        return Err(ValidationError::NilEventId);
    }
    required("event.code", &event.event.code)?;
    bounded("event.code", &event.event.code)?;
    if !event.event.code.chars().all(|c| c.is_ascii_digit()) {
        return Err(ValidationError::NonNumericCode);
    }
    if event.event.category.is_empty()
        || !(event
            .event
            .category
            .contains(&EventCategory::Authentication)
            || event.event.category.contains(&EventCategory::Process)
            || event.event.category.contains(&EventCategory::File))
    {
        return Err(ValidationError::MissingCategory);
    }
    if event.process.is_some() && !event.event.category.contains(&EventCategory::Process) {
        return Err(ValidationError::MissingCategory);
    }
    if event.event.category.contains(&EventCategory::File) && event.file.is_none() {
        return Err(ValidationError::MissingField("file"));
    }
    if event.file.is_some() && !event.event.category.contains(&EventCategory::File) {
        return Err(ValidationError::MissingCategory);
    }
    if event.event.category.len() > Limit::MaxCategories as usize {
        return Err(ValidationError::TooManyCategories);
    }

    bounded("host.name", &event.host.name)?;
    if let Some(name) = &event.user.name {
        bounded("user.name", name)?;
        if clean_optional(Some(name)).is_none() {
            return Err(ValidationError::Placeholder { field: "user.name" });
        }
    }
    if let Some(id) = &event.user.id {
        bounded("user.id", id)?;
    }
    if let Some(process) = &event.process {
        validate_optional_string("process.name", process.name.as_deref())?;
        validate_optional_string("process.executable", process.executable.as_deref())?;
        validate_optional_string("process.command_line", process.command_line.as_deref())?;
        validate_optional_string("process.parent_name", process.parent_name.as_deref())?;
        validate_optional_string("process.effective_user", process.effective_user.as_deref())?;
    }
    if let Some(file) = &event.file {
        validate_optional_string("file.path", file.path.as_deref())?;
        validate_optional_string("file.process_name", file.process_name.as_deref())?;
    }

    required("sentinel.source", &event.sentinel.source)?;
    required("sentinel.provider", &event.sentinel.provider)?;
    required("sentinel.record_id", &event.sentinel.record_id)?;
    required(
        "sentinel.source_generation",
        &event.sentinel.source_generation,
    )?;
    required("sentinel.parser_version", &event.sentinel.parser_version)?;
    bounded("sentinel.source", &event.sentinel.source)?;
    bounded("sentinel.provider", &event.sentinel.provider)?;
    bounded("sentinel.record_id", &event.sentinel.record_id)?;
    bounded(
        "sentinel.source_generation",
        &event.sentinel.source_generation,
    )?;
    bounded("sentinel.parser_version", &event.sentinel.parser_version)?;

    Ok(())
}

fn required(field: &'static str, value: &str) -> Result<(), ValidationError> {
    if value.trim().is_empty() {
        Err(ValidationError::MissingField(field))
    } else {
        Ok(())
    }
}

fn bounded(field: &'static str, value: &str) -> Result<(), ValidationError> {
    let limit = Limit::MaxStringBytes as usize;
    if value.len() > limit {
        Err(ValidationError::TooLong { field, limit })
    } else {
        Ok(())
    }
}

fn validate_optional_string(
    field: &'static str,
    value: Option<&str>,
) -> Result<(), ValidationError> {
    if let Some(value) = value {
        bounded(field, value)?;
        if clean_optional(Some(value)).is_none() {
            return Err(ValidationError::Placeholder { field });
        }
    }
    Ok(())
}

/// Windows uses `-` for absent optional fields; these must stay absent rather
/// than becoming string values in the normalized record.
pub fn clean_optional(value: Option<&str>) -> Option<&str> {
    value
        .map(str::trim)
        .filter(|v| !v.is_empty() && !matches!(*v, "-" | "N/A" | "(null)" | "null"))
}
