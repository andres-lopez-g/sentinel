//! Rule evaluation and incident workflow persisted in the local SQLite file.
//!
//! Evaluation runs inside the `admit_with_bookmark` transaction so a fact and
//! any resulting alert/incident linkage commit together. Alerts carry a
//! deterministic fingerprint (rule version plus triggering record), making
//! duplicate admission and late re-evaluation idempotent.

use chrono::{DateTime, Duration, Utc};
use rusqlite::{params, OptionalExtension, Transaction};
use sentinel_detection::{
    alert_fingerprint, file_alert_fingerprint, match_auth_burst_then_success,
    match_auth_failure_burst, match_elevation_to_protected_file, match_protected_file_change,
    match_sensitive_execution, score_auth_burst, score_auth_failure_burst,
    score_protected_file_change, score_sensitive_execution, sensitive_alert_fingerprint,
    AuthFailureBurstMatch, ElevationFileMatch, FileObservation, LogonObservation,
    ProcessObservation, ProtectedFileMatch, RiskBreakdown, RiskLevel, RuleDefinition,
    BURST_WINDOW_MINUTES, FAILURE_BURST_WINDOW_MINUTES, FILE_CHAIN_WINDOW_MINUTES,
    FOLLOWUP_WINDOW_MINUTES,
};
use sentinel_protocol::{EventCategory, NormalizedEvent, Outcome};
use serde::{Deserialize, Serialize};

use crate::error::StoreError;
use crate::store::{audit, format_time, parse_row_time, Store};

const GROUPING_GAP_MINUTES: i64 = 30;
const MAX_NOTE_CHARS: usize = 4_000;
const MAX_ACTOR_CHARS: usize = 200;

/// Lifecycle of an incident.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentStatus {
    Open,
    Investigating,
    Resolved,
    Closed,
}

impl IncidentStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Investigating => "investigating",
            Self::Resolved => "resolved",
            Self::Closed => "closed",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "open" => Some(Self::Open),
            "investigating" => Some(Self::Investigating),
            "resolved" => Some(Self::Resolved),
            "closed" => Some(Self::Closed),
            _ => None,
        }
    }
}

/// Alert recorded for one rule match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alert {
    pub id: i64,
    pub fingerprint: String,
    pub rule_id: String,
    pub rule_version: String,
    pub rule_family: String,
    pub host: String,
    pub account: String,
    pub source_ip: String,
    pub trigger_generation: String,
    pub trigger_record_id: String,
    pub incident_id: i64,
    pub risk_score: u8,
    pub risk_level: RiskLevel,
    pub score: RiskBreakdown,
    pub matched_count: i64,
    pub window_start: DateTime<Utc>,
    pub window_end: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

/// Link from an alert to one retained event identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertEvidence {
    pub alert_id: i64,
    pub generation: String,
    pub record_id: String,
    /// `trigger` for the successful logon, `failure` for burst evidence.
    pub role: String,
    pub occurred_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertDetail {
    #[serde(flatten)]
    pub alert: Alert,
    pub evidence: Vec<AlertEvidence>,
}

/// Aggregated investigation case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Incident {
    pub id: i64,
    pub rule_family: String,
    pub host: String,
    pub account: String,
    pub status: IncidentStatus,
    pub severity: RiskLevel,
    pub risk_score: u8,
    pub revision: i64,
    pub alert_count: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Append-only investigation history entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseEntry {
    pub id: i64,
    pub incident_id: i64,
    pub at: DateTime<Utc>,
    pub kind: String,
    pub actor: String,
    pub body: Option<String>,
    pub alert_id: Option<i64>,
    pub old_value: Option<String>,
    pub new_value: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentDetail {
    pub incident: Incident,
    pub alerts: Vec<AlertDetail>,
    pub timeline: Vec<CaseEntry>,
}

/// New maintenance exclusion for a rule scope, or for all hosts/accounts when
/// the optional scope fields are absent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewSuppression {
    pub rule_id: String,
    pub host: Option<String>,
    pub account: Option<String>,
    pub reason: String,
    pub created_by: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Suppression {
    pub id: i64,
    pub rule_id: String,
    pub host: Option<String>,
    pub account: Option<String>,
    pub reason: String,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub active: bool,
}

/// Evaluate newly admitted events. Successful process executions are matched
/// against the sensitive-command list before the logon path because process
/// events carry no source IP. Success logons trigger a match; failure logons
/// re-evaluate later successes in their window for out-of-order arrival,
/// evaluate the sustained failure-burst rule for the new failure, and
/// re-evaluate later failure triggers within five minutes for out-of-order
/// arrival. Windows `4624`/`4625` and Linux SSH `1001`/`1002` share both
/// authentication rules.
pub(crate) fn evaluate_event(
    transaction: &Transaction<'_>,
    event: &NormalizedEvent,
    received_at: DateTime<Utc>,
) -> Result<(), StoreError> {
    evaluate_sensitive_execution(transaction, event, received_at)?;
    if event.event.category.contains(&EventCategory::Process)
        && event.event.outcome == Outcome::Success
    {
        evaluate_later_file_events(transaction, event, received_at)?;
    }
    evaluate_file_event(transaction, event, received_at)?;
    let Some(observation) = observation_from_event(event) else {
        return Ok(());
    };
    match (event.event.code.as_str(), event.event.outcome) {
        ("4624" | "1001", Outcome::Success) => {
            evaluate_success(transaction, &observation, received_at)
        }
        ("4625" | "1002", Outcome::Failure) => {
            let horizon = observation.occurred_at
                + Duration::minutes(BURST_WINDOW_MINUTES + FOLLOWUP_WINDOW_MINUTES);
            let successes = load_successes(transaction, &observation, horizon)?;
            for success in successes {
                evaluate_success(transaction, &success, received_at)?;
            }
            evaluate_failure_burst_trigger(transaction, &observation, received_at)?;
            let burst_horizon =
                observation.occurred_at + Duration::minutes(FAILURE_BURST_WINDOW_MINUTES);
            let later_triggers =
                load_later_failure_triggers(transaction, &observation, burst_horizon)?;
            for trigger in later_triggers {
                evaluate_failure_burst_trigger(transaction, &trigger, received_at)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Basename of a path using both Unix and Windows separators, trimmed.
fn executable_basename(value: &str) -> &str {
    value.trim().rsplit(['/', '\\']).next().unwrap_or("").trim()
}

/// Build a typed process observation from a successful process event with a
/// usable host, account and process name. Executable is used as the process
/// name fallback when `name` is absent.
fn process_observation_from_event(event: &NormalizedEvent) -> Option<ProcessObservation> {
    if !event.event.category.contains(&EventCategory::Process)
        || event.event.outcome != Outcome::Success
    {
        return None;
    }
    let process = event.process.as_ref()?;
    let host = event.host.name.trim();
    let account = event
        .user
        .name
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())?;
    if host.is_empty() {
        return None;
    }
    let process_name = process
        .name
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .or_else(|| {
            process
                .executable
                .as_deref()
                .map(executable_basename)
                .filter(|value| !value.is_empty())
                .map(str::to_string)
        })?;
    Some(ProcessObservation {
        generation: event.sentinel.source_generation.clone(),
        record_id: event.sentinel.record_id.clone(),
        host: host.to_string(),
        account: account.to_string(),
        process_name,
        pid: process.pid,
        source_ip: event.source.ip.map(|ip| ip.to_string()),
        effective_user: process.effective_user.clone(),
        elevated: process.elevated,
        occurred_at: event.timestamp,
    })
}

/// Evaluate a successful process execution against the sensitive-command rule.
/// Logons and events without a usable host, account or process name are
/// ignored. Process events have no source IP, which is allowed by this rule.
fn evaluate_sensitive_execution(
    transaction: &Transaction<'_>,
    event: &NormalizedEvent,
    received_at: DateTime<Utc>,
) -> Result<(), StoreError> {
    let Some(observation) = process_observation_from_event(event) else {
        return Ok(());
    };
    let Some(matched) = match_sensitive_execution(&observation) else {
        return Ok(());
    };
    let fingerprint = sensitive_alert_fingerprint(&matched.rule, &matched.observation);
    if existing_alert_id(transaction, &fingerprint)?.is_some() {
        return Ok(());
    }
    if is_suppressed(
        transaction,
        matched.rule.id,
        &matched.observation.host,
        &matched.observation.account,
        received_at,
    )? {
        if !suppression_audit_exists(transaction, &fingerprint)? {
            audit(transaction, received_at, "alert_suppressed", &fingerprint)?;
        }
        return Ok(());
    }

    let score = score_sensitive_execution(matched.elevated, 0);
    let incident_id = group_or_create_incident(
        transaction,
        &matched.rule,
        &matched.observation.host,
        &matched.observation.account,
        score,
        received_at,
    )?;
    // Process events carry no source IP; the alert schema stores an empty
    // string for absent IPs instead of a placeholder.
    let source_ip = matched.observation.source_ip.clone().unwrap_or_default();
    transaction.execute(
        "INSERT INTO alert (
            fingerprint, rule_id, rule_version, rule_family, host, account,
            source_ip, trigger_generation, trigger_record_id, incident_id,
            risk_score, risk_level, score_json, matched_count,
            window_start, window_end, created_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
        params![
            fingerprint,
            matched.rule.id,
            matched.rule.version,
            matched.rule.family,
            matched.observation.host,
            matched.observation.account,
            source_ip,
            matched.observation.generation,
            matched.observation.record_id,
            incident_id,
            score.total,
            risk_level_name(score.level),
            serde_json::to_string(&score)?,
            1_i64,
            format_time(matched.observation.occurred_at),
            format_time(matched.observation.occurred_at),
            format_time(received_at),
        ],
    )?;
    let alert_id = transaction.last_insert_rowid();
    insert_evidence(
        transaction,
        alert_id,
        &matched.observation.generation,
        &matched.observation.record_id,
        "trigger",
        matched.observation.occurred_at,
    )?;
    let body = format!(
        "{} v{} · score {} ({})",
        matched.rule.id,
        matched.rule.version,
        score.total,
        risk_level_name(score.level)
    );
    transaction.execute(
        "INSERT INTO case_entry (incident_id, at, kind, actor, body, alert_id)
         VALUES (?1, ?2, 'alert', 'system', ?3, ?4)",
        params![incident_id, format_time(received_at), body, alert_id],
    )?;
    audit(transaction, received_at, "alert_created", &fingerprint)?;
    Ok(())
}

/// Build a typed file observation from a successful file event with a
/// usable host, account, path and operation.
fn file_observation_from_event(event: &NormalizedEvent) -> Option<FileObservation> {
    if !event.event.category.contains(&EventCategory::File)
        || event.event.outcome != Outcome::Success
    {
        return None;
    }
    let file = event.file.as_ref()?;
    let host = event.host.name.trim();
    let account = event
        .user
        .name
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())?;
    let path = file
        .path
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())?;
    let operation = file.operation?;
    if host.is_empty() {
        return None;
    }
    Some(FileObservation {
        generation: event.sentinel.source_generation.clone(),
        record_id: event.sentinel.record_id.clone(),
        host: host.to_string(),
        account: account.to_string(),
        path: path.to_string(),
        operation,
        process_name: file
            .process_name
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string),
        pid: file.pid,
        occurred_at: event.timestamp,
    })
}

/// Evaluate a successful file event against the protected-file rules.
/// Standalone changes are recorded first; when a preceding elevated process
/// is attributable the chain rule is recorded too, in the same incident.
fn evaluate_file_event(
    transaction: &Transaction<'_>,
    event: &NormalizedEvent,
    received_at: DateTime<Utc>,
) -> Result<(), StoreError> {
    let Some(observation) = file_observation_from_event(event) else {
        return Ok(());
    };
    let Some(protected) = match_protected_file_change(&observation) else {
        return Ok(());
    };
    emit_protected_file_alert(transaction, &protected, received_at)?;
    let precursors = load_precursor_processes(transaction, &observation)?;
    if let Some(chain) = match_elevation_to_protected_file(&observation, &precursors) {
        emit_elevation_file_alert(transaction, &chain, received_at)?;
    }
    Ok(())
}

fn emit_protected_file_alert(
    transaction: &Transaction<'_>,
    matched: &ProtectedFileMatch,
    received_at: DateTime<Utc>,
) -> Result<(), StoreError> {
    let fingerprint = file_alert_fingerprint(&matched.rule, &matched.observation);
    if existing_alert_id(transaction, &fingerprint)?.is_some() {
        return Ok(());
    }
    if is_suppressed(
        transaction,
        matched.rule.id,
        &matched.observation.host,
        &matched.observation.account,
        received_at,
    )? {
        if !suppression_audit_exists(transaction, &fingerprint)? {
            audit(transaction, received_at, "alert_suppressed", &fingerprint)?;
        }
        return Ok(());
    }

    let score = score_protected_file_change(false, 0);
    let incident_id = group_or_create_incident(
        transaction,
        &matched.rule,
        &matched.observation.host,
        &matched.observation.account,
        score,
        received_at,
    )?;
    transaction.execute(
        "INSERT INTO alert (
            fingerprint, rule_id, rule_version, rule_family, host, account,
            source_ip, trigger_generation, trigger_record_id, incident_id,
            risk_score, risk_level, score_json, matched_count,
            window_start, window_end, created_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
        params![
            fingerprint,
            matched.rule.id,
            matched.rule.version,
            matched.rule.family,
            matched.observation.host,
            matched.observation.account,
            "",
            matched.observation.generation,
            matched.observation.record_id,
            incident_id,
            score.total,
            risk_level_name(score.level),
            serde_json::to_string(&score)?,
            1_i64,
            format_time(matched.observation.occurred_at),
            format_time(matched.observation.occurred_at),
            format_time(received_at),
        ],
    )?;
    let alert_id = transaction.last_insert_rowid();
    insert_evidence(
        transaction,
        alert_id,
        &matched.observation.generation,
        &matched.observation.record_id,
        "trigger",
        matched.observation.occurred_at,
    )?;
    let body = format!(
        "{} v{} · score {} ({})",
        matched.rule.id,
        matched.rule.version,
        score.total,
        risk_level_name(score.level)
    );
    transaction.execute(
        "INSERT INTO case_entry (incident_id, at, kind, actor, body, alert_id)
         VALUES (?1, ?2, 'alert', 'system', ?3, ?4)",
        params![incident_id, format_time(received_at), body, alert_id],
    )?;
    audit(transaction, received_at, "alert_created", &fingerprint)?;
    Ok(())
}

fn emit_elevation_file_alert(
    transaction: &Transaction<'_>,
    matched: &ElevationFileMatch,
    received_at: DateTime<Utc>,
) -> Result<(), StoreError> {
    let fingerprint = file_alert_fingerprint(&matched.rule, &matched.file);
    if let Some(alert_id) = existing_alert_id(transaction, &fingerprint)? {
        insert_evidence(
            transaction,
            alert_id,
            &matched.file.generation,
            &matched.file.record_id,
            "trigger",
            matched.file.occurred_at,
        )?;
        insert_evidence(
            transaction,
            alert_id,
            &matched.precursor.generation,
            &matched.precursor.record_id,
            "precursor",
            matched.precursor.occurred_at,
        )?;
        let count: i64 = transaction.query_row(
            "SELECT COUNT(*) FROM alert_evidence WHERE alert_id = ?1",
            params![alert_id],
            |row| row.get(0),
        )?;
        transaction.execute(
            "UPDATE alert SET
                matched_count = MAX(matched_count, ?1),
                window_start = MIN(window_start, ?2),
                window_end = MAX(window_end, ?3)
             WHERE id = ?4",
            params![
                count,
                format_time(matched.window_start),
                format_time(matched.window_end),
                alert_id
            ],
        )?;
        return Ok(());
    }
    if is_suppressed(
        transaction,
        matched.rule.id,
        &matched.file.host,
        &matched.file.account,
        received_at,
    )? {
        if !suppression_audit_exists(transaction, &fingerprint)? {
            audit(transaction, received_at, "alert_suppressed", &fingerprint)?;
        }
        return Ok(());
    }

    let score = score_protected_file_change(true, 0);
    let incident_id = group_or_create_incident(
        transaction,
        &matched.rule,
        &matched.file.host,
        &matched.file.account,
        score,
        received_at,
    )?;
    transaction.execute(
        "INSERT INTO alert (
            fingerprint, rule_id, rule_version, rule_family, host, account,
            source_ip, trigger_generation, trigger_record_id, incident_id,
            risk_score, risk_level, score_json, matched_count,
            window_start, window_end, created_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
        params![
            fingerprint,
            matched.rule.id,
            matched.rule.version,
            matched.rule.family,
            matched.file.host,
            matched.file.account,
            "",
            matched.file.generation,
            matched.file.record_id,
            incident_id,
            score.total,
            risk_level_name(score.level),
            serde_json::to_string(&score)?,
            2_i64,
            format_time(matched.window_start),
            format_time(matched.window_end),
            format_time(received_at),
        ],
    )?;
    let alert_id = transaction.last_insert_rowid();
    insert_evidence(
        transaction,
        alert_id,
        &matched.file.generation,
        &matched.file.record_id,
        "trigger",
        matched.file.occurred_at,
    )?;
    insert_evidence(
        transaction,
        alert_id,
        &matched.precursor.generation,
        &matched.precursor.record_id,
        "precursor",
        matched.precursor.occurred_at,
    )?;
    let body = format!(
        "{} v{} · score {} ({})",
        matched.rule.id,
        matched.rule.version,
        score.total,
        risk_level_name(score.level)
    );
    transaction.execute(
        "INSERT INTO case_entry (incident_id, at, kind, actor, body, alert_id)
         VALUES (?1, ?2, 'alert', 'system', ?3, ?4)",
        params![incident_id, format_time(received_at), body, alert_id],
    )?;
    audit(transaction, received_at, "alert_created", &fingerprint)?;
    Ok(())
}

/// Load successful elevated-capable process facts (Windows 4688 and sudo
/// 1003) on the same host and account within the chain window ending at the
/// file event.
fn load_precursor_processes(
    transaction: &Transaction<'_>,
    file: &FileObservation,
) -> Result<Vec<ProcessObservation>, StoreError> {
    let lookback = file.occurred_at - Duration::minutes(FILE_CHAIN_WINDOW_MINUTES);
    let events = {
        let mut statement = transaction.prepare(
            "SELECT normalized_json FROM fact
             WHERE host = ?1 AND account = ?2 COLLATE NOCASE
               AND code IN ('4688', '1003') AND outcome = 'success'
               AND occurred_at >= ?3 AND occurred_at <= ?4
               AND normalized_json IS NOT NULL
             ORDER BY occurred_at ASC, generation ASC, CAST(record_id AS INTEGER) ASC",
        )?;
        let rows = statement.query_map(
            params![
                file.host,
                file.account,
                format_time(lookback),
                format_time(file.occurred_at)
            ],
            |row| row.get::<_, String>(0),
        )?;
        let mut events = Vec::new();
        for row in rows {
            let json = row?;
            if let Ok(event) = serde_json::from_str::<NormalizedEvent>(&json) {
                events.push(event);
            }
        }
        events
    };
    Ok(events
        .iter()
        .filter_map(process_observation_from_event)
        .collect())
}

/// When a process event arrives after a file event was already evaluated,
/// re-evaluate later file facts in its chain window on the same host and
/// account so the elevation chain can still be linked.
fn evaluate_later_file_events(
    transaction: &Transaction<'_>,
    process_event: &NormalizedEvent,
    received_at: DateTime<Utc>,
) -> Result<(), StoreError> {
    let host = process_event.host.name.trim();
    let Some(account) = process_event
        .user
        .name
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return Ok(());
    };
    if host.is_empty() {
        return Ok(());
    }
    let horizon = process_event.timestamp + Duration::minutes(FILE_CHAIN_WINDOW_MINUTES);
    let events = {
        let mut statement = transaction.prepare(
            "SELECT normalized_json FROM fact
             WHERE host = ?1 AND account = ?2 COLLATE NOCASE
               AND code = '4663' AND outcome = 'success'
               AND occurred_at >= ?3 AND occurred_at <= ?4
               AND normalized_json IS NOT NULL
             ORDER BY occurred_at ASC, generation ASC, CAST(record_id AS INTEGER) ASC",
        )?;
        let rows = statement.query_map(
            params![
                host,
                account,
                format_time(process_event.timestamp),
                format_time(horizon)
            ],
            |row| row.get::<_, String>(0),
        )?;
        let mut events = Vec::new();
        for row in rows {
            let json = row?;
            if let Ok(event) = serde_json::from_str::<NormalizedEvent>(&json) {
                events.push(event);
            }
        }
        events
    };
    for event in &events {
        evaluate_file_event(transaction, event, received_at)?;
    }
    Ok(())
}

fn observation_from_event(event: &NormalizedEvent) -> Option<LogonObservation> {
    let host = event.host.name.trim();
    let account = event.user.name.as_deref().map(str::trim)?;
    let source_ip = event.source.ip.map(|value| value.to_string())?;
    if host.is_empty() || account.is_empty() {
        return None;
    }
    Some(LogonObservation {
        generation: event.sentinel.source_generation.clone(),
        record_id: event.sentinel.record_id.clone(),
        host: host.to_string(),
        account: account.to_string(),
        source_ip,
        occurred_at: event.timestamp,
    })
}

fn load_successes(
    transaction: &Transaction<'_>,
    failure: &LogonObservation,
    horizon: DateTime<Utc>,
) -> Result<Vec<LogonObservation>, StoreError> {
    let mut statement = transaction.prepare(
        "SELECT generation, record_id, host, account, source_ip, occurred_at
         FROM fact
         WHERE host = ?1 AND account = ?2 COLLATE NOCASE AND source_ip = ?3
           AND code IN ('4624', '1001') AND outcome = 'success'
           AND occurred_at >= ?4 AND occurred_at <= ?5
         ORDER BY occurred_at ASC, generation ASC, CAST(record_id AS INTEGER) ASC",
    )?;
    let rows = statement.query_map(
        params![
            failure.host,
            failure.account,
            failure.source_ip,
            format_time(failure.occurred_at),
            format_time(horizon),
        ],
        map_observation,
    )?;
    rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
}

fn load_failures(
    transaction: &Transaction<'_>,
    success: &LogonObservation,
) -> Result<Vec<LogonObservation>, StoreError> {
    let lookback = Duration::minutes(BURST_WINDOW_MINUTES + FOLLOWUP_WINDOW_MINUTES);
    let mut statement = transaction.prepare(
        "SELECT generation, record_id, host, account, source_ip, occurred_at
         FROM fact
         WHERE host = ?1 AND account = ?2 COLLATE NOCASE AND source_ip = ?3
           AND code IN ('4625', '1002') AND outcome = 'failure'
           AND occurred_at >= ?4 AND occurred_at <= ?5
         ORDER BY occurred_at ASC, generation ASC, CAST(record_id AS INTEGER) ASC",
    )?;
    let rows = statement.query_map(
        params![
            success.host,
            success.account,
            success.source_ip,
            format_time(success.occurred_at - lookback),
            format_time(success.occurred_at),
        ],
        map_observation,
    )?;
    rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
}

fn load_burst_failures(
    transaction: &Transaction<'_>,
    trigger: &LogonObservation,
) -> Result<Vec<LogonObservation>, StoreError> {
    let window = Duration::minutes(FAILURE_BURST_WINDOW_MINUTES);
    let mut statement = transaction.prepare(
        "SELECT generation, record_id, host, account, source_ip, occurred_at
         FROM fact
         WHERE host = ?1 AND account = ?2 COLLATE NOCASE AND source_ip = ?3
           AND code IN ('4625', '1002') AND outcome = 'failure'
           AND occurred_at >= ?4 AND occurred_at <= ?5
         ORDER BY occurred_at ASC, generation ASC, CAST(record_id AS INTEGER) ASC",
    )?;
    let rows = statement.query_map(
        params![
            trigger.host,
            trigger.account,
            trigger.source_ip,
            format_time(trigger.occurred_at - window),
            format_time(trigger.occurred_at),
        ],
        map_observation,
    )?;
    rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
}

fn load_later_failure_triggers(
    transaction: &Transaction<'_>,
    failure: &LogonObservation,
    horizon: DateTime<Utc>,
) -> Result<Vec<LogonObservation>, StoreError> {
    let mut statement = transaction.prepare(
        "SELECT generation, record_id, host, account, source_ip, occurred_at
         FROM fact
         WHERE host = ?1 AND account = ?2 COLLATE NOCASE AND source_ip = ?3
           AND code IN ('4625', '1002') AND outcome = 'failure'
           AND occurred_at >= ?4 AND occurred_at <= ?5
           AND NOT (generation = ?6 AND record_id = ?7)
         ORDER BY occurred_at ASC, generation ASC, CAST(record_id AS INTEGER) ASC",
    )?;
    let rows = statement.query_map(
        params![
            failure.host,
            failure.account,
            failure.source_ip,
            format_time(failure.occurred_at),
            format_time(horizon),
            failure.generation,
            failure.record_id,
        ],
        map_observation,
    )?;
    rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
}

fn map_observation(row: &rusqlite::Row<'_>) -> rusqlite::Result<LogonObservation> {
    Ok(LogonObservation {
        generation: row.get(0)?,
        record_id: row.get(1)?,
        host: row.get(2)?,
        account: row.get(3)?,
        source_ip: row.get(4)?,
        occurred_at: parse_row_time(&row.get::<_, String>(5)?)?,
    })
}

fn evaluate_success(
    transaction: &Transaction<'_>,
    success: &LogonObservation,
    received_at: DateTime<Utc>,
) -> Result<(), StoreError> {
    let failures = load_failures(transaction, success)?;
    let Some(matched) = match_auth_burst_then_success(success, &failures) else {
        return Ok(());
    };
    let fingerprint = alert_fingerprint(&matched.rule, &matched.success);
    if let Some(alert_id) = existing_alert_id(transaction, &fingerprint)? {
        sync_evidence(transaction, alert_id, &matched)?;
        return Ok(());
    }
    if is_suppressed(
        transaction,
        matched.rule.id,
        &matched.success.host,
        &matched.success.account,
        received_at,
    )? {
        if !suppression_audit_exists(transaction, &fingerprint)? {
            audit(transaction, received_at, "alert_suppressed", &fingerprint)?;
        }
        return Ok(());
    }

    let score = score_auth_burst(0);
    let incident_id = group_or_create_incident(
        transaction,
        &matched.rule,
        &matched.success.host,
        &matched.success.account,
        score,
        received_at,
    )?;
    transaction.execute(
        "INSERT INTO alert (
            fingerprint, rule_id, rule_version, rule_family, host, account,
            source_ip, trigger_generation, trigger_record_id, incident_id,
            risk_score, risk_level, score_json, matched_count,
            window_start, window_end, created_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
        params![
            fingerprint,
            matched.rule.id,
            matched.rule.version,
            matched.rule.family,
            matched.success.host,
            matched.success.account,
            matched.success.source_ip,
            matched.success.generation,
            matched.success.record_id,
            incident_id,
            score.total,
            risk_level_name(score.level),
            serde_json::to_string(&score)?,
            matched.failures.len() as i64,
            format_time(matched.window_start),
            format_time(matched.window_end),
            format_time(received_at),
        ],
    )?;
    let alert_id = transaction.last_insert_rowid();
    insert_trigger_evidence(transaction, alert_id, &matched.success)?;
    for failure in &matched.failures {
        insert_failure_evidence(transaction, alert_id, failure)?;
    }
    let body = format!(
        "{} v{} · score {} ({})",
        matched.rule.id,
        matched.rule.version,
        score.total,
        risk_level_name(score.level)
    );
    transaction.execute(
        "INSERT INTO case_entry (incident_id, at, kind, actor, body, alert_id)
         VALUES (?1, ?2, 'alert', 'system', ?3, ?4)",
        params![incident_id, format_time(received_at), body, alert_id],
    )?;
    audit(transaction, received_at, "alert_created", &fingerprint)?;
    Ok(())
}

fn evaluate_failure_burst_trigger(
    transaction: &Transaction<'_>,
    trigger: &LogonObservation,
    received_at: DateTime<Utc>,
) -> Result<(), StoreError> {
    let failures = load_burst_failures(transaction, trigger)?;
    let Some(matched) = match_auth_failure_burst(trigger, &failures) else {
        return Ok(());
    };
    let fingerprint = alert_fingerprint(&matched.rule, &matched.trigger);
    if let Some(alert_id) = existing_alert_id(transaction, &fingerprint)? {
        sync_failure_burst_evidence(transaction, alert_id, &matched)?;
        return Ok(());
    }
    if is_suppressed(
        transaction,
        matched.rule.id,
        &matched.trigger.host,
        &matched.trigger.account,
        received_at,
    )? {
        if !suppression_audit_exists(transaction, &fingerprint)? {
            audit(transaction, received_at, "alert_suppressed", &fingerprint)?;
        }
        return Ok(());
    }
    if let Some((alert_id, trigger_generation, trigger_record_id)) =
        find_overlapping_failure_burst_alert(transaction, &matched)?
    {
        expand_failure_burst_evidence(
            transaction,
            alert_id,
            &trigger_generation,
            &trigger_record_id,
            &matched,
        )?;
        return Ok(());
    }

    let score = score_auth_failure_burst(0);
    let incident_id = group_or_create_incident(
        transaction,
        &matched.rule,
        &matched.trigger.host,
        &matched.trigger.account,
        score,
        received_at,
    )?;
    let matched_count = i64::try_from(matched.failures.len()).unwrap_or(i64::MAX);
    transaction.execute(
        "INSERT INTO alert (
            fingerprint, rule_id, rule_version, rule_family, host, account,
            source_ip, trigger_generation, trigger_record_id, incident_id,
            risk_score, risk_level, score_json, matched_count,
            window_start, window_end, created_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
        params![
            fingerprint,
            matched.rule.id,
            matched.rule.version,
            matched.rule.family,
            matched.trigger.host,
            matched.trigger.account,
            matched.trigger.source_ip,
            matched.trigger.generation,
            matched.trigger.record_id,
            incident_id,
            score.total,
            risk_level_name(score.level),
            serde_json::to_string(&score)?,
            matched_count,
            format_time(matched.window_start),
            format_time(matched.window_end),
            format_time(received_at),
        ],
    )?;
    let alert_id = transaction.last_insert_rowid();
    insert_failure_burst_evidence(transaction, alert_id, &matched)?;
    let body = format!(
        "{} v{} · score {} ({})",
        matched.rule.id,
        matched.rule.version,
        score.total,
        risk_level_name(score.level)
    );
    transaction.execute(
        "INSERT INTO case_entry (incident_id, at, kind, actor, body, alert_id)
         VALUES (?1, ?2, 'alert', 'system', ?3, ?4)",
        params![incident_id, format_time(received_at), body, alert_id],
    )?;
    audit(transaction, received_at, "alert_created", &fingerprint)?;
    Ok(())
}

fn insert_failure_burst_evidence(
    transaction: &Transaction<'_>,
    alert_id: i64,
    matched: &AuthFailureBurstMatch,
) -> Result<(), StoreError> {
    insert_trigger_evidence(transaction, alert_id, &matched.trigger)?;
    let trigger_key = matched.trigger.key();
    for failure in matched
        .failures
        .iter()
        .filter(|failure| failure.key() != trigger_key)
    {
        insert_failure_evidence(transaction, alert_id, failure)?;
    }
    Ok(())
}

fn sync_failure_burst_evidence(
    transaction: &Transaction<'_>,
    alert_id: i64,
    matched: &AuthFailureBurstMatch,
) -> Result<(), StoreError> {
    expand_failure_burst_evidence(
        transaction,
        alert_id,
        &matched.trigger.generation,
        &matched.trigger.record_id,
        matched,
    )
}

/// Find the most recently created sustained-burst alert for the same host,
/// account (case-insensitive) and source IP whose stored evidence window
/// overlaps or touches the new trigger window `[trigger - 5 minutes, trigger]`.
///
/// Two windows overlap or touch when `existing.window_start <= trigger_time`
/// and `existing.window_end >= trigger_time - 5 minutes`. The highest alert id
/// breaks ties deterministically. Returns the alert id and its original trigger
/// identity so expansion keeps that record as the sole `trigger` evidence link.
fn find_overlapping_failure_burst_alert(
    transaction: &Transaction<'_>,
    matched: &AuthFailureBurstMatch,
) -> Result<Option<(i64, String, String)>, StoreError> {
    let trigger_time = matched.trigger.occurred_at;
    let window_start = trigger_time - Duration::minutes(FAILURE_BURST_WINDOW_MINUTES);
    transaction
        .query_row(
            "SELECT id, trigger_generation, trigger_record_id
             FROM alert
             WHERE rule_id = ?1
               AND host = ?2
               AND account = ?3 COLLATE NOCASE
               AND source_ip = ?4
               AND window_start <= ?5
               AND window_end >= ?6
             ORDER BY id DESC LIMIT 1",
            params![
                matched.rule.id,
                matched.trigger.host,
                matched.trigger.account,
                matched.trigger.source_ip,
                format_time(trigger_time),
                format_time(window_start),
            ],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(Into::into)
}

/// Add newly observed failures to an existing sustained-burst alert without
/// creating a new alert or timeline entry. Only the alert's original trigger
/// keeps role `trigger`; every other failure is inserted idempotently with role
/// `failure`, including a later trigger or a late-arriving out-of-order record.
/// The stored window is widened to cover the union and `matched_count` is set to
/// the number of retained evidence links.
fn expand_failure_burst_evidence(
    transaction: &Transaction<'_>,
    alert_id: i64,
    original_trigger_generation: &str,
    original_trigger_record_id: &str,
    matched: &AuthFailureBurstMatch,
) -> Result<(), StoreError> {
    let original_trigger_key =
        format!("{original_trigger_generation}:{original_trigger_record_id}");
    for failure in matched
        .failures
        .iter()
        .filter(|failure| failure.key() != original_trigger_key)
    {
        insert_failure_evidence(transaction, alert_id, failure)?;
    }
    transaction.execute(
        "UPDATE alert SET
            window_start = MIN(window_start, ?1),
            window_end = MAX(window_end, ?2),
            matched_count = (SELECT COUNT(*) FROM alert_evidence WHERE alert_id = ?3)
         WHERE id = ?3",
        params![
            format_time(matched.window_start),
            format_time(matched.window_end),
            alert_id,
        ],
    )?;
    Ok(())
}

fn existing_alert_id(
    transaction: &Transaction<'_>,
    fingerprint: &str,
) -> Result<Option<i64>, StoreError> {
    transaction
        .query_row(
            "SELECT id FROM alert WHERE fingerprint = ?1",
            params![fingerprint],
            |row| row.get(0),
        )
        .optional()
        .map_err(Into::into)
}

fn sync_evidence(
    transaction: &Transaction<'_>,
    alert_id: i64,
    matched: &sentinel_detection::AuthBurstMatch,
) -> Result<(), StoreError> {
    insert_trigger_evidence(transaction, alert_id, &matched.success)?;
    for failure in &matched.failures {
        insert_failure_evidence(transaction, alert_id, failure)?;
    }
    let count: i64 = transaction.query_row(
        "SELECT COUNT(*) FROM alert_evidence WHERE alert_id = ?1 AND role = 'failure'",
        params![alert_id],
        |row| row.get(0),
    )?;
    transaction.execute(
        "UPDATE alert SET matched_count = MAX(matched_count, ?1) WHERE id = ?2",
        params![count, alert_id],
    )?;
    Ok(())
}

fn insert_evidence(
    transaction: &Transaction<'_>,
    alert_id: i64,
    generation: &str,
    record_id: &str,
    role: &str,
    occurred_at: DateTime<Utc>,
) -> Result<(), StoreError> {
    transaction.execute(
        "INSERT OR IGNORE INTO alert_evidence (alert_id, generation, record_id, role, occurred_at)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            alert_id,
            generation,
            record_id,
            role,
            format_time(occurred_at),
        ],
    )?;
    Ok(())
}

fn insert_trigger_evidence(
    transaction: &Transaction<'_>,
    alert_id: i64,
    success: &LogonObservation,
) -> Result<(), StoreError> {
    insert_evidence(
        transaction,
        alert_id,
        &success.generation,
        &success.record_id,
        "trigger",
        success.occurred_at,
    )
}

fn insert_failure_evidence(
    transaction: &Transaction<'_>,
    alert_id: i64,
    failure: &LogonObservation,
) -> Result<(), StoreError> {
    insert_evidence(
        transaction,
        alert_id,
        &failure.generation,
        &failure.record_id,
        "failure",
        failure.occurred_at,
    )
}

fn is_suppressed(
    transaction: &Transaction<'_>,
    rule_id: &str,
    host: &str,
    account: &str,
    at: DateTime<Utc>,
) -> Result<bool, StoreError> {
    let count: i64 = transaction.query_row(
        "SELECT COUNT(*) FROM suppression
         WHERE rule_id = ?1 AND revoked_at IS NULL
           AND (host IS NULL OR host = ?2 COLLATE NOCASE)
           AND (account IS NULL OR account = ?3 COLLATE NOCASE)
           AND created_at <= ?4 AND expires_at > ?4",
        params![rule_id, host, account, format_time(at)],
        |row| row.get(0),
    )?;
    Ok(count > 0)
}

fn suppression_audit_exists(
    transaction: &Transaction<'_>,
    fingerprint: &str,
) -> Result<bool, StoreError> {
    let count: i64 = transaction.query_row(
        "SELECT COUNT(*) FROM audit WHERE action = 'alert_suppressed' AND detail = ?1",
        params![fingerprint],
        |row| row.get(0),
    )?;
    Ok(count > 0)
}

fn group_or_create_incident(
    transaction: &Transaction<'_>,
    rule: &RuleDefinition,
    host: &str,
    account: &str,
    score: RiskBreakdown,
    at: DateTime<Utc>,
) -> Result<i64, StoreError> {
    let cutoff = format_time(at - Duration::minutes(GROUPING_GAP_MINUTES));
    let existing: Option<i64> = transaction
        .query_row(
            "SELECT id FROM incident
             WHERE host = ?1 AND account = ?2 COLLATE NOCASE
               AND rule_family = ?3 AND updated_at >= ?4
             ORDER BY updated_at DESC, id DESC LIMIT 1",
            params![host, account, rule.family, cutoff],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(id) = existing {
        transaction.execute(
            "UPDATE incident SET
                max_risk_score = MAX(max_risk_score, ?1),
                severity = CASE WHEN ?1 >= max_risk_score THEN ?2 ELSE severity END,
                revision = revision + 1,
                updated_at = MAX(updated_at, ?3)
             WHERE id = ?4",
            params![
                score.total,
                risk_level_name(score.level),
                format_time(at),
                id
            ],
        )?;
        return Ok(id);
    }
    transaction.execute(
        "INSERT INTO incident (
            rule_family, host, account, status, severity, max_risk_score,
            revision, created_at, updated_at
         ) VALUES (?1, ?2, ?3, 'open', ?4, ?5, 1, ?6, ?6)",
        params![
            rule.family,
            host,
            account,
            risk_level_name(score.level),
            score.total,
            format_time(at),
        ],
    )?;
    Ok(transaction.last_insert_rowid())
}

fn risk_level_name(level: RiskLevel) -> &'static str {
    match level {
        RiskLevel::Low => "low",
        RiskLevel::Medium => "medium",
        RiskLevel::High => "high",
        RiskLevel::Critical => "critical",
    }
}

fn parse_risk_level(value: &str) -> Option<RiskLevel> {
    match value {
        "low" => Some(RiskLevel::Low),
        "medium" => Some(RiskLevel::Medium),
        "high" => Some(RiskLevel::High),
        "critical" => Some(RiskLevel::Critical),
        _ => None,
    }
}

fn conversion_error(message: impl Into<String>) -> rusqlite::Error {
    let error = std::io::Error::new(std::io::ErrorKind::InvalidData, message.into());
    rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(error))
}

fn map_alert(row: &rusqlite::Row<'_>) -> rusqlite::Result<Alert> {
    let score_text: String = row.get(13)?;
    let score: RiskBreakdown = serde_json::from_str(&score_text)
        .map_err(|error| conversion_error(format!("invalid score json: {error}")))?;
    let risk_score: i64 = row.get(11)?;
    let risk_score =
        u8::try_from(risk_score).map_err(|_| conversion_error("risk score outside 0..=255"))?;
    let risk_level_text: String = row.get(12)?;
    let risk_level = parse_risk_level(&risk_level_text)
        .ok_or_else(|| conversion_error(format!("invalid risk level {risk_level_text}")))?;
    Ok(Alert {
        id: row.get(0)?,
        fingerprint: row.get(1)?,
        rule_id: row.get(2)?,
        rule_version: row.get(3)?,
        rule_family: row.get(4)?,
        host: row.get(5)?,
        account: row.get(6)?,
        source_ip: row.get(7)?,
        trigger_generation: row.get(8)?,
        trigger_record_id: row.get(9)?,
        incident_id: row.get(10)?,
        risk_score,
        risk_level,
        score,
        matched_count: row.get(14)?,
        window_start: parse_row_time(&row.get::<_, String>(15)?)?,
        window_end: parse_row_time(&row.get::<_, String>(16)?)?,
        created_at: parse_row_time(&row.get::<_, String>(17)?)?,
    })
}

fn map_incident(row: &rusqlite::Row<'_>) -> rusqlite::Result<Incident> {
    let status_text: String = row.get(4)?;
    let status = IncidentStatus::parse(&status_text)
        .ok_or_else(|| conversion_error(format!("invalid incident status {status_text}")))?;
    let severity_text: String = row.get(5)?;
    let severity = parse_risk_level(&severity_text)
        .ok_or_else(|| conversion_error(format!("invalid severity {severity_text}")))?;
    let risk_score: i64 = row.get(6)?;
    let risk_score =
        u8::try_from(risk_score).map_err(|_| conversion_error("risk score outside 0..=255"))?;
    Ok(Incident {
        id: row.get(0)?,
        rule_family: row.get(1)?,
        host: row.get(2)?,
        account: row.get(3)?,
        status,
        severity,
        risk_score,
        revision: row.get(7)?,
        created_at: parse_row_time(&row.get::<_, String>(8)?)?,
        updated_at: parse_row_time(&row.get::<_, String>(9)?)?,
        alert_count: row.get(10)?,
    })
}

const ALERT_COLUMNS: &str = "a.id, a.fingerprint, a.rule_id, a.rule_version, a.rule_family, \
    a.host, a.account, a.source_ip, a.trigger_generation, a.trigger_record_id, \
    a.incident_id, a.risk_score, a.risk_level, a.score_json, a.matched_count, \
    a.window_start, a.window_end, a.created_at";

const INCIDENT_COLUMNS: &str = "i.id, i.rule_family, i.host, i.account, i.status, i.severity, \
    i.max_risk_score, i.revision, i.created_at, i.updated_at, \
    (SELECT COUNT(*) FROM alert a WHERE a.incident_id = i.id)";

impl Store {
    /// Most recently updated incidents first.
    pub fn incidents(&self, limit: usize) -> Result<Vec<Incident>, StoreError> {
        let limit = limit.clamp(1, 200) as i64;
        let sql = format!(
            "SELECT {INCIDENT_COLUMNS} FROM incident i
             ORDER BY i.updated_at DESC, i.id DESC LIMIT ?1"
        );
        let mut statement = self.connection.prepare(&sql)?;
        let rows = statement.query_map(params![limit], map_incident)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    /// Incident header, grouped alerts with evidence links and full timeline.
    pub fn incident_detail(&self, incident_id: i64) -> Result<Option<IncidentDetail>, StoreError> {
        let sql = format!("SELECT {INCIDENT_COLUMNS} FROM incident i WHERE i.id = ?1");
        let incident = self
            .connection
            .query_row(&sql, params![incident_id], map_incident)
            .optional()?;
        let Some(incident) = incident else {
            return Ok(None);
        };
        let alert_ids: Vec<i64> = {
            let mut statement = self.connection.prepare(
                "SELECT id FROM alert WHERE incident_id = ?1
                 ORDER BY created_at ASC, id ASC",
            )?;
            let rows = statement.query_map(params![incident_id], |row| row.get(0))?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        let mut alerts = Vec::with_capacity(alert_ids.len());
        for alert_id in alert_ids {
            let detail = self
                .alert_detail(alert_id)?
                .ok_or_else(|| StoreError::NotFound(format!("alert {alert_id}")))?;
            alerts.push(detail);
        }
        let timeline = self.case_entries(incident_id)?;
        Ok(Some(IncidentDetail {
            incident,
            alerts,
            timeline,
        }))
    }

    /// Alerts in descending creation order, optionally scoped to an incident.
    pub fn alerts(&self, incident_id: Option<i64>, limit: usize) -> Result<Vec<Alert>, StoreError> {
        let limit = limit.clamp(1, 200) as i64;
        match incident_id {
            Some(id) => {
                let sql = format!(
                    "SELECT {ALERT_COLUMNS} FROM alert a
                     WHERE a.incident_id = ?1
                     ORDER BY a.created_at DESC, a.id DESC LIMIT ?2"
                );
                let mut statement = self.connection.prepare(&sql)?;
                let rows = statement.query_map(params![id, limit], map_alert)?;
                rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
            }
            None => {
                let sql = format!(
                    "SELECT {ALERT_COLUMNS} FROM alert a
                     ORDER BY a.created_at DESC, a.id DESC LIMIT ?1"
                );
                let mut statement = self.connection.prepare(&sql)?;
                let rows = statement.query_map(params![limit], map_alert)?;
                rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
            }
        }
    }

    /// One alert with its ordered evidence links (trigger first).
    pub fn alert_detail(&self, alert_id: i64) -> Result<Option<AlertDetail>, StoreError> {
        let sql = format!("SELECT {ALERT_COLUMNS} FROM alert a WHERE a.id = ?1");
        let alert = self
            .connection
            .query_row(&sql, params![alert_id], map_alert)
            .optional()?;
        let Some(alert) = alert else {
            return Ok(None);
        };
        let mut statement = self.connection.prepare(
            "SELECT alert_id, generation, record_id, role, occurred_at
             FROM alert_evidence
             WHERE alert_id = ?1
             ORDER BY CASE role WHEN 'trigger' THEN 0 ELSE 1 END,
                      occurred_at ASC, generation ASC, CAST(record_id AS INTEGER) ASC",
        )?;
        let rows = statement.query_map(params![alert_id], |row| {
            Ok(AlertEvidence {
                alert_id: row.get(0)?,
                generation: row.get(1)?,
                record_id: row.get(2)?,
                role: row.get(3)?,
                occurred_at: parse_row_time(&row.get::<_, String>(4)?)?,
            })
        })?;
        let evidence = rows.collect::<Result<Vec<_>, _>>()?;
        Ok(Some(AlertDetail { alert, evidence }))
    }

    pub fn case_entries(&self, incident_id: i64) -> Result<Vec<CaseEntry>, StoreError> {
        let mut statement = self.connection.prepare(
            "SELECT id, incident_id, at, kind, actor, body, alert_id, old_value, new_value
             FROM case_entry WHERE incident_id = ?1
             ORDER BY at ASC, id ASC",
        )?;
        let rows = statement.query_map(params![incident_id], |row| {
            Ok(CaseEntry {
                id: row.get(0)?,
                incident_id: row.get(1)?,
                at: parse_row_time(&row.get::<_, String>(2)?)?,
                kind: row.get(3)?,
                actor: row.get(4)?,
                body: row.get(5)?,
                alert_id: row.get(6)?,
                old_value: row.get(7)?,
                new_value: row.get(8)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    /// Append an analyst note using optimistic concurrency.
    pub fn add_note(
        &mut self,
        incident_id: i64,
        expected_revision: i64,
        actor: &str,
        note: &str,
        at: DateTime<Utc>,
    ) -> Result<IncidentDetail, StoreError> {
        let actor = validate_actor(actor)?;
        let note = note.trim();
        if note.is_empty() {
            return Err(StoreError::InvalidInput(
                "la nota no puede estar vacia".to_string(),
            ));
        }
        if note.chars().count() > MAX_NOTE_CHARS {
            return Err(StoreError::InvalidInput(format!(
                "la nota no puede superar {MAX_NOTE_CHARS} caracteres"
            )));
        }
        let transaction = self.connection.transaction()?;
        let current: Option<i64> = transaction
            .query_row(
                "SELECT revision FROM incident WHERE id = ?1",
                params![incident_id],
                |row| row.get(0),
            )
            .optional()?;
        let Some(current) = current else {
            return Err(StoreError::NotFound(format!("incident {incident_id}")));
        };
        if current != expected_revision {
            return Err(StoreError::Conflict(format!(
                "revision esperada {expected_revision}, actual {current}"
            )));
        }
        transaction.execute(
            "UPDATE incident SET revision = revision + 1, updated_at = MAX(updated_at, ?1)
             WHERE id = ?2",
            params![format_time(at), incident_id],
        )?;
        transaction.execute(
            "INSERT INTO case_entry (incident_id, at, kind, actor, body)
             VALUES (?1, ?2, 'note', ?3, ?4)",
            params![incident_id, format_time(at), actor, note],
        )?;
        transaction.commit()?;
        self.incident_detail(incident_id)?
            .ok_or_else(|| StoreError::NotFound(format!("incident {incident_id}")))
    }

    /// Apply an analyst status transition and append the history entry.
    pub fn transition_incident(
        &mut self,
        incident_id: i64,
        expected_revision: i64,
        next: IncidentStatus,
        actor: &str,
        reason: Option<&str>,
        at: DateTime<Utc>,
    ) -> Result<IncidentDetail, StoreError> {
        let actor = validate_actor(actor)?;
        let transaction = self.connection.transaction()?;
        let current: Option<(String, i64)> = transaction
            .query_row(
                "SELECT status, revision FROM incident WHERE id = ?1",
                params![incident_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((current_text, current_revision)) = current else {
            return Err(StoreError::NotFound(format!("incident {incident_id}")));
        };
        if current_revision != expected_revision {
            return Err(StoreError::Conflict(format!(
                "revision esperada {expected_revision}, actual {current_revision}"
            )));
        }
        let current = IncidentStatus::parse(&current_text)
            .ok_or_else(|| StoreError::InvalidInput(format!("estado invalido {current_text}")))?;
        if !transition_allowed(current, next) {
            return Err(StoreError::InvalidInput(format!(
                "transicion invalida {} -> {}",
                current.as_str(),
                next.as_str()
            )));
        }
        let reason = reason.map(str::trim).filter(|value| !value.is_empty());
        if transition_requires_reason(current, next) && reason.is_none() {
            return Err(StoreError::InvalidInput(
                "reabrir un incidente requiere un motivo".to_string(),
            ));
        }
        if let Some(reason) = reason {
            if reason.chars().count() > MAX_NOTE_CHARS {
                return Err(StoreError::InvalidInput(format!(
                    "el motivo no puede superar {MAX_NOTE_CHARS} caracteres"
                )));
            }
        }
        transaction.execute(
            "UPDATE incident SET status = ?1, revision = revision + 1,
                updated_at = MAX(updated_at, ?2)
             WHERE id = ?3",
            params![next.as_str(), format_time(at), incident_id],
        )?;
        transaction.execute(
            "INSERT INTO case_entry (
                incident_id, at, kind, actor, body, old_value, new_value
             ) VALUES (?1, ?2, 'status', ?3, ?4, ?5, ?6)",
            params![
                incident_id,
                format_time(at),
                actor,
                reason,
                current.as_str(),
                next.as_str(),
            ],
        )?;
        transaction.commit()?;
        self.incident_detail(incident_id)?
            .ok_or_else(|| StoreError::NotFound(format!("incident {incident_id}")))
    }

    /// Create a time-boxed suppression and audit it.
    pub fn create_suppression(
        &mut self,
        input: NewSuppression,
        at: DateTime<Utc>,
    ) -> Result<Suppression, StoreError> {
        let rule_id = input.rule_id.trim();
        if !sentinel_detection::catalog()
            .iter()
            .any(|rule| rule.id == rule_id)
        {
            return Err(StoreError::InvalidInput(format!(
                "regla desconocida '{rule_id}'"
            )));
        }
        let reason = input.reason.trim();
        if reason.is_empty() {
            return Err(StoreError::InvalidInput(
                "la supresion requiere motivo".to_string(),
            ));
        }
        if reason.chars().count() > MAX_NOTE_CHARS {
            return Err(StoreError::InvalidInput(format!(
                "el motivo no puede superar {MAX_NOTE_CHARS} caracteres"
            )));
        }
        let created_by = validate_actor(&input.created_by)?;
        if input.expires_at <= at {
            return Err(StoreError::InvalidInput(
                "expires_at debe ser posterior a la creacion".to_string(),
            ));
        }
        let host = clean_scope(input.host);
        let account = clean_scope(input.account);
        let transaction = self.connection.transaction()?;
        transaction.execute(
            "INSERT INTO suppression (
                rule_id, host, account, reason, created_by, created_at, expires_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                rule_id,
                host,
                account,
                reason,
                created_by,
                format_time(at),
                format_time(input.expires_at),
            ],
        )?;
        let id = transaction.last_insert_rowid();
        audit(
            &transaction,
            at,
            "suppression_created",
            &format!("id={id} rule={rule_id}"),
        )?;
        transaction.commit()?;
        Ok(Suppression {
            id,
            rule_id: rule_id.to_string(),
            host,
            account,
            reason: reason.to_string(),
            created_by: created_by.to_string(),
            created_at: at,
            expires_at: input.expires_at,
            revoked_at: None,
            active: true,
        })
    }

    /// List suppressions, newest first, with computed `active` state.
    pub fn list_suppressions(&self, now: DateTime<Utc>) -> Result<Vec<Suppression>, StoreError> {
        let mut statement = self.connection.prepare(
            "SELECT id, rule_id, host, account, reason, created_by,
                    created_at, expires_at, revoked_at
             FROM suppression ORDER BY id DESC",
        )?;
        let mapped = statement.query_map([], |row| {
            Ok(Suppression {
                id: row.get(0)?,
                rule_id: row.get(1)?,
                host: row.get(2)?,
                account: row.get(3)?,
                reason: row.get(4)?,
                created_by: row.get(5)?,
                created_at: parse_row_time(&row.get::<_, String>(6)?)?,
                expires_at: parse_row_time(&row.get::<_, String>(7)?)?,
                revoked_at: row
                    .get::<_, Option<String>>(8)?
                    .map(|value| parse_row_time(&value))
                    .transpose()?,
                active: false,
            })
        })?;
        let mut suppressions = Vec::new();
        for row in mapped {
            let mut suppression = row?;
            suppression.active = suppression.revoked_at.is_none() && suppression.expires_at > now;
            suppressions.push(suppression);
        }
        Ok(suppressions)
    }

    /// Revoke a suppression early. Returns false when it does not exist or is
    /// already revoked.
    pub fn revoke_suppression(&mut self, id: i64, at: DateTime<Utc>) -> Result<bool, StoreError> {
        let transaction = self.connection.transaction()?;
        let updated = transaction.execute(
            "UPDATE suppression SET revoked_at = ?1
             WHERE id = ?2 AND revoked_at IS NULL",
            params![format_time(at), id],
        )?;
        if updated == 0 {
            return Ok(false);
        }
        audit(&transaction, at, "suppression_revoked", &format!("id={id}"))?;
        transaction.commit()?;
        Ok(true)
    }
}

fn validate_actor(value: &str) -> Result<&str, StoreError> {
    let actor = value.trim();
    if actor.is_empty() {
        return Err(StoreError::InvalidInput(
            "actor no puede estar vacio".to_string(),
        ));
    }
    if actor.chars().count() > MAX_ACTOR_CHARS {
        return Err(StoreError::InvalidInput(format!(
            "actor no puede superar {MAX_ACTOR_CHARS} caracteres"
        )));
    }
    Ok(actor)
}

fn clean_scope(value: Option<String>) -> Option<String> {
    value
        .map(|item| item.trim().to_string())
        .filter(|item| !item.is_empty())
}

fn transition_allowed(current: IncidentStatus, next: IncidentStatus) -> bool {
    use IncidentStatus::*;
    matches!(
        (current, next),
        (Open, Investigating)
            | (Investigating, Resolved)
            | (Resolved, Closed)
            | (Resolved, Open)
            | (Closed, Open)
    )
}

fn transition_requires_reason(current: IncidentStatus, next: IncidentStatus) -> bool {
    use IncidentStatus::*;
    matches!((current, next), (Resolved, Open) | (Closed, Open))
}
