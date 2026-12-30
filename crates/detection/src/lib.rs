//! Pure detection rules, matching and risk scoring.
//!
//! This crate owns versioned rule definitions, deterministic window matching
//! and score components. It performs no I/O; the collector persistence layer
//! supplies typed observations and stores the resulting matches.

use chrono::{DateTime, Duration, Utc};
use sentinel_protocol::FileOperation;
use serde::{Deserialize, Serialize};

/// Versioned definition of one detection rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleDefinition {
    pub id: &'static str,
    pub family: &'static str,
    pub version: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub base_impact: u8,
}

/// Failed logon burst followed by a successful logon on the same endpoint,
/// target account and source IP.
pub const AUTH_BURST_THEN_SUCCESS: RuleDefinition = RuleDefinition {
    id: "auth_failure_burst_then_success",
    family: "authentication",
    version: "1.0.0",
    title: "Ráfaga de fallos seguida de éxito",
    description: "Al menos 5 fallos en 5 minutos seguidos de un éxito en 10 minutos para el mismo host, cuenta e IP origen.",
    base_impact: 70,
};

/// Sustained failed logon burst on the same endpoint, target account and
/// source IP, without requiring a later successful logon.
pub const AUTH_FAILURE_BURST: RuleDefinition = RuleDefinition {
    id: "auth_failure_burst",
    family: "authentication",
    version: "1.0.0",
    title: "Ráfaga sostenida de fallos de inicio de sesión",
    description: "Al menos 10 fallos en 5 minutos para el mismo host, cuenta e IP origen, sin requerir un éxito posterior.",
    base_impact: 50,
};

/// Successful execution of a command from the sensitive-command list
/// (network reconnaissance, data transfer or identity alteration).
pub const SENSITIVE_COMMAND_EXECUTION: RuleDefinition = RuleDefinition {
    id: "sensitive_command_execution",
    family: "execution",
    version: "1.0.0",
    title: "Ejecución sensible",
    description: "Ejecución exitosa de un comando de la lista de comandos sensibles (reconocimiento de red, transferencia de datos o alteración de identidades).",
    base_impact: 50,
};

/// Tuning parameters of the authentication rules.
pub const FAILURE_THRESHOLD: usize = 5;
pub const BURST_WINDOW_MINUTES: i64 = 5;
pub const FOLLOWUP_WINDOW_MINUTES: i64 = 10;
/// Corroboration component awarded when the evidence chain is complete.
pub const AUTH_CHAIN_CORROBORATION: u8 = 15;

/// Tuning parameters of the sustained failure-burst rule.
pub const FAILURE_BURST_THRESHOLD: usize = 10;
pub const FAILURE_BURST_WINDOW_MINUTES: i64 = 5;
/// Corroboration component awarded when the burst window is complete.
pub const AUTH_FAILURE_BURST_CORROBORATION: u8 = 15;

/// Corroboration component awarded when the sensitive command ran elevated.
pub const SENSITIVE_COMMAND_CORROBORATION: u8 = 15;

/// Canonical lowercase names of commands whose successful execution is
/// considered sensitive.
pub const SENSITIVE_COMMANDS: [&str; 20] = [
    "nmap", "masscan", "nc", "ncat", "netcat", "socat", "tcpdump", "tshark", "curl", "wget",
    "visudo", "passwd", "chpasswd", "usermod", "useradd", "userdel", "groupadd", "groupdel",
    "gpasswd", "crontab",
];

/// Modification of a protected operating-system file or directory.
pub const PROTECTED_FILE_CHANGE: RuleDefinition = RuleDefinition {
    id: "protected_file_change",
    family: "filesystem",
    version: "1.0.0",
    title: "Cambio en archivo protegido",
    description: "Escritura, borrado o cambio de permisos o propietario sobre una ruta protegida (hives SAM/SECURITY/SYSTEM, hosts, tareas programadas, inicio automático, sudoers, shadow, authorized_keys y similares).",
    base_impact: 50,
};

/// An elevated process execution followed by a protected-file modification
/// attributed to the same process on the same host and account.
pub const ELEVATION_TO_PROTECTED_FILE: RuleDefinition = RuleDefinition {
    id: "elevation_to_protected_file",
    family: "filesystem",
    version: "1.0.0",
    title: "Elevación seguida de cambio en archivo protegido",
    description: "Un proceso elevado ejecutado en los 10 minutos previos (mismo host, cuenta y PID o nombre de proceso) modifica una ruta protegida.",
    base_impact: 50,
};

/// Corroboration component awarded when a protected-file change is linked to
/// a preceding elevated process execution.
pub const FILE_CHAIN_CORROBORATION: u8 = 15;
/// Maximum distance between the elevated process execution and the file event.
pub const FILE_CHAIN_WINDOW_MINUTES: i64 = 10;

/// Normalized path markers of protected files and directories. Markers have
/// no drive letter or leading slash, use `/` separators and ASCII lowercase.
pub const PROTECTED_PATHS: [&str; 32] = [
    "windows/system32/config/sam",
    "windows/system32/config/security",
    "windows/system32/config/system",
    "windows/system32/config/default",
    "windows/system32/config/bcd",
    "windows/ntds/ntds.dit",
    "windows/system32/drivers/etc/hosts",
    "windows/system32/drivers/etc/lmhosts",
    "windows/system32/tasks",
    "microsoft/windows/start menu/programs/startup",
    "windows/system32/sethc.exe",
    "windows/system32/utilman.exe",
    "windows/system32/osk.exe",
    "windows/system32/magnify.exe",
    "windows/system32/narrator.exe",
    "windows/win.ini",
    "etc/shadow",
    "etc/gshadow",
    "etc/passwd",
    "etc/group",
    "etc/sudoers",
    "etc/sudoers.d",
    "etc/ssh/sshd_config",
    ".ssh/authorized_keys",
    "etc/cron.d",
    "etc/crontab",
    "var/spool/cron",
    "etc/systemd/system",
    "etc/pam.d",
    "etc/ld.so.preload",
    "etc/rc.local",
    "etc/hosts",
];

/// Static catalog of rules implemented by the current release.
pub fn catalog() -> [RuleDefinition; 5] {
    [
        AUTH_BURST_THEN_SUCCESS,
        AUTH_FAILURE_BURST,
        SENSITIVE_COMMAND_EXECUTION,
        PROTECTED_FILE_CHANGE,
        ELEVATION_TO_PROTECTED_FILE,
    ]
}

/// Minimal typed facts the authentication rule needs about one logon record.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct LogonObservation {
    pub generation: String,
    pub record_id: String,
    pub host: String,
    pub account: String,
    pub source_ip: String,
    pub occurred_at: DateTime<Utc>,
}

impl LogonObservation {
    /// Stable identity used in alert fingerprints and evidence links.
    pub fn key(&self) -> String {
        format!("{}:{}", self.generation, self.record_id)
    }
}

/// Deterministic evidence chain for one matching burst-then-success sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthBurstMatch {
    pub rule: RuleDefinition,
    pub failures: Vec<LogonObservation>,
    pub success: LogonObservation,
    pub window_start: DateTime<Utc>,
    pub window_end: DateTime<Utc>,
}

impl AuthBurstMatch {
    pub fn window_minutes(&self) -> i64 {
        (self.window_end - self.window_start).num_minutes()
    }
}

/// Match "at least five failures in five minutes followed by a success within
/// ten minutes" on the same host, account (ASCII case-insensitive) and source
/// IP. Receipt order is irrelevant; only occurrence time is used.
///
/// A failure must occur at or before the success. The selected evidence is the
/// earliest five-minute window ending within ten minutes of the success that
/// contains at least `FAILURE_THRESHOLD` failures. All failures inside that
/// selected five-minute window are retained.
pub fn match_auth_burst_then_success(
    success: &LogonObservation,
    failures: &[LogonObservation],
) -> Option<AuthBurstMatch> {
    let burst_window = Duration::minutes(BURST_WINDOW_MINUTES);
    let followup_window = Duration::minutes(FOLLOWUP_WINDOW_MINUTES);
    let lookback = burst_window + followup_window;

    let mut candidates: Vec<&LogonObservation> = failures
        .iter()
        .filter(|failure| {
            failure.host == success.host
                && failure.account.eq_ignore_ascii_case(&success.account)
                && failure.source_ip == success.source_ip
                && failure.occurred_at <= success.occurred_at
                && failure.occurred_at >= success.occurred_at - lookback
        })
        .collect();
    candidates.sort_by(|left, right| {
        left.occurred_at
            .cmp(&right.occurred_at)
            .then_with(|| left.generation.cmp(&right.generation))
            .then_with(|| left.record_id.cmp(&right.record_id))
    });

    for (start_index, first) in candidates.iter().enumerate() {
        let burst_end = first.occurred_at + burst_window;
        let in_burst: Vec<LogonObservation> = candidates[start_index..]
            .iter()
            .take_while(|failure| failure.occurred_at <= burst_end)
            .map(|failure| (**failure).clone())
            .collect();
        if in_burst.len() < FAILURE_THRESHOLD {
            continue;
        }
        let Some(last) = in_burst.last() else {
            continue;
        };
        if success.occurred_at - last.occurred_at > followup_window {
            continue;
        }
        return Some(AuthBurstMatch {
            rule: AUTH_BURST_THEN_SUCCESS,
            failures: in_burst,
            success: success.clone(),
            window_start: first.occurred_at,
            window_end: success.occurred_at,
        });
    }
    None
}

/// Deterministic evidence chain for one sustained authentication failure burst.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthFailureBurstMatch {
    pub rule: RuleDefinition,
    /// All failures inside the selected five-minute window, including the trigger.
    pub failures: Vec<LogonObservation>,
    /// Most recent failure in the window (the triggering record).
    pub trigger: LogonObservation,
    pub window_start: DateTime<Utc>,
    pub window_end: DateTime<Utc>,
}

impl AuthFailureBurstMatch {
    pub fn window_minutes(&self) -> i64 {
        (self.window_end - self.window_start).num_minutes()
    }
}

fn valid_source_ip(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty() && trimmed != "-"
}

/// Match "at least ten failures in five minutes" for the same host, account
/// (ASCII case-insensitive) and source IP, without requiring a later success.
///
/// `trigger` is the most recent failure of the window and becomes the alert
/// trigger. `failures` supplies candidate observations (normally all stored
/// failures for the key); `trigger` is always included exactly once even if
/// the caller did not pass it in `failures`. Receipt order is irrelevant; only
/// occurrence time is used. A missing or placeholder source IP never matches.
/// All in-window failures are retained chronologically, including extras above
/// the threshold.
pub fn match_auth_failure_burst(
    trigger: &LogonObservation,
    failures: &[LogonObservation],
) -> Option<AuthFailureBurstMatch> {
    if trigger.host.trim().is_empty()
        || trigger.account.trim().is_empty()
        || !valid_source_ip(&trigger.source_ip)
    {
        return None;
    }
    let window_start = trigger.occurred_at - Duration::minutes(FAILURE_BURST_WINDOW_MINUTES);
    let trigger_key = trigger.key();
    let mut candidates: Vec<LogonObservation> = failures
        .iter()
        .filter(|failure| {
            failure.key() != trigger_key
                && failure.host == trigger.host
                && !failure.host.trim().is_empty()
                && !failure.account.trim().is_empty()
                && failure.account.eq_ignore_ascii_case(&trigger.account)
                && valid_source_ip(&failure.source_ip)
                && failure.source_ip == trigger.source_ip
                && failure.occurred_at >= window_start
                && failure.occurred_at <= trigger.occurred_at
        })
        .cloned()
        .collect();
    candidates.push(trigger.clone());
    candidates.sort_by(|left, right| {
        left.occurred_at
            .cmp(&right.occurred_at)
            .then_with(|| left.generation.cmp(&right.generation))
            .then_with(|| left.record_id.cmp(&right.record_id))
    });
    if candidates.len() < FAILURE_BURST_THRESHOLD {
        return None;
    }
    let first = candidates.first()?.occurred_at;
    Some(AuthFailureBurstMatch {
        rule: AUTH_FAILURE_BURST,
        failures: candidates,
        trigger: trigger.clone(),
        window_start: first,
        window_end: trigger.occurred_at,
    })
}

/// Minimal typed facts the sensitive-command rule needs about one process
/// execution record.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProcessObservation {
    pub generation: String,
    pub record_id: String,
    pub host: String,
    pub account: String,
    pub process_name: String,
    pub pid: Option<u32>,
    pub source_ip: Option<String>,
    pub effective_user: Option<String>,
    pub elevated: Option<bool>,
    pub occurred_at: DateTime<Utc>,
}

impl ProcessObservation {
    /// Stable identity used in alert fingerprints and evidence links.
    pub fn key(&self) -> String {
        format!("{}:{}", self.generation, self.record_id)
    }
}

/// Match of one successful sensitive command execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SensitiveExecutionMatch {
    pub rule: RuleDefinition,
    pub observation: ProcessObservation,
    pub command: &'static str,
    pub elevated: bool,
}

fn command_basename(value: &str) -> &str {
    let trimmed = value.trim();
    trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed).trim()
}

/// Normalize a process name to its lowercase basename without a `.exe`
/// suffix so paths from Windows and Linux compare consistently.
pub fn normalize_command_name(name: &str) -> String {
    let basename = command_basename(name);
    let lowercase = basename.to_ascii_lowercase();
    lowercase
        .strip_suffix(".exe")
        .unwrap_or(&lowercase)
        .to_string()
}

/// Whether a process name matches one of the sensitive commands after
/// normalization (basename, ASCII lowercase, optional `.exe` suffix).
pub fn is_sensitive_command(name: &str) -> bool {
    let normalized = normalize_command_name(name);
    SENSITIVE_COMMANDS
        .iter()
        .any(|command| *command == normalized)
}

/// Match a successful process execution against the sensitive-command list.
/// Missing host, account or process name never match.
pub fn match_sensitive_execution(
    observation: &ProcessObservation,
) -> Option<SensitiveExecutionMatch> {
    if observation.host.trim().is_empty()
        || observation.account.trim().is_empty()
        || observation.process_name.trim().is_empty()
    {
        return None;
    }
    let normalized = normalize_command_name(&observation.process_name);
    let command = SENSITIVE_COMMANDS
        .iter()
        .find(|candidate| **candidate == normalized)?;
    let elevated = observation.elevated == Some(true)
        || observation
            .effective_user
            .as_deref()
            .is_some_and(|user| user.trim().eq_ignore_ascii_case("root"));
    Some(SensitiveExecutionMatch {
        rule: SENSITIVE_COMMAND_EXECUTION,
        observation: observation.clone(),
        command,
        elevated,
    })
}

fn fingerprint_for(rule: &RuleDefinition, key: &str) -> String {
    format!("{}:v{}:{}", rule.id, rule.version, key)
}

/// Minimal typed facts the protected-file rules need about a file event.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct FileObservation {
    pub generation: String,
    pub record_id: String,
    pub host: String,
    pub account: String,
    pub path: String,
    pub operation: FileOperation,
    pub process_name: Option<String>,
    pub pid: Option<u32>,
    pub occurred_at: DateTime<Utc>,
}

impl FileObservation {
    /// Stable identity used in alert fingerprints and evidence links.
    pub fn key(&self) -> String {
        format!("{}:{}", self.generation, self.record_id)
    }
}

/// Match of one modifying file operation over a protected path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectedFileMatch {
    pub rule: RuleDefinition,
    pub observation: FileObservation,
    /// The protected path marker that matched after normalization.
    pub marker: &'static str,
}

/// Chain match between a protected-file modification and the elevated
/// process execution that preceded it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElevationFileMatch {
    pub rule: RuleDefinition,
    pub file: FileObservation,
    pub marker: &'static str,
    pub precursor: ProcessObservation,
    pub window_start: DateTime<Utc>,
    pub window_end: DateTime<Utc>,
}

/// Normalize a Windows or Unix path for protected-path matching: forward
/// slashes, ASCII lowercase, no Windows device prefix, drive letter or
/// surrounding slashes.
pub fn normalize_file_path(path: &str) -> String {
    let mut normalized = path.trim().replace('\\', "/").to_ascii_lowercase();
    if let Some(rest) = normalized.strip_prefix("//?/") {
        normalized = rest.to_string();
    }
    while normalized.contains("//") {
        normalized = normalized.replace("//", "/");
    }
    if let Some(rest) = normalized.strip_prefix("/device/") {
        if let Some((_, tail)) = rest.split_once('/') {
            normalized = format!("/{tail}");
        }
    }
    let bytes = normalized.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        normalized = normalized[2..].to_string();
    }
    normalized
        .trim_start_matches('/')
        .trim_end_matches('/')
        .to_string()
}

/// Whether a normalized path matches one of the protected path markers at a
/// path-segment boundary (exact file, directory itself or a descendant).
pub fn matches_protected_path(path: &str) -> Option<&'static str> {
    let normalized = normalize_file_path(path);
    if normalized.is_empty() {
        return None;
    }
    PROTECTED_PATHS.iter().copied().find(|marker| {
        normalized == *marker
            || normalized.ends_with(&format!("/{marker}"))
            || normalized.starts_with(&format!("{marker}/"))
            || normalized.contains(&format!("/{marker}/"))
    })
}

/// Whether a file operation mutates content, permissions or ownership.
pub fn is_modifying_file_operation(operation: FileOperation) -> bool {
    matches!(
        operation,
        FileOperation::Write
            | FileOperation::Delete
            | FileOperation::Permissions
            | FileOperation::Ownership
    )
}

/// Match a modifying file operation over a protected path. Missing host,
/// account or path never match, and read-only or unknown operations are
/// ignored.
pub fn match_protected_file_change(observation: &FileObservation) -> Option<ProtectedFileMatch> {
    if observation.host.trim().is_empty()
        || observation.account.trim().is_empty()
        || observation.path.trim().is_empty()
        || !is_modifying_file_operation(observation.operation)
    {
        return None;
    }
    let marker = matches_protected_path(&observation.path)?;
    Some(ProtectedFileMatch {
        rule: PROTECTED_FILE_CHANGE,
        observation: observation.clone(),
        marker,
    })
}

/// Whether a process observation represents an elevated execution.
pub fn process_is_elevated(observation: &ProcessObservation) -> bool {
    observation.elevated == Some(true)
        || observation
            .effective_user
            .as_deref()
            .is_some_and(|user| user.trim().eq_ignore_ascii_case("root"))
}

fn same_process(file: &FileObservation, process: &ProcessObservation) -> bool {
    if let (Some(file_pid), Some(process_pid)) = (file.pid, process.pid) {
        return file_pid == process_pid;
    }
    match (
        file.process_name.as_deref().map(normalize_command_name),
        Some(normalize_command_name(&process.process_name)),
    ) {
        (Some(file_name), Some(process_name)) => {
            !file_name.is_empty() && !process_name.is_empty() && file_name == process_name
        }
        _ => false,
    }
}

/// Match a protected-file modification against candidate process executions.
///
/// A process is a valid precursor when it ran elevated on the same host and
/// account (ASCII case-insensitive) within `FILE_CHAIN_WINDOW_MINUTES`
/// before the file event and is attributable to the same process by PID (when
/// both sides report one) or by normalized process name. The most recent
/// qualifying precursor is selected deterministically.
pub fn match_elevation_to_protected_file(
    file: &FileObservation,
    processes: &[ProcessObservation],
) -> Option<ElevationFileMatch> {
    let file_match = match_protected_file_change(file)?;
    let lookback = Duration::minutes(FILE_CHAIN_WINDOW_MINUTES);
    let mut candidates: Vec<&ProcessObservation> = processes
        .iter()
        .filter(|process| {
            process.host == file.host
                && !process.host.trim().is_empty()
                && process.account.eq_ignore_ascii_case(&file.account)
                && process_is_elevated(process)
                && process.occurred_at <= file.occurred_at
                && process.occurred_at >= file.occurred_at - lookback
                && same_process(file, process)
        })
        .collect();
    candidates.sort_by(|left, right| {
        right
            .occurred_at
            .cmp(&left.occurred_at)
            .then_with(|| right.generation.cmp(&left.generation))
            .then_with(|| right.record_id.cmp(&left.record_id))
    });
    let precursor = (*candidates.first()?).clone();
    Some(ElevationFileMatch {
        rule: ELEVATION_TO_PROTECTED_FILE,
        file: file.clone(),
        marker: file_match.marker,
        window_start: precursor.occurred_at,
        window_end: file.occurred_at,
        precursor,
    })
}

/// Alert fingerprint for a file rule: rule ID, rule version, generation and
/// the triggering file record.
pub fn file_alert_fingerprint(rule: &RuleDefinition, observation: &FileObservation) -> String {
    fingerprint_for(rule, &observation.key())
}

/// Score a protected-file change. The chain rule adds the corroboration
/// component because an elevated precursor was linked.
pub fn score_protected_file_change(chained: bool, asset_criticality: u8) -> RiskBreakdown {
    let rule = if chained {
        ELEVATION_TO_PROTECTED_FILE
    } else {
        PROTECTED_FILE_CHANGE
    };
    RiskBreakdown::compute(
        rule.base_impact,
        if chained { FILE_CHAIN_CORROBORATION } else { 0 },
        asset_criticality,
    )
}

/// Alert fingerprint includes the rule version and the triggering record:
/// the successful logon for the chain rule, or the most recent failure for the
/// sustained failure-burst rule.
pub fn alert_fingerprint(rule: &RuleDefinition, success: &LogonObservation) -> String {
    fingerprint_for(rule, &success.key())
}

/// Alert fingerprint for a sensitive-command execution: rule ID, rule
/// version, generation and triggering record.
pub fn sensitive_alert_fingerprint(
    rule: &RuleDefinition,
    observation: &ProcessObservation,
) -> String {
    fingerprint_for(rule, &observation.key())
}

/// Severity band derived from the 0-100 risk score.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
    Critical,
}

/// Explainable risk score components stored on every alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskBreakdown {
    pub base_rule_impact: u8,
    pub corroboration: u8,
    pub asset_criticality: u8,
    pub total: u8,
    pub level: RiskLevel,
}

impl RiskBreakdown {
    /// Compute a capped 0-100 score and its severity band.
    pub fn compute(base_rule_impact: u8, corroboration: u8, asset_criticality: u8) -> Self {
        let total = base_rule_impact
            .saturating_add(corroboration)
            .saturating_add(asset_criticality)
            .min(100);
        Self {
            base_rule_impact,
            corroboration,
            asset_criticality,
            total,
            level: RiskLevel::from_score(total),
        }
    }
}

impl RiskLevel {
    pub fn from_score(score: u8) -> Self {
        match score.min(100) {
            0..=29 => Self::Low,
            30..=59 => Self::Medium,
            60..=84 => Self::High,
            _ => Self::Critical,
        }
    }
}

/// Score an authentication burst with complete evidence chain.
pub fn score_auth_burst(asset_criticality: u8) -> RiskBreakdown {
    RiskBreakdown::compute(
        AUTH_BURST_THEN_SUCCESS.base_impact,
        AUTH_CHAIN_CORROBORATION,
        asset_criticality,
    )
}

/// Score a sustained authentication failure burst with complete window evidence.
pub fn score_auth_failure_burst(asset_criticality: u8) -> RiskBreakdown {
    RiskBreakdown::compute(
        AUTH_FAILURE_BURST.base_impact,
        AUTH_FAILURE_BURST_CORROBORATION,
        asset_criticality,
    )
}

/// Score a sensitive command execution. Elevated executions receive the
/// corroboration component.
pub fn score_sensitive_execution(elevated: bool, asset_criticality: u8) -> RiskBreakdown {
    RiskBreakdown::compute(
        SENSITIVE_COMMAND_EXECUTION.base_impact,
        if elevated {
            SENSITIVE_COMMAND_CORROBORATION
        } else {
            0
        },
        asset_criticality,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(value: &str) -> DateTime<Utc> {
        value.parse().unwrap()
    }

    fn observation(record_id: &str, time: &str, account: &str, ip: &str) -> LogonObservation {
        LogonObservation {
            generation: "demo-1".to_string(),
            record_id: record_id.to_string(),
            host: "lab-win-01".to_string(),
            account: account.to_string(),
            source_ip: ip.to_string(),
            occurred_at: at(time),
        }
    }

    fn failure(record_id: &str, time: &str) -> LogonObservation {
        observation(record_id, time, "j.doe", "203.0.113.45")
    }

    #[test]
    fn matches_five_failures_in_five_minutes_then_success() {
        let success = observation("49", "2026-12-22T12:00:00Z", "j.doe", "203.0.113.45");
        let failures = vec![
            failure("1", "2026-12-22T11:47:00Z"),
            failure("2", "2026-12-22T11:48:00Z"),
            failure("3", "2026-12-22T11:49:00Z"),
            failure("4", "2026-12-22T11:50:00Z"),
            failure("5", "2026-12-22T11:51:00Z"),
        ];
        let matched = match_auth_burst_then_success(&success, &failures).unwrap();
        assert_eq!(matched.rule, AUTH_BURST_THEN_SUCCESS);
        assert_eq!(matched.failures.len(), 5);
        assert_eq!(matched.success.record_id, "49");
        assert_eq!(matched.window_start, at("2026-12-22T11:47:00Z"));
        assert_eq!(matched.window_end, at("2026-12-22T12:00:00Z"));
    }

    #[test]
    fn enforces_window_boundaries() {
        let success = observation("6", "2026-12-22T12:00:00Z", "j.doe", "203.0.113.45");
        // Five failures spanning exactly five minutes, last exactly ten minutes before success.
        let exact = vec![
            failure("1", "2026-12-22T11:45:00Z"),
            failure("2", "2026-12-22T11:46:00Z"),
            failure("3", "2026-12-22T11:47:00Z"),
            failure("4", "2026-12-22T11:48:00Z"),
            failure("5", "2026-12-22T11:50:00Z"),
        ];
        assert!(match_auth_burst_then_success(&success, &exact).is_some());

        let too_late = observation("7", "2026-12-22T12:00:00.001Z", "j.doe", "203.0.113.45");
        assert!(match_auth_burst_then_success(&too_late, &exact).is_none());

        let too_wide = vec![
            failure("1", "2026-12-22T11:40:00Z"),
            failure("2", "2026-12-22T11:46:00Z"),
            failure("3", "2026-12-22T11:47:00Z"),
            failure("4", "2026-12-22T11:48:00Z"),
            failure("5", "2026-12-22T11:49:00Z"),
        ];
        assert!(match_auth_burst_then_success(&success, &too_wide).is_none());
    }

    #[test]
    fn requires_five_failures_and_matching_key() {
        let success = observation("9", "2026-12-22T12:00:00Z", "j.doe", "203.0.113.45");
        let mut failures = vec![
            failure("1", "2026-12-22T11:52:00Z"),
            failure("2", "2026-12-22T11:53:00Z"),
            failure("3", "2026-12-22T11:54:00Z"),
            failure("4", "2026-12-22T11:55:00Z"),
        ];
        assert!(match_auth_burst_then_success(&success, &failures).is_none());

        failures.push(observation(
            "5",
            "2026-12-22T11:56:00Z",
            "j.doe",
            "198.51.100.7",
        ));
        assert!(match_auth_burst_then_success(&success, &failures).is_none());

        let mut other_host = failure("5", "2026-12-22T11:56:00Z");
        other_host.host = "lab-win-02".to_string();
        failures[4] = other_host;
        assert!(match_auth_burst_then_success(&success, &failures).is_none());

        let mut other_account = failure("5", "2026-12-22T11:56:00Z");
        other_account.account = "alice".to_string();
        failures[4] = other_account;
        assert!(match_auth_burst_then_success(&success, &failures).is_none());

        failures[4] = failure("5", "2026-12-22T11:56:00Z");
        assert!(match_auth_burst_then_success(&success, &failures).is_some());
    }

    #[test]
    fn matches_case_insensitive_account_and_ignores_later_failures() {
        let success = observation("9", "2026-12-22T12:00:00Z", "J.Doe", "203.0.113.45");
        let mut failures: Vec<_> = (0..5)
            .map(|index| {
                failure(
                    &format!("{index}"),
                    &format!("2026-12-22T11:5{}:00Z", index + 2),
                )
            })
            .collect();
        failures.push(failure("99", "2026-12-22T12:01:00Z"));
        let matched = match_auth_burst_then_success(&success, &failures).unwrap();
        assert_eq!(matched.failures.len(), 5);
        assert!(matched.failures.iter().all(|item| item.record_id != "99"));
    }

    #[test]
    fn evidence_is_sorted_and_retains_extra_failures_in_the_burst_window() {
        let success = observation("9", "2026-12-22T12:00:00Z", "j.doe", "203.0.113.45");
        let failures = vec![
            failure("3", "2026-12-22T11:55:00Z"),
            failure("1", "2026-12-22T11:52:00Z"),
            failure("5", "2026-12-22T11:57:00Z"),
            failure("2", "2026-12-22T11:54:00Z"),
            failure("4", "2026-12-22T11:56:00Z"),
            failure("6", "2026-12-22T11:58:00Z"),
        ];
        let matched = match_auth_burst_then_success(&success, &failures).unwrap();
        let ids: Vec<&str> = matched
            .failures
            .iter()
            .map(|item| item.record_id.as_str())
            .collect();
        assert_eq!(ids, ["1", "2", "3", "4", "5"]);
        assert_eq!(matched.window_minutes(), 8);
    }

    #[test]
    fn fingerprint_changes_with_rule_version_and_record() {
        let success = observation("9", "2026-12-22T12:00:00Z", "j.doe", "203.0.113.45");
        let first = alert_fingerprint(&AUTH_BURST_THEN_SUCCESS, &success);
        assert!(first.starts_with("auth_failure_burst_then_success:v1.0.0:demo-1:9"));
        let mut other = success.clone();
        other.record_id = "10".to_string();
        assert_ne!(first, alert_fingerprint(&AUTH_BURST_THEN_SUCCESS, &other));
        let mut versioned = AUTH_BURST_THEN_SUCCESS;
        versioned.version = "1.1.0";
        assert_ne!(first, alert_fingerprint(&versioned, &success));
    }

    #[test]
    fn risk_score_caps_fields_and_assigns_levels() {
        let low = RiskBreakdown::compute(10, 0, 0);
        assert_eq!((low.total, low.level), (10, RiskLevel::Low));
        assert_eq!(RiskLevel::from_score(29), RiskLevel::Low);
        assert_eq!(RiskLevel::from_score(30), RiskLevel::Medium);
        assert_eq!(RiskLevel::from_score(59), RiskLevel::Medium);
        assert_eq!(RiskLevel::from_score(60), RiskLevel::High);
        assert_eq!(RiskLevel::from_score(84), RiskLevel::High);
        assert_eq!(RiskLevel::from_score(85), RiskLevel::Critical);
        assert_eq!(RiskLevel::from_score(100), RiskLevel::Critical);
        let capped = RiskBreakdown::compute(90, 15, 15);
        assert_eq!(capped.total, 100);
        assert_eq!(capped.level, RiskLevel::Critical);

        let auth = score_auth_burst(0);
        assert_eq!(auth.base_rule_impact, 70);
        assert_eq!(auth.corroboration, 15);
        assert_eq!(auth.total, 85);
        assert_eq!(auth.level, RiskLevel::Critical);
        assert_eq!(score_auth_burst(15).total, 100);
    }

    fn failure_at(record_id: &str, occurred_at: DateTime<Utc>) -> LogonObservation {
        let mut item = failure(record_id, "2026-12-22T00:00:00Z");
        item.occurred_at = occurred_at;
        item
    }

    fn burst_failures(trigger_time: DateTime<Utc>, count: usize) -> Vec<LogonObservation> {
        (0..count)
            .map(|index| {
                let offset = count - index;
                failure_at(
                    &index.to_string(),
                    trigger_time - Duration::seconds(offset as i64),
                )
            })
            .collect()
    }

    #[test]
    fn failure_burst_requires_ten_failures_and_includes_the_trigger() {
        let trigger_time = at("2026-12-22T12:10:00Z");
        let trigger = failure_at("t", trigger_time);
        let eight = burst_failures(trigger_time, 8);
        let mut nine = eight.clone();
        nine.push(trigger.clone());
        assert!(match_auth_failure_burst(&trigger, &nine).is_none());

        // Nine other failures plus the trigger fill the threshold whether the
        // trigger is repeated in the candidate list or not.
        let nine_others = burst_failures(trigger_time, 9);
        let matched = match_auth_failure_burst(&trigger, &nine_others).unwrap();
        assert_eq!(matched.rule, AUTH_FAILURE_BURST);
        assert_eq!(matched.failures.len(), FAILURE_BURST_THRESHOLD);
        assert_eq!(matched.trigger.record_id, "t");
        assert_eq!(matched.window_end, trigger_time);
        assert_eq!(matched.window_start, trigger_time - Duration::seconds(9));
        let mut ten = nine_others.clone();
        ten.push(trigger.clone());
        let matched = match_auth_failure_burst(&trigger, &ten).unwrap();
        assert_eq!(matched.failures.len(), FAILURE_BURST_THRESHOLD);
        assert_eq!(
            matched
                .failures
                .iter()
                .filter(|item| item.key() == trigger.key())
                .count(),
            1
        );
    }

    #[test]
    fn failure_burst_window_boundaries_are_inclusive_and_older_failures_do_not_count() {
        let trigger_time = at("2026-12-22T12:10:00Z");
        let trigger = failure_at("t", trigger_time);
        let mut nine: Vec<_> = (1..=9)
            .map(|index| {
                failure_at(
                    &format!("old-{index}"),
                    trigger_time - Duration::seconds(index * 20),
                )
            })
            .collect();

        // Exactly five minutes before the trigger still counts.
        nine[0] = failure_at(
            "old-1",
            trigger_time - Duration::minutes(FAILURE_BURST_WINDOW_MINUTES),
        );
        assert!(match_auth_failure_burst(&trigger, &nine).is_some());

        // One second beyond the five-minute boundary does not count.
        nine[0] = failure_at(
            "old-1",
            trigger_time - Duration::minutes(FAILURE_BURST_WINDOW_MINUTES) - Duration::seconds(1),
        );
        assert!(match_auth_failure_burst(&trigger, &nine).is_none());

        // Failures after the trigger are ignored for this trigger.
        let later = failure_at("later", trigger_time + Duration::seconds(1));
        let mut with_later = nine.clone();
        with_later.push(later);
        assert!(match_auth_failure_burst(&trigger, &with_later).is_none());
    }

    #[test]
    fn failure_burst_requires_same_host_case_insensitive_account_and_source_ip() {
        let trigger_time = at("2026-12-22T12:10:00Z");
        let mut trigger = failure_at("t", trigger_time);
        trigger.account = "J.Doe".to_string();
        let base = burst_failures(trigger_time, 9);
        assert!(match_auth_failure_burst(&trigger, &base).is_some());

        for mutate in [
            |item: &mut LogonObservation| item.host = "lab-win-02".to_string(),
            |item: &mut LogonObservation| item.source_ip = "198.51.100.7".to_string(),
            |item: &mut LogonObservation| item.account = "alice".to_string(),
        ] {
            let mut failures = base.clone();
            mutate(&mut failures[0]);
            assert!(match_auth_failure_burst(&trigger, &failures).is_none());
        }

        // Missing or placeholder source IPs never match.
        let mut missing_ip = base.clone();
        for item in &mut missing_ip {
            item.source_ip = "-".to_string();
        }
        let mut dash_trigger = trigger.clone();
        dash_trigger.source_ip = "-".to_string();
        assert!(match_auth_failure_burst(&dash_trigger, &missing_ip).is_none());
        let mut empty_ip = trigger.clone();
        empty_ip.source_ip = "   ".to_string();
        assert!(match_auth_failure_burst(&empty_ip, &base).is_none());
    }

    #[test]
    fn failure_burst_sorts_evidence_chronologically_and_keeps_extras() {
        let trigger_time = at("2026-12-22T12:00:12Z");
        let trigger = failure_at("f11", trigger_time);
        let ordered: Vec<_> = (0..11)
            .map(|index| {
                failure_at(
                    &format!("f{index}"),
                    trigger_time - Duration::seconds(11 - index),
                )
            })
            .collect();
        let unordered = vec![
            ordered[4].clone(),
            ordered[0].clone(),
            ordered[9].clone(),
            ordered[2].clone(),
            ordered[7].clone(),
            ordered[1].clone(),
            ordered[10].clone(),
            ordered[5].clone(),
            ordered[3].clone(),
            ordered[8].clone(),
            ordered[6].clone(),
        ];
        let matched = match_auth_failure_burst(&trigger, &unordered).unwrap();
        let ids: Vec<&str> = matched
            .failures
            .iter()
            .map(|item| item.record_id.as_str())
            .collect();
        assert_eq!(
            ids,
            ["f0", "f1", "f2", "f3", "f4", "f5", "f6", "f7", "f8", "f9", "f10", "f11"]
        );
        assert_eq!(matched.window_start, trigger_time - Duration::seconds(11));
        assert_eq!(matched.window_end, trigger_time);
        assert_eq!(matched.window_minutes(), 0);
        assert_eq!(matched.trigger.record_id, "f11");
    }

    #[test]
    fn failure_burst_fingerprint_and_catalog_are_versioned() {
        let trigger = failure_at("10", at("2026-12-22T12:10:00Z"));
        let fingerprint = alert_fingerprint(&AUTH_FAILURE_BURST, &trigger);
        assert!(fingerprint.starts_with("auth_failure_burst:v1.0.0:demo-1:10"));
        let mut versioned = AUTH_FAILURE_BURST;
        versioned.version = "1.1.0";
        assert_ne!(fingerprint, alert_fingerprint(&versioned, &trigger));
        let mut other = trigger.clone();
        other.record_id = "11".to_string();
        assert_ne!(fingerprint, alert_fingerprint(&AUTH_FAILURE_BURST, &other));

        assert_eq!(AUTH_FAILURE_BURST.id, "auth_failure_burst");
        assert_eq!(AUTH_FAILURE_BURST.family, "authentication");
        assert_eq!(AUTH_FAILURE_BURST.version, "1.0.0");
        assert_eq!(AUTH_FAILURE_BURST.base_impact, 50);

        let rules = catalog();
        assert_eq!(rules.len(), 5);
        assert_eq!(rules[0].id, "auth_failure_burst_then_success");
        assert_eq!(rules[1].id, "auth_failure_burst");
        assert_eq!(rules[2].id, "sensitive_command_execution");
        assert_eq!(rules[3].id, "protected_file_change");
        assert_eq!(rules[4].id, "elevation_to_protected_file");
    }

    #[test]
    fn failure_burst_score_is_high_with_explainable_components() {
        let score = score_auth_failure_burst(0);
        assert_eq!(score.base_rule_impact, 50);
        assert_eq!(score.corroboration, 15);
        assert_eq!(score.asset_criticality, 0);
        assert_eq!(score.total, 65);
        assert_eq!(score.level, RiskLevel::High);
        let boosted = score_auth_failure_burst(20);
        assert_eq!(boosted.total, 85);
        assert_eq!(boosted.level, RiskLevel::Critical);
        assert_eq!(score_auth_failure_burst(60).total, 100);
    }

    fn process(record_id: &str, name: &str) -> ProcessObservation {
        ProcessObservation {
            generation: "demo-1".to_string(),
            record_id: record_id.to_string(),
            host: "edge-01".to_string(),
            account: "andresl".to_string(),
            process_name: name.to_string(),
            pid: Some(4242),
            source_ip: None,
            effective_user: Some("root".to_string()),
            elevated: Some(true),
            occurred_at: at("2026-12-22T12:00:00Z"),
        }
    }

    #[test]
    fn sensitive_command_matches_exact_and_case_insensitive_names() {
        assert!(is_sensitive_command("nmap"));
        assert!(is_sensitive_command("NMAP"));
        assert!(is_sensitive_command("  Nmap  "));
        let matched = match_sensitive_execution(&process("1", "NMAP")).unwrap();
        assert_eq!(matched.rule, SENSITIVE_COMMAND_EXECUTION);
        assert_eq!(matched.command, "nmap");
        assert_eq!(matched.observation.record_id, "1");
    }

    #[test]
    fn sensitive_command_handles_unix_and_windows_paths_and_exe_suffix() {
        assert!(is_sensitive_command("/usr/bin/nmap"));
        assert!(is_sensitive_command("C:\\Tools\\Nmap.EXE"));
        assert!(is_sensitive_command("\\\\server\\share\\curl.exe"));
        assert_eq!(
            match_sensitive_execution(&process("2", "/usr/bin/tshark"))
                .unwrap()
                .command,
            "tshark"
        );
        assert_eq!(
            match_sensitive_execution(&process("3", "C:\\bin\\WGET.EXE"))
                .unwrap()
                .command,
            "wget"
        );
        assert_eq!(normalize_command_name(" /usr/bin/CURL.EXE "), "curl");
    }

    #[test]
    fn every_listed_command_matches_and_benign_commands_do_not() {
        for command in SENSITIVE_COMMANDS {
            let matched = match_sensitive_execution(&process("10", command))
                .unwrap_or_else(|| panic!("{command} should match"));
            assert_eq!(matched.command, command);
        }
        for benign in ["systemctl", "id", "ls", "apt", "sudo", "", "  "] {
            assert!(!is_sensitive_command(benign), "{benign} should not match");
            assert!(match_sensitive_execution(&process("11", benign)).is_none());
        }
    }

    #[test]
    fn sensitive_command_requires_host_account_and_process_name() {
        for mutate in [
            |item: &mut ProcessObservation| item.host = "  ".to_string(),
            |item: &mut ProcessObservation| item.account = "".to_string(),
            |item: &mut ProcessObservation| item.process_name = " ".to_string(),
            |item: &mut ProcessObservation| item.process_name = "/usr/bin/".to_string(),
        ] {
            let mut item = process("20", "nmap");
            mutate(&mut item);
            assert!(match_sensitive_execution(&item).is_none());
        }
    }

    #[test]
    fn sensitive_command_elevation_uses_bool_or_root_effective_user() {
        let mut boolean = process("30", "nmap");
        boolean.effective_user = Some("andresl".to_string());
        boolean.elevated = Some(true);
        assert!(match_sensitive_execution(&boolean).unwrap().elevated);

        let mut root_user = process("31", "nmap");
        root_user.elevated = None;
        root_user.effective_user = Some(" ROOT ".to_string());
        assert!(match_sensitive_execution(&root_user).unwrap().elevated);

        let mut not_elevated = process("32", "nmap");
        not_elevated.elevated = Some(false);
        not_elevated.effective_user = Some("andresl".to_string());
        assert!(!match_sensitive_execution(&not_elevated).unwrap().elevated);

        let mut missing = process("33", "nmap");
        missing.elevated = None;
        missing.effective_user = None;
        assert!(!match_sensitive_execution(&missing).unwrap().elevated);
    }

    #[test]
    fn sensitive_command_scores_elevated_and_plain_executions() {
        let elevated = score_sensitive_execution(true, 0);
        assert_eq!(elevated.base_rule_impact, 50);
        assert_eq!(elevated.corroboration, 15);
        assert_eq!(elevated.asset_criticality, 0);
        assert_eq!(elevated.total, 65);
        assert_eq!(elevated.level, RiskLevel::High);

        let plain = score_sensitive_execution(false, 0);
        assert_eq!(plain.base_rule_impact, 50);
        assert_eq!(plain.corroboration, 0);
        assert_eq!(plain.total, 50);
        assert_eq!(plain.level, RiskLevel::Medium);

        let boosted = score_sensitive_execution(false, 20);
        assert_eq!(boosted.total, 70);
        assert_eq!(boosted.level, RiskLevel::High);
        assert_eq!(score_sensitive_execution(true, 60).total, 100);
        assert_eq!(
            score_sensitive_execution(true, 60).level,
            RiskLevel::Critical
        );
    }

    #[test]
    fn sensitive_fingerprint_includes_rule_version_generation_and_record() {
        let item = process("record-1", "nmap");
        let fingerprint = sensitive_alert_fingerprint(&SENSITIVE_COMMAND_EXECUTION, &item);
        assert_eq!(
            fingerprint,
            "sensitive_command_execution:v1.0.0:demo-1:record-1"
        );
        let mut versioned = SENSITIVE_COMMAND_EXECUTION;
        versioned.version = "1.1.0";
        assert_ne!(fingerprint, sensitive_alert_fingerprint(&versioned, &item));
        let mut other_record = item.clone();
        other_record.record_id = "record-2".to_string();
        assert_ne!(
            fingerprint,
            sensitive_alert_fingerprint(&SENSITIVE_COMMAND_EXECUTION, &other_record)
        );
        let mut other_generation = item.clone();
        other_generation.generation = "demo-2".to_string();
        assert_ne!(
            fingerprint,
            sensitive_alert_fingerprint(&SENSITIVE_COMMAND_EXECUTION, &other_generation)
        );
        assert_eq!(
            sensitive_alert_fingerprint(&SENSITIVE_COMMAND_EXECUTION, &item),
            alert_fingerprint(
                &SENSITIVE_COMMAND_EXECUTION,
                &LogonObservation {
                    generation: "demo-1".to_string(),
                    record_id: "record-1".to_string(),
                    host: "edge-01".to_string(),
                    account: "andresl".to_string(),
                    source_ip: String::new(),
                    occurred_at: item.occurred_at,
                }
            )
        );
    }

    #[test]
    fn catalog_has_five_rules_with_expected_metadata() {
        let rules = catalog();
        assert_eq!(rules.len(), 5);
        assert_eq!(rules[0], AUTH_BURST_THEN_SUCCESS);
        assert_eq!(rules[1], AUTH_FAILURE_BURST);
        assert_eq!(rules[2], SENSITIVE_COMMAND_EXECUTION);
        assert_eq!(rules[3], PROTECTED_FILE_CHANGE);
        assert_eq!(rules[4], ELEVATION_TO_PROTECTED_FILE);
        assert_eq!(
            SENSITIVE_COMMAND_EXECUTION.id,
            "sensitive_command_execution"
        );
        assert_eq!(SENSITIVE_COMMAND_EXECUTION.family, "execution");
        assert_eq!(SENSITIVE_COMMAND_EXECUTION.version, "1.0.0");
        assert_eq!(SENSITIVE_COMMAND_EXECUTION.title, "Ejecución sensible");
        assert_eq!(SENSITIVE_COMMAND_EXECUTION.base_impact, 50);
        assert_eq!(SENSITIVE_COMMANDS.len(), 20);
        assert_eq!(SENSITIVE_COMMAND_CORROBORATION, 15);
        assert_eq!(PROTECTED_FILE_CHANGE.id, "protected_file_change");
        assert_eq!(PROTECTED_FILE_CHANGE.family, "filesystem");
        assert_eq!(PROTECTED_FILE_CHANGE.version, "1.0.0");
        assert_eq!(PROTECTED_FILE_CHANGE.base_impact, 50);
        assert_eq!(
            ELEVATION_TO_PROTECTED_FILE.id,
            "elevation_to_protected_file"
        );
        assert_eq!(ELEVATION_TO_PROTECTED_FILE.family, "filesystem");
        assert_eq!(ELEVATION_TO_PROTECTED_FILE.version, "1.0.0");
        assert_eq!(ELEVATION_TO_PROTECTED_FILE.base_impact, 50);
        assert_eq!(FILE_CHAIN_CORROBORATION, 15);
        assert_eq!(FILE_CHAIN_WINDOW_MINUTES, 10);
    }

    fn file_obs(record_id: &str, path: &str, operation: FileOperation) -> FileObservation {
        FileObservation {
            generation: "demo-1".to_string(),
            record_id: record_id.to_string(),
            host: "lab-win-01".to_string(),
            account: "j.doe".to_string(),
            path: path.to_string(),
            operation,
            process_name: Some("powershell.exe".to_string()),
            pid: Some(10768),
            occurred_at: at("2026-12-22T12:00:00Z"),
        }
    }

    #[test]
    fn normalizes_windows_and_unix_paths() {
        assert_eq!(
            normalize_file_path(r"C:\Windows\System32\config\SAM"),
            "windows/system32/config/sam"
        );
        assert_eq!(
            normalize_file_path(r"\Device\HarddiskVolume3\Windows\System32\config\SAM"),
            "windows/system32/config/sam"
        );
        assert_eq!(
            normalize_file_path("/etc/ssh/sshd_config"),
            "etc/ssh/sshd_config"
        );
        assert_eq!(
            normalize_file_path(
                r"C:\Users\j.doe\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\evil.lnk"
            ),
            "users/j.doe/appdata/roaming/microsoft/windows/start menu/programs/startup/evil.lnk"
        );
        assert_eq!(normalize_file_path("  "), "");
    }

    #[test]
    fn protected_paths_match_at_segment_boundaries_only() {
        for marker in PROTECTED_PATHS {
            let windows_path = format!("C:\\{}", marker.replace('/', "\\"));
            assert_eq!(
                matches_protected_path(&windows_path),
                Some(marker),
                "{windows_path}"
            );
        }
        assert_eq!(
            matches_protected_path(r"C:\Windows\System32\config\SAM"),
            Some("windows/system32/config/sam")
        );
        assert_eq!(
            matches_protected_path("/etc/sudoers.d/90-cloud-init"),
            Some("etc/sudoers.d")
        );
        assert_eq!(
            matches_protected_path("/home/j.doe/.ssh/authorized_keys"),
            Some(".ssh/authorized_keys")
        );
        assert_eq!(
            matches_protected_path(r"C:\Windows\System32\Tasks\Updater"),
            Some("windows/system32/tasks")
        );
        assert_eq!(
            matches_protected_path("/var/spool/cron/crontabs/root"),
            Some("var/spool/cron")
        );
        assert!(matches_protected_path(r"C:\Windows\System32\config\SAM.bak").is_none());
        assert!(matches_protected_path("/etc/shadow-").is_none());
        assert!(matches_protected_path(r"C:\Users\j.doe\Documents\notes.txt").is_none());
        assert!(matches_protected_path("").is_none());
    }

    #[test]
    fn protected_file_change_requires_modifying_operation_and_identity() {
        for operation in [
            FileOperation::Write,
            FileOperation::Delete,
            FileOperation::Permissions,
            FileOperation::Ownership,
        ] {
            let item = file_obs("1", r"C:\Windows\System32\config\SAM", operation);
            let matched = match_protected_file_change(&item).unwrap();
            assert_eq!(matched.rule, PROTECTED_FILE_CHANGE);
            assert_eq!(matched.marker, "windows/system32/config/sam");
        }
        for operation in [FileOperation::Read, FileOperation::Other] {
            let item = file_obs("2", r"C:\Windows\System32\config\SAM", operation);
            assert!(match_protected_file_change(&item).is_none());
        }
        let benign = file_obs("3", r"C:\Users\j.doe\notes.txt", FileOperation::Write);
        assert!(match_protected_file_change(&benign).is_none());

        for mutate in [
            |item: &mut FileObservation| item.host = " ".to_string(),
            |item: &mut FileObservation| item.account = "".to_string(),
            |item: &mut FileObservation| item.path = "  ".to_string(),
            |item: &mut FileObservation| item.path = r"C:\Windows\System32\config\SAMX".to_string(),
        ] {
            let mut item = file_obs("4", r"C:\Windows\System32\config\SAM", FileOperation::Write);
            mutate(&mut item);
            assert!(match_protected_file_change(&item).is_none());
        }
    }

    #[test]
    fn elevation_chain_matches_same_process_within_ten_minutes() {
        let file = file_obs(
            "10",
            r"C:\Windows\System32\config\SAM",
            FileOperation::Write,
        );
        let mut elevated = process(
            "20",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        );
        elevated.host = "lab-win-01".to_string();
        elevated.account = "J.DOE".to_string();
        elevated.pid = Some(10768);
        elevated.occurred_at = at("2026-12-22T11:52:00Z");
        elevated.effective_user = None;

        let matched = match_elevation_to_protected_file(&file, &[elevated.clone()]).unwrap();
        assert_eq!(matched.rule, ELEVATION_TO_PROTECTED_FILE);
        assert_eq!(matched.precursor.record_id, "20");
        assert_eq!(matched.window_start, at("2026-12-22T11:52:00Z"));
        assert_eq!(matched.window_end, at("2026-12-22T12:00:00Z"));
        assert_eq!(matched.marker, "windows/system32/config/sam");

        // Exactly ten minutes before is inside the inclusive window.
        let mut boundary = elevated.clone();
        boundary.occurred_at = at("2026-12-22T11:50:00Z");
        assert!(match_elevation_to_protected_file(&file, &[boundary]).is_some());

        // Older than ten minutes, after the file, non-elevated or different process do not match.
        let mut too_old = elevated.clone();
        too_old.occurred_at = at("2026-12-22T11:49:59Z");
        assert!(match_elevation_to_protected_file(&file, &[too_old]).is_none());

        let mut after = elevated.clone();
        after.occurred_at = at("2026-12-22T12:00:01Z");
        assert!(match_elevation_to_protected_file(&file, &[after]).is_none());

        let mut limited = elevated.clone();
        limited.elevated = Some(false);
        assert!(match_elevation_to_protected_file(&file, &[limited]).is_none());

        let mut different_pid = elevated.clone();
        different_pid.pid = Some(9999);
        assert!(match_elevation_to_protected_file(&file, &[different_pid]).is_none());

        let mut different_host = elevated.clone();
        different_host.host = "lab-win-02".to_string();
        assert!(match_elevation_to_protected_file(&file, &[different_host]).is_none());
    }

    #[test]
    fn elevation_chain_falls_back_to_process_name_and_picks_most_recent() {
        let mut file = file_obs(
            "11",
            r"C:\Windows\System32\config\SAM",
            FileOperation::Delete,
        );
        file.pid = None;
        let mut older = process("21", r"C:\Windows\System32\cmd.exe");
        older.host = "lab-win-01".to_string();
        older.account = "j.doe".to_string();
        older.pid = None;
        older.effective_user = None;
        older.occurred_at = at("2026-12-22T11:40:00Z");
        let mut newer = older.clone();
        newer.record_id = "22".to_string();
        newer.occurred_at = at("2026-12-22T11:55:00Z");
        file.process_name = Some("cmd.exe".to_string());

        let matched =
            match_elevation_to_protected_file(&file, &[older.clone(), newer.clone()]).unwrap();
        assert_eq!(matched.precursor.record_id, "22");
        assert_eq!(matched.window_start, at("2026-12-22T11:55:00Z"));

        // Root effective_user counts as elevated for Linux sudo events.
        let mut root = process("23", "bash");
        root.host = "lab-win-01".to_string();
        root.account = "j.doe".to_string();
        root.pid = None;
        root.elevated = None;
        root.effective_user = Some("ROOT".to_string());
        root.occurred_at = at("2026-12-22T11:58:00Z");
        file.process_name = Some("bash".to_string());
        let matched = match_elevation_to_protected_file(&file, &[root]).unwrap();
        assert_eq!(matched.precursor.record_id, "23");
    }

    #[test]
    fn file_scores_and_fingerprint_include_version_and_chain_corroboration() {
        let plain = score_protected_file_change(false, 0);
        assert_eq!(plain.base_rule_impact, 50);
        assert_eq!(plain.corroboration, 0);
        assert_eq!(plain.total, 50);
        assert_eq!(plain.level, RiskLevel::Medium);

        let chained = score_protected_file_change(true, 0);
        assert_eq!(chained.base_rule_impact, 50);
        assert_eq!(chained.corroboration, 15);
        assert_eq!(chained.total, 65);
        assert_eq!(chained.level, RiskLevel::High);
        assert_eq!(score_protected_file_change(true, 40).total, 100);
        assert_eq!(
            score_protected_file_change(true, 40).level,
            RiskLevel::Critical
        );

        let item = file_obs("record-1", "/etc/shadow", FileOperation::Write);
        let fingerprint = file_alert_fingerprint(&PROTECTED_FILE_CHANGE, &item);
        assert_eq!(fingerprint, "protected_file_change:v1.0.0:demo-1:record-1");
        assert_ne!(
            fingerprint,
            file_alert_fingerprint(&ELEVATION_TO_PROTECTED_FILE, &item)
        );
        let mut versioned = PROTECTED_FILE_CHANGE;
        versioned.version = "1.1.0";
        assert_ne!(fingerprint, file_alert_fingerprint(&versioned, &item));
    }
}
