//! Pure detection rules, matching and risk scoring.
//!
//! This crate owns versioned rule definitions, deterministic window matching
//! and score components. It performs no I/O; the collector persistence layer
//! supplies typed observations and stores the resulting matches.

use chrono::{DateTime, Duration, Utc};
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

/// Static catalog of rules implemented by the current release.
pub fn catalog() -> [RuleDefinition; 2] {
    [AUTH_BURST_THEN_SUCCESS, AUTH_FAILURE_BURST]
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

/// Alert fingerprint includes the rule version and the triggering record:
/// the successful logon for the chain rule, or the most recent failure for the
/// sustained failure-burst rule.
pub fn alert_fingerprint(rule: &RuleDefinition, success: &LogonObservation) -> String {
    format!("{}:v{}:{}", rule.id, rule.version, success.key())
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
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].id, "auth_failure_burst_then_success");
        assert_eq!(rules[1].id, "auth_failure_burst");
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
}
