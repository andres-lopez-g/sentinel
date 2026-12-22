//! Pure journal coverage and silence health assessment.

use chrono::{DateTime, Duration, Utc};

/// Stable gap reason: the global journal has no recent entries.
pub const JOURNAL_SILENCE: &str = "journal_silence";
/// Stable gap reason: the global journal does not reach back far enough.
pub const JOURNAL_COVERAGE_LOW: &str = "journal_coverage_low";

/// Seconds of history required to trust the journal and maximum age of the
/// newest journal entry before the source is considered degraded. `0` disables
/// the corresponding check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JournalHealthThresholds {
    pub min_coverage_hours: u32,
    pub max_silence_hours: u32,
}

/// Result of assessing the global journal state.
///
/// `reasons` is ordered deterministically: `journal_silence` followed by
/// `journal_coverage_low` when both checks are enabled and fail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalHealth {
    pub degraded: bool,
    pub reasons: Vec<&'static str>,
}

/// Assess journal health from the newest global entry timestamp and whether
/// the journal contains history older than `now - min_coverage_hours`.
///
/// Each enabled check is independent. In particular, an empty journal
/// (`newest == None`) with both checks enabled reports both `journal_silence`
/// and `journal_coverage_low` when no older history exists. An entry exactly
/// at a threshold boundary is healthy; only an age strictly greater than the
/// configured limit is silence.
pub fn assess_journal_health(
    newest: Option<DateTime<Utc>>,
    has_history_before_coverage_cutoff: bool,
    now: DateTime<Utc>,
    thresholds: &JournalHealthThresholds,
) -> JournalHealth {
    let mut reasons = Vec::new();
    if thresholds.max_silence_hours > 0 {
        let silent = match newest {
            None => true,
            Some(newest) => {
                now.signed_duration_since(newest)
                    > Duration::hours(i64::from(thresholds.max_silence_hours))
            }
        };
        if silent {
            reasons.push(JOURNAL_SILENCE);
        }
    }
    if thresholds.min_coverage_hours > 0 && !has_history_before_coverage_cutoff {
        reasons.push(JOURNAL_COVERAGE_LOW);
    }
    JournalHealth {
        degraded: !reasons.is_empty(),
        reasons,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-22T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    fn thresholds(min_coverage_hours: u32, max_silence_hours: u32) -> JournalHealthThresholds {
        JournalHealthThresholds {
            min_coverage_hours,
            max_silence_hours,
        }
    }

    #[test]
    fn healthy_with_recent_entry_and_old_history() {
        let at = now();
        let health = assess_journal_health(
            Some(at - Duration::minutes(5)),
            true,
            at,
            &thresholds(24, 24),
        );
        assert!(!health.degraded);
        assert!(health.reasons.is_empty());
    }

    #[test]
    fn silence_boundary_is_exact() {
        let at = now();
        let at_limit = assess_journal_health(
            Some(at - Duration::hours(24)),
            true,
            at,
            &thresholds(24, 24),
        );
        assert!(!at_limit.degraded);

        let one_second_past = assess_journal_health(
            Some(at - Duration::hours(24) - Duration::seconds(1)),
            true,
            at,
            &thresholds(24, 24),
        );
        assert!(one_second_past.degraded);
        assert_eq!(one_second_past.reasons, vec![JOURNAL_SILENCE]);
    }

    #[test]
    fn missing_newest_entry_is_silence() {
        let at = now();
        let health = assess_journal_health(None, true, at, &thresholds(24, 24));
        assert!(health.degraded);
        assert_eq!(health.reasons, vec![JOURNAL_SILENCE]);
    }

    #[test]
    fn missing_coverage_history_reports_coverage_low() {
        let at = now();
        let health = assess_journal_health(
            Some(at - Duration::minutes(1)),
            false,
            at,
            &thresholds(24, 24),
        );
        assert!(health.degraded);
        assert_eq!(health.reasons, vec![JOURNAL_COVERAGE_LOW]);
    }

    #[test]
    fn empty_journal_with_both_checks_enabled_reports_both_reasons_in_stable_order() {
        let at = now();
        let health = assess_journal_health(None, false, at, &thresholds(24, 24));
        assert!(health.degraded);
        assert_eq!(
            health.reasons,
            vec![JOURNAL_SILENCE, JOURNAL_COVERAGE_LOW]
        );
    }

    #[test]
    fn zero_disables_each_check_independently() {
        let at = now();
        let both_disabled = assess_journal_health(None, false, at, &thresholds(0, 0));
        assert!(!both_disabled.degraded);
        assert!(both_disabled.reasons.is_empty());

        let silence_only = assess_journal_health(None, false, at, &thresholds(0, 24));
        assert_eq!(silence_only.reasons, vec![JOURNAL_SILENCE]);

        let coverage_only = assess_journal_health(None, false, at, &thresholds(24, 0));
        assert_eq!(coverage_only.reasons, vec![JOURNAL_COVERAGE_LOW]);
    }
}
