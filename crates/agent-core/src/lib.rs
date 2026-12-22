//! Local, single-host persistence for the Sentinel collector.
//!
//! One SQLite file in WAL mode holds facts, compressed raw records, the
//! channel bookmark and health history. A fact and its bookmark advance in
//! one transaction so a crash cannot create an unacknowledged gap.

mod detection;
mod error;
mod query;
mod store;

pub use detection::{
    Alert, AlertDetail, AlertEvidence, CaseEntry, Incident, IncidentDetail, IncidentStatus,
    NewSuppression, Suppression,
};
pub use error::StoreError;
pub use query::{EventCursor, EventDetail, EventPage, EventQuery, EventSummary};
pub use sentinel_detection::{RiskBreakdown, RiskLevel, RuleDefinition};
pub use store::{
    Admission, Gap, Health, RetentionReport, SourceState, Store, FACT_RETENTION_DAYS,
    RAW_RETENTION_DAYS,
};

/// Static catalog of detection rules compiled into this build.
pub fn rules() -> [RuleDefinition; 1] {
    sentinel_detection::catalog()
}
