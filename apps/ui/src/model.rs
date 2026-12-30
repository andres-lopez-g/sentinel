//! Data contracts shared with the Sentinel loopback API (`/api/v1`).
//!
//! Field names and shapes mirror `apps/api/src/lib.rs` and `crates/agent-core`.
//! The UI models only what it renders; unknown future fields are ignored by serde.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Event codes offered as filter chips in the UI.
pub const CODE_FILTERS: [(&str, &str); 8] = [
    ("1001", "SSH éxito"),
    ("1002", "SSH fallo"),
    ("1003", "sudo comando"),
    ("1004", "sudo denegado"),
    ("4624", "Inicio sesión"),
    ("4625", "Fallo inicio"),
    ("4663", "archivo Windows"),
    ("4688", "proceso Windows"),
];

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct Health {
    pub source: String,
    pub generation: String,
    pub last_record_id: Option<u64>,
    pub degraded_reason: Option<String>,
    pub open_gaps: i64,
    pub raw_bytes: i64,
    pub fact_count: i64,
    pub server_time: DateTime<Utc>,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct EventSummary {
    pub event_id: String,
    pub generation: String,
    pub record_id: String,
    pub host: Option<String>,
    pub occurred_at: DateTime<Utc>,
    pub received_at: DateTime<Utc>,
    pub code: String,
    pub outcome: String,
    pub account: Option<String>,
    pub account_id: Option<String>,
    pub logon_type: Option<i32>,
    pub source_ip: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EventPage {
    pub items: Vec<EventSummary>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EventDetail {
    pub summary: EventSummary,
    pub normalized: Option<Value>,
    pub raw_xml: Option<String>,
    pub raw_expired: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct Gap {
    pub id: i64,
    pub observed_at: DateTime<Utc>,
    pub generation: String,
    pub reason: String,
    pub last_good_record_id: Option<u64>,
    pub lower_bound: Option<u64>,
    pub recovered_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct Incident {
    pub id: i64,
    pub rule_family: String,
    pub host: String,
    pub account: String,
    pub status: String,
    pub severity: String,
    pub risk_score: u8,
    pub revision: i64,
    pub alert_count: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct RiskBreakdown {
    pub base_rule_impact: u8,
    pub corroboration: u8,
    pub asset_criticality: u8,
    pub total: u8,
    pub level: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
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
    pub risk_level: String,
    pub score: RiskBreakdown,
    pub matched_count: i64,
    pub window_start: DateTime<Utc>,
    pub window_end: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct AlertEvidence {
    pub alert_id: i64,
    pub generation: String,
    pub record_id: String,
    pub role: String,
    pub occurred_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct AlertDetail {
    #[serde(flatten)]
    pub alert: Alert,
    pub evidence: Vec<AlertEvidence>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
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

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct IncidentDetail {
    pub incident: Incident,
    pub alerts: Vec<AlertDetail>,
    pub timeline: Vec<CaseEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct RuleInfo {
    pub id: String,
    pub family: String,
    pub version: String,
    pub title: String,
    pub description: String,
    pub base_impact: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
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

/// Request body for `POST /api/v1/suppressions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NewSuppression {
    pub rule_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    pub expires_at: String,
}

#[derive(Debug, Deserialize)]
pub struct Items<T> {
    pub items: Vec<T>,
}

/// Filters accepted by `GET /api/v1/events`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EventFilters {
    pub codes: Vec<String>,
    pub outcome: Option<String>,
    pub account: String,
    pub source_ip: String,
    pub generation: String,
    pub limit: String,
    pub cursor: Option<String>,
}

impl EventFilters {
    /// Builds the encoded query string (without the leading `?`).
    pub fn query_string(&self) -> String {
        let mut pairs: Vec<(&str, String)> = Vec::new();
        if !self.codes.is_empty() {
            pairs.push(("code", self.codes.join(",")));
        }
        if let Some(outcome) = self.outcome.as_deref().filter(|value| !value.is_empty()) {
            pairs.push(("outcome", outcome.to_string()));
        }
        push_trimmed(&mut pairs, "account", &self.account);
        push_trimmed(&mut pairs, "source_ip", &self.source_ip);
        push_trimmed(&mut pairs, "generation", &self.generation);
        push_trimmed(&mut pairs, "limit", &self.limit);
        push_trimmed(&mut pairs, "cursor", self.cursor.as_deref().unwrap_or(""));
        pairs
            .iter()
            .map(|(key, value)| format!("{key}={}", encode_component(value)))
            .collect::<Vec<_>>()
            .join("&")
    }
}

fn push_trimmed(pairs: &mut Vec<(&'static str, String)>, key: &'static str, value: &str) {
    let trimmed = value.trim();
    if !trimmed.is_empty() {
        pairs.push((key, trimmed.to_string()));
    }
}

/// Percent-encodes one URI component (RFC 3986 unreserved characters stay literal).
pub fn encode_component(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        let unreserved = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~');
        if unreserved {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push_str(&format!("{byte:02X}"));
        }
    }
    out
}

/// Formats an API timestamp in a compact, unambiguous UTC form.
pub fn format_utc(moment: &DateTime<Utc>) -> String {
    moment.format("%Y-%m-%d %H:%M:%SZ").to_string()
}

/// Short timestamp for dense table rows.
pub fn format_utc_short(moment: &DateTime<Utc>) -> String {
    moment.format("%m-%d %H:%M:%SZ").to_string()
}

/// Human-readable byte count using binary units.
pub fn format_bytes(bytes: i64) -> String {
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let kib = bytes as f64 / 1024.0;
    if kib < 1024.0 {
        return format!("{kib:.1} KiB");
    }
    format!("{:.2} MiB", kib / 1024.0)
}

/// Formats an optional string for dense cells.
pub fn opt(value: &Option<String>) -> String {
    value
        .as_deref()
        .filter(|v| !v.is_empty())
        .unwrap_or("—")
        .to_string()
}

pub fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    serde_json::from_slice(bytes).map_err(|error| format!("respuesta JSON inválida: {error}"))
}

pub fn decode_str<T: serde::de::DeserializeOwned>(text: &str) -> Result<T, String> {
    serde_json::from_str(text).map_err(|error| format!("respuesta JSON inválida: {error}"))
}

/// Parses `{"items":[...]}` envelopes used by gaps, incidents, rules, alerts and suppressions.
pub fn decode_items<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<Vec<T>, String> {
    decode::<Items<T>>(bytes).map(|page| page.items)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_filters_include_sudo_execution_codes() {
        assert_eq!(CODE_FILTERS.len(), 8);
        assert!(CODE_FILTERS.contains(&("1001", "SSH éxito")));
        assert!(CODE_FILTERS.contains(&("1002", "SSH fallo")));
        assert!(CODE_FILTERS.contains(&("1003", "sudo comando")));
        assert!(CODE_FILTERS.contains(&("1004", "sudo denegado")));
        assert!(CODE_FILTERS.contains(&("4624", "Inicio sesión")));
        assert!(CODE_FILTERS.contains(&("4625", "Fallo inicio")));
        assert!(CODE_FILTERS.contains(&("4663", "archivo Windows")));
        assert!(CODE_FILTERS.contains(&("4688", "proceso Windows")));
    }

    #[test]
    fn event_query_encodes_filters_and_skips_empty_fields() {
        let filters = EventFilters {
            codes: vec!["1002".into(), "4625".into()],
            outcome: Some("failure".into()),
            account: " j.doe ".into(),
            source_ip: "203.0.113.45".into(),
            generation: String::new(),
            limit: "25".into(),
            cursor: Some("eyJhIjoxfQ".into()),
        };
        assert_eq!(
            filters.query_string(),
            "code=1002%2C4625&outcome=failure&account=j.doe&source_ip=203.0.113.45&limit=25&cursor=eyJhIjoxfQ"
        );
        assert!(EventFilters::default().query_string().is_empty());
    }

    #[test]
    fn component_encoding_is_rfc3986_unreserved_only() {
        assert_eq!(encode_component("a b/c?d"), "a%20b%2Fc%3Fd");
        assert_eq!(encode_component("safe-._~AZ09"), "safe-._~AZ09");
        assert_eq!(encode_component("ñ"), "%C3%B1");
    }

    #[test]
    fn parses_health_envelope_from_api() {
        let raw = r#"{
            "source":"linux.journal","generation":"linux-1","last_record_id":21,
            "degraded_reason":null,"open_gaps":0,"raw_bytes":5427,"fact_count":21,
            "server_time":"2026-12-22T20:05:45.416335256Z","version":"0.1.0-alpha.3",
            "future_field":true
        }"#;
        let health: Health = decode_str(raw).unwrap();
        assert_eq!(health.source, "linux.journal");
        assert_eq!(health.fact_count, 21);
        assert_eq!(health.version, "0.1.0-alpha.3");
        assert_eq!(health.last_record_id, Some(21));
    }

    #[test]
    fn parses_event_page_and_detail_including_expired_raw() {
        let page: EventPage = decode_str(
            r#"{"items":[{
                "event_id":"a77c9758-006d-5f9a-8c32-8b261d43fcb7",
                "generation":"demo-1","record_id":"4003","host":"lab-win-01",
                "occurred_at":"2026-12-22T19:16:39.155Z","received_at":"2026-12-22T19:16:39.408Z",
                "code":"4624","outcome":"success","account":"j.doe",
                "account_id":"S-1-5-21-100-200-300-1002","logon_type":3,
                "source_ip":"203.0.113.45"
            }],"next_cursor":null}"#,
        )
        .unwrap();
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].logon_type, Some(3));
        assert!(page.next_cursor.is_none());

        let expired: EventDetail = decode_str(
            r#"{"summary":{
                "event_id":"e","generation":"demo-1","record_id":"1","host":null,
                "occurred_at":"2026-12-22T19:16:39.155Z","received_at":"2026-12-22T19:16:39.408Z",
                "code":"4624","outcome":"unknown","account":null,"account_id":null,
                "logon_type":null,"source_ip":null
            },"normalized":null,"raw_xml":null,"raw_expired":true}"#,
        )
        .unwrap();
        assert!(expired.raw_expired);
        assert!(expired.raw_xml.is_none());
        assert!(expired.normalized.is_none());
    }

    #[test]
    fn parses_incident_detail_with_flattened_alert_and_evidence() {
        let raw = r#"{
          "incident":{"id":1,"rule_family":"authentication","host":"edge-01","account":"j.doe",
            "status":"open","severity":"critical","risk_score":85,"revision":1,"alert_count":1,
            "created_at":"2026-12-22T19:16:39.408Z","updated_at":"2026-12-22T19:16:39.408Z"},
          "alerts":[{"id":1,"fingerprint":"fp","rule_id":"auth_failure_burst_then_success",
            "rule_version":"1.0.0","rule_family":"authentication","host":"edge-01","account":"j.doe",
            "source_ip":"203.0.113.45","trigger_generation":"demo-1","trigger_record_id":"21",
            "incident_id":1,"risk_score":85,"risk_level":"critical",
            "score":{"base_rule_impact":70,"corroboration":15,"asset_criticality":0,"total":85,"level":"critical"},
            "matched_count":5,"window_start":"2026-12-22T19:07:39Z","window_end":"2026-12-22T19:16:39Z",
            "created_at":"2026-12-22T19:16:39.408Z",
            "evidence":[{"alert_id":1,"generation":"demo-1","record_id":"21","role":"trigger","occurred_at":"2026-12-22T19:16:39.155Z"}]}],
          "timeline":[{"id":1,"incident_id":1,"at":"2026-12-22T19:16:39.408Z","kind":"created","actor":"system","body":null,"alert_id":1,"old_value":null,"new_value":null}]
        }"#;
        let detail: IncidentDetail = decode_str(raw).unwrap();
        assert_eq!(detail.incident.id, 1);
        assert_eq!(detail.alerts[0].alert.id, 1);
        assert_eq!(detail.alerts[0].alert.score.total, 85);
        assert_eq!(detail.alerts[0].evidence[0].role, "trigger");
        assert_eq!(detail.timeline.len(), 1);
    }

    #[test]
    fn parses_items_envelopes_for_suppressions_and_gaps() {
        let suppressions: Vec<Suppression> = decode_items(
            br#"{"items":[{"id":4,"rule_id":"auth_failure_burst","host":null,"account":"j.doe",
              "reason":"ventana","created_by":"analyst",
              "created_at":"2026-12-22T18:00:00Z","expires_at":"2026-12-23T18:00:00Z",
              "revoked_at":null,"active":true}]}"#,
        )
        .unwrap();
        assert!(suppressions[0].active);
        assert!(suppressions[0].host.is_none());

        let gaps: Vec<Gap> = decode_items(
            br#"{"items":[{"id":2,"observed_at":"2026-12-22T17:00:00Z","generation":"linux-1",
              "reason":"journal_silence","last_good_record_id":21,"lower_bound":null,"recovered_at":null}]}"#,
        )
        .unwrap();
        assert_eq!(gaps[0].reason, "journal_silence");
    }

    #[test]
    fn formats_bytes_and_timestamps() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(5427), "5.3 KiB");
        assert_eq!(format_bytes(2 * 1024 * 1024), "2.00 MiB");
        let moment: DateTime<Utc> = "2026-12-22T19:16:39.155Z".parse().unwrap();
        assert_eq!(format_utc(&moment), "2026-12-22 19:16:39Z");
        assert_eq!(format_utc_short(&moment), "12-22 19:16:39Z");
    }
}
