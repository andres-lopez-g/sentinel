//! Query string parsing, bounds and opaque cursor encoding for the API.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use sentinel_agent_core::{EventCursor, EventQuery};
use serde::Deserialize;

const DEFAULT_WINDOW_HOURS: i64 = 24;
const MAX_WINDOW_DAYS: i64 = 90;
const DEFAULT_LIMIT: usize = 50;
const MAX_LIMIT: usize = 200;

#[derive(Debug, Deserialize, Default)]
pub struct EventsParams {
    pub from: Option<String>,
    pub to: Option<String>,
    pub received_from: Option<String>,
    pub received_to: Option<String>,
    pub code: Option<String>,
    pub outcome: Option<String>,
    pub account: Option<String>,
    pub source_ip: Option<String>,
    pub generation: Option<String>,
    pub limit: Option<String>,
    pub cursor: Option<String>,
}

impl EventsParams {
    /// Validate public query parameters and build the persistence query.
    /// Occurrence time defaults to the last 24 hours; ranges over 90 days and
    /// limits outside 1..=200 are rejected.
    pub fn into_event_query(self, now: DateTime<Utc>) -> Result<EventQuery, String> {
        let (occurred_from, occurred_to) =
            bounded_occurred_window(self.from.as_deref(), self.to.as_deref(), now)?;
        let (received_from, received_to) =
            match (self.received_from.as_deref(), self.received_to.as_deref()) {
                (None, None) => (None, None),
                (from, to) => {
                    let (start, end) = bounded_occurred_window(from, to, now)?;
                    (Some(start), Some(end))
                }
            };
        let codes = parse_codes(self.code.as_deref())?;
        let outcome = parse_outcome(self.outcome.as_deref())?;
        let limit = parse_limit(self.limit.as_deref())?;
        let cursor = self.cursor.as_deref().map(decode_cursor).transpose()?;

        Ok(EventQuery {
            occurred_from: Some(occurred_from),
            occurred_to: Some(occurred_to),
            received_from,
            received_to,
            codes,
            outcome,
            account: clean(self.account),
            source_ip: clean(self.source_ip),
            generation: clean(self.generation),
            limit,
            cursor,
        })
    }
}

fn clean(value: Option<String>) -> Option<String> {
    value
        .map(|item| item.trim().to_string())
        .filter(|item| !item.is_empty())
}

fn parse_time(name: &str, value: &str) -> Result<DateTime<Utc>, String> {
    DateTime::parse_from_rfc3339(value.trim())
        .map(|moment| moment.with_timezone(&Utc))
        .map_err(|_| format!("'{name}' debe ser una fecha RFC 3339 valida"))
}

fn bounded_occurred_window(
    from: Option<&str>,
    to: Option<&str>,
    now: DateTime<Utc>,
) -> Result<(DateTime<Utc>, DateTime<Utc>), String> {
    let end = match to {
        Some(value) => parse_time("to", value),
        None => Ok(now),
    }?;
    let start = match from {
        Some(value) => parse_time("from", value),
        None => Ok(end - Duration::hours(DEFAULT_WINDOW_HOURS)),
    }?;
    if start > end {
        return Err("'from' debe ser anterior o igual a 'to'".to_string());
    }
    if end - start > Duration::days(MAX_WINDOW_DAYS) {
        return Err(format!(
            "el rango de tiempo no puede superar {MAX_WINDOW_DAYS} dias"
        ));
    }
    Ok((start, end))
}

fn parse_codes(value: Option<&str>) -> Result<Vec<String>, String> {
    let Some(raw) = value else {
        return Ok(Vec::new());
    };
    let codes: Vec<String> = raw
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_string)
        .collect();
    if codes.is_empty() {
        return Err("'code' no puede estar vacio".to_string());
    }
    for code in &codes {
        if code.len() > 10 || !code.chars().all(|c| c.is_ascii_digit()) {
            return Err(format!("code invalido: {code}"));
        }
    }
    Ok(codes)
}

fn parse_outcome(value: Option<&str>) -> Result<Option<String>, String> {
    match value.map(|item| item.trim().to_ascii_lowercase()) {
        None => Ok(None),
        Some(item) if item.is_empty() => Ok(None),
        Some(item) if matches!(item.as_str(), "success" | "failure" | "unknown") => Ok(Some(item)),
        Some(item) => Err(format!(
            "outcome invalido '{item}' (usa success, failure o unknown)"
        )),
    }
}

fn parse_limit(value: Option<&str>) -> Result<usize, String> {
    let Some(raw) = value.map(str::trim).filter(|item| !item.is_empty()) else {
        return Ok(DEFAULT_LIMIT);
    };
    let limit = raw
        .parse::<usize>()
        .map_err(|_| "limit debe ser un entero".to_string())?;
    if !(1..=MAX_LIMIT).contains(&limit) {
        return Err(format!("limit debe estar entre 1 y {MAX_LIMIT}"));
    }
    Ok(limit)
}

pub fn decode_cursor(value: &str) -> Result<EventCursor, String> {
    let bytes = URL_SAFE_NO_PAD
        .decode(value.trim())
        .map_err(|_| "cursor invalido".to_string())?;
    serde_json::from_slice::<EventCursor>(&bytes).map_err(|_| "cursor invalido".to_string())
}

pub fn encode_cursor(cursor: &EventCursor) -> Result<String, String> {
    serde_json::to_vec(cursor)
        .map(|bytes| URL_SAFE_NO_PAD.encode(bytes))
        .map_err(|_| "no se pudo codificar el cursor".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> DateTime<Utc> {
        "2026-12-22T12:00:00Z".parse().unwrap()
    }

    #[test]
    fn default_window_is_last_24_hours() {
        let query = EventsParams::default().into_event_query(now()).unwrap();
        assert_eq!(query.occurred_to, Some(now()));
        assert_eq!(query.occurred_from, Some(now() - Duration::hours(24)));
        assert_eq!(query.limit, 50);
        assert!(query.received_from.is_none());
    }

    #[test]
    fn rejects_invalid_bounds_and_filters() {
        let too_wide = EventsParams {
            from: Some("2026-01-01T00:00:00Z".to_string()),
            to: Some("2026-12-01T00:00:00Z".to_string()),
            ..EventsParams::default()
        };
        assert!(too_wide.into_event_query(now()).is_err());

        let inverted = EventsParams {
            from: Some("2026-12-22T12:00:01Z".to_string()),
            to: Some("2026-12-22T12:00:00Z".to_string()),
            ..EventsParams::default()
        };
        assert!(inverted.into_event_query(now()).is_err());

        for limit in ["0", "201", "abc"] {
            let bad = EventsParams {
                limit: Some(limit.to_string()),
                ..EventsParams::default()
            };
            assert!(bad.into_event_query(now()).is_err());
        }

        let bad_code = EventsParams {
            code: Some("4624,x".to_string()),
            ..EventsParams::default()
        };
        assert!(bad_code.into_event_query(now()).is_err());

        let bad_outcome = EventsParams {
            outcome: Some("maybe".to_string()),
            ..EventsParams::default()
        };
        assert!(bad_outcome.into_event_query(now()).is_err());
    }

    #[test]
    fn parses_filters_and_round_trips_cursor() {
        let query = EventsParams {
            code: Some("4624, 4625".to_string()),
            outcome: Some("Failure".to_string()),
            account: Some("  alice ".to_string()),
            source_ip: Some("192.0.2.14".to_string()),
            generation: Some("lab-1".to_string()),
            limit: Some("25".to_string()),
            ..EventsParams::default()
        }
        .into_event_query(now())
        .unwrap();
        assert_eq!(query.codes, ["4624", "4625"]);
        assert_eq!(query.outcome.as_deref(), Some("failure"));
        assert_eq!(query.account.as_deref(), Some("alice"));
        assert_eq!(query.limit, 25);

        let cursor = EventCursor {
            received_at: now(),
            generation: "lab-1".to_string(),
            record_id: "1729".to_string(),
        };
        let encoded = encode_cursor(&cursor).unwrap();
        assert_eq!(decode_cursor(&encoded).unwrap(), cursor);
        assert!(decode_cursor("not-base64!").is_err());
    }
}
