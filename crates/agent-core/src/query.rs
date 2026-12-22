//! Read-only analyst queries over the local SQLite spool.
//!
//! The loopback API composes these queries. Keeping them in the persistence
//! crate means the SQL, filters and keyset pagination are covered by the same
//! tests as the spool itself.

use chrono::{DateTime, Utc};
use rusqlite::{params_from_iter, types::Value, OptionalExtension};
use sentinel_protocol::{parse_event_xml, NormalizedEvent};
use serde::{Deserialize, Serialize};

use crate::error::StoreError;
use crate::store::{format_time, parse_row_time, Store};

/// Keyset cursor for descending `(received_at, generation, record_id)` order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventCursor {
    pub received_at: DateTime<Utc>,
    pub generation: String,
    pub record_id: String,
}

/// Filters accepted by the loopback event explorer.
#[derive(Debug, Clone)]
pub struct EventQuery {
    pub occurred_from: Option<DateTime<Utc>>,
    pub occurred_to: Option<DateTime<Utc>>,
    pub received_from: Option<DateTime<Utc>>,
    pub received_to: Option<DateTime<Utc>>,
    pub codes: Vec<String>,
    pub outcome: Option<String>,
    pub account: Option<String>,
    pub source_ip: Option<String>,
    pub generation: Option<String>,
    /// Requested page size; the caller validates the public 1..=200 bound.
    pub limit: usize,
    pub cursor: Option<EventCursor>,
}

impl Default for EventQuery {
    fn default() -> Self {
        Self {
            occurred_from: None,
            occurred_to: None,
            received_from: None,
            received_to: None,
            codes: Vec::new(),
            outcome: None,
            account: None,
            source_ip: None,
            generation: None,
            limit: 50,
            cursor: None,
        }
    }
}

/// Row shown in the explorer list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

/// Evidence detail. `raw_xml` is present only while raw retention allows it;
/// facts survive raw expiry and remain queryable.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventDetail {
    pub summary: EventSummary,
    pub normalized: Option<NormalizedEvent>,
    pub raw_xml: Option<String>,
    pub raw_expired: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventPage {
    pub items: Vec<EventSummary>,
    pub next_cursor: Option<EventCursor>,
}

impl Store {
    /// Query facts in descending receipt order with bounded filters and
    /// keyset pagination. `limit + 1` rows are read to decide if more exist.
    pub fn query_events(&self, query: &EventQuery) -> Result<EventPage, StoreError> {
        let mut clauses = vec!["1 = 1".to_string()];
        let mut values: Vec<Value> = Vec::new();

        if let Some(value) = query.occurred_from {
            clauses.push("occurred_at >= ?".to_string());
            values.push(Value::Text(format_time(value)));
        }
        if let Some(value) = query.occurred_to {
            clauses.push("occurred_at <= ?".to_string());
            values.push(Value::Text(format_time(value)));
        }
        if let Some(value) = query.received_from {
            clauses.push("received_at >= ?".to_string());
            values.push(Value::Text(format_time(value)));
        }
        if let Some(value) = query.received_to {
            clauses.push("received_at <= ?".to_string());
            values.push(Value::Text(format_time(value)));
        }
        if !query.codes.is_empty() {
            let placeholders = std::iter::repeat_n("?", query.codes.len())
                .collect::<Vec<_>>()
                .join(", ");
            clauses.push(format!("code IN ({placeholders})"));
            values.extend(query.codes.iter().cloned().map(Value::Text));
        }
        if let Some(value) = &query.outcome {
            clauses.push("outcome = ?".to_string());
            values.push(Value::Text(value.clone()));
        }
        if let Some(value) = &query.account {
            clauses.push("account = ? COLLATE NOCASE".to_string());
            values.push(Value::Text(value.clone()));
        }
        if let Some(value) = &query.source_ip {
            clauses.push("source_ip = ?".to_string());
            values.push(Value::Text(value.clone()));
        }
        if let Some(value) = &query.generation {
            clauses.push("generation = ?".to_string());
            values.push(Value::Text(value.clone()));
        }
        if let Some(cursor) = &query.cursor {
            clauses.push(
                "(received_at < ? OR (received_at = ? AND generation < ?) OR \
                 (received_at = ? AND generation = ? AND \
                  CAST(record_id AS INTEGER) < CAST(? AS INTEGER)))"
                    .to_string(),
            );
            let received = format_time(cursor.received_at);
            values.push(Value::Text(received.clone()));
            values.push(Value::Text(received.clone()));
            values.push(Value::Text(cursor.generation.clone()));
            values.push(Value::Text(received));
            values.push(Value::Text(cursor.generation.clone()));
            values.push(Value::Text(cursor.record_id.clone()));
        }

        let limit = query.limit.max(1);
        let fetch = i64::try_from(limit + 1).unwrap_or(201);
        let sql = format!(
            "SELECT event_id, generation, record_id, host, occurred_at, received_at,
                    code, outcome, account, account_id, logon_type, source_ip
             FROM fact
             WHERE {}
             ORDER BY received_at DESC, generation DESC, CAST(record_id AS INTEGER) DESC
             LIMIT ?",
            clauses.join(" AND ")
        );
        values.push(Value::Integer(fetch));

        let mut statement = self.connection.prepare(&sql)?;
        let rows = statement.query_map(params_from_iter(values.iter()), map_summary)?;
        let mut items = rows.collect::<Result<Vec<_>, _>>()?;
        let has_more = items.len() > limit;
        if has_more {
            items.truncate(limit);
        }
        let next_cursor = if has_more {
            items.last().map(|last| EventCursor {
                received_at: last.received_at,
                generation: last.generation.clone(),
                record_id: last.record_id.clone(),
            })
        } else {
            None
        };
        Ok(EventPage { items, next_cursor })
    }

    /// One fact plus its normalized evidence when the raw XML is still
    /// retained. Raw expiry leaves the fact readable with `raw_expired = true`.
    pub fn event_detail(
        &self,
        generation: &str,
        record_id: &str,
    ) -> Result<Option<EventDetail>, StoreError> {
        let summary = self
            .connection
            .query_row(
                "SELECT event_id, generation, record_id, host, occurred_at, received_at,
                        code, outcome, account, account_id, logon_type, source_ip
                 FROM fact WHERE generation = ?1 AND record_id = ?2",
                rusqlite::params![generation, record_id],
                map_summary,
            )
            .optional()?;
        let Some(summary) = summary else {
            return Ok(None);
        };
        let raw_xml = self.raw_event(generation, record_id)?;
        let normalized_json: Option<String> = self
            .connection
            .query_row(
                "SELECT normalized_json FROM fact WHERE generation = ?1 AND record_id = ?2",
                rusqlite::params![generation, record_id],
                |row| row.get(0),
            )
            .optional()?;
        let normalized = normalized_json
            .as_deref()
            .and_then(|json| serde_json::from_str::<NormalizedEvent>(json).ok())
            .or_else(|| {
                raw_xml
                    .as_deref()
                    .and_then(|xml| parse_event_xml(xml, generation).ok())
            });
        Ok(Some(EventDetail {
            raw_expired: raw_xml.is_none(),
            summary,
            normalized,
            raw_xml,
        }))
    }
}

fn map_summary(row: &rusqlite::Row<'_>) -> rusqlite::Result<EventSummary> {
    Ok(EventSummary {
        event_id: row.get(0)?,
        generation: row.get(1)?,
        record_id: row.get(2)?,
        host: row.get(3)?,
        occurred_at: parse_row_time(&row.get::<_, String>(4)?)?,
        received_at: parse_row_time(&row.get::<_, String>(5)?)?,
        code: row.get(6)?,
        outcome: row.get(7)?,
        account: row.get(8)?,
        account_id: row.get(9)?,
        logon_type: row.get(10)?,
        source_ip: row.get(11)?,
    })
}
