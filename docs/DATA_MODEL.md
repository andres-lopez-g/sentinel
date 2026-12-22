# Data model

Use an ECS-aligned subset with a versioned Sentinel envelope. ECS supplies field meanings for authentication, host, user and network data and maps naturally onto both Windows logons and SSH. OCSF's class and activity model is attractive for future interchange but adds class mapping work before the first explorer works. Publish an explicit field mapping before claiming compatibility with either complete schema. [ECS](https://www.elastic.co/docs/reference/ecs) · [OCSF](https://schema.ocsf.io/)

## Canonical example

Synthetic agent payload, using nested JSON. Agent identity and receipt metadata are added by the server.

```json
{
  "schema_version": 1,
  "@timestamp": "2026-01-10T15:04:05.123Z",
  "event": {
    "id": "41e446fb-1f33-46f0-b972-716905054bd9",
    "kind": "event",
    "category": ["authentication"],
    "code": "4625",
    "outcome": "failure"
  },
  "host": {"name": "lab-win-01", "os": {"type": "windows"}},
  "user": {"name": "sample-user"},
  "source": {"ip": "192.0.2.14"},
  "sentinel": {
    "source": "windows.security",
    "provider": "Microsoft-Windows-Security-Auditing",
    "record_id": "1729",
    "source_generation": "lab-1",
    "parser_version": "1.0.0"
  }
}
```

Require schema version, UTC RFC 3339 event time, UUID, category, kind, outcome (success/failure/unknown), code, OS type, source and parser version. For Windows require provider, generation and channel-local record ID. Host name and account are endpoint claims. Map TargetUserName/TargetUserSid to user.name/user.id, IpAddress to source.ip and LogonType to a typed source extension. Missing or placeholder values stay absent. Linux maps OpenSSH `Accepted`/`Failed` messages to codes `1001`/`1002`, uses `logon_type: 3` (network), stores the journal cursor as `record_id` with `sentinel.source` `linux.journal`, and keeps the boot ID in the raw journal payload. The local spool additionally stores the normalized event JSON in `fact.normalized_json` so evidence detail survives raw-payload expiry. Preserve timestamps separately for occurrence, agent observation when available and server receipt. Enrichment adds authoritative endpoint UUID and inventory tags. Never accept client-supplied risk or role as authoritative.

## Logical entities

```mermaid
erDiagram
  ENDPOINT ||--o{ CREDENTIAL : authenticates
  ENDPOINT ||--o{ EVENT : reports
  ENDPOINT ||--o{ ENROLLMENT : registers
  ENDPOINT ||--o{ INCIDENT : affects
  EVENT ||--o{ EVALUATION_JOB : queues
  ALERT ||--o{ ALERT_EVIDENCE : cites
  INCIDENT ||--o{ ALERT : groups
  INCIDENT ||--o{ CASE_ENTRY : records
  PRINCIPAL ||--o{ CASE_ENTRY : authors
  PRINCIPAL ||--o{ AUDIT_ENTRY : performs
```

| Relation | Keys, constraints and access paths |
| --- | --- |
| endpoint, enrollment, credential | Endpoint UUID PK, source platform, last heartbeat, collector state, disabled time. Unique token digest and cert serial. Token has expiry and consumed time. Enrollment and credential reference endpoint. |
| event | Composite PK (endpoint_id, event_id), immutable normalized payload, canonical payload digest, UTC occurrence and receipt. Index (endpoint_id, received_at, event_id) and (received_at, endpoint_id, event_id). Store commonly filtered code and outcome as typed columns. |
| evaluation_job, alert | Phase 3. Unique job per event/rule version, lease expiry and retries. Unique alert fingerprint. Alert has endpoint, rule/version, score components, incident FK and creation time. |
| alert_evidence, incident, case_entry | Unique alert plus composite evidence ID. Store minimum reason and source time with a logical reference surviving raw expiry. Incident has owner, severity, status and revision. Entries append notes, evidence, status and prior/new values with actor and time. |
| principal, audit_entry | Principal keyed by issuer and subject. Audit actor may also be a system identity. Audit writes are append-only for application roles. |

Use bounded deletes on an unpartitioned pilot table to keep global event uniqueness simple. Benchmark vacuum, indexes and query plans under retention. Before time partitioning, design a separate dedup ledger or a partition-aware identity scheme. Reject incoming new records older than the replay horizon defined in the API. Repeated submissions with changed payloads are conflicts. [PostgreSQL partitioning constraints](https://www.postgresql.org/docs/current/ddl-partitioning.html)

## Local-profile detection tables

The single-host SQLite file implements a narrower version of the detection entities alongside the spool:

| Table | Contents and constraints |
| --- | --- |
| `incident` | Rule family, host, account (group key with case-insensitive account match), status, severity, max risk score, revision, created/updated times. Indexed for the rolling 30-minute grouping query. |
| `alert` | Unique deterministic fingerprint (`rule_id:v version:generation:record_id`), rule/version/family, host/account/source IP, trigger record identity, incident FK, risk score/level, serialized score components, matched count and window bounds. |
| `alert_evidence` | `(alert_id, generation, record_id, role, occurred_at)` with role `trigger` or `failure`. It stores event identities without a foreign key to `fact`/`raw_event`, so evidence links survive retention expiry. |
| `case_entry` | Append-only timeline entry for one incident: time, kind (`alert`, `status`, `note`), actor, optional body, alert link and old/new status values. |
| `suppression` | Rule ID, optional host/account scope, reason, creator, creation/expiry times and optional revocation time. Kept as history rather than deleted. |
| `audit` | Existing local audit log extended with `alert_created`, `alert_suppressed`, `suppression_created` and `suppression_revoked` actions. |

Alert creation, evidence links, incident grouping and timeline entries commit in the same transaction as event admission. Optimistic revision checks on incident updates prevent lost notes or status changes in a single-writer SQLite deployment and map to HTTP `409` at the loopback API.
