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

Require schema version, UTC RFC 3339 event time, UUID, category, kind, outcome (success/failure/unknown), code, OS type, source and parser version. `event.category` must be non-empty and include `authentication`, `process` or `file`; when the optional `process` object is present the category must include `process`, when the optional `file` object is present the category must include `file`, a `file` category requires the `file` object, and unknown categories are rejected. `process` is optional and omitted when absent (schema version remains 1; the extension is additive). Its optional fields are `name` (basename), `executable` (path or first token), `command_line`, `parent_name`, `pid`, `elevated` and `effective_user`; string fields are bounded to 2048 bytes and must not contain placeholders. `file` is optional and omitted when absent; its optional fields are `path`, `operation` (`read`, `write`, `delete`, `permissions`, `ownership` or `other`), `process_name` (basename) and `pid`, with string fields bounded to 2048 bytes and no placeholders. For Windows require provider, generation and channel-local record ID. Host name and account are endpoint claims. Map logon 4624/4625 TargetUserName/TargetUserSid to user.name/user.id, IpAddress to source.ip and LogonType to a typed source extension. Windows Security 4688 process-creation events map to code `4688`, outcome `success`, category `["process"]`, `sentinel.source` `windows.security`, `user.name`/`user.id` from SubjectUserName/SubjectUserSid, and the `process` object: `name` is the basename of NewProcessName (both `/` and `\` separators), `executable` is NewProcessName, `command_line` comes from CommandLine when present (not placeholder), `parent_name` is the basename of ParentProcessName, `pid` is parsed from the hexadecimal NewProcessId, and `elevated` is true only for TokenElevationType `%%1937` (full token), false for `%%1936`/`%%1938`, and absent for missing or unknown values. Process events leave `source.ip`, `source.logon_type` and `process.effective_user` absent. Missing or placeholder values stay absent. Windows Security 4663 file-access events map to code `4663`, outcome `success`, category `["file"]`, `sentinel.source` `windows.security`, `user.name`/`user.id` from SubjectUserName/SubjectUserSid, and the `file` object: `path` from ObjectName, `operation` derived from `AccessList`/`AccessMask` with precedence delete > ownership > permissions > write > read > other, `process_name` is the basename of ProcessName and `pid` is parsed from the hexadecimal ProcessId; `source`, `process` and `source.logon_type` stay absent. Only `File`/`Directory` ObjectType values are admitted; other object types (for example registry `Key`) fail with an unsupported object type error. Linux maps OpenSSH `Accepted`/`Failed` messages to codes `1001`/`1002`, uses `logon_type: 3` (network), stores the journal cursor as `record_id` with `sentinel.source` `linux.journal`, and keeps the boot ID in the raw journal payload. Linux sudo command messages map to category `["process"]`: code `1003` (success) when the command was accepted/executed and `1004` (failure) when denied or failed, `sentinel.provider` `sudo`, `user.name` the invoking user, `process.name` the executable basename, `process.executable` the first token, `process.command_line` the full command, `process.effective_user` `USER=`, `process.elevated` true when that user is `root` (case-insensitive), `process.pid` from `_PID` when present, and no `source.ip` or `logon_type`. The local spool additionally stores the normalized event JSON in `fact.normalized_json` so evidence detail survives raw-payload expiry. Preserve timestamps separately for occurrence, agent observation when available and server receipt. Enrichment adds authoritative endpoint UUID and inventory tags. Never accept client-supplied risk or role as authoritative.

Optional process event example:

```json
{
  "schema_version": 1,
  "@timestamp": "2026-12-24T11:40:00.000Z",
  "event": {
    "id": "c4e8f1b2-7d3a-5e6f-8a9b-0c1d2e3f4a5b",
    "kind": "event",
    "category": ["process"],
    "code": "1003",
    "outcome": "success"
  },
  "host": {"name": "edge-01", "os": {"type": "linux"}},
  "user": {"name": "andresl"},
  "process": {
    "name": "nmap",
    "executable": "/usr/bin/nmap",
    "command_line": "/usr/bin/nmap -sS 198.51.100.0/24",
    "elevated": true,
    "effective_user": "root",
    "pid": 3002
  },
  "sentinel": {
    "source": "linux.journal",
    "provider": "sudo",
    "record_id": "s=demo-exec;i=8002;b=demo",
    "source_generation": "exec-demo-1",
    "parser_version": "1.0.0"
  }
}
```

Optional file event example:

```json
{
  "schema_version": 1,
  "@timestamp": "2026-01-10T15:09:44.120Z",
  "event": {
    "id": "41e446fb-1f33-46f0-b972-716905054bd9",
    "kind": "event",
    "category": ["file"],
    "code": "4663",
    "outcome": "success"
  },
  "host": {"name": "lab-win-01", "os": {"type": "windows"}},
  "user": {"name": "j.doe", "id": "S-1-5-21-100-200-300-1001"},
  "source": {},
  "file": {
    "path": "C:\\Windows\\System32\\config\\SAM",
    "operation": "write",
    "process_name": "powershell.exe",
    "pid": 10768
  },
  "sentinel": {
    "source": "windows.security",
    "provider": "Microsoft-Windows-Security-Auditing",
    "record_id": "1740",
    "source_generation": "lab-1",
    "parser_version": "1.0.0"
  }
}
```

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
| `incident` | Rule family, host, account (group key with case-insensitive account match), status, severity, max risk score, revision, created/updated times. Indexed for the rolling 30-minute grouping query; families are `authentication`, `execution` and `filesystem`. |
| `alert` | Unique deterministic fingerprint (`rule_id:v version:generation:record_id`), rule/version/family, host/account/source IP, trigger record identity, incident FK, risk score/level, serialized score components, matched count and window bounds. Process alerts (`sensitive_command_execution`) and file alerts (`protected_file_change`, `elevation_to_protected_file`) store `source_ip` as an empty string because process/file events carry no source IP; clients omit it or show `N/D`. |
| `alert_evidence` | `(alert_id, generation, record_id, role, occurred_at)` with role `trigger`, `failure` or `precursor`. Authentication rules retain burst evidence; `sensitive_command_execution` and `protected_file_change` store a single `trigger` link with `matched_count = 1` and `window_start = window_end = occurred_at`; `elevation_to_protected_file` stores the file event as `trigger` and the elevated process as `precursor` with `matched_count = 2` and `window_start`/`window_end` spanning precursor to file event. Older databases are migrated in place once to accept the `precursor` role. It stores event identities without a foreign key to `fact`/`raw_event`, so evidence links survive retention expiry. |
| `case_entry` | Append-only timeline entry for one incident: time, kind (`alert`, `status`, `note`), actor, optional body, alert link and old/new status values. |
| `suppression` | Rule ID, optional host/account scope, reason, creator, creation/expiry times and optional revocation time. Kept as history rather than deleted. |
| `audit` | Existing local audit log extended with `alert_created`, `alert_suppressed`, `suppression_created` and `suppression_revoked` actions. |

Alert creation, evidence links, incident grouping and timeline entries commit in the same transaction as event admission. Optimistic revision checks on incident updates prevent lost notes or status changes in a single-writer SQLite deployment and map to HTTP `409` at the loopback API.
