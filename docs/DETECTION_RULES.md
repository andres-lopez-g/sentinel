# Detection rules and incident workflow

This document describes the Phase 3a implementation for the single-host local profile. The pure rule crate is `crates/detection`; persistence and analyst workflow live in `crates/agent-core`; the loopback routes and explorer are in `apps/api` and `apps/web`.

## Rule catalog

| Rule ID | Version | Family | Base impact | Condition |
| --- | --- | --- | --- | --- |
| `auth_failure_burst_then_success` | `1.0.0` | `authentication` | 70 | At least 5 failures in 5 minutes followed by a success within 10 minutes for the same endpoint, target account and source IP. |

Rules are compiled into the binary with an explicit version. Alerts store `rule_id`, `rule_version` and a deterministic fingerprint `rule_id:v version:generation:record_id` of the triggering success. Changing a rule version starts a new fingerprint namespace instead of rewriting old alerts. The catalog is exposed at `GET /api/v1/rules`.

## Matching semantics

- Evaluated records are authentication logons from both sources: Windows Security `4625` failure / `4624` success and Linux SSH `1002` failure / `1001` success. The rule key and windows are identical across sources.
- The key is exact host name, ASCII case-insensitive target account and exact source IP. A missing or placeholder source IP (`-`) is excluded from the chain; it is never treated as a matching value.
- Only occurrence timestamps are used for windows; receipt time sets alert creation, incident grouping and suppression checks.
- A failure must occur at or before the triggering success and within 15 minutes before it (the five-minute burst window plus the ten-minute follow-up window).
- Candidates are sorted by occurrence time, generation and record ID. The first five-minute window starting at a failure that contains at least five failures and whose last failure is at most ten minutes before the success matches.
- All failures inside the selected five-minute window are retained as evidence, including extra failures beyond the threshold. Evidence is ordered chronologically and the triggering success is always included with role `trigger`.

Evaluation runs inside the same SQLite transaction that admits the fact, raw XML and bookmark. Admitting a success evaluates against stored failures. Admitting a late failure re-evaluates successes in its forward 15-minute window, so out-of-order arrival still produces an alert and expands existing evidence. Replaying a success returns `Duplicate` before evaluation, and existing alert fingerprints only synchronize evidence, so duplicate jobs cannot create duplicate alerts or timeline entries.

## Alerts, evidence and risk score

An alert records the rule identity, host, account, source IP, trigger record, incident link, matched failure count, window bounds and score components. Evidence links store `(alert_id, generation, record_id, role, occurred_at)` and keep their event IDs even after raw XML or facts expire under retention.

Risk score = `base_rule_impact + corroboration + asset_criticality`, capped at 100:

| Component | Authentication burst value | Notes |
| --- | --- | --- |
| Base rule impact | 70 | Rule catalog value. |
| Corroboration | 15 | Complete burst-then-success chain. |
| Asset criticality | 0 | No administrator asset inventory yet; reserved for a future configuration source. |

Severity bands: low `0–29`, medium `30–59`, high `60–84`, critical `85–100`. The authentication rule currently scores `85` (critical) with explanation components stored as JSON on the alert.

## Incidents and analyst workflow

Alerts aggregate into incidents by host, account (case-insensitive) and rule family when the latest matching incident was updated within the previous 30 minutes relative to the alert's receipt time. An alert within the gap links to the existing incident and increments its revision. A closed incident stays closed when new activity links to it within the gap; after the gap a new incident opens.

Incident lifecycle:

```text
open -> investigating -> resolved -> closed
resolved -> open   (requires reason)
closed -> open     (requires reason)
```

Every update requires the caller's `expected_revision`; stale revisions return `409` with error code `revision_conflict`. Mutations and their timeline entry commit atomically. The append-only timeline (`case_entry`) has `alert`, `status` and `note` entries with actor, UTC time, optional body, alert link and old/new status values. The actor is an asserted label from the local caller, not an authenticated multi-user identity.

Suppressions are time-boxed maintenance exclusions scoped by rule ID and optional host/account filters (case-insensitive; absent means all). They are created with a reason, expiration and actor, can be revoked early, and never delete existing alerts. Before creating a new alert, evaluation checks for an active suppression at receipt time; a suppressed match records one `alert_suppressed` audit entry per fingerprint. Audit actions also cover `alert_created`, `suppression_created` and `suppression_revoked`.

## Loopback API routes

All routes require the same bearer token as the rest of `/api/v1`. See [LOOPBACK_API.md](LOOPBACK_API.md) for the full contract.

| Route | Purpose |
| --- | --- |
| `GET /api/v1/rules` | Versioned rule catalog. |
| `GET /api/v1/incidents?limit=N` | Recent incidents with status, severity, score, revision and alert count. |
| `GET /api/v1/incidents/{id}` | Incident, grouped alerts with evidence links and timeline. |
| `PATCH /api/v1/incidents/{id}` | Status transition with `expected_revision`, optional actor and reason. |
| `POST /api/v1/incidents/{id}/notes` | Append an analyst note with `expected_revision`. |
| `GET /api/v1/alerts?incident_id=&limit=` | Alert summaries, optionally scoped to one incident. |
| `GET /api/v1/alerts/{id}` | One alert and its evidence links. |
| `GET/POST /api/v1/suppressions` | List or create maintenance suppressions. |
| `DELETE /api/v1/suppressions/{id}` | Revoke a suppression early. |

Example incident detail (abbreviated evidence):

```json
{
  "incident": {
    "id": 1,
    "rule_family": "authentication",
    "host": "lab-win-01",
    "account": "j.doe",
    "status": "open",
    "severity": "critical",
    "risk_score": 85,
    "revision": 1,
    "alert_count": 1,
    "created_at": "2026-12-22T12:10:01.000Z",
    "updated_at": "2026-12-22T12:10:01.000Z"
  },
  "alerts": [
    {
      "id": 1,
      "fingerprint": "auth_failure_burst_then_success:v1.0.0:demo-1:4028",
      "rule_id": "auth_failure_burst_then_success",
      "rule_version": "1.0.0",
      "rule_family": "authentication",
      "host": "lab-win-01",
      "account": "j.doe",
      "source_ip": "203.0.113.45",
      "trigger_generation": "demo-1",
      "trigger_record_id": "4028",
      "incident_id": 1,
      "risk_score": 85,
      "risk_level": "critical",
      "score": {
        "base_rule_impact": 70,
        "corroboration": 15,
        "asset_criticality": 0,
        "total": 85,
        "level": "critical"
      },
      "matched_count": 5,
      "window_start": "2026-12-22T11:58:00.000Z",
      "window_end": "2026-12-22T12:10:00.000Z",
      "created_at": "2026-12-22T12:10:01.000Z",
      "evidence": [
        {
          "alert_id": 1,
          "generation": "demo-1",
          "record_id": "4028",
          "role": "trigger",
          "occurred_at": "2026-12-22T12:10:00.000Z"
        }
      ]
    }
  ],
  "timeline": [
    {
      "id": 1,
      "incident_id": 1,
      "at": "2026-12-22T12:10:01.000Z",
      "kind": "alert",
      "actor": "system",
      "body": "auth_failure_burst_then_success v1.0.0 · score 85 (critical)",
      "alert_id": 1,
      "old_value": null,
      "new_value": null
    }
  ]
}
```

## Synthetic demo and verification

The `sentinel-replay --demo` dataset contains five failures in five minutes for `j.doe` from `203.0.113.45` followed by a success nine minutes later; `sentinel-replay --linux-demo` produces the equivalent OpenSSH failure/success sequence with codes `1002`/`1001` on host `edge-01`. Both replays print `alerts=1 incidents=1`, and the explorer displays the critical incident; opening it shows all six evidence links, lets the analyst explore linked events, add notes and transition status.

Automated tests cover:

- pure matching boundaries, key isolation, case-insensitivity, sorting and fingerprint versioning in `crates/detection`;
- positive alerts, ordinary administrative traffic, missing IPs, late/out-of-order failures, idempotent replay, grouping gaps, closed-incident behavior, notes, transitions, suppressions and score components in `crates/agent-core/tests/detection.rs`, including the Linux SSH `1001`/`1002` code path;
- HTTP routes, auth, validation, conflict handling and persistence in `apps/api/tests/api.rs`;
- the Windows and Linux demo datasets each producing one incident with six evidence links in `apps/agent/src/bin/sentinel-replay.rs`.

## Limitations

- Only the authentication burst-success rule is implemented (mapping Windows `4624`/`4625` and Linux SSH `1001`/`1002`); sensitive-execution and elevation-file rules remain future work.
- Service-account cohorts, asset criticality and environment-specific thresholds are not configurable in this release; use suppressions for maintenance windows.
- Evaluation happens as records are admitted. There is no separate historical backfill job beyond late-event re-evaluation of in-window successes, and events imported before this version are not rescanned automatically.
- The local API has one shared loopback bearer token and no per-analyst authentication; actor labels are cooperative metadata.
- Evidence survives fact expiry as identifiers, but its normalized/raw payload still follows the normal 12-month/30-day retention rules.
