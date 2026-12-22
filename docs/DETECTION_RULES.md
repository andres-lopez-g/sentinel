# Detection rules and incident workflow

This document describes the Phase 3a implementation for the single-host local profile. The pure rule crate is `crates/detection`; persistence and analyst workflow live in `crates/agent-core`; the loopback routes and explorer are in `apps/api` and `apps/web`.

## Rule catalog

| Rule ID | Version | Family | Base impact | Condition |
| --- | --- | --- | --- | --- |
| `auth_failure_burst_then_success` | `1.0.0` | `authentication` | 70 | At least 5 failures in 5 minutes followed by a success within 10 minutes for the same endpoint, target account and source IP. |
| `auth_failure_burst` | `1.0.0` | `authentication` | 50 | At least 10 failures in 5 minutes for the same endpoint, target account and source IP, with no later success required. |

Rules are compiled into the binary with an explicit version. Alerts store `rule_id`, `rule_version` and a deterministic fingerprint `rule_id:v version:generation:record_id` of the triggering record: the successful logon for the chain rule, or the most recent failure that opens a sustained burst episode. Changing a rule version starts a new fingerprint namespace instead of rewriting old alerts. Later failures of the same sustained burst episode expand the existing alert rather than minting a new fingerprint. The catalog is exposed at `GET /api/v1/rules`.

## Matching semantics

- Evaluated records are authentication logons from both sources: Windows Security `4625` failure / `4624` success and Linux SSH `1002` failure / `1001` success. Both rules share the same key and source mapping.
- The key is exact host name, ASCII case-insensitive target account and exact source IP. A missing or placeholder source IP (`-`) is excluded from the chain; it is never treated as a matching value.
- Only occurrence timestamps are used for windows; receipt time sets alert creation, incident grouping and suppression checks.

Chain rule (`auth_failure_burst_then_success`):

- A failure must occur at or before the triggering success and within 15 minutes before it (the five-minute burst window plus the ten-minute follow-up window).
- Candidates are sorted by occurrence time, generation and record ID. The first five-minute window starting at a failure that contains at least five failures and whose last failure is at most ten minutes before the success matches.
- All failures inside the selected five-minute window are retained as evidence, including extra failures beyond the threshold. Evidence is ordered chronologically and the triggering success is always included with role `trigger`.

Sustained burst rule (`auth_failure_burst`):

- The triggering record is a failure (`4625`/`1002` with outcome failure) and is always the most recent failure in its five-minute window, `[trigger - 5 minutes, trigger]`. Boundaries are inclusive: a failure exactly five minutes before the trigger counts, one second older does not.
- At least 10 matching failures (including the trigger) must fall inside the window. Success records are ignored and are not required; nine failures do not alert, ten do.
- Every failure inside the window is retained as evidence, including extras above the threshold. The trigger is stored with role `trigger`; the other window failures are stored with role `failure`. `matched_count` is the total number of failures in the window, `window_start` is the earliest retained failure and `window_end` is the trigger.
- Evidence is sorted chronologically (then generation and record ID), independent of receipt order. A missing or placeholder source IP never matches.
- A sustained burst is aggregated per episode: one alert represents the whole ongoing burst, not one alert per qualifying failure. When a new trigger matches and no alert has its fingerprint yet, evaluation looks for an existing `auth_failure_burst` alert for the same host, account (case-insensitive) and source IP whose stored `[window_start, window_end]` overlaps or touches the new trigger window `[trigger - 5 minutes, trigger]`. Overlap/touch is deterministic: `existing.window_start <= trigger_time` and `existing.window_end >= trigger_time - 5 minutes`; `ORDER BY id DESC LIMIT 1` picks the most recently created alert if several match.
- If an overlapping alert exists, no new alert or timeline entry is created and its incident, score and `trigger_generation`/`trigger_record_id` remain unchanged. New failures are inserted idempotently into `alert_evidence` with role `failure`; only the alert's original trigger keeps role `trigger`, even when the expanding trigger is a later failure or an out-of-order record. The alert's window expands to `MIN(window_start, matched.window_start)` / `MAX(window_end, matched.window_end)` and `matched_count` is recalculated from the retained evidence links. Re-evaluating the same trigger or re-admitting duplicates leaves evidence and counts unchanged and does not emit additional audit or timeline entries.
- If no overlapping alert exists (for example after more than five minutes without a failure touching the previous window), a new alert is created with the deterministic fingerprint of the new trigger. Separate episodes still group into the same incident if they fall within the 30-minute incident gap.

Evaluation runs inside the same SQLite transaction that admits the fact, raw XML and bookmark. Admitting a success evaluates it against stored failures. Admitting a failure evaluates the sustained burst rule for that failure as trigger, and re-evaluates later triggers in `[occurred, occurred + 5 minutes]` so a late failure still fills an earlier trigger's window and expands its evidence. Out-of-order triggers that complete a burst aggregate into the same overlapping alert as the other failures of that episode; if several triggers qualify in the same admission, the first in chronological evaluation order opens the alert and the rest expand it. The same failure admission also re-evaluates successes in its forward 15-minute window for the chain rule, so out-of-order arrival still produces alerts and expands existing evidence. Replaying a record returns `Duplicate` before evaluation, existing alert fingerprints synchronize evidence and windows, and overlapping sustained-burst triggers expand the existing alert, so duplicate jobs or late re-evaluation cannot create duplicate alerts or timeline entries. Suppressions are checked before creating an alert or expanding an overlapping one: while an active suppression covers the rule/host/account, new overlapping triggers of the same burst neither create a new alert nor expand an existing one, and each qualifying suppressed trigger records one `alert_suppressed` audit entry for its fingerprint. Re-evaluating the fingerprint of an alert that already exists still synchronizes that alert (the fingerprint check runs first).

## Alerts, evidence and risk score

An alert records the rule identity, host, account, source IP, trigger record, incident link, matched failure count, window bounds and score components. Evidence links store `(alert_id, generation, record_id, role, occurred_at)` and keep their event IDs even after raw XML or facts expire under retention.

Risk score = `base_rule_impact + corroboration + asset_criticality`, capped at 100:

| Component | Chain rule value | Sustained burst value | Notes |
| --- | --- | --- | --- |
| Base rule impact | 70 | 50 | Rule catalog value (`RuleDefinition.base_impact`). |
| Corroboration | 15 | 15 | Complete burst-then-success chain for the chain rule; complete five-minute failure window for the sustained burst rule. |
| Asset criticality | 0 | 0 | No administrator asset inventory yet; reserved for a future configuration source. |

Severity bands: low `0–29`, medium `30–59`, high `60–84`, critical `85–100`. The chain rule scores `85` (critical) and the sustained burst rule scores `65` (high) with explanation components stored as JSON on the alert.

## Incidents and analyst workflow

Alerts aggregate into incidents by host, account (case-insensitive) and rule family when the latest matching incident was updated within the previous 30 minutes relative to the alert's receipt time. Because both authentication rules share family `authentication`, a sustained failure burst and a later chain alert for the same host and account within that gap join one incident and keep the maximum score and severity. An alert within the gap links to the existing incident and increments its revision. A closed incident stays closed when new activity links to it within the gap; after the gap a new incident opens.

Incident lifecycle:

```text
open -> investigating -> resolved -> closed
resolved -> open   (requires reason)
closed -> open     (requires reason)
```

Every update requires the caller's `expected_revision`; stale revisions return `409` with error code `revision_conflict`. Mutations and their timeline entry commit atomically. The append-only timeline (`case_entry`) has `alert`, `status` and `note` entries with actor, UTC time, optional body, alert link and old/new status values. The actor is an asserted label from the local caller, not an authenticated multi-user identity.

Suppressions are time-boxed maintenance exclusions scoped by rule ID and optional host/account filters (case-insensitive; absent means all). They are created with a reason, expiration and actor, can be revoked early, and never delete existing alerts. Before creating a new alert or expanding an overlapping sustained-burst alert, evaluation checks for an active suppression at receipt time; a suppressed match records one `alert_suppressed` audit entry per trigger fingerprint, and subsequent new triggers of the same burst stay suppressed while the suppression is active (an already-existing alert fingerprint still synchronizes). Audit actions also cover `alert_created`, `suppression_created` and `suppression_revoked` (evidence expansion itself does not add a timeline or audit event).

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

The `sentinel-replay --demo` dataset contains five failures in five minutes for `j.doe` from `203.0.113.45` followed by a success nine minutes later; `sentinel-replay --linux-demo` produces the equivalent OpenSSH failure/success sequence with codes `1002`/`1001` on host `edge-01`. Because both demos stay at five failures, only `auth_failure_burst_then_success` fires. Both replays print `alerts=1 incidents=1`, and the explorer displays the critical incident; opening it shows all six evidence links, lets the analyst explore linked events, add notes and transition status.

Automated tests cover:

- pure matching boundaries, key isolation, case-insensitivity, sorting, sustained-burst thresholds (9 vs 10, five-minute boundaries, missing IP), scoring and fingerprint versioning for both rules in `crates/detection`;
- positive alerts, ordinary administrative traffic, missing IPs, late/out-of-order failures for both rules, evidence expansion, idempotent replay, grouping gaps, closed-incident behavior, notes, transitions, suppressions and score components in `crates/agent-core/tests/detection.rs`, including the Linux SSH `1001`/`1002` code path, sustained-burst episode aggregation (10 and 15 consecutive failures as one alert with a single original `trigger` role), separate episodes inside and beyond the 30-minute incident gap, a sustained burst plus later success joining one incident, and a five-failure demo-like burst firing only the chain rule;
- HTTP routes, auth, validation, conflict handling, the two-rule catalog and persistence in `apps/api/tests/api.rs`;
- the Windows and Linux demo datasets each producing one incident with six evidence links in `apps/agent/src/bin/sentinel-replay.rs`.

## Limitations

- The two authentication rules (`auth_failure_burst_then_success` and `auth_failure_burst`) are implemented (mapping Windows `4624`/`4625` and Linux SSH `1001`/`1002`); sensitive-execution and elevation-file rules remain future work.
- Failure thresholds and windows are compiled constants, not runtime configuration. Sustained-burst aggregation is based on overlapping/touching stored evidence windows: a gap of more than five minutes between failures without overlap starts a new episode and therefore a new alert, even if both alerts later share one incident within the 30-minute gap. The original trigger record and fingerprint of the first alert stay fixed as later failures expand evidence, and evidence expansion does not append a separate timeline or audit entry; use suppressions for maintenance windows.
- Service-account cohorts, asset criticality and environment-specific thresholds are not configurable in this release.
- Evaluation happens as records are admitted. Late-failure re-evaluation covers later failures within five minutes and later successes within fifteen minutes of the admitted record; there is no separate historical backfill job, and events imported before this version are not rescanned automatically.
- The local API has one shared loopback bearer token and no per-analyst authentication; actor labels are cooperative metadata.
- Evidence survives fact expiry as identifiers, but its normalized/raw payload still follows the normal 12-month/30-day retention rules.
