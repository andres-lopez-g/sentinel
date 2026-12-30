# Loopback API and analyst explorer

This is the implemented local-profile interface. It supersedes the fleet HTTP routes in [API_SPECIFICATION.md](API_SPECIFICATION.md) for the single-host release; the fleet contract remains the later server design.

## Security model

- `sentinel-api` refuses any bind address that is not loopback (`127.0.0.0/8` or `::1`).
- Every `/api/v1/*` route requires `Authorization: Bearer <token>`. The token is 256 bits of randomness stored in `<database>.token` (or `--token-file`) with mode `0600` on Unix. Windows ACL hardening is still pending verification.
- The embedded UI is served unauthenticated from `/`, `/app.js` and `/styles.css`. It reads the token from the URL fragment (`#token=...`, which browsers never send to the server) or from a pasted value, keeps it in `sessionStorage` and clears the fragment from the address bar.
- Responses carry `X-Request-Id`, `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy` and a restrictive `Content-Security-Policy`; no CORS headers are sent because the UI is same-origin.
- Request logs contain method, path, status and duration, never query values, tokens or event payloads.
- There is no TLS because the listener is loopback-only. Do not port-forward or proxy it without adding authentication and transport security first.

## Quick start (synthetic data)

```bash
# 1. Generate a synthetic dataset for the last ~10 hours
cargo run -p sentinel-agent --bin sentinel-replay -- --database sentinel.db --demo

# 1b. Or generate the 6-entry Linux sudo process demo (2 alerts, 1 high incident)
cargo run -p sentinel-agent --bin sentinel-replay -- --database sentinel-exec.db --exec-demo

# 1c. Or generate the 7-entry Windows 4688 process demo (3 alerts, 1 high incident)
cargo run -p sentinel-agent --bin sentinel-replay -- --database sentinel-win-exec.db --win-exec-demo

# 1d. Or generate the 9-entry Windows 4663/4688 protected-file demo
#     (5 alerts: 4 medium protected-file changes + 1 high elevation-chain alert, 1 filesystem incident)
cargo run -p sentinel-agent --bin sentinel-replay -- --database sentinel-win-file.db --win-file-demo

# 2. Start the loopback API and print the one-time explorer URL
cargo run -p sentinel-api -- --database sentinel.db
```

The second command prints `Sentinel explorer: http://127.0.0.1:8787/#token=<token>`. Open it in a browser, or connect the native Rune console with
`sentinel-ui --url http://127.0.0.1:8787 --token-file sentinel.db.token` (see [RUNE_UI.md](RUNE_UI.md)). The demo dataset contains 33 events, including five failed network logons in five minutes followed by a successful one for `j.doe` from `203.0.113.45`; it raises one critical incident with six evidence links. The `--exec-demo` dataset contains 6 sudo process events (5 successful `1003` and 1 denied `1004`) on `edge-01`, raising one high `execution` incident with two `sensitive_command_execution` alerts. The `--win-exec-demo` dataset contains 7 Windows 4688 process-creation events on `lab-win-01`, raising one high `execution` incident with three `sensitive_command_execution` alerts (two elevated high, one limited-token medium). The `--win-file-demo` dataset contains 9 events (3 `4688` and 6 `4663`) on `lab-win-01`, raising one high `filesystem` incident with five alerts: four medium `protected_file_change` alerts and one high `elevation_to_protected_file` alert with `precursor` and `trigger` evidence links.

Equivalent with `curl`:

```bash
TOKEN=$(cat sentinel.db.token)
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8787/api/v1/health
```

## Routes

| Route | Auth | Result |
| --- | --- | --- |
| `GET /`, `/app.js`, `/styles.css` | No | Embedded single-page explorer. |
| `GET /api/v1/health` | Bearer | Collector health: source, generation, last record ID, degradation reason, open gaps, raw bytes, fact count, server time and API version. |
| `GET /api/v1/events` | Bearer | Filtered, keyset-paginated facts in descending `received_at` order. |
| `GET /api/v1/events/{generation}/{record_id}` | Bearer | Fact summary, normalized event and raw XML when raw retention still holds it. |
| `GET /api/v1/gaps` | Bearer | Gap records. `?open=1` (or `true`) returns only unresolved gaps. |
| `GET /api/v1/rules` | Bearer | Versioned rule catalog (five rules) with IDs, families, titles and base impact. |
| `GET /api/v1/incidents` | Bearer | Recent incidents (`limit` 1..=200, default 50) with status, severity, score, revision and alert count. |
| `GET /api/v1/incidents/{id}` | Bearer | Incident, grouped alerts with evidence links and append-only timeline. |
| `PATCH /api/v1/incidents/{id}` | Bearer | Status transition with `expected_revision`, optional `actor` and `reason`. |
| `POST /api/v1/incidents/{id}/notes` | Bearer | Append an analyst note with `expected_revision` and `note` (optional `actor`). |
| `GET /api/v1/alerts` | Bearer | Alert summaries; optional `incident_id` filter and `limit` 1..=200. |
| `GET /api/v1/alerts/{id}` | Bearer | One alert with ordered evidence links (trigger first). |
| `GET /api/v1/suppressions` | Bearer | Maintenance suppressions with computed `active` state. |
| `POST /api/v1/suppressions` | Bearer | Create a time-boxed suppression scoped by rule and optional host/account. |
| `DELETE /api/v1/suppressions/{id}` | Bearer | Revoke a suppression early; `404` when absent or already revoked. |

### `GET /api/v1/events` parameters

| Parameter | Meaning |
| --- | --- |
| `from`, `to` | Occurrence-time (`SystemTime`) bounds in RFC 3339. Defaults to the last 24 hours. Ranges over 90 days are rejected. |
| `received_from`, `received_to` | Optional spool receipt-time bounds with the same defaults and 90-day cap. |
| `code` | Comma-separated event codes, for example `4624,4625`, `4688`, `4663` or `1003,1004`. |
| `outcome` | `success`, `failure` or `unknown`. |
| `account` | Exact target account match, case-insensitive. |
| `source_ip` | Exact source IP match. |
| `generation` | Exact source generation. |
| `limit` | Page size, `1..=200`, default `50`. |
| `cursor` | Opaque cursor from the previous page's `next_cursor`. |

Responses use a stable error envelope (`400` invalid query/body, `401` missing/bad token, `404` missing resource, `409` optimistic revision conflict, `500` internal):

```json
{
  "error": {
    "code": "invalid_query",
    "message": "el rango de tiempo no puede superar 90 dias"
  }
}
```

Example event page:

```json
{
  "items": [
    {
      "event_id": "a77c9758-006d-5f9a-8c32-8b261d43fcb7",
      "generation": "demo-1",
      "record_id": "4003",
      "host": "lab-win-01",
      "occurred_at": "2026-12-22T19:16:39.155Z",
      "received_at": "2026-12-22T19:16:39.408Z",
      "code": "4624",
      "outcome": "success",
      "account": "j.doe",
      "account_id": "S-1-5-21-100-200-300-1002",
      "logon_type": 3,
      "source_ip": "203.0.113.45"
    }
  ],
  "next_cursor": null
}
```

Example health:

```json
{
  "source": "windows.security",
  "generation": "demo-1",
  "last_record_id": 4032,
  "degraded_reason": null,
  "open_gaps": 0,
  "raw_bytes": 46715,
  "fact_count": 33,
  "server_time": "2026-12-22T20:05:45.416335256Z",
  "version": "0.1.0-alpha.4"
}
```

### Incidents, alerts and workflow

`GET /api/v1/incidents/{id}` returns an incident object, its alerts flattened with an `evidence` array of `(generation, record_id, role, occurred_at)` links, and the timeline ordered by time and entry ID. Role is `trigger` for the triggering record (the successful logon in the authentication chain rule, the sensitive process execution or the modifying file event), `failure` for burst evidence, and `precursor` for the elevated process linked by `elevation_to_protected_file`; sensitive-command alerts and `protected_file_change` have a single `trigger` link with `matched_count = 1` and `window_start = window_end = occurred_at`, while `elevation_to_protected_file` has `trigger` + `precursor` links, `matched_count = 2` and `window_start`/`window_end` spanning precursor to file event. Alerts carry `source_ip`; process and file alerts (`sensitive_command_execution`, `protected_file_change`, `elevation_to_protected_file`) store an empty string because those events have no source IP. See [DETECTION_RULES.md](DETECTION_RULES.md) for matching windows, score components and grouping rules (families `authentication`, `execution` and `filesystem`).

`PATCH /api/v1/incidents/{id}` request body:

```json
{
  "expected_revision": 2,
  "status": "investigating",
  "actor": "analista",
  "reason": "revisando el origen"
}
```

Allowed transitions are `open -> investigating -> resolved -> closed`; `resolved -> open` and `closed -> open` require a non-empty `reason`. A stale revision returns `409` with `{"error":{"code":"revision_conflict"}}`. Invalid transitions, empty notes, unknown statuses, malformed JSON or unknown rule IDs return `400` with the same error envelope.

`POST /api/v1/incidents/{id}/notes` accepts `{"expected_revision": 3, "note": "texto", "actor": "analista"}` and returns the updated incident detail. `actor` defaults to `analyst` when omitted.

`POST /api/v1/suppressions` accepts `rule_id`, `reason`, `expires_at` (RFC 3339, must be in the future) and optional `host`, `account`, `created_by`; it returns `201` with the created record. `GET /api/v1/suppressions` reports `active = revoked_at is null && expires_at > now`. Suppressions affect new alerts only and never delete existing alerts, evidence or timeline entries.

### Event detail and retention

Evidence detail returns the summary, the normalized v1 event (with the optional `process` object omitted when absent, and present on sudo process events), the raw source payload and `raw_expired`. The normalized event is persisted in `fact.normalized_json` (Windows XML or Linux journal entries both normalize through their parser); rows migrated from older schemas with a null `normalized_json` fall back to parsing raw XML while it is retained. Raw payloads expire after 30 days by default while facts and their normalized JSON survive for 12 months; after expiry the detail endpoint keeps returning the summary and normalized event with `raw_expired: true` and `raw_xml: null`. The `raw_xml` field keeps its historical name but contains the original Windows XML or the original `journalctl -o json` line for Linux records.

Example:

```json
{
  "summary": {
    "event_id": "a77c9758-006d-5f9a-8c32-8b261d43fcb7",
    "generation": "demo-1",
    "record_id": "4003",
    "host": "lab-win-01",
    "occurred_at": "2026-12-22T19:16:39.155Z",
    "received_at": "2026-12-22T19:16:39.408Z",
    "code": "4624",
    "outcome": "success",
    "account": "j.doe",
    "account_id": "S-1-5-21-100-200-300-1002",
    "logon_type": 3,
    "source_ip": "203.0.113.45"
  },
  "normalized": null,
  "raw_xml": null,
  "raw_expired": true
}
```

The example above is abbreviated and shows the post-expiry shape for a migrated row whose `normalized_json` is null. For newly admitted records `normalized` is the full normalized event object before and after raw expiry; while raw is retained, `raw_expired` is `false` and `raw_xml` is the rendered Windows XML or journal JSON line.

## Explorer features

The embedded explorer is documented in [UI.md](UI.md), including its design tokens, Hallmark-based design decisions and preview commands. The native Rune desktop client `sentinel-ui` consumes the same routes with a bearer token and covers health/gaps, incidents and triage, events/filters/cursor pagination/detail, and suppressions; see [RUNE_UI.md](RUNE_UI.md).

- The header reports collector connection state with refresh and 5-second auto-refresh controls. The health band, gaps table and incident list refresh with the polling loop while the tab is visible; events refresh on demand.
- Health is presented as a compact metric band (collector state, source, active generation, last record ID, stored facts, compressed raw bytes, open gaps and API version). The gaps table appears only when gap records exist.
- An incidents table shows severity, risk score, status, host, account, alert count and update time. Opening an incident shows its alerts, score components, evidence links (which open the linked event detail), and the append-only timeline. Analysts can append notes and apply guarded status transitions from the dialog.
- Filters cover occurrence window, code (`4624`/`4625`/`4663`/`4688` for Windows, `1001`/`1002` for Linux SSH, `1003`/`1004` for Linux sudo process events), outcome, account, source IP, generation and page size. The filter panel is collapsible, filter state is mirrored in the URL query string, and results preserve filters through keyset cursors for "Cargar más".
- Selecting a row or its detail button opens a native `<dialog>` with the normalized event and raw payload evidence; rows are keyboard accessible and updates are announced through `aria-live`. On narrow screens data rows restack as labelled blocks.
- The suppressions section lists `GET /api/v1/suppressions`, creates time-boxed records through `POST /api/v1/suppressions` (local expiry is converted to UTC RFC 3339), and revokes active records through `DELETE /api/v1/suppressions/{id}` with confirmation. Existing alerts and evidence are unaffected.
- The current event page can be exported as CSV or JSON in the browser.

## Synthetic replay tool

`sentinel-replay` is cross-platform and writes through the same `Store::admit` path as the collector, including raw payloads, facts and bookmark state. It is for demos and explorer development; it is not evidence that either native source works on a real host.

```bash
cargo run -p sentinel-agent --bin sentinel-replay -- \
  --database sentinel.db --generation lab-1 fixture-4624.xml fixture-4625.xml

# Synthetic OpenSSH journal dataset for the Linux collector
cargo run -p sentinel-agent --bin sentinel-replay -- --database sentinel.db --linux-demo

# Synthetic sudo process dataset (6 process events, 2 sensitive-command alerts, 1 high incident)
cargo run -p sentinel-agent --bin sentinel-replay -- --database sentinel.db --exec-demo

# Synthetic Windows 4688 process dataset (7 process events, 3 alerts, 1 high incident)
cargo run -p sentinel-agent --bin sentinel-replay -- --database sentinel.db --win-exec-demo

# Synthetic Windows 4663/4688 protected-file dataset (9 events, 5 alerts, 1 high filesystem incident)
cargo run -p sentinel-agent --bin sentinel-replay -- --database sentinel.db --win-file-demo
```

See [LINUX_COLLECTOR.md](LINUX_COLLECTOR.md) for the Linux source mapping and cursor behavior.

## Not covered yet

- Native desktop builds of `sentinel-ui` outside Linux, and interactive desktop-session inspection of its visible window (this alpha verified it headlessly and through its HTTP client).
- Clean Windows VM verification of service identity, Event Log permissions, channel rollover and performance budgets.
- Windows ACL implementation for the token file (Unix `0600` is enforced).
- Authentication beyond a local bearer token, TLS, or any non-loopback listening mode, and real per-analyst identities (the workflow `actor` is a caller-provided label).
- Linux collector service packaging and live-journal rotation/health verification (see [LINUX_COLLECTOR.md](LINUX_COLLECTOR.md)), and additional detection families beyond the five implemented rules (process-network chains). Clean-VM verification of Windows 4663 collection (`Audit File System` policy plus object SACL) is also pending.
