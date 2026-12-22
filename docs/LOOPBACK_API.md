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

# 2. Start the loopback API and print the one-time explorer URL
cargo run -p sentinel-api -- --database sentinel.db
```

The second command prints `Sentinel explorer: http://127.0.0.1:8787/#token=<token>`. Open it in a browser. The demo dataset contains 33 events, including five failed network logons followed by a successful one for `j.doe` from `203.0.113.45`.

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

### `GET /api/v1/events` parameters

| Parameter | Meaning |
| --- | --- |
| `from`, `to` | Occurrence-time (`SystemTime`) bounds in RFC 3339. Defaults to the last 24 hours. Ranges over 90 days are rejected. |
| `received_from`, `received_to` | Optional spool receipt-time bounds with the same defaults and 90-day cap. |
| `code` | Comma-separated event codes, for example `4624,4625`. |
| `outcome` | `success`, `failure` or `unknown`. |
| `account` | Exact target account match, case-insensitive. |
| `source_ip` | Exact source IP match. |
| `generation` | Exact source generation. |
| `limit` | Page size, `1..=200`, default `50`. |
| `cursor` | Opaque cursor from the previous page's `next_cursor`. |

Responses use a stable error envelope (`400` invalid query, `401` missing/bad token, `404` missing event, `500` internal):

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
  "version": "0.1.0"
}
```

### Event detail and retention

Evidence detail returns the summary, the normalized v1 event parsed deterministically from the stored XML, the raw XML and `raw_expired`. Raw XML expires after 30 days by default while facts survive for 12 months; after expiry the detail endpoint keeps returning the summary with `raw_expired: true` and `normalized: null`.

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

The example above shows the post-expiry shape. While raw XML is retained, `raw_expired` is `false`, `normalized` is the full normalized event object and `raw_xml` is the rendered Windows XML string.

## Explorer features

- Health cards and gap table refresh automatically every 5 seconds while the tab is visible; events refresh on demand.
- Filters cover occurrence window, code, outcome, account, source IP, generation and page size. Results preserve filters and use keyset cursors for "Cargar más".
- Row selection opens a native `<dialog>` with the normalized event and raw XML evidence; rows are keyboard accessible and updates are announced through `aria-live`.
- Current page can be exported as CSV or JSON in the browser.

## Synthetic replay tool

`sentinel-replay` is cross-platform and writes through the same `Store::admit` path as the collector, including raw XML, facts and bookmark state. It is for demos and explorer development; it is not evidence that the Windows Event Log source works on a real host.

```bash
cargo run -p sentinel-agent --bin sentinel-replay -- \
  --database sentinel.db --generation lab-1 fixture-4624.xml fixture-4625.xml
```

## Not covered yet

- Clean Windows VM verification of service identity, Event Log permissions, channel rollover and performance budgets.
- Windows ACL implementation for the token file (Unix `0600` is enforced).
- Authentication beyond a local bearer token, TLS, or any non-loopback listening mode.
- Linux journal collection and detection/incident workflows.
