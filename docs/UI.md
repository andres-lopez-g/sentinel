# Analyst UIs: embedded web explorer and native Rune console

Sentinel ships two analyst clients against the same loopback API: the embedded browser explorer
documented in this file (`apps/web`, always served by `sentinel-api` as the host-browser fallback)
and the native Linux desktop console `sentinel-ui` built with Rune. The native console's CLI,
credentials, features, scenes, tests and limits are documented separately in
[RUNE_UI.md](RUNE_UI.md); the design direction, palette, states and workflow below remain shared
between both clients. Where this file says "the explorer" without qualification it refers to the
embedded web explorer.

## Embedded analyst explorer

`sentinel-api` serves a single-page analyst console from embedded assets in `apps/web/` (`index.html`, `styles.css`, `app.js`). It is self-contained: there are no CDN links, network fonts or external scripts, and all styles and scripts are same-origin so the API's restrictive `Content-Security-Policy` (`default-src 'self'`) holds. The token still travels only through the URL fragment or `sessionStorage`.

## Design direction

The interface is an app screen, not a landing page: a dense, utilitarian SOC console for collection health, incident triage, event investigation and time-boxed suppressions.

Hallmark's Floor and app-screen guidance were applied as a design reference (no skill or dependency was added to the repository):

- **Tokens:** every colour, font, spacing step, radius, duration and layout width is declared in `:root` in `apps/web/styles.css`. The stylesheet carries the Hallmark stamp and critique line at the top.
- **Palette:** warm graphite surfaces in OKLCH (tinted neutrals, never pure `#000`/`#fff`) with one amber signal hue used sparingly for primary actions and focus. Semantic tones pair text and fill for success, warning, high severity and critical states; severity is always written as text, not colour alone. No gradients, glows or neon green.
- **Type:** local system UI face for labels, prose and table heads; local monospace only for technical values (timestamps, IDs, IPs, rule IDs, code blocks and fingerprints). Labels are sentence case and untracked.
- **Layout:** one centred container capped at 1320px; a sticky top bar with wordmark, connection state and refresh controls; a hairline metric band instead of a grid of decorative cards; full-width data tables as the primary surfaces; native `<dialog>` elements for evidence and incident workflows.
- **Motion and access:** explicit property transitions only (never `transition: all`), `prefers-reduced-motion` fallback, `overflow-x: clip` on `html` and `body`, `:focus-visible` outlines on every interactive element, themed selection/scrollbar/caret, skip link, associated labels, `aria-live` status regions and native dialog Escape/backdrop handling. Content is present in the DOM without relying on hidden reveal classes.
- **States:** loading, empty, error and full states exist for health, gaps, incidents, events and suppressions. Errors are announced inline and in the global banner when the API is unreachable.

## Functionality

- **Header and health:** collector state, source, active generation, last record ID, stored facts, compressed raw bytes, open gaps and API version refresh every 5 seconds while the tab is visible and auto-refresh is enabled. The connection pill reports healthy, degraded, gaps or offline state.
- **Gaps:** the gaps table appears only when the API reports gap rows, with a counter and recovery state.
- **Incidents:** sortable-by-receipt server order is shown in a dense table with severity, risk, status and host/account columns. Opening an incident (row click or keyboard-accessible button) shows score components, evidence links that open the linked event, the append-only timeline, status transitions with `expected_revision`, and note creation. Evidence role labels are `Disparador` for `trigger`, `Fallo` for `failure`, `Precursor` for `precursor` and `Evidencia` for other/unknown roles; process and file alerts with no source IP show an empty/omitted IP instead of a placeholder.
- **Events:** filters cover local-time occurrence bounds, codes (`4624`/`4625`/`4663`/`4688`/`1001`/`1002`/`1003`/`1004`), outcome, account, source IP, generation and page size. Filter state is mirrored in the URL query string, the filter panel is collapsible (collapsed by default on narrow screens), and pagination uses the API's opaque cursor with "Cargar más". The current page exports to CSV or JSON in the browser.
- **Event detail:** selecting a row or its "Ver" button opens a dialog with the summary, normalized JSON (including the optional `process` extension for sudo/4688 events and the `file` extension for Windows 4663 events) and original XML/raw payload, including the raw-retention expiry message.
- **Suppressions:** the suppressions table lists active, expired and revoked records from `GET /api/v1/suppressions`. "Nueva supresión" posts `rule_id`, optional `host`/`account`, `reason`, `created_by` and an `expires_at` converted from local time to UTC RFC 3339. Active rows can be revoked through `DELETE /api/v1/suppressions/{id}` with a confirmation prompt. All results come from the real API; no success is shown for an unperformed request.
- **Responsive tables:** below 760px each data row restacks as labelled blocks (the header row remains available to assistive tech) so no required column is hidden or off-screen; dialogs and grids collapse to a single column.

## Previewing and testing

```bash
# 1. Build embedded assets and a synthetic dataset
CARGO_TARGET_DIR=/path/to/target cargo build -p sentinel-api -p sentinel-agent --bin sentinel-replay
CARGO_TARGET_DIR=/path/to/target target/debug/sentinel-replay --database /tmp/ui.db --demo
CARGO_TARGET_DIR=/path/to/target target/debug/sentinel-replay --database /tmp/ui.db --linux-demo
CARGO_TARGET_DIR=/path/to/target target/debug/sentinel-replay --database /tmp/ui.db --exec-demo
CARGO_TARGET_DIR=/path/to/target target/debug/sentinel-replay --database /tmp/ui.db --win-exec-demo
CARGO_TARGET_DIR=/path/to/target target/debug/sentinel-replay --database /tmp/ui.db --win-file-demo

# 2. Start the loopback API and open the printed #token URL
CARGO_TARGET_DIR=/path/to/target target/debug/sentinel-api --database /tmp/ui.db --bind 127.0.0.1:8787 --token-file /tmp/ui.token
```

Automated checks used for this UI:

- `node --check apps/web/app.js`
- `node <hallmark>/skills/hallmark/scripts/sloplint.mjs apps/web/index.html apps/web/styles.css --scope app` (static tier; the render tier needs local `puppeteer-core` and Chrome, which are not repository dependencies)
- `cargo test --workspace --all-targets` (the API tests serve the embedded assets and assert the CSP and page contracts)
- Headless browser smoke test against the running API: token fragment login, health/incidents/events/suppressions render, incident dialog, evidence link to event dialog, filter apply/reset with URL state, suppression create/revoke, 1440px desktop and 390px mobile layouts with no horizontal overflow and no console errors.

The single dark warm theme is intentional; there is no light-mode toggle. Gaps and degraded states are driven only by API data, so a synthetic database without gaps will hide the gaps section.

## Native Rune console (`sentinel-ui`)

`sentinel-ui` (in `apps/ui`, a separate Cargo workspace) is the native Linux desktop counterpart for
the alpha. It keeps the same information hierarchy and workflow but uses its own cold-slate
**liquid-glass** visual layer built on `rune-fx` (ambient mesh gradient, frosted graphite
`LensParams` panels and controls, fluted-glass accents, restrained chrome/gunmetal liquid metal,
desaturated semantic tones and an ice-steel focus ring) instead of the embedded explorer's warm
graphite + amber theme. It consumes the same `/api/v1` routes with a bearer token held only in
memory, and adds a connection/token gate, health band, gaps panel, incident triage, filtered events
with cursor pagination and event detail, suppression create/revoke, 5-second auto-refresh, and
deterministic headless demo scenes for `--snap`/`--tree`. It does not replace the embedded explorer:
the browser UI remains available at `http://127.0.0.1:8787/`, including explicit event time-range
filters and CSV/JSON export that are not present in the native console. See
[RUNE_UI.md](RUNE_UI.md) for the full feature list, design/effects, build and verification commands,
and limitations.
