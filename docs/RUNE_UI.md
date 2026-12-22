# Native Rune desktop UI (`sentinel-ui`)

`sentinel-ui` is the native Linux desktop analyst console for the Sentinel loopback API. It is a
plain Rust application built with [Rune](https://github.com/anomalyco/rune), a GPU-rendered native
Rust UI framework, pinned in `apps/ui/Cargo.toml` to revision
`7f40006c050642790dcbb3131b7b3709561e350b`. The embedded browser explorer in `apps/web` remains
served by `sentinel-api` as a fallback/host-browser UI; both clients consume the same `/api/v1`
routes with a bearer token.

## Scope and workspace decision

- `apps/ui` is a **separate Cargo workspace** with its own `Cargo.toml` and `apps/ui/Cargo.lock`
  (package `sentinel-ui`, version `0.1.0-alpha.1`, edition 2024). It is intentionally **not** a
  member of the root workspace so the existing Windows/Linux root CI does not compile Rune and the
  root `cargo test --workspace` is unaffected. `apps/ui/target/` is ignored by git.
- Only the **native Linux** target is built and verified for this alpha. Rune supports other
  platforms, but macOS/Windows builds of `sentinel-ui` were not verified here and are not part of
  the Windows CI.
- The client only speaks loopback HTTP/1.1 to `sentinel-api`. It rejects non-loopback URLs before
  opening a socket, has no TLS, CDN, web-font or external network dependency, and uses a minimal
  HTTP/1.1 implementation over `std::net::TcpStream` (`apps/ui/src/client.rs`) so the `PATCH`
  incident-transition route is supported.
- Debug builds expose Rune's headless tooling (`--snap`, `--scene`, `--tree`, `--list-scenes`,
  `--size`, ...) and the app defines deterministic demo scenes so the complete UI can be rendered
  without a display server, API or token.

## Requirements

- Rust toolchain compatible with Rune's edition 2024 workspace (this repository was verified with
  `rustc 1.100.1`).
- Linux runtime libraries loaded by Rune (see the Rune README):
  - Debian/Ubuntu: `apt-get install libxkbcommon0 libxkbcommon-x11-0 libwayland-client0 mesa-vulkan-drivers`
  - Fedora: `dnf install libxkbcommon libxkbcommon-x11 wayland-client mesa-vulkan-drivers`
  - Arch: `pacman -S libxkbcommon libxkbcommon-x11 wayland mesa`
- No display server is required for `--snap`, `--tree` or `cargo test`; the headless runs use
  Rune's real layout/metrics/paint pipeline. A visible window needs a Wayland or X11 session
  (Rune can fall back to its CPU painter when no Vulkan driver is present).

## Build and run

From the repository root:

```bash
# Build the desktop binary into the repository's target/release (same place as the other binaries)
CARGO_TARGET_DIR="$PWD/target" cargo build --release --locked --manifest-path apps/ui/Cargo.toml

# Check the CLI without opening a window
target/release/sentinel-ui --version
target/release/sentinel-ui --help

# Start sentinel-api, then connect the desktop console
target/release/sentinel-ui \
  --url http://127.0.0.1:8787 \
  --token-file /var/lib/sentinel/sentinel.db.token
```

Without a `CARGO_TARGET_DIR`, Cargo uses `apps/ui/target/` because `apps/ui` is its own workspace.

### CLI and credentials

```text
usage: sentinel-ui [OPTIONS] [RUNE TOOLING FLAGS]
  --url URL          Base URL of the Sentinel loopback API (default http://127.0.0.1:8787)
  --token TOKEN      Bearer token (prefer --token-file or SENTINEL_TOKEN)
  --token-file FILE  File containing the bearer token (default sentinel.db.token)
  -h, --help         Print help to stdout and exit 0
  -V, --version      Print sentinel-ui <version> to stdout and exit 0
```

- **URL precedence:** `--url`, then `SENTINEL_API_URL`, then `http://127.0.0.1:8787`. Only
  `http://` loopback URLs are accepted: `127.0.0.0/8`, `::1` or `localhost` (mapped to
  `127.0.0.1`). Non-loopback hosts, HTTPS, userinfo, query strings and fragments are rejected with a
  clear error on stderr and a failing exit code.
- **Token precedence:** `--token`, then `SENTINEL_TOKEN`, then `--token-file`, then the default
  `sentinel.db.token` in the current directory. An explicit `--token-file` that cannot be read is a
  CLI error (stderr, exit failure). A missing default file is not an error: the app opens the
  connection screen.
- **Token handling:** the token is kept in memory only and is never printed, logged, or persisted by
  the app; `Debug` output for the client and launch configuration is redacted. When the token is
  missing or the API returns `401`, the connection screen lets the analyst paste a URL and token and
  reconnect. The app never writes the token to disk beyond what the user supplied via flag/file/env.
- `--help` and `--version` write to stdout and exit 0 before reading a token file or opening a
  window. Unknown flags are left to Rune's own CLI parser (debug headless flags work alongside the
  app flags).

## Functionality

- **Connection and health:** the top bar reports `Conectando…`, `Conectado`, `Degradado`,
  `Sin conexión` or a `401` gate; **Actualizar** refreshes on demand and **Auto 5 s** refreshes every
  five seconds while the app is active using Rune's `Latest` worker pool (HTTP runs off the UI
  thread). The health band shows source, generation, last record ID, stored facts, raw bytes, open
  gaps, degradation reason, server time and API version exactly as returned by `/api/v1/health`.
- **Gaps:** when `GET /api/v1/gaps?open=1` returns rows (or the demo `degraded` scene is used), a
  gaps panel lists reason, generation, observation time, last good record, lower-bound loss and
  open/recovered state.
- **Incidents:** incident list with severity/risk score, status, host/account, alert count, revision
  and update time; selecting an incident loads `GET /api/v1/incidents/{id}`. The detail pane shows
  grouped alerts with rule/version, risk score components (`base_rule_impact`, corroboration, asset
  criticality, total), evidence links (clicking one switches to Events and loads that event's
  detail), the append-only timeline, and a note composer. Status transition buttons follow the API
  state machine (`open -> investigating -> resolved -> closed`; reopen from `resolved`/`closed`
  requires a reason). Notes and transitions send `expected_revision`; a `409` conflict is shown
  inline and reloads the incident so the next action uses the current revision; `401` returns to
  the token gate.
- **Events:** filters for codes `1001`/`1002`/`4624`/`4625` (checkboxes), outcome
  (`success`/`failure`), account, source IP, generation and page limit; **Aplicar filtros**,
  **Limpiar** and cursor pagination via **Cargar más** when `next_cursor` is present. Selecting an
  event loads `GET /api/v1/events/{generation}/{record_id}` and renders the summary, pretty-printed
  `normalized` JSON, and raw journal/XML payload while retained; `raw_expired: true` shows an
  explicit retention notice instead of stale raw evidence. API `400`/network errors are shown
  inline.
- **Suppressions:** list active/expired/revoked suppressions with scope, reason, author and
  timestamps; create a time-boxed suppression from rule (loaded from `/api/v1/rules`), optional
  host/account, required reason, optional `created_by` and `expires_at` in RFC 3339 UTC (validated
  as a future instant); revoke an active suppression through `DELETE /api/v1/suppressions/{id}`.
  Creation and revocation errors are shown inline. Revocation happens on button press without a
  second confirmation dialog.
- **Accessibility and states:** interactive controls use Rune roles (`button`, `tab`, `checkbox`,
  `radio`, `option`, `link`, headings, `status`, `alert`, `note`), labels, checked/selected state
  and an amber focus ring; text inputs have labels; every panel has loading, empty, error and ready
  states. Severity/status is always written as text in addition to colour.

## Design tokens

`apps/ui/src/theme.rs` centralises the single dark theme: warm graphite surfaces in OKLCH with one
amber signal hue for primary actions, focus and selection; semantic tones (success/warning/danger/
info) pair a foreground colour with a soft fill; typography uses local Inter for interface text and
a monospace family for timestamps, IDs, IPs, rule IDs and JSON/code blocks. There are no emojis,
gradients, glows or invented metrics; numbers shown are values returned by the API or from the
fixture scenes.

## Demo scenes and headless rendering

Debug builds include Rune's headless tooling. The app defines these scenes in `apps/ui/src/view.rs`:

| Scene | Contents |
| --- | --- |
| `dashboard` | Healthy Linux collector, incident list and open incident detail with alerts, evidence and timeline. |
| `incident` | Incident in `investigating` state (revision 2) with a status entry and analyst note in the timeline. |
| `events` | Events tab with 21 synthetic OpenSSH events and filters. |
| `event-detail` | Events tab with record 21 selected, showing normalized JSON and raw journal line. |
| `suppressions` | Suppressions tab with one active and one revoked suppression, plus the creation form. |
| `degraded` | Health band with `journal_silence` degradation, open gap row, and incident detail. |
| `token` | Connection/token gate without an error. |
| `connection-error` | Connection/token gate with a connection-refused error. |

Scenes never start network requests (`demo = true` and the app's `on_ready` skips refreshes); demo
actions validate input locally but show a notice instead of faking API success.

```bash
# List scenes
target/debug/sentinel-ui --list-scenes

# Render scenes to PNG (no display server needed)
target/debug/sentinel-ui --snap /tmp/dashboard.png --scene dashboard --size 1440x900
target/debug/sentinel-ui --snap /tmp/suppressions.png --scene suppressions --size 900x700
target/debug/sentinel-ui --tree /tmp/dashboard.json --scene dashboard
```

Rune's headless default scale is 2×, so `--size 1440x900` produces a 2880×1800 PNG and
`--size 900x700` produces 1800×1400; pass `--scale 1` if exact logical pixels are needed.

## Testing

```bash
# From the repository root
cargo fmt --manifest-path apps/ui/Cargo.toml -- --check
cargo clippy --manifest-path apps/ui/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path apps/ui/Cargo.toml
```

- **Pure unit tests** (`src/model.rs`, `src/client.rs`, `src/cli.rs`): JSON contract parsing,
  event-filter query encoding, URL loopback validation, HTTP response/chunked parsing, API error
  envelopes (`401`/`409`/`400`/`500`), `PATCH` request headers/body including
  `expected_revision`, `DELETE` 204, CLI flag parsing and token precedence without printing tokens,
  and redacted `Debug` output.
- **Headless Runtime tests** (`tests/ui.rs`): render every scene and assert unique keys, click an
  incident row and evidence link to open event detail, toggle event code/outcome filters and apply
  them (including empty-state and invalid limit), validate the token gate without opening sockets,
  disconnect back to the gate, and validate suppression form/demo notices. No display or network is
  required.
- **Live API integration test** (`tests/live_api.rs`): skipped with a message unless
  `SENTINEL_TEST_API_URL` and `SENTINEL_TEST_TOKEN_FILE` (or `SENTINEL_TEST_TOKEN`) are set. It
  verifies `401` with a wrong token, health, gaps, rules, incidents, incident detail, event detail
  from an evidence link, filtered events, cursor pagination, a `409` on a stale transition revision
  (`PATCH`), and suppression create/list/revoke/re-delete (`POST`/`GET`/`DELETE` + `404`).

Example live run against a synthetic Linux demo database:

```bash
cargo build -p sentinel-agent --bin sentinel-replay -p sentinel-api
target/debug/sentinel-replay --database /tmp/sentinel-ui-live.db --linux-demo
target/debug/sentinel-api --database /tmp/sentinel-ui-live.db \
  --bind 127.0.0.1:8787 --token-file /tmp/sentinel-ui-live.db.token &
SENTINEL_TEST_API_URL=http://127.0.0.1:8787 \
SENTINEL_TEST_TOKEN_FILE=/tmp/sentinel-ui-live.db.token \
  cargo test --manifest-path apps/ui/Cargo.toml --test live_api -- --nocapture
```

## Verification evidence and limits

Verified for this alpha on Linux: unit, headless Runtime, live API integration, formatting, clippy
and headless snapshots at 1440×900 and 900×700 logical sizes (see [LINUX_ALPHA.md](LINUX_ALPHA.md) for the
recorded run). The native window was not opened interactively for a visual desktop-session check;
the UI was validated through Rune's headless renderer (`--snap`, `Runtime` tests) and the HTTP
client against a real `sentinel-api`.

Known limits of this alpha:

- Linux only; `apps/ui` is not in the root workspace or Windows CI. The release tarball includes
  `sentinel-ui`; a partial install without it prints a warning and installs the five service
  binaries.
- Single dark theme; no light-mode toggle.
- Events filters cover codes, outcome, account, source IP, generation and limit but not explicit
  occurrence/receipt time ranges or CSV/JSON export (those remain in the embedded web explorer).
- Events are loaded on tab open/filter apply and paginated on demand; the 5-second auto-refresh
  refreshes health, gaps, incidents, rules and suppressions, not the event list.
- The token is never persisted; there is no OS keychain integration and no token rotation flow in
  the UI.
- Suppression revocation has no confirmation dialog; the API audit trail still records the action.
- Demo scenes are deterministic fixtures, not live API data; `--scene` never contacts `sentinel-api`.
