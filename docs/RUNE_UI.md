# Native Rune desktop UI (`sentinel-ui`)

`sentinel-ui` is the native Linux desktop analyst console for the Sentinel loopback API. It is a
plain Rust application built with [Rune](https://github.com/anomalyco/rune), a GPU-rendered native
Rust UI framework, pinned in `apps/ui/Cargo.toml` to revision
`7f40006c050642790dcbb3131b7b3709561e350b` together with `rune-fx` and `rune-gpu` at the same
revision. Its visual layer is a cold-slate **liquid-glass** console rendered by a custom Rune
compositor (`apps/ui/src/gfx.rs`) using real `rune-fx` layers: an ambient mesh-gradient backdrop,
frosted/refracted `LensParams` glass panels and floating controls, fluted-glass (`FlutedGlassParams`)
rails, and restrained chrome/gunmetal `LiquidMetalParams` accents. The embedded browser explorer in
`apps/web` remains served by `sentinel-api` as a fallback/host-browser UI; both clients consume the
same `/api/v1` routes with a bearer token.

## Scope and workspace decision

- `apps/ui` is a **separate Cargo workspace** with its own `Cargo.toml` and `apps/ui/Cargo.lock`
  (package `sentinel-ui`, version `0.1.0-alpha.4`, edition 2024). It is intentionally **not** a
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
- A Vulkan-capable GPU adapter is required for the liquid-glass compositor, both in a visible
  window and in headless `--snap`/`cargo test` runs. On Linux the Mesa Vulkan driver (including
  software `lavapipe`) provides it; `rune-fx` needs storage buffers in vertex and fragment shaders.
- No display server is required for `--snap`, `--tree` or `cargo test`; the headless runs use
  Rune's real layout/metrics/paint pipeline plus the same GPU compositor as the window. A visible
  window needs a Wayland or X11 session. The compositor GPU test skips gracefully only when
  `RUNE_ALLOW_NO_GPU=1` is set and no adapter is available.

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
  detail), the append-only timeline, and a note composer. Each alert's metadata line shows family,
  host/account, source IP only when non-empty (process and file alerts omit it), `1 coincidencia` / `N
  coincidencias`, and the window bounds. Evidence roles are labelled `Disparador` (`trigger`),
  `Fallo previo` (`failure`) and `Precursor` (`precursor`). Status transition buttons follow the API
  state machine (`open -> investigating -> resolved -> closed`; reopen from `resolved`/`closed`
  requires a reason). Notes and transitions send `expected_revision`; a `409` conflict is shown
  inline and reloads the incident so the next action uses the current revision; `401` returns to
  the token gate.
- **Events:** filters for codes `1001`/`1002`/`1003`/`1004`/`4624`/`4625`/`4663`/`4688` (checkboxes), outcome
  (`success`/`failure`), account, source IP, generation and page limit; **Aplicar filtros**,
  **Limpiar** and cursor pagination via **Cargar más** when `next_cursor` is present. Selecting an
  event loads `GET /api/v1/events/{generation}/{record_id}` and renders the summary, pretty-printed
  `normalized` JSON (including optional `process` fields), and raw journal/XML payload while
  retained; `raw_expired: true` shows an explicit retention notice instead of stale raw evidence.
  API `400`/network errors are shown inline.
- **Suppressions:** list active/expired/revoked suppressions with scope, reason, author and
  timestamps; create a time-boxed suppression from rule (loaded from `/api/v1/rules`), optional
  host/account, required reason, optional `created_by` and `expires_at` in RFC 3339 UTC (validated
  as a future instant); revoke an active suppression through `DELETE /api/v1/suppressions/{id}`.
  Creation and revocation errors are shown inline. Revocation happens on button press without a
  second confirmation dialog.
- **Accessibility and states:** interactive controls use Rune roles (`button`, `tab`, `checkbox`,
  `radio`, `option`, `link`, headings, `status`, `alert`, `note`), labels, checked/selected state
  and a cool ice-steel focus ring; text inputs have labels; every panel has loading, empty, error
  and ready states. Severity/status is always written as text in addition to colour.

## Design direction and tokens

The native console is a dense analyst work surface, not a landing page, with a **sleek cold-slate
liquid-glass** visual layer:

- **Backdrop:** a deep slate-blue base (`apps/ui/src/theme.rs`, OKLCH around hue 250) under a
  desaturated graphite/steel-blue `MeshGradientParams` aurora and a subtle vertical scrim. No neon,
  pink/purple or burnt-orange dominance.
- **Glass surfaces:** floating header, health/gaps panels, list/detail panes, the token gate card,
  selected rows and form controls are drawn by `rune-fx` `LensParams` with moderate frost
  (`0.16–0.44`), graphite tint + `veil` (`0.55–0.74`) for text legibility, low dispersion
  (`0.02–0.05`) and thin specular rims. Text is painted above the effect layer and stays crisp.
- **Fluted glass:** `FlutedGlassParams` with frost forms a decorative lateral slab behind the token
  gate and a slim vertical divider between list/detail panes.
- **Liquid metal:** `LiquidMetalParams` is used sparingly: a cool chrome brand mark, a gunmetal
  border on the active navigation pill and primary buttons. Flow speed is low and the `Element`
  anchor keeps each shape's highlight stable.
- **Semantic colour:** success/warning/danger/info are desaturated OKLCH tones paired with soft
  fills and a written label; severity maps critical → red, high/open → amber, medium/investigating
  → steel blue, resolved/low → green, closed → neutral. Focus rings and selection use ice-steel,
  not amber.
- **Typography and data:** local Inter for interface text and a monospace family for timestamps,
  IDs, IPs, rule IDs and JSON/code blocks. Metrics and values shown are only values returned by the
  API or fixture scenes; no emojis or invented metrics.
- **Motion and reduced motion:** the ambient mesh and liquid-metal flow drift slowly in live
  windows. When Rune reports reduced motion (`Runtime::reduced_motion()`), all `rune-fx` layers
  receive `.reduced(true)` and the compositor freezes time at a calm pose. Headless renders always
  use a fixed deterministic pose (`t = 0`), and the compositor reports `animating() == false` in
  headless runs.

### Liquid-glass compositor (`apps/ui/src/gfx.rs`)

`Gfx` implements `rune::compose::Compositor<State>` and is attached with
`App::new(spec).compositor(Gfx::default())`. View code marks effect slots with four marks
(`MESH`, `LENS`, `CHROME`, `FLUTED`) and packs their parameters in `El::effect_data`. Each frame
`Gfx` walks the laid-out effect instances, converts each slot rect/radius to a `rune_fx::Shape`,
prepares an `FxRenderer` with the device pipeline cache, and calls
`Renderer::draw_with_backdrop`: `EffectPhase::Backdrop` runs `blur_backdrop` for slots that request
a backdrop copy, and `EffectPhase::Draw` calls `draw_layer_in` with `FxSlot::default().scale(k)
.clip(...)`. Glass slots use `effect_backdrop(true)` with bounded copies and a small bleed to keep
backdrop blur/refraction cost reasonable. Every effect slot also sets `effect_fallback` /
`effect_fallback_border` so Rune's CPU fallback path keeps panels legible if a compositor cannot
run.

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
cargo clippy --manifest-path apps/ui/Cargo.toml --all-targets --locked -- -D warnings
cargo test --manifest-path apps/ui/Cargo.toml --locked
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
- **Headless GPU compositor test** (`tests/gfx.rs`): renders every demo scene through the real
  `Gfx` liquid-glass compositor into an offscreen Rune target, asserts there are no uncaptured GPU
  errors, and checks the readback has contrast and bright readable pixels (not black or empty).
  Requires a Vulkan adapter; skips with `RUNE_ALLOW_NO_GPU=1` when none is present.
- **Live API integration test** (`tests/live_api.rs`): skipped with a message unless
  `SENTINEL_TEST_API_URL` and `SENTINEL_TEST_TOKEN_FILE` (or `SENTINEL_TEST_TOKEN`) are set. It
  verifies `401` with a wrong token, health, gaps, rules, incidents, incident detail, event detail
  from an evidence link, filtered events, cursor pagination, a `409` on a stale transition revision
  (`PATCH`), and suppression create/list/revoke/re-delete (`POST`/`GET`/`DELETE` + `404`).

Example live run against a synthetic Linux demo database:

```bash
cargo build -p sentinel-agent --bin sentinel-replay -p sentinel-api
target/debug/sentinel-replay --database /tmp/sentinel-ui-live.db --linux-demo
# or seed sudo process telemetry with --exec-demo (or --win-exec-demo for Windows 4688, --win-file-demo for Windows 4663)
target/debug/sentinel-api --database /tmp/sentinel-ui-live.db \
  --bind 127.0.0.1:8787 --token-file /tmp/sentinel-ui-live.db.token &
SENTINEL_TEST_API_URL=http://127.0.0.1:8787 \
SENTINEL_TEST_TOKEN_FILE=/tmp/sentinel-ui-live.db.token \
  cargo test --manifest-path apps/ui/Cargo.toml --test live_api -- --nocapture
```

## Verification evidence and limits

Verified for this alpha on Linux: unit, headless Runtime, headless GPU compositor, live API
integration, formatting, clippy and headless snapshots at 1440×900 and 900×700 logical sizes (see
[LINUX_ALPHA.md](LINUX_ALPHA.md) for the recorded run). The native window was not opened
interactively for a visual desktop-session check; the UI was validated through Rune's headless
renderer (`--snap`, `Runtime` tests, offscreen compositor test) and the HTTP client against a real
`sentinel-api`.

Known limits of this alpha:

- Linux only; `apps/ui` is not in the root workspace or Windows CI. The release tarball includes
  `sentinel-ui`; a partial install without it prints a warning and installs the five service
  binaries.
- Single dark theme; no light-mode toggle.
- The liquid-glass compositor requires a Vulkan adapter with storage buffers; the visible window
  and headless snapshots share it. Frosted glass uses bounded backdrop copies plus a blur pyramid;
  the subtle ambient mesh/liquid-metal animation runs while a live window is visible and reduced
  motion is off, and stops under reduced motion or when headless.
- Events filters cover codes, outcome, account, source IP, generation and limit but not explicit
  occurrence/receipt time ranges or CSV/JSON export (those remain in the embedded web explorer).
- Events are loaded on tab open/filter apply and paginated on demand; the 5-second auto-refresh
  refreshes health, gaps, incidents, rules and suppressions, not the event list.
- The token is never persisted; there is no OS keychain integration and no token rotation flow in
  the UI.
- Suppression revocation has no confirmation dialog; the API audit trail still records the action.
- Demo scenes are deterministic fixtures, not live API data; `--scene` never contacts `sentinel-api`.
