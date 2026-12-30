# Sentinel

Sentinel is a self-hosted security information and event management platform for Windows and Linux. The current release helps an analyst answer a concrete question: **which logons succeeded or failed, on which endpoint, and was collection healthy at the time?**

**Status · Linux alpha `v0.1.0-alpha.3`.** This alpha is a functional single-host **Linux** local profile. Working today on Linux:

- `crates/linux-source` — systemd journal collector adapter for OpenSSH `sshd`/`sshd-session` authentication events (`1001` success, `1002` failure) and `sudo` command audit messages normalized as process events (`1003` executed, `1004` denied/failed), with cursor bookmarks, generation recovery and health/gap accounting.
- `crates/protocol` and `crates/detection` — v1 event model (including the optional `process` and `file` extensions and their categories) with Windows 4624/4625 logon, 4688 process-creation and 4663 file-access XML parsers plus five versioned rules: authentication `auth_failure_burst_then_success` and `auth_failure_burst`, `sensitive_command_execution` for elevated/sensitive commands on Linux sudo and Windows 4688, and `protected_file_change` / `elevation_to_protected_file` for protected-path changes and their elevation-file chain, with explainable risk scoring.
- `crates/agent-core` — WAL SQLite spool, atomic bookmarks, gap accounting, retention, filtered keyset queries, alerts, incidents, evidence links, analyst notes/status history and suppressions (all five rules, with `authentication`, `execution` and `filesystem` incident families).
- `apps/agent` — Linux collector loop plus `sentinel-replay` (`--linux-demo`, `--exec-demo` sudo demo, `--win-exec-demo` Windows 4688 demo and `--win-file-demo` Windows 4663 protected-file demo), consistent online `sentinel-backup` and the reproducible `sentinel-bench` local benchmark.
- `apps/api` + `apps/web` — loopback-only HTTP API with `0600` bearer-token auth and the embedded analyst explorer on `127.0.0.1:8787` (browser fallback).
- `apps/ui` — **`sentinel-ui`**, a native Linux desktop analyst console built with [Rune](https://github.com/anomalyco/rune) (pinned git revision, separate Cargo workspace) and a cold-slate liquid-glass compositor built on `rune-fx` (mesh-gradient backdrop, frosted `LensParams` glass, fluted glass and restrained chrome/gunmetal accents) that consumes the same loopback API with a bearer token: collector health and gaps, incident triage, event filters/detail, suppressions, 5-second auto-refresh, token/connection screen and deterministic headless scenes. See [Native Rune UI](docs/RUNE_UI.md).
- `packaging/systemd` — hardened units, `install.sh`, reproducible `package-linux.sh`, release tarball and `.github/workflows/release.yml` for `v*` tags; the tarball includes `sentinel-ui` and `.github/workflows/ui.yml` checks the Rune workspace on Ubuntu only.
- **Windows remains experimental:** `crates/windows-source` and the Windows collector build in CI, but there is no clean-VM verification, service packaging, token ACL hardening or performance baseline for this alpha.

See [CHANGELOG.md](CHANGELOG.md) for release notes. Still pending: clean Windows VM verification (including 4663 object-access auditing), live Linux host journal rotation/retention verification, further detection families (process-network chains) and measured Windows/fleet performance budgets. A local SQLite benchmark baseline is measured in [docs/BENCHMARKS.md](docs/BENCHMARKS.md); it is not a Windows or fleet gate. See [agent operations](docs/AGENT_OPERATIONS.md), [Linux collector](docs/LINUX_COLLECTOR.md), [systemd packaging](packaging/systemd/README.md), [loopback API](docs/LOOPBACK_API.md), [backup and restore](docs/BACKUP_RESTORE.md) and [detection rules](docs/DETECTION_RULES.md) for what the code does today.

## Quick start (Linux alpha)

```bash
# 1. Build the five release service/CLI binaries
cargo build --release --locked -p sentinel-agent --bins
cargo build --release --locked -p sentinel-api

# 1b. Optional but shipped in the alpha tarball: build the native Rune desktop console
#     (Linux only for this alpha; runtime libs: libxkbcommon0 libxkbcommon-x11-0
#      libwayland-client0 and a Vulkan driver such as mesa-vulkan-drivers)
CARGO_TARGET_DIR="$PWD/target" cargo build --release --locked --manifest-path apps/ui/Cargo.toml

# 2. Generate 21 synthetic OpenSSH journal events normalized by the Linux parser;
#    raises one critical incident for the burst-then-success pattern
target/release/sentinel-replay --database sentinel.db --linux-demo

# 2b. Or generate 6 synthetic sudo journal entries (5 `1003` executed, 1 `1004` denied);
#     two elevated sensitive commands raise two alerts in one high execution incident
target/release/sentinel-replay --database sentinel-exec.db --exec-demo

# 2c. Or generate 7 synthetic Windows 4688 process-creation events;
#     three sensitive commands raise three alerts in one high execution incident
target/release/sentinel-replay --database sentinel-win-exec.db --win-exec-demo

# 2d. Or generate 9 synthetic Windows 4663/4688 events;
#     protected-file changes raise four medium alerts plus one high elevation-chain alert
target/release/sentinel-replay --database sentinel-win-file.db --win-file-demo

# 3a. Start the loopback API and embedded explorer against the demo database
#     (foreground; open the printed URL, Ctrl-C to stop)
target/release/sentinel-api --database sentinel.db

# 3b. Or open the native Rune console against that API (default URL 127.0.0.1:8787)
#     The token file defaults to ./sentinel.db.token; use --url, --token-file,
#     --token, SENTINEL_API_URL or SENTINEL_TOKEN, or paste the token in the app.
target/release/sentinel-ui --token-file sentinel.db.token

# 3c. Or install the hardened systemd services for live journal collection (root):
#     copies the 5 binaries and units, creates the sentinel account, reloads
#     systemd, and with --enable enables + starts both services
sudo ./packaging/systemd/install.sh --enable

# 4. Optional: write a consistent online snapshot while collection/API are running
target/release/sentinel-backup --database sentinel.db --output sentinel-backup.db

# Check any binary's version/flags
target/release/sentinel-agent --version
```

The demo database can also be seeded with `--demo` for the Windows-shaped synthetic fixture, `--exec-demo` for the sudo process telemetry demo, `--win-exec-demo` for the Windows 4688 process telemetry demo or `--win-file-demo` for the Windows 4663 protected-file and elevation-chain demo. The browser explorer URL contains a one-time token in the URL fragment (`#token=...`), which the web UI stores in `sessionStorage`. The native console keeps its token in memory only and never prints or persists it. The API refuses non-loopback bind addresses. Both clients show collector health, gaps, incidents with evidence links and triage workflow, events with filters/cursor pagination/detail, and suppressions; the web explorer remains available as the host-browser fallback. `sentinel-ui` is Linux alpha only here: Rune supports other platforms but macOS/Windows desktop builds were not verified, and `apps/ui` is intentionally outside the root workspace/CI so Windows CI does not compile Rune. See [docs/LOOPBACK_API.md](docs/LOOPBACK_API.md) for routes, filters, cursor pagination, error format and security details, [docs/RUNE_UI.md](docs/RUNE_UI.md) for the native console, and [docs/DETECTION_RULES.md](docs/DETECTION_RULES.md) for rule semantics and scoring.

## Verify

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets
python3 tools/check_docs.py

# Native Rune workspace (Linux; separate Cargo workspace and lockfile)
cargo fmt --manifest-path apps/ui/Cargo.toml -- --check
cargo clippy --manifest-path apps/ui/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path apps/ui/Cargo.toml
```

| Read first | Decision it supports |
| --- | --- |
| [Project vision](docs/PROJECT_VISION.md) | Audience, release scope and evidence for the portfolio |
| [Local profile](docs/LOCAL_PROFILE.md) | Why the first release has one host and no server |
| [Agent operations](docs/AGENT_OPERATIONS.md) | Current collector CLI, replay tool, identity and channel prerequisites |
| [Backup and restore](docs/BACKUP_RESTORE.md) | Consistent WAL snapshots with `sentinel-backup`, verification, restore and retention |
| [Linux collector](docs/LINUX_COLLECTOR.md) | OpenSSH/sudo journal mapping, process telemetry, cursor recovery and Linux run modes |
| [Loopback API](docs/LOOPBACK_API.md) | Implemented local HTTP routes, explorer, auth and retention behavior |
| [Native Rune UI](docs/RUNE_UI.md) | `sentinel-ui` desktop console: CLI/credentials, features, scenes, tests and limits |
| [Detection rules](docs/DETECTION_RULES.md) | Implemented rules (`authentication`, `execution` and `filesystem`), scoring, incidents, notes, suppressions and limits |
| [Requirements and MVP acceptance](docs/REQUIREMENTS.md) | What a Windows pilot must demonstrate |
| [Architecture](docs/ARCHITECTURE.md) and [technology choices](docs/TECH_STACK.md) | Trust boundaries, delivery and operating costs |
| [Threat model](docs/THREAT_MODEL.md) | Which claims an analyst can trust |
| [Data model](docs/DATA_MODEL.md) and [API contract](docs/API_SPECIFICATION.md) | Event identity, durable receipts and fleet analyst access |
| [Roadmap](docs/ROADMAP.md) | Phase gates from collection to detection and release |
| [Repository structure](docs/REPOSITORY_STRUCTURE.md) | Component boundaries and engineering standards |
| [Local benchmark baseline](docs/BENCHMARKS.md) | Repro harness, measured Linux baseline and limits of local SQLite measurements |
| [Changelog](CHANGELOG.md) | `0.1.0-alpha.3` changes, scope and known limitations |
| [Testing strategy](docs/TESTING_STRATEGY.md) | Reproducible evidence and proposed performance budgets |

See [contribution guidelines](CONTRIBUTING.md) and the [MIT license](LICENSE).
