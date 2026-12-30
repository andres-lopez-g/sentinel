# Linux alpha (`0.1.0-alpha.4`)

This page defines the functional scope, prerequisites, verification evidence, security rules and known limits of the Linux single-host alpha. It builds on the local-only model in [LOCAL_PROFILE.md](LOCAL_PROFILE.md): one machine, one SQLite spool, one loopback interface and no central server. The release line is `0.1.0-alpha.4`; `/api/v1/health` reports the crate version compiled into the API binary (`0.1.0-alpha.4`).

## Scope

### Included in the Linux alpha

- **Windows 4663 protected-file telemetry and elevation-file chain (2026-12-30 increment in `main`)**: `crates/protocol` parses Windows Security 4663 file-access XML into `file` events (code `4663`, category `["file"]`, `sentinel.source` `windows.security`, SubjectUserName/Sid, ObjectName, coarse `operation` from AccessList/AccessMask, ProcessName basename and hex ProcessId; non-file object types rejected), and `crates/windows-source` subscribes to `4663`. Two new `filesystem` rules — `protected_file_change` (medium 50) and `elevation_to_protected_file` (high 65, linking a preceding elevated 4688/1003 process as `precursor` evidence within 10 minutes by PID or process name) — evaluate protective paths (Windows registry hives, hosts, Startup, tasks, accessibility binaries; Linux shadow/sudoers/authorized_keys/cron/systemd/pam files). `sentinel-replay --win-file-demo` seeds 9 synthetic events (3 `4688` + 6 `4663`) producing 5 alerts in one high `filesystem` incident, and both explorer UIs add a `4663` filter and `Precursor` role label. See [Data model](DATA_MODEL.md), [Detection rules](DETECTION_RULES.md) and [Agent operations](AGENT_OPERATIONS.md).
- **Windows 4688 process telemetry (2026-12-25 increment)**: `crates/protocol` now parses Windows Security 4688 process-creation XML into `process` events (code `4688`, `sentinel.source` `windows.security`, SubjectUserName/Sid, NewProcessName/ParentProcessName basenames, hex NewProcessId, CommandLine when present, and `elevated` from TokenElevationType `%%1937`/`%%1936`/`%%1938`). `sentinel-replay --win-exec-demo` seeds 7 synthetic 4688 events producing 3 `sensitive_command_execution` alerts in one high `execution` incident, and both explorer UIs add a `4688` filter. See [Data model](DATA_MODEL.md), [Detection rules](DETECTION_RULES.md) and [Agent operations](AGENT_OPERATIONS.md).
- **journald/OpenSSH and sudo collector** (`sentinel-agent`): reads `sshd`, `sshd-session` and `sudo` messages from the systemd journal using `journalctl -o json`, maps `Accepted ...` to code `1001` and `Failed ...` to code `1002`, and normalizes sudo command audit messages to process events with code `1003` (executed) and `1004` (denied/failed) on host OS `linux`, ignoring non-authentication/non-command messages. See [LINUX_COLLECTOR.md](LINUX_COLLECTOR.md) for the full mapping and parser contract.
- **Cursor, generations and gaps**: starts at the current journal tail on a fresh database, persists the journal `__CURSOR` atomically with every admitted fact, resumes after restart, and starts a new source generation with a `stale_bookmark` gap when a cursor is no longer accepted. Continuous mode retries journal failures instead of exiting; `--once` records the gap and exits nonzero.
- **Journal health**: checks global journal coverage (`--min-coverage-hours`, default 24) and silence (`--max-silence-hours`, default 24), recording `journal_coverage_low` and `journal_silence` gaps independently of read failures and deduplicating them per reason and interval.
- **Detection and incidents**: evaluates the five versioned rules — authentication `auth_failure_burst_then_success` and `auth_failure_burst` for Windows `4624`/`4625` and Linux `1001`/`1002`, `sensitive_command_execution` for successful Linux sudo (`1003`) and Windows 4688 process events, and `protected_file_change` / `elevation_to_protected_file` for Windows 4663 protected-file changes linked to elevated 4688/1003 processes — scores alerts, groups alerts into incidents (`authentication`, `execution`, `filesystem`), and supports notes, status transitions, timeline history and time-boxed suppressions. See [DETECTION_RULES.md](DETECTION_RULES.md).
- **Loopback API and explorer** (`sentinel-api`): loopback-only listener on `127.0.0.1:8787` by default, bearer-token authentication on `/api/v1/*`, token file mode `0600`, embedded analyst explorer at `/`, security headers on static responses, event filters and evidence detail, incident triage, and API routes for rules, alerts and suppressions. See [LOOPBACK_API.md](LOOPBACK_API.md).
- **Native Rune desktop console** (`sentinel-ui`): Linux alpha desktop client built with the Rune framework (pinned git revision in `apps/ui/Cargo.toml`, separate Cargo workspace and `Cargo.lock`, excluded from the root/Windows workspace) and a cold-slate liquid-glass compositor built on pinned `rune-fx`/`rune-gpu` (mesh-gradient backdrop, frosted `LensParams` glass, fluted glass and restrained chrome/gunmetal accents). It consumes the loopback API over plain HTTP with a bearer token held only in memory and provides collector health, gaps, incident triage (alerts, score components, evidence links, timeline, notes, guarded transitions), event filters/cursor pagination/detail, and suppression create/revoke. `--help`/`--version` exit without opening a window; debug builds render deterministic demo scenes headlessly with `--snap`/`--tree`. It is included in the release tarball and installer and documented in [RUNE_UI.md](RUNE_UI.md).
- **Backup and restore**: `sentinel-backup` writes a consistent SQLite online snapshot while the collector or API keeps the database open in WAL mode, verifies file integrity and excludes the API token. Restore steps and retention guidance are in [BACKUP_RESTORE.md](BACKUP_RESTORE.md).
- **Hardened systemd units**: `packaging/systemd/sentinel-agent.service` and `sentinel-api.service` run as the unprivileged `sentinel` user, grant journal read access through `SupplementaryGroups=systemd-journal`, and apply filesystem, capability, namespace and syscall hardening. Installation and verification steps are in [packaging/systemd/README.md](../packaging/systemd/README.md).
- **Local benchmark** (`sentinel-bench`): deterministic synthetic spool run measuring admission throughput, explorer query latency, database bytes and health counters. The measured Linux baseline is in [BENCHMARKS.md](BENCHMARKS.md).
- **Repeatable smoke script** (`scripts/linux-alpha-smoke.sh`): exercises the release binaries deterministically with synthetic replay, API, backup, benchmark and a fake `journalctl`; `--live-journal` additionally exercises the real journald/logger path end to end.

### Out of scope for this alpha

- Clean Windows VM installation, service packaging, privilege matrix, channel sizing/rollover and Windows ACL hardening; Windows code is covered by the existing CI build/tests, not by this Linux evidence.
- Fleet ingestion, PostgreSQL, Compose deployment, mTLS, heartbeats, server-side multi-analyst identity, TLS or any non-loopback listener.
- Advanced telemetry and detection: auditd/eBPF or raw process/network sources, Linux file telemetry, process-network chains, and additional rule families. Windows 4663 collection requires `Audit File System` success policy plus object SACLs and has not been verified on a clean VM.
- Clean-host systemd installation, `systemd-analyze verify` and N−1 upgrade/rollback rehearsal; the units ship hardened but are not installed or verified on a clean host by this work.
- Live journald rotation, vacuum and retention transitions against a running `sshd` service, reboot/cursor-loss drills at scale, non-systemd `auth.log` tailing and non-OpenSSH SSH daemons. The live smoke injects OpenSSH-shaped messages with `logger -t sshd`; it does not start `sshd`.
- Native desktop builds for macOS or Windows: Rune supports other platforms, but only the Linux native target of `sentinel-ui` is built and verified here; `apps/ui` is not part of the root workspace or Windows CI. The visible native window was also not manually inspected in a desktop session for this evidence run (verification used headless Rune renders and Runtime tests).
- Native UI time-range filters, CSV/JSON export, event-list auto-refresh and a revocation confirmation dialog: the embedded web explorer keeps range filters and CSV/JSON export; the native console refreshes health/gaps/incidents/suppressions every 5 seconds and loads/paginates events on demand. `sentinel-ui` has one dark theme and no token persistence/keychain integration.
- A scheduled SQLite retention/vacuum job, backup scheduling, backup encryption/compression/upload or off-host replication. `agent-core` has the retention/rollup/vacuum path and tests, but the alpha binaries do not run it on a timer.
- Token rotation UI or per-analyst identities; rotation is an operator file operation described below.

## Requirements

| Requirement | Details |
| --- | --- |
| Operating system | Linux booted with systemd and journald. Verified on CachyOS with systemd journal; other distributions are not yet in the verification matrix. |
| OpenSSH logging | OpenSSH authentication messages must reach the journal with `SYSLOG_IDENTIFIER` `sshd` or `sshd-session` (the default on current systemd distributions when `sshd` logs to syslog/journald). |
| Sudo logging | Sudo command audit messages must reach the journal with `SYSLOG_IDENTIFIER` `sudo`; PAM/session messages are ignored. Sudo can be configured through sudoers/syslog logging. |
| Journal permissions | The collector identity must be able to read the journal without root: add the service user to `systemd-journal` (the unit also sets `SupplementaryGroups=systemd-journal`) or grant an equivalent ACL. Verify with `journalctl --no-pager -o json -n 1` as that user. |
| Binaries | `sentinel-agent`, `sentinel-api`, `sentinel-backup` for deployment; `sentinel-replay`, `sentinel-bench` for demo and verification; `sentinel-ui` is the native Rune desktop console shipped in the release tarball (not required by systemd units). The smoke script expects the five service/CLI binaries in `SENTINEL_BIN_DIR` (default `target/release`). |
| Runtime tools | `journalctl` for the agent; `curl` and `python3` for the smoke script; `logger` (or equivalent syslog writer) for `--live-journal`. The explorer is embedded in `sentinel-api` and needs no Node.js runtime or frontend server. `sentinel-ui` needs Rune's Linux runtime libraries (`libxkbcommon0`, `libxkbcommon-x11-0`, `libwayland-client0` on Debian/Ubuntu, plus `mesa-vulkan-drivers` for software Vulkan/X11) and a Wayland/X11 session for a visible window; headless `--snap` needs no display. |
| Storage | A writable state directory owned by the service user (`/var/lib/sentinel` with mode `0700` for the systemd units). Keep free space for the SQLite database plus `-wal`/`-shm` sidecars and backups. |

### Relevant flags and defaults

| Binary | Flag | Default | Notes |
| --- | --- | --- | --- |
| `sentinel-agent` | `--database FILE` | `sentinel.db` | SQLite spool path. |
| `sentinel-agent` | `--generation NAME` | `local-1` | Used only when creating source state; an existing database keeps its generation. |
| `sentinel-agent` | `--timeout-ms N` | `1000` | Poll/retry interval in continuous mode; must be positive. |
| `sentinel-agent` | `--once` | off | Run one poll, then exit; journal failure exits nonzero after recording the gap. |
| `sentinel-agent` | `--journalctl PATH` | `journalctl` | Override the executable, for tests or a wrapper; Linux only. |
| `sentinel-agent` | `--min-coverage-hours N` | `24` | Require global journal history at or before `now - N` hours; `0` disables. |
| `sentinel-agent` | `--max-silence-hours N` | `24` | Degrade when the newest global journal entry is older than `N` hours; `0` disables. |
| `sentinel-agent` | `--health-interval-seconds N` | `60` | Interval between health checks in continuous mode; must be positive. |
| `sentinel-api` | `--database FILE` | `sentinel.db` | SQLite spool to serve; the default token path is `<database>.token`. |
| `sentinel-api` | `--bind ADDR:PORT` | `127.0.0.1:8787` | Must be a loopback address; non-loopback binds are rejected. |
| `sentinel-api` | `--token-file FILE` | `<database>.token` | Bearer token file; created if missing and restricted to mode `0600` on Unix. |
| `sentinel-backup` | `--database FILE` / `--output FILE` | `sentinel.db` / required | Source must exist; output must not exist or resolve to the source. |
| `sentinel-bench` | `--database FILE` | `sentinel-bench.db` | Must be a fresh path. |
| `sentinel-bench` | `--events N` / `--query-iterations N` / `--json` | `10000` / `200` / off | `--json` prints one compact JSON summary line. |
| `sentinel-replay` | `--demo` \| `--linux-demo` \| `--exec-demo` \| `--win-exec-demo` \| `--win-file-demo` \| XML files | one mode required | Mutually exclusive synthetic datasets or XML fixtures; `--exec-demo` replays 6 sudo process events, `--win-exec-demo` replays 7 Windows 4688 process events and `--win-file-demo` replays 9 Windows 4663/4688 events (5 alerts, 1 filesystem incident). |
| `sentinel-ui` | `--url URL` | `http://127.0.0.1:8787` (or `SENTINEL_API_URL`) | Must be `http://` loopback (`127.0.0.0/8`, `::1`, `localhost`); non-loopback is rejected. |
| `sentinel-ui` | `--token TOKEN` / `--token-file FILE` | none / `./sentinel.db.token` | Precedence: `--token`, `SENTINEL_TOKEN`, `--token-file`, default file. Missing default file opens the token gate; token is kept in memory only. |
| `sentinel-ui` | `--help`, `--version` | exit 0 on stdout | Work without a display, token or database. Debug builds also accept Rune flags (`--snap`, `--scene`, `--tree`, `--size`, `--list-scenes`). |

## Quickstart

Run from the repository root. The commands below use `target/release`; if you set a shared `CARGO_TARGET_DIR`, point `SENTINEL_BIN_DIR` at its `release` directory.

```bash
# 1. Build the Linux binaries (release profile)
cargo build --release -p sentinel-agent --bins -p sentinel-api

# 2. Replay the synthetic Linux demo (21 OpenSSH events, one critical incident)
./target/release/sentinel-replay --linux-demo --database /tmp/sentinel-demo.db

# 2b. Or replay the synthetic sudo execution demo (6 process events, 2 alerts, 1 high incident)
./target/release/sentinel-replay --exec-demo --database /tmp/sentinel-exec-demo.db

# 2c. Or replay the synthetic Windows 4688 execution demo (7 process events, 3 alerts, 1 high incident)
./target/release/sentinel-replay --win-exec-demo --database /tmp/sentinel-win-exec-demo.db

# 2d. Or replay the synthetic Windows 4663/4688 protected-file demo (9 events, 5 alerts, 1 high filesystem incident)
./target/release/sentinel-replay --win-file-demo --database /tmp/sentinel-win-file-demo.db

# 3. Start the loopback API and embedded explorer
./target/release/sentinel-api \
  --database /tmp/sentinel-demo.db \
  --bind 127.0.0.1:8787 \
  --token-file /tmp/sentinel-demo.db.token
# Open the printed http://127.0.0.1:8787/#token=... URL in a local browser, or:
curl -s -H "Authorization: Bearer $(cat /tmp/sentinel-demo.db.token)" \
  http://127.0.0.1:8787/api/v1/health

# 3b. Or use the native Rune desktop console (Linux; release tarball or build with
#     CARGO_TARGET_DIR="$PWD/target" cargo build --release --locked --manifest-path apps/ui/Cargo.toml)
./target/release/sentinel-ui \
  --url http://127.0.0.1:8787 \
  --token-file /tmp/sentinel-demo.db.token

# 4. Collect from the real journal (continuous, default 1 s poll)
./target/release/sentinel-agent \
  --database /tmp/sentinel-live.db --generation local-1 --timeout-ms 1000

# Or run a single poll for a scheduler/smoke check
./target/release/sentinel-agent --database /tmp/sentinel-live.db --once

# 5. Install the hardened systemd units (requires root; see packaging/systemd/README.md)

# 6. Take a consistent online backup (works while the API or agent is running)
./target/release/sentinel-backup \
  --database /tmp/sentinel-demo.db --output /tmp/sentinel-demo-backup.db

# 7. Run a small reproducible local benchmark
./target/release/sentinel-bench \
  --database /tmp/sentinel-bench.db --events 200 --query-iterations 10 --json

# 8. Run the deterministic smoke suite, then the opt-in live journal check
SENTINEL_BIN_DIR="$PWD/target/release" scripts/linux-alpha-smoke.sh
SENTINEL_BIN_DIR="$PWD/target/release" scripts/linux-alpha-smoke.sh --live-journal
```

`--live-journal` injects five `Failed password` and one `Accepted password` journal messages for a unique `alpha-smoke-<epoch>-<pid>` user from `203.0.113.45` with `logger -t sshd`. It verifies that `journalctl` exposes them with `SYSLOG_IDENTIFIER=sshd`, runs the real continuous agent against the real journal, checks the facts and incident through `sentinel-api`, then stops the agent with `SIGTERM`. If `journalctl`/`logger` are missing, the journal is unreadable by the current user, or `logger -t sshd` does not yield `SYSLOG_IDENTIFIER=sshd`, it prints a clear `[skip]` line and exits successfully after the deterministic checks. The injected journal messages are left in journald because deleting journal entries needs root; the unique account name keeps later runs isolated.

For a hosted install, follow [packaging/systemd/README.md](../packaging/systemd/README.md). It creates the `sentinel` user, installs the hardened units and verifies the journal permission as the service identity.

## Verification evidence

Increment evidence **2026-12-30** for `0.1.0-alpha.4` (Windows 4663 protected-file/elevation chain, base commit on `feat/protected-file-detection`): host CachyOS x86_64, `rustc 1.101.0` / `cargo 1.101.0`, Linux release binaries built with `CARGO_TARGET_DIR=/home/andresl/.cache/sentinel-win4688-release-target`.

| Check | Result |
| --- | --- |
| `cargo fmt --all -- --check` | Pass |
| `cargo clippy --workspace --all-targets -- -D warnings` | Pass (only pre-existing manifest unused-dependency warnings) |
| `cargo test --workspace --all-targets` | Pass (protocol/windows-source/detection/agent-core/API/agent tests including 4663 parser, protected-path matching, elevation-file chain, legacy evidence-role migration and `--win-file-demo` replay) |
| `python3 tools/check_docs.py` | Pass (23 documents, links and JSON examples) |
| `node --check apps/web/app.js` and `bash -n scripts/linux-alpha-smoke.sh` | Pass |
| `cargo fmt --manifest-path apps/ui/Cargo.toml -- --check` | Pass |
| `cargo clippy --manifest-path apps/ui/Cargo.toml --all-targets --locked -- -D warnings` | Pass |
| `cargo test --manifest-path apps/ui/Cargo.toml --locked` (with shared `CARGO_TARGET_DIR`) | Pass |
| `SENTINEL_BIN_DIR=.../release ./scripts/linux-alpha-smoke.sh` | `SMOKE OK`, including `--win-file-demo` output `admitted=9 facts=9 alerts=5 incidents=1` and SQLite assertion of one `filesystem` incident, four `protected_file_change` alerts, one `elevation_to_protected_file` alert (65 high, `precursor`+`trigger` evidence) |

`--live-journal` was not rerun in this increment; Windows 4663/4688 live audit-policy verification on a clean VM remains pending, and the `4663` fixture/demo is synthetic.

Evidence date: **2026-12-22**. Machine: host `cachyos-x8664`, CachyOS (Arch-derived) x86_64, kernel `7.3.9-1-cachyos`, user `uid=1000` without root, `rustc 1.100.1 (20ddd0171 2026-11-25)` / `cargo 1.100.1`. Base commit `eebc50e`; release binaries were built with:

```bash
CARGO_TARGET_DIR=/home/andresl/.cache/sentinel-alpha-smoke-target \
  cargo build --release -p sentinel-agent --bins -p sentinel-api
```

### Executed checks

| Check | Result |
| --- | --- |
| `cargo fmt --all -- --check` | Pass |
| `cargo clippy --workspace --all-targets -- -D warnings` | Pass |
| `cargo test --workspace --all-targets` | Pass (workspace unit, contract and integration tests, including `apps/agent/tests/linux_agent.rs` on Linux) |
| `python3 tools/check_docs.py` | Pass |
| `cargo fmt --manifest-path apps/ui/Cargo.toml -- --check` | Pass |
| `cargo clippy --manifest-path apps/ui/Cargo.toml --all-targets -- -D warnings` | Pass |
| `cargo test --manifest-path apps/ui/Cargo.toml` | Pass (16 unit tests, 5 headless Runtime tests, 1 offscreen GPU compositor test covering all scenes, 1 live API test skipped without env; see below) |
| Live loopback API integration test (`tests/live_api.rs`) against real `sentinel-api` | Pass (health, gaps, rules, incidents, event detail, filtered events, cursor pagination, `409` PATCH conflict, suppression POST/GET/DELETE and `404`) |
| Headless Rune scenes (`--snap` at 1440×900 and 900×700 logical sizes) | Pass, 16 non-empty PNGs (8 scenes × 2 sizes; Rune's default 2× headless scale yields 2880×1800 and 1800×1400 pixels) with the liquid-glass compositor in `/tmp/opencode/rune-liquid-glass-shots/` (not committed) |
| `bash -n scripts/linux-alpha-smoke.sh` | Pass; `shellcheck` is not installed on this host so it was not run |
| `scripts/linux-alpha-smoke.sh` (default, fake `journalctl`) | `SMOKE OK` |
| `scripts/linux-alpha-smoke.sh --live-journal` (real journald + `logger -t sshd`) | `SMOKE OK` |

The existing CI workflows also run formatting, clippy and workspace tests on `ubuntu-latest` and `windows-latest` plus the docs link/JSON check; Windows was not built or verified locally for this evidence, as requested.

### Real output: default deterministic smoke

Command:

```bash
SENTINEL_BIN_DIR=/home/andresl/.cache/sentinel-alpha-smoke-target/release \
  ./scripts/linux-alpha-smoke.sh
```

```text
==> Replaying synthetic OpenSSH demo
generation=smoke-linux admitted=21 duplicates=0 conflicts=0 failed=0 facts=21 open_gaps=0 alerts=1 incidents=1
[ok] linux demo replay: admitted=21 facts=21 alerts=1 incidents=1
==> Starting loopback API against demo database
[ok] API ready at http://127.0.0.1:53777
[ok] API token file mode 0600
[ok] unauthenticated API request rejected with 401
[ok] health reports source=linux.journal and fact_count=21
[ok] events filter code=1002 account=j.doe returns 5 failures
[ok] events filter code=1001 account=j.doe returns 1 success
[ok] incidents list has one critical incident for edge-01/j.doe
[ok] incident detail has one alert with 6 evidence links and roles
[ok] GET / serves explorer HTML with security headers
==> Taking consistent online backup while API is running
backup=/tmp/sentinel-alpha-smoke.wfsvEY/backup.db facts=21 incidents=1 raw_bytes=5427
[ok] backup snapshot passes integrity check and holds 21 facts
[ok] demo API stopped
==> Running local spool benchmark
{"admit_ms":42.144,"alerts":0,"db_bytes":450560,"events":200,"events_per_second":4745.6,"fact_count":200,"incidents":0,"open_gaps":0,"query_iterations":10,"query_p50_ms":0.143,"query_p95_ms":0.18,"raw_bytes":179725}
[ok] benchmark JSON reports 200 facts and no alerts
==> Running sentinel-agent --once with fake journalctl
[ok] fake-journal agent admitted 6 SSH facts and one incident
SMOKE OK
```

The default smoke validates the replay outputs (including the `--exec-demo` sudo dataset producing `admitted=6 facts=6 alerts=2 incidents=1` and the `--win-exec-demo` Windows 4688 dataset producing `admitted=7 facts=7 alerts=3 incidents=1`), API bearer enforcement (`401` without a token), token file mode `0600`, health (`source=linux.journal`, `fact_count=21`), event filters (`5` failures / `1` success for `j.doe`), the single critical incident for `edge-01`/`j.doe`, six evidence links with one `trigger` and five `failure` roles, explorer HTML and security headers, online backup output plus SQLite `PRAGMA integrity_check` and fact/alert/incident counts, benchmark JSON counts, and an agent `--once` run with a fake `journalctl` producing six facts (`1002` ×5, `1001` ×1), one alert, one incident, bookmark `c6`, no open gaps, and healthy global journal probes.

### Verification increment for `0.1.0-alpha.3` (2026-12-24)

The `0.1.0-alpha.3` increment was verified on the same CachyOS host with release binaries built in
`CARGO_TARGET_DIR=/home/andresl/.cache/sentinel-release-a3-target` using
`cargo build --release --locked -p sentinel-agent --bins -p sentinel-api`. Root workspace checks
used `/home/andresl/.cache/sentinel-targets/detection`; Rune checks used
`/home/andresl/.cache/opencode-sentinel-ui-target`.

| Check | Result |
| --- | --- |
| `cargo fmt --all -- --check`; `cargo clippy --workspace --all-targets -- -D warnings`; `cargo test --workspace --all-targets` | Pass (workspace unit, contract and integration tests, including 24 detection tests, 30 Linux-source tests, 8 Linux-agent tests and the `--exec-demo` replay tests) |
| `python3 tools/check_docs.py`; `bash -n scripts/linux-alpha-smoke.sh`; `node --check apps/web/app.js` | Pass (23 documents) |
| `cargo fmt/clippy/test --manifest-path apps/ui/Cargo.toml` | Pass (19 unit tests, 5 UI tests, 1 liquid-glass compositor test; live API test skipped without its env vars) |
| `scripts/linux-alpha-smoke.sh` (default, fake `journalctl`) | `SMOKE OK`, including the new `--exec-demo` replay step |
| `scripts/linux-alpha-smoke.sh --live-journal` (real journald + `logger -t sshd`) | `SMOKE OK` |
| Live sudo journal check with release `sentinel-agent` | Pass: `sudo -n true` produced one admitted `1004` failure process event (`process.name=true`, `executable=/usr/bin/true`, `effective_user=root`, `elevated=true`) on the real host, with no alert |

Real output of the new deterministic replay step:

```text
==> Replaying synthetic sudo execution demo
generation=smoke-exec admitted=6 duplicates=0 conflicts=0 failed=0 facts=6 open_gaps=0 alerts=2 incidents=1
[ok] exec demo replay: admitted=6 facts=6 alerts=2 incidents=1
```

The live sudo check started `sentinel-agent` continuously against the real journal with health
checks disabled (`--min-coverage-hours 0 --max-silence-hours 0`), ran a non-interactive
`sudo -n true`, waited for admission and stopped the agent with `SIGTERM`; SQLite contained one
`1004` event with the process fields above and `agent` stderr was empty. The successful `1003`
sudo path is covered by the parser/replay/agent tests and the deterministic `--exec-demo` smoke.

### Real output: live journal smoke

Command:

```bash
SENTINEL_BIN_DIR=/home/andresl/.cache/sentinel-alpha-smoke-target/release \
  ./scripts/linux-alpha-smoke.sh --live-journal
```

```text
==> Replaying synthetic OpenSSH demo
generation=smoke-linux admitted=21 duplicates=0 conflicts=0 failed=0 facts=21 open_gaps=0 alerts=1 incidents=1
[ok] linux demo replay: admitted=21 facts=21 alerts=1 incidents=1
==> Starting loopback API against demo database
[ok] API ready at http://127.0.0.1:48831
[ok] API token file mode 0600
[ok] unauthenticated API request rejected with 401
[ok] health reports source=linux.journal and fact_count=21
[ok] events filter code=1002 account=j.doe returns 5 failures
[ok] events filter code=1001 account=j.doe returns 1 success
[ok] incidents list has one critical incident for edge-01/j.doe
[ok] incident detail has one alert with 6 evidence links and roles
[ok] GET / serves explorer HTML with security headers
==> Taking consistent online backup while API is running
backup=/tmp/sentinel-alpha-smoke.4nvPtU/backup.db facts=21 incidents=1 raw_bytes=5427
[ok] backup snapshot passes integrity check and holds 21 facts
[ok] demo API stopped
==> Running local spool benchmark
{"admit_ms":41.58,"alerts":0,"db_bytes":450560,"events":200,"events_per_second":4810.1,"fact_count":200,"incidents":0,"open_gaps":0,"query_iterations":10,"query_p50_ms":0.143,"query_p95_ms":0.176,"raw_bytes":179725}
[ok] benchmark JSON reports 200 facts and no alerts
==> Running sentinel-agent --once with fake journalctl
[ok] fake-journal agent admitted 6 SSH facts and one incident
==> Live journal end-to-end verification (--live-journal)
[ok] logger -t sshd emits SYSLOG_IDENTIFIER=sshd in the journal
[ok] continuous sentinel-agent started before journal injection
[ok] injected 5 failed and 1 accepted SSH journal entries for alpha-smoke-1797973844-207243
[ok] live API ready at http://127.0.0.1:33381
[ok] live sentinel-agent stopped with SIGTERM
[ok] live health reports linux.journal facts and no gaps
[ok] live API shows unique-user facts on real host and one incident
[ok] live journal: user=alpha-smoke-1797973844-207243 host=cachyos-x8664 facts=6 failures=5 successes=1 incidents=1
[note] injected journal entries are left in journald; the unique account name prevents collisions on later runs
SMOKE OK
```

The live run confirmed that `logger -t sshd` writes `SYSLOG_IDENTIFIER=sshd` to the real journal, the real `sentinel-agent` continuous loop admitted all six unique-user facts on the real hostname `cachyos-x8664`, the real loopback API returned them with `linux.journal` health and one critical incident with six evidence links, and the stored bookmark/cursor path works against live journal cursors.

### Native Rune UI verification

`apps/ui` is a separate Cargo workspace (`sentinel-ui 0.1.0-alpha.4`) pinned to Rune revision
`7f40006c050642790dcbb3131b7b3709561e350b`. The following was executed on the same Linux host
using `CARGO_TARGET_DIR=/home/andresl/.cache/sentinel-rune-ui-app-target` for the UI workspace and
`CARGO_TARGET_DIR=/home/andresl/.cache/sentinel-rune-ui-target` for the root binaries:

```bash
cargo fmt --manifest-path apps/ui/Cargo.toml -- --check
cargo clippy --manifest-path apps/ui/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path apps/ui/Cargo.toml

# CLI without opening a window or reading the token
target/debug/sentinel-ui --version   # sentinel-ui 0.1.0-alpha.4
target/debug/sentinel-ui --list-scenes
for scene in dashboard incident events event-detail suppressions degraded token connection-error; do
  target/debug/sentinel-ui --snap "/tmp/opencode/rune-ui-shots/${scene}-1440.png" --scene "$scene" --size 1440x900
  target/debug/sentinel-ui --snap "/tmp/opencode/rune-ui-shots/${scene}-900.png" --scene "$scene" --size 900x700
done

# Live API round trip
target/debug/sentinel-replay --database /tmp/opencode/rune-ui-live/sentinel.db --linux-demo
target/debug/sentinel-api --database /tmp/opencode/rune-ui-live/sentinel.db \
  --bind 127.0.0.1:8787 --token-file /tmp/opencode/rune-ui-live/sentinel.db.token &
SENTINEL_TEST_API_URL=http://127.0.0.1:8787 \
SENTINEL_TEST_TOKEN_FILE=/tmp/opencode/rune-ui-live/sentinel.db.token \
  cargo test --manifest-path apps/ui/Cargo.toml --test live_api -- --nocapture
# live API ok: source=linux.journal facts=21 incidents=1 event=demo-...:s=demo;i=7002;b=demo
```

The live API server log confirmed `GET` health/gaps/rules/incidents/events/event detail/suppressions,
`PATCH /api/v1/incidents/1` returning `409` for a stale revision, `POST /api/v1/suppressions` returning
`201`, `DELETE /api/v1/suppressions/1` returning `204`, and a second delete returning `404`. The
synthetic database was cleaned up after the test and no suppression was left active.

### Evidence limitations

- The default agent check uses a fake `journalctl` wrapper; it validates the binary, SQLite admission, bookmark, detection and health-probe path deterministically, not journald itself. The `--live-journal` run closes the gap for real journald writes and reads on this host.
- The live run injects OpenSSH-format messages with `logger -t sshd` from an unprivileged account because `sshd` is installed but inactive on this machine and no root was assumed. It does not exercise a running `sshd` daemon, real SSH sessions, `sshd-session` from the real binary, or real `sshd` service restart.
- The live sudo journal check exercises a real sudo denial (`1004`); a successful elevated sudo command (`1003`) on a real sudoers-authorized host was not executed interactively. The `1003` parser, normalization, alerting and replay path are covered by unit and integration tests and the deterministic `--exec-demo` smoke.
- The live smoke runs the agent with `--min-coverage-hours 0 --max-silence-hours 0` to avoid coupling the live assertion to this host's journal history; coverage/silence gaps are covered by unit/integration tests and by the deterministic fake-journal health probes, not by a live journal retention or silence transition.
- Live journald rotation, vacuum and stale-cursor recovery against a real rotated journal were not exercised; the stale-cursor path is covered by `apps/agent/tests/linux_agent.rs`.
- The native Rune console was verified headlessly (`Runtime`, offscreen GPU compositor frames, `--snap`, `--tree`) and through its HTTP client against a real `sentinel-api`; its visible Wayland/X11 window was not interactively inspected in a desktop session during this run, and no macOS/Windows build was attempted. It uses Rune's pinned git dependencies (`rune`, `rune-fx`, `rune-gpu`), so building it requires fetching that revision from GitHub (or a configured mirror) the first time, and the liquid-glass compositor needs a Vulkan adapter with storage buffers (software Mesa Vulkan works).
- All evidence comes from one CachyOS machine, not a clean-host install or a distribution matrix. Systemd unit installation/hardening was not applied with root here; review the unit files and [packaging/systemd/README.md](../packaging/systemd/README.md) before deployment.

## Security and operations

- **Loopback only:** `sentinel-api` rejects any bind address outside `127.0.0.0/8` and `::1`. It has no TLS and no non-loopback mode. Do not expose `127.0.0.1:8787` through a reverse proxy, port-forward, container publish or firewall rule without adding authentication and transport security first. Use on-host access or local SSH port forwarding.
- **Bearer token:** generate or load the token from `<database>.token` (or `--token-file`); permissions are enforced to `0600` on Unix, and a missing file is created with 256 bits of randomness. The token is accepted only in the `Authorization: Bearer` header; the explorer takes it from the URL fragment `#token=...` and keeps it in `sessionStorage`. `sentinel-ui` reads it from `--token`, `SENTINEL_TOKEN`, `--token-file` or the default `sentinel.db.token`, keeps it in memory only and never prints or writes it; it rejects non-loopback URLs and has no TLS. The API startup log prints the one-time explorer URL once, so restrict who can read `journalctl -u sentinel-api`. Never commit, paste or copy the token into shared logs.
- **Token rotation:** stop `sentinel-api`, delete the token file while the service is stopped, and start the API again; it creates a new token and prints a new one-time URL. Existing browser sessions must re-authenticate. The backup snapshot does not include the token, so restoring a database on another host requires a fresh token.
- **Least privilege:** the systemd units run as the dedicated non-login `sentinel` user, never root. Journal read access comes from `SupplementaryGroups=systemd-journal`. The units drop capabilities (`CapabilityBoundingSet=`, `AmbientCapabilities=`), use `NoNewPrivileges=yes`, `PrivateTmp=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `UMask=0077`, `StateDirectory=sentinel` mode `0700`, restricted address families (`AF_UNIX` for the agent, `AF_UNIX AF_INET AF_INET6` for the API) and a system-service syscall filter. Keep the state directory owned by `sentinel:sentinel` and do not loosen these settings without reviewing the journal socket and state-directory access.
- **Backup and recovery:** take consistent snapshots with `sentinel-backup` rather than copying a live `sentinel.db`; it includes committed WAL frames and excludes the token. Store backups in a `0700` directory, protect them like the live database (raw event evidence and account names are present), apply storage encryption/access controls, keep dated copies off-host and periodically restore one into an isolated path to verify it. Stop the agent and API before a manual restore and remove stale `-wal`/`-shm` sidecars. See [BACKUP_RESTORE.md](BACKUP_RESTORE.md) for the full procedure.
- **Health and gaps:** monitor `GET /api/v1/health` (`degraded_reason`, `open_gaps`, `fact_count`) and `GET /api/v1/gaps?open=1`. Keep journald persistent storage sized for at least the coverage horizon and your downtime; a rotated or vacuumed cursor produces a `stale_bookmark` gap and starts a new source generation, so evidence lost during downtime is not recoverable.
- **Retention:** the store defines 30-day raw retention and 12-month fact retention with daily rollups and incremental vacuum, covered by unit tests, but this alpha does not ship a scheduled retention CLI or timer. Plan disk capacity, monitor database/`-wal` growth, and keep backups until scheduled retention exists.
- **Reporting a problem:** collect `sentinel-agent`/`sentinel-api` journal logs, `/api/v1/health`, open gaps, binary versions and the redacted smoke output; do not publish tokens or raw production logs.

## Upgrade and troubleshooting

### Upgrade notes

- Take and verify a backup before upgrading either binary. `Store::open` may apply schema migrations to an older database; keep the pre-upgrade copy until the upgraded instance has been checked.
- Stop both services, install the new binaries and restart; the collector resumes from the persisted journal bookmark if the journal still accepts it. If the journal rotated past the cursor, expect a new generation and a `stale_bookmark` gap rather than silent history loss.
- Verify `/api/v1/health` (source, generation, facts, version, gaps) and one incident/evidence view after the upgrade. There are no signed packages, release channels or automated N−1 upgrade jobs in this alpha.

### Troubleshooting

| Symptom / gap reason | Meaning | Action |
| --- | --- | --- |
| `stale_bookmark` | The persisted journal cursor was rejected, for example after journal rotation or vacuum. The collector starts a new generation at the current tail and leaves a `stale_bookmark` gap with an unknown loss count. | Expected after long downtime or aggressive journal retention. Inspect `GET /api/v1/gaps`, verify the new generation in health, and extend journal retention/reduce downtime if the gap is unexpected. The gap remains as historical loss. |
| `journal_unavailable` | `journalctl` could not execute, exited nonzero (missing binary, `Permission denied`) or returned non-UTF-8 output. Continuous mode retries; `--once` exits nonzero after recording the gap. | Run `journalctl --no-pager -o json -n 1` as the service user; check `systemd-journal` membership/ACL, the binary path and unit hardening (`AF_UNIX`, journal paths). The gap resolves after a successful poll. |
| `journal_parse_failed` | `journalctl -o json` output did not parse as NDJSON journal entries. | Check the installed `journalctl` output format and any `--journalctl` wrapper; capture a failing line. Fix the source and let the next successful poll resolve the gap. |
| `journal_silence` | The newest global journal entry is missing or older than `--max-silence-hours`. | Check `systemd-journald`, persistent storage, time sync and the host clock; raise the threshold only if the host is intentionally quiet, or set it to `0` to disable the check. |
| `journal_coverage_low` | The global journal has no entry at or before `now - --min-coverage-hours`. | The journal is too short for the configured horizon (new boot, small retention, vacuum). Increase journal retention or lower `--min-coverage-hours`; `0` disables the check. |
| `401 unauthorized` from API | Missing or wrong bearer token, or token file changed. | Read `<database>.token` as the service user, use the `Authorization: Bearer` header, and check token mode `0600`. Rotate by stopping the API and deleting the token file if a new token is needed. |
| API refuses to bind / startup failure | Bind address is not loopback, port is already in use, or token/database path is unwritable. | Keep `--bind` on `127.0.0.1:<free-port>`; check `ss -ltnp` for 8787, directory permissions and `sentinel-api` journal logs. |
| Stale or missing events for `sshd` | OpenSSH is not logging to journald, or `SYSLOG_IDENTIFIER` differs from `sshd`/`sshd-session`. | Verify with `logger -t sshd "test"` and `journalctl --no-pager -o json -n 5 --identifier=sshd`. Configure OpenSSH/journald accordingly; non-OpenSSH daemons are not parsed yet. |
| Missing sudo command events | Sudo is not logging command audit messages to syslog/journald or reports a different `SYSLOG_IDENTIFIER`; PAM/session messages are intentionally ignored. | Verify with a real `sudo` invocation and `journalctl --no-pager -o json -n 5 --identifier=sudo`; check sudoers logging. |
