# Changelog

All notable changes to Sentinel are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
This is an early pre-release: interfaces, storage and operational guidance may
change before `0.1.0`.

## [0.1.0-alpha.4] - 2026-12-30

### Added

- **Windows 4663 file telemetry and protected-file rules**: `crates/protocol`
  now parses Security channel 4663 file-access XML into normalized `file`
  events (code `4663`, outcome `success`, category `["file"]`,
  `sentinel.source` `windows.security`). It maps SubjectUserName/
  SubjectUserSid to `user.name`/`user.id`, ObjectName to `file.path`,
  AccessList/AccessMask to a coarse `file.operation` (`read`, `write`,
  `delete`, `permissions`, `ownership`, `other` with modifying precedence),
  ProcessName basename to `file.process_name` and hex ProcessId to
  `file.pid`; non-`File`/`Directory` object types are rejected. The v1 event
  model gains an optional `file` object and `EventCategory::File` (omitted
  when absent; existing events are unchanged). `crates/windows-source`
  subscribes to `4663` alongside `4624`/`4625`/`4688`.
- **Protected-file and elevation-file chain rules**: `protected_file_change`
  v1.0.0 (family `filesystem`, base 50, medium) alerts on modifying
  operations over 32 compiled protected path markers (Windows SAM/SECURITY/
  SYSTEM/DEFAULT/BCD hives, NTDS, hosts/lmhosts, scheduled tasks, Startup
  folder, accessibility binaries, win.ini; Linux shadow/sudoers/sshd_config/
  authorized_keys/cron/systemd/pam/ld.so.preload/rc.local/hosts).
  `elevation_to_protected_file` v1.0.0 (family `filesystem`, base 50 +
  corroboration 15 = 65 high) links a preceding elevated process (Windows
  4688 or Linux sudo `1003`, matching PID or normalized process name, same
  host/account, inclusive 10-minute window) as `precursor` evidence. Evidence
  roles now include `precursor` (older databases migrate automatically), and
  late-arriving process events re-evaluate later file facts.
- **Windows file replay demo**: `sentinel-replay --win-file-demo` generates
  9 synthetic Windows XML records (3 `4688` + 6 `4663`) on `lab-win-01`,
  producing `admitted=9 facts=9 alerts=5 incidents=1` with one high
  `filesystem` incident (four `protected_file_change` medium alerts plus one
  `elevation_to_protected_file` high alert with `trigger` + `precursor`
  evidence).
- **UI 4663 filter and precursor label**: the embedded web explorer and native
  Rune console add a `4663` code filter and label the `precursor` evidence
  role.
- **Windows 4688 process telemetry**: `crates/protocol` now parses Security
  channel 4688 process-creation XML into normalized `process` events (code
  `4688`, outcome `success`, category `["process"]`). It maps SubjectUserName/
  SubjectUserSid to `user.name`/`user.id`, NewProcessName (and its basename) to
  `process.executable`/`process.name`, ParentProcessName basename to
  `process.parent_name`, hexadecimal NewProcessId to `process.pid`, CommandLine
  to `process.command_line` when present, and TokenElevationType to
  `process.elevated` (`%%1937` true, `%%1936`/`%%1938` false). The existing
  `sensitive_command_execution` rule evaluates these events on Windows;
  collection requires the `Audit Process Creation` success policy (and the
  command-line inclusion policy for CommandLine text).
- **Windows execution replay demo**: `sentinel-replay --win-exec-demo`
  generates 7 synthetic Windows 4688 XML records on `lab-win-01` (benign plus
  elevated `nmap.exe`/`curl.exe` and limited-token `wget.exe` for `j.doe`),
  producing `admitted=7 facts=7 alerts=3 incidents=1` with one high `execution`
  incident (two `65` high alerts, one `50` medium alert).
- **UI 4688 filter**: the embedded web explorer and native Rune console add a
  `4688` code filter (`4688 proceso Windows` / `4688 · proceso Windows`).

### Limitations

- Windows 4663/4688 parsing and replay are covered by synthetic fixtures and
  tests; real audit-policy collection (including `Audit File System` plus
  object SACLs for 4663), clean-VM verification, service packaging and token ACL
  hardening remain pending. Linux file telemetry (auditd/eBPF) is not
  implemented; protected paths are compiled constants, not a runtime rule file.
  Process/file telemetry still has no runtime command list/role profiles,
  arguments/destinations, 4689 termination or process-network correlation.

## [0.1.0-alpha.3] - 2026-12-24

### Added

- **Linux sudo process telemetry**: the systemd journal collector now queries
  `sudo` alongside `sshd`/`sshd-session` and normalizes sudo command audit
  messages into `process` events. Executed commands are code `1003` (success)
  and denied/failed attempts are code `1004` (failure); PAM/session messages
  are ignored. The v1 event model gains an optional `process` object (`name`,
  `executable`, `command_line`, `parent_name`, `pid`, `elevated`,
  `effective_user`) and `EventCategory::Process`; existing events without a
  process remain unchanged. See [Linux collector](docs/LINUX_COLLECTOR.md) and
  [Data model](docs/DATA_MODEL.md).
- **Sensitive-command detection rule**: `sensitive_command_execution` v1.0.0
  (family `execution`, base impact 50) matches successful process events whose
  normalized executable basename is one of 20 compiled sensitive commands
  (`nmap`, `masscan`, `nc`, `ncat`, `netcat`, `socat`, `tcpdump`, `tshark`,
  `curl`, `wget`, `visudo`, `passwd`, `chpasswd`, `usermod`, `useradd`,
  `userdel`, `groupadd`, `groupdel`, `gpasswd`, `crontab`). Elevated executions
  add 15 corroboration for a score of 65 (high); non-elevated executions score
  50 (medium). Alerts use one `trigger` evidence link, group into `execution`
  incidents by host/account within 30 minutes, honour host/account suppressions
  and stay idempotent by fingerprint. See [Detection rules](docs/DETECTION_RULES.md).
- **Execution replay demo**: `sentinel-replay --exec-demo` generates six
  synthetic sudo journal entries (five `1003`, one `1004`) and produces two
  sensitive-command alerts grouped into one high `execution` incident for
  `edge-01`/`andresl` (`admitted=6 facts=6 alerts=2 incidents=1`).
- **UI execution filters**: the embedded web explorer and native Rune console
  now offer event code filters `1003 sudo comando` and `1004 sudo denegado`.
  Web evidence role labels distinguish `Disparador`, `Fallo` and generic
  `Evidencia`; the Rune alert metadata omits an empty source IP and uses
  singular/plural match counts.

### Changed

- Linux alpha scope and documentation now cover sudo process telemetry and the
  third rule; the binary/package version in examples and `/api/v1/health` is
  `0.1.0-alpha.3`. Journal health queries remain unfiltered by identifier.
- The local spool continues to store process alerts with an empty `source_ip`
  string (no IP exists on process events) and `matched_count = 1`, while
  preserving the existing alert/incident/evidence schema.

### Limitations

- The sensitive-command list is compiled into the binary; there is no runtime
  rule editor, role profile, allowlist or argument/destination inspection.
- Process telemetry currently comes only from Linux sudo journal command
  messages. Auditd/eBPF, native Windows 4688, protected/elevation-file rules and
  process-network chains remain future work; Windows remains experimental and
  unverified in a clean VM.
- Process alerts have no source IP and store `source_ip: ""`; the UIs omit it or
  render `N/D`. See [Linux alpha](docs/LINUX_ALPHA.md) for the full alpha
  verification limits.

## [0.1.0-alpha.2] - 2026-12-22

### Changed

- **Native Rune console (`sentinel-ui`) visual redesign**: the desktop console now uses a real
  `rune-fx` liquid-glass compositor (`apps/ui/src/gfx.rs`) with frosted/refractive `LensParams`
  panels, a decorative `FlutedGlassParams` band and divider, restrained chrome/gunmetal
  `LiquidMetalParams` accents on the brand and active controls, and a cold desaturated
  `MeshGradientParams` backdrop. The palette is cold slate/graphite with steel/ice accents and
  muted semantic severity tones; text stays legible with fallback borders and bounded backdrop
  copies. Reduced motion freezes the deterministic headless pose. The compositor renders all
  eight demo scenes in tests and `--snap`; the embedded browser explorer remains available as a
  fallback. See [Rune UI](docs/RUNE_UI.md) and [UI](docs/UI.md).

## [0.1.0-alpha.1] - 2026-12-22

First functional Linux local-profile alpha. It is a single-host package, not a
fleet server: one SQLite WAL spool per host, one loopback API and no TLS.

### Added

- **Linux journal collector** (`sentinel-agent`): reads OpenSSH `sshd` and
  `sshd-session` messages from the systemd journal using `journalctl -o json`,
  maps `Accepted`/`Failed` authentication messages to codes `1001`/`1002`, and
  commits each fact with its journal cursor bookmark. Cursor recovery starts a
  new generation and records a `stale_bookmark` gap when the journal rejects a
  saved cursor. See [Linux collector](docs/LINUX_COLLECTOR.md).
- **Journal health and gaps**: `journal_unavailable`, `journal_parse_failed`,
  `journal_coverage_low` and `journal_silence` gaps with deduplication and
  recovery, configurable via `--min-coverage-hours`, `--max-silence-hours` and
  `--health-interval-seconds`.
- **Detection**: two compiled, versioned authentication rules
  (`auth_failure_burst_then_success` and `auth_failure_burst`), explainable
  risk scoring, alerts, incidents and evidence links persisted in the spool.
  See [Detection rules](docs/DETECTION_RULES.md).
- **Loopback API and analyst explorer**: bearer-token authenticated
  `127.0.0.1:8787` JSON API and embedded browser explorer for health, gaps,
  events, alerts, incidents, rules, notes, status changes and suppressions. The
  API refuses non-loopback binds; the token file is mode `0600`. See
  [Loopback API](docs/LOOPBACK_API.md).
- **Native Rune desktop console (`sentinel-ui`)**: Linux alpha desktop client
  built with Rune (pinned git revision) in a separate Cargo workspace
  (`apps/ui`, own `Cargo.lock`, excluded from the root/Windows workspace). It
  consumes the loopback API with a bearer token and provides connection/health
  state with 5-second auto-refresh, gaps, incident triage (alerts, score
  components, evidence links, timeline, notes and guarded status transitions),
  filtered events with cursor pagination and event detail, and suppression
  create/revoke. The token stays in memory, non-loopback URLs are rejected, and
  `--help`/`--version` work without opening a window. Deterministic
  `--scene`/`--snap` demo scenes cover dashboard, incident, events, event
  detail, suppressions, degraded, token and connection-error states. The release
  tarball and installer include `sentinel-ui`; `.github/workflows/ui.yml` checks
  the Rune workspace on Ubuntu only. See [Native Rune UI](docs/RUNE_UI.md).
- **Backup and restore**: `sentinel-backup` writes consistent online SQLite
  snapshots through SQLite's backup API while the collector/API keep the
  database open in WAL mode. See [Backup and restore](docs/BACKUP_RESTORE.md).
- **Local benchmark**: `sentinel-bench` seeds a fresh deterministic synthetic
  spool and reports admission throughput, query latency, database bytes and
  health counters; a measured Linux baseline is recorded in
  [Benchmarks](docs/BENCHMARKS.md).
- **Linux packaging and installation**: hardened systemd units for the collector
  and API in `packaging/systemd/`,
  `packaging/systemd/install.sh` for installing the five service/CLI binaries,
  the optional `sentinel-ui` desktop binary when present, the `sentinel`
  service account and the units, and `packaging/package-linux.sh` for building
  the release tarball and `SHA256SUMS`. `sentinel-ui` has no systemd unit. See
  [systemd packaging](packaging/systemd/README.md).
- **Release workflow**: `.github/workflows/release.yml` verifies the workspace
  and publishes the Linux x86_64 tarball plus `SHA256SUMS` for `v*` tags.
- **Consistent CLI flags**: all five workspace binaries (`sentinel-agent`,
  `sentinel-api`, `sentinel-replay`, `sentinel-backup`, `sentinel-bench`) and
  `sentinel-ui` support `--version` (`-V`) and `--help` (`-h`) on stdout with
  exit code 0; `sentinel-api` help/version exit before opening a database or
  token file, and `sentinel-ui` help/version exit before reading credentials or
  opening a window. Errors go to stderr with a failing exit code.
- **Workspace version**: all workspace crates and apps are versioned
  `0.1.0-alpha.1`; `GET /api/v1/health` reports the API package version.

### Changed

- **Liquid-glass native console redesign (`sentinel-ui`)**: the Rune desktop
  console now renders through a custom `rune::compose::Compositor`
  (`apps/ui/src/gfx.rs`) built on `rune-fx` and `rune-gpu` (pinned to the same
  Rune revision). It replaces the flat graphite/amber theme with a cold-slate
  visual layer: a subtle desaturated mesh-gradient backdrop, frosted/refracted
  `LensParams` glass panels, header, token gate, selected rows and inputs,
  `FlutedGlassParams` gate slab and pane dividers, and restrained chrome/
  gunmetal `LiquidMetalParams` accents on the brand, active nav pill and primary
  buttons. Severity/status colours are desaturated and always paired with text;
  reduced motion freezes the effects and headless snapshots use a deterministic
  pose. Functionality, keys, roles, CLI flags and all eight demo scenes are
  preserved, with a new offscreen GPU compositor test covering every scene.
- Updated the local-profile quickstart, systemd packaging guide and package
  version metadata for the `0.1.0-alpha.1` Linux alpha release. Windows
  collector code remains cross-platform and compiles in CI, but this alpha's
  installation and verification flow is Linux-only.

### Limitations

- **Windows remains experimental and unverified in a clean VM**: Windows Event
  Log collection, service packaging, token ACL hardening, channel rollover and
  endpoint performance budgets have not been validated on a clean Windows host
  for this release. Windows code still builds in CI but is not part of the alpha
  acceptance.
- **Single host, no fleet server**: no central ingest, PostgreSQL, multi-analyst
  identity, TLS or RBAC. The loopback API must not be exposed through a proxy,
  tunnel or firewall rule.
- **Linux verification gaps**: clean-host package installation and
  `systemd-analyze verify` are not automated in CI; live journal rotation,
  retention and `stale_bookmark` behavior on a real `sshd` host, non-systemd
  `auth.log` collection and non-OpenSSH SSH daemons are not covered. The systemd
  installer was exercised in staging mode without systemd/user creation.
  Collectors expect systemd journald and OpenSSH logging to the journal.
- **Detection scope**: only authentication burst and burst-then-success rules
  are implemented; no process, file, network or anomaly/ML detections yet.
- **No token rotation UI, automatic backup scheduling, backup encryption or
  off-host replication**: backups contain raw logon evidence and must be
  protected and copied off-host by the operator.
- **Native desktop UI scope**: `sentinel-ui` was verified on Linux with unit,
  headless Rune Runtime, live loopback API integration and `--snap` scene tests;
  the visible native window was not manually inspected in a desktop session for
  this evidence run, and macOS/Windows desktop builds are not verified. The
  native UI has a single dark theme, no explicit event time-range filters or
  CSV/JSON export (still available in the embedded web explorer), and no token
  persistence/OS keychain storage.
- **Known CI/benchmark limits**: the local SQLite benchmark is not a Windows or
  fleet performance gate. The release workflow stamps the current tag name into
  the tarball; the crates are not code-signed.
