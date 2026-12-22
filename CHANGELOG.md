# Changelog

All notable changes to Sentinel are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
This is an early pre-release: interfaces, storage and operational guidance may
change before `0.1.0`.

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
- **Backup and restore**: `sentinel-backup` writes consistent online SQLite
  snapshots through SQLite's backup API while the collector/API keep the
  database open in WAL mode. See [Backup and restore](docs/BACKUP_RESTORE.md).
- **Local benchmark**: `sentinel-bench` seeds a fresh deterministic synthetic
  spool and reports admission throughput, query latency, database bytes and
  health counters; a measured Linux baseline is recorded in
  [Benchmarks](docs/BENCHMARKS.md).
- **Linux packaging and installation**: hardened systemd units for the collector
  and API in `packaging/systemd/`,
  `packaging/systemd/install.sh` for installing the five release binaries,
  the `sentinel` service account and the units, and `packaging/package-linux.sh`
  for building the release tarball and `SHA256SUMS`. See
  [systemd packaging](packaging/systemd/README.md).
- **Release workflow**: `.github/workflows/release.yml` verifies the workspace
  and publishes the Linux x86_64 tarball plus `SHA256SUMS` for `v*` tags.
- **Consistent CLI flags**: all five binaries (`sentinel-agent`, `sentinel-api`,
  `sentinel-replay`, `sentinel-backup`, `sentinel-bench`) support `--version`
  (`-V`) and `--help` (`-h`) on stdout with exit code 0; `sentinel-api` help and
  version exit before opening a database or token file. Errors go to stderr with
  a failing exit code.
- **Workspace version**: all workspace crates and apps are versioned
  `0.1.0-alpha.1`; `GET /api/v1/health` reports the API package version.

### Changed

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
- **Known CI/benchmark limits**: the local SQLite benchmark is not a Windows or
  fleet performance gate. The release workflow stamps the current tag name into
  the tarball; the crates are not code-signed.
