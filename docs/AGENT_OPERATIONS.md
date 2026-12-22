# Agent operations · current increment

This describes what the code in this repository does today, not the final Windows service design. It is deliberately narrower than [LOCAL_PROFILE.md](LOCAL_PROFILE.md).

## Run

Windows:

```text
sentinel-agent --database sentinel.db --generation local-1 --channel Security --timeout-ms 1000
```

Linux:

```text
sentinel-agent --database sentinel.db --generation local-1 --timeout-ms 1000
sentinel-agent --database sentinel.db --once
```

All flags are optional and defaults match the values shown. The Windows runner reads eligible 4624/4625 records from the Security channel; the Linux runner polls the systemd journal for OpenSSH `sshd`/`sshd-session` messages and maps them to codes `1001`/`1002`. Linux also accepts `--journalctl PATH` for tests and advanced operation to override the `journalctl` executable. Both commit each normalized record with its bookmark in one SQLite transaction. On Linux, `--once` performs a single poll and exits; the journal cursor is the `sentinel.record_id` and persisted bookmark. See [LINUX_COLLECTOR.md](LINUX_COLLECTOR.md).

The Windows service identity must be able to read the Security channel. The documented target is membership in `Event Log Readers` **without** `SeSecurityPrivilege`, which would also allow clearing the log and changing audit policy. That privilege matrix has not yet been verified on a clean VM. The channel should be raised to 256 MB (`wevtutil sl Security /ms:268435456`) before collection; the local database is not the binding limit.

## State and recovery

One SQLite file in WAL mode holds facts (12 months), compressed raw XML (30 days), the channel bookmark, source generation, gaps and a local audit table. `raw` entries are deleted by day and expired facts become daily counts; deletion is recorded and followed by `PRAGMA incremental_vacuum`.

- On first start, collection begins at the current tail and records that coverage boundary.
- On restart, the persisted bookmark resumes after the last admitted record (Event Log bookmark XML on Windows, journal `__CURSOR` on Linux).
- If the bookmark is rejected, the agent starts a new source generation at the current tail and records `stale_bookmark` with an **unknown** loss count. Record numbers and journal cursors are never treated as globally unique.
- Windows channel health is degraded below 64 MB of configured size or below 24 hours of coverage; the reason is recorded as a gap and cleared on recovery. A smaller channel or shorter horizon can destroy unread evidence during downtime. On Linux, journal read/parse failures are recorded as a single open gap per reason (`journal_unavailable` or `journal_parse_failed`): the continuous runner logs the error to stderr, retries after `--timeout-ms` instead of exiting, and resolves the gap once a poll succeeds; `--once` records the gap and exits nonzero, and a later successful run resolves it. The Linux runner also checks global journal coverage and silence with `--min-coverage-hours N` (default 24), `--max-silence-hours N` (default 24) and `--health-interval-seconds N` (default 60); `0` disables a check. It records `journal_coverage_low` when there is no history older than the coverage horizon and `journal_silence` when the newest global entry is missing or older than the silence limit, keeping one open gap per reason at most once per interval and resolving them independently of poll failures; a successful batch does not clear health gaps, a health probe command/parse error is logged without crashing, and `stale_bookmark` gaps remain open as historical loss. See [LINUX_COLLECTOR.md](LINUX_COLLECTOR.md) for probe queries and details.

## Synthetic replay

`sentinel-replay` is a cross-platform helper that admits XML fixtures or a generated demo dataset through the same `Store::admit` path as the collector:

```bash
sentinel-replay --database sentinel.db --demo
sentinel-replay --database sentinel.db --linux-demo
sentinel-replay --database sentinel.db --generation lab-1 fixture-4624.xml fixture-4625.xml
```

`--demo` generates 33 Windows-shaped events across roughly ten hours; `--linux-demo` generates 21 synthetic OpenSSH journal entries normalized through `crates/linux-source`. Both include a five-failure network logon burst inside five minutes followed by a successful logon nine minutes later for the same account and IP (`j.doe` from `203.0.113.45`), and both raise one critical incident with six evidence links. Replay prints `alerts` and `incidents`; evaluation happens in the same transaction as admission. These are synthetic demo datasets, not evidence about a real Windows channel or journal.

## Backup and restore

Use `sentinel-backup --database sentinel.db --output FILE` to write a consistent online snapshot through SQLite's backup API while the collector or API may still have the database open. It refuses to create a missing database or overwrite an existing destination and does not copy `<database>.token`. See [BACKUP_RESTORE.md](BACKUP_RESTORE.md) for verification, restore steps, permissions, retention and limitations.

## Detection and incident workflow

Admission evaluates the versioned authentication rules (`auth_failure_burst_then_success` and `auth_failure_burst`, see [DETECTION_RULES.md](DETECTION_RULES.md)) inside the spool transaction for both Windows (`4624`/`4625`) and Linux SSH (`1001`/`1002`) codes. Late failures re-evaluate later successes in their window and later failure triggers within five minutes, duplicate records keep the deterministic alert fingerprint idempotent, and risk components (`base_rule_impact`, corroboration, asset criticality) are stored with severity. Alerts group into incidents by host, account and rule family within a rolling 30-minute gap; a closed incident stays closed. Analyst notes and status transitions (`open -> investigating -> resolved -> closed`, reopen requires a reason) are append-only timeline entries guarded by an expected revision. Time-boxed suppressions are scoped by rule/host/account, audited, and never delete existing evidence. All evaluation and workflow state lives in the same local SQLite file; there is no background worker or central server in the local profile.

## Loopback API and explorer

`sentinel-api --database sentinel.db` opens SQLite and serves an embedded analyst explorer on `127.0.0.1:8787` by default. Non-loopback bind addresses are refused. API routes require a bearer token stored in `<database>.token` with mode `0600` on Unix; the CLI prints a one-time URL with the token in the fragment so the UI can store it in `sessionStorage`. The analyzer can filter by occurrence or receipt window, code, outcome, account, source IP and generation, page with keyset cursors, inspect normalized and raw evidence, review gap records, triage incidents (notes and status transitions) and manage maintenance suppressions. See [LOOPBACK_API.md](LOOPBACK_API.md) for the contract.

## Native Rune desktop console

`sentinel-ui` is the native Linux alpha desktop client for the same loopback API, built with Rune in the separate `apps/ui` Cargo workspace. Run `sentinel-ui --url http://127.0.0.1:8787 --token-file /var/lib/sentinel/sentinel.db.token` (or `--token`, `SENTINEL_TOKEN`, or paste the token in the connection screen). It keeps the token in memory, rejects non-loopback URLs, refreshes health/gaps/incidents/rules/suppressions every 5 seconds while active, and provides incident triage, event filtering/cursor pagination/detail, and suppression create/revoke. `--help`/`--version` work without a display; debug builds accept Rune's `--snap`/`--scene`/`--tree` flags for deterministic demo scenes. See [RUNE_UI.md](RUNE_UI.md) for build, runtime library requirements, scenes, verification and limits.

## Local benchmark

`sentinel-bench` creates a fresh SQLite spool, admits deterministic synthetic Windows `4624`/`4625` and Linux `1001`/`1002` events through `Store::admit`, and reports admission throughput, query p50/p95 latency, database bytes and health counters. It refuses an existing database path.

```bash
cargo run --release -p sentinel-agent --bin sentinel-bench -- \
  --database /tmp/sentinel-bench.db --events 10000 --query-iterations 200 --json
```

Defaults are `sentinel-bench.db`, 10000 events and 200 query iterations; omit `--json` for human-readable lines and delete the fresh database afterwards. See [BENCHMARKS.md](BENCHMARKS.md) for the workload, a measured Linux baseline, what it does not cover and how to compare commits. It is not a Windows or fleet budget gate.

## Not implemented yet

Windows service installation and removal, Windows ACL configuration for the token file, clean-VM privilege and rollover verification, live Linux service installation verification and live journal rotation/retention behavior verification on an sshd host, non-authentication detection rules (sensitive execution, elevation/file changes), advanced telemetry, anomaly scoring, a multi-analyst server identity and Windows endpoint-cost plus fleet resource budgets (the local SQLite baseline is in [BENCHMARKS.md](BENCHMARKS.md), but it does not cover those profiles). Native Windows collection has only been compiled and tested in CI here, and the Linux collector has been unit-tested plus smoke-tested with an empty sshd journal; both still require the clean-VM/live-host tests described in the [testing strategy](TESTING_STRATEGY.md) before release acceptance.
