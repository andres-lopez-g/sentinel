# Linux journal collector

This is the implemented Linux local-profile collector. It reads OpenSSH authentication messages and sudo command audit messages from the systemd journal and writes the same normalized events and SQLite spool as the Windows collector.

## Scope

- Source: `journalctl --no-pager --output=json` filtered by `SYSLOG_IDENTIFIER` `sshd`, `sshd-session` and `sudo`.
- Normalized source namespace: `linux.journal`; `sentinel.provider` keeps the journal identifier that emitted the line.
- Event codes: `1001` for successful authentication (`Accepted ...`) and `1002` for failed authentication (`Failed ...`); `1003` for a sudo command accepted/executed and `1004` for a sudo command denied or failed. The SSH codes feed the authentication rules alongside Windows `4624`/`4625`; the sudo codes are normalized as `process` events (category `process`) and feed `sensitive_command_execution` when `outcome` is `success`. See [DETECTION_RULES.md](DETECTION_RULES.md).
- `sentinel.record_id` is the journal `__CURSOR`. It is an opaque string, so `source_state.last_record_id` stays `NULL` and the persisted bookmark lives in `source_state.bookmark_xml`.
- The raw payload stored in `raw_event` is the original `journalctl -o json` line, and the normalized event JSON is stored in `fact.normalized_json`.

The parser is pure and cross-platform so it builds and runs tests on the Windows CI runner too. `crates/linux-source` owns the OpenSSH message mapping, the sudo parser and the `journalctl` cursor wrapper.

## Prerequisites

- The host boots with systemd and OpenSSH logs to the journal (the default on current systemd distributions).
- The collector identity can read the journal. Add the service user to the `systemd-journal` group (or grant an equivalent ACL) instead of running as root.
- Verify the journal is readable in the service context first:

```bash
journalctl --no-pager -o json -n 1 --identifier=sshd --identifier=sshd-session --identifier=sudo
```

If `sshd` is inactive there will be no output and the collector simply starts at the current tail. Sudo command messages are read when sudo logs them to syslog/journald under `sudo` (the default sudoers logfile/syslog configuration).

## Run

```bash
# Continuously poll every second (default)
sentinel-agent --database sentinel.db --generation local-1 --timeout-ms 1000

# Process one batch and exit, useful for smoke tests and scheduling
sentinel-agent --database sentinel.db --once

# Advanced/testing: use a specific journalctl executable
sentinel-agent --database sentinel.db --once --journalctl /path/to/journalctl

# Tune journal retention/silence health (defaults shown; 0 disables a check)
sentinel-agent --database sentinel.db \
  --min-coverage-hours 24 --max-silence-hours 24 --health-interval-seconds 60
```

On Linux the binary selects the journal runner automatically; `--channel` is Windows-only. `--database`, `--generation` (default `local-1`), `--timeout-ms` (default `1000`), `--journalctl PATH`, `--min-coverage-hours N` (default `24`), `--max-silence-hours N` (default `24`) and `--health-interval-seconds N` (default `60`, must be positive) are optional, and `--once` runs one poll cycle. `--journalctl PATH` overrides the `journalctl` executable and is intended for tests and advanced operation (for example, a wrapper script); it does not exist on Windows. After a stale bookmark it reopens the same configured executable. In continuous mode a `journalctl` failure is recorded as a gap and retried after `--timeout-ms`; `--once` records the gap, persists it and exits nonzero so the failure is visible to a scheduler.

## Run as a systemd service

Hardened systemd units for the local profile ship in [`packaging/systemd/`](../packaging/systemd/README.md): `sentinel-agent.service` runs the collector as the unprivileged `sentinel` user (with `SupplementaryGroups=systemd-journal`), and `sentinel-api.service` serves the loopback API on `127.0.0.1:8787` against the same `/var/lib/sentinel/sentinel.db`.

```bash
cargo build --release -p sentinel-agent -p sentinel-api
# install binaries, create the sentinel user and enable the units:
# see packaging/systemd/README.md for the full commands
```

The packaging guide covers installation, verification, log locations, database permissions, backup/restore and the loopback/token security constraints.

## Cursor and recovery behavior

- A new database starts at the current tail: the collector reads the last matching journal entry solely to record its `__CURSOR` and does not replay old history.
- Each poll runs `journalctl --identifier=sshd --identifier=sshd-session --identifier=sudo --after-cursor=<cursor> --lines=200`.
- Each admitted fact commits its own journal cursor as the bookmark in the same SQLite transaction, so a crash mid-batch cannot skip the rest of the batch.
- On restart the stored cursor is validated with `journalctl --lines=0 --after-cursor=<cursor>`. If the journal rejects it (for example after journal rotation or vacuuming), the collector starts a new generation at the current tail and records a `stale_bookmark` gap with an unknown loss count.
- Entries from these identifiers that are not authentication outcomes or sudo command attempts are ignored and do not create facts; identifiers outside `sshd`, `sshd-session` and `sudo` are unsupported.

## Health and failure behavior

The collector ensures the `source_state` row (`linux.journal`) exists at startup, before the first poll, so a journal that fails immediately can still be recorded as a health gap. Failures from `journalctl` map to stable gap reasons:

- `journal_unavailable`: the executable could not run, exited nonzero (for example missing binary or `Permission denied`), or its output was not readable UTF-8.
- `journal_parse_failed`: stdout did not contain valid `journalctl -o json` lines.
- `stale_bookmark`: retained for an unusable cursor on startup; see the recovery behavior above.

While a failure persists, only one open gap is kept per reason: repeated polls print the error to stderr without inserting duplicate gap rows. If the reason changes, the previous gap is resolved and the new reason is recorded. When `next_batch()` succeeds again (even with an empty batch), the open journal failure gap is resolved and `health().degraded_reason` clears. A `stale_bookmark` gap represents historical data loss and remains open after recovery.

In continuous mode the process stays alive: it records or updates the gap, sleeps `--timeout-ms` and retries opening/polling the journal. With `--once`, a journal failure records the gap in SQLite and exits with failure; a later successful `--once` run against the same database resolves any open journal failure gap and exits zero.

### Coverage and silence health

The collector also checks whether the systemd journal itself is still retaining usable history and recently accepted entries. These checks query the **global** journal (no `--identifier=sshd` filter) so a host with no SSH traffic is not marked degraded just because its sshd slice is empty. The same configured `--journalctl` executable is used by tests.

- `--min-coverage-hours N` (default `24`): requires the journal to contain an entry at or before `now - N hours`. When `N > 0`, the probe runs `journalctl --no-pager --output=json --lines=1 --until=<RFC3339 UTC cutoff>` and reports `journal_coverage_low` if there is no history at that cutoff.
- `--max-silence-hours N` (default `24`): requires the newest global journal entry to be no older than `N` hours. The probe runs `journalctl --no-pager --output=json --lines=1`; no entry or an entry strictly older than the limit reports `journal_silence`. An entry exactly at the threshold is healthy.
- Setting either value to `0` disables that check and skips its query. Setting both to `0` disables health checks entirely: no health queries run and no health gaps are created or changed.
- `--health-interval-seconds N` (default `60`, must be positive): in continuous mode health is checked at startup and then at most once per interval, not on every `--timeout-ms` poll. `--once` checks health once before polling and then exits.

Health reasons are stable and reported in deterministic order (`journal_silence`, then `journal_coverage_low`). Each check is independent: an empty journal with both checks enabled and no older history reports both reasons. Health gaps are managed independently from read/parse failures: at most one open gap is kept per health reason, repeated intervals do not duplicate it, switching reasons resolves the previous reason, and a healthy assessment resolves all health gaps. A successful batch poll does not resolve coverage/silence gaps, a healthy journal check does not resolve `journal_unavailable`/`journal_parse_failed`, and a `stale_bookmark` gap remains open as historical loss. Degraded health records/settles gaps but does not make `--once` exit nonzero when reads still succeed; a command, I/O or JSON parse failure in a health probe is logged to stderr without crashing and leaves existing health gaps unchanged (the regular poll path records the read failure gap).

## Journal mapping

### SSH authentication

| OpenSSH message | Normalized event |
| --- | --- |
| `Accepted <method> for <user> from <ip> port <port> ssh2...` | Code `1001`, outcome `success`, user, source IP, logon type `3` (network). |
| `Failed <method> for <user> from <ip> port <port> ssh2...` | Code `1002`, outcome `failure`, user, source IP, logon type `3`. |
| `Failed <method> for invalid user <user> from <ip> port <port>...` | Code `1002`, outcome `failure`; `user.name` is the attempted account. |
| `Invalid user ... from ...`, `Connection closed ...`, `Disconnected ...`, session open/close | Ignored; no fact is created. |

An optional `sshd[pid]: ` or `sshd-session[pid]: ` prefix is stripped. Journal `MESSAGE` values emitted as byte arrays are decoded as UTF-8. Host, timestamp, identifier and cursor come from `_HOSTNAME` (falling back to `localhost`), `__REALTIME_TIMESTAMP` (seconds converted to an RFC 3339 UTC timestamp), `SYSLOG_IDENTIFIER` and `__CURSOR`.

Example normalized failure:

```json
{
  "schema_version": 1,
  "@timestamp": "2026-12-22T19:16:39.155Z",
  "event": {
    "id": "17a9b2a8-866c-5144-ab3d-d3fe00e6dafe",
    "kind": "event",
    "category": ["authentication"],
    "code": "1002",
    "outcome": "failure"
  },
  "host": {"name": "edge-01", "os": {"type": "linux"}},
  "user": {"name": "j.doe"},
  "source": {"ip": "203.0.113.45", "logon_type": 3},
  "sentinel": {
    "source": "linux.journal",
    "provider": "sshd",
    "record_id": "s=demo;i=7003;b=demo",
    "source_generation": "demo-1",
    "parser_version": "1.0.0"
  }
}
```

### Sudo command execution

`parse_sudo_message` recognizes sudo command audit messages with the format `<user> : TTY=<tty> ; PWD=<dir> ; USER=<target> ; COMMAND=<command>` (or `NOTTY` in place of `TTY=...`), including extra metadata segments such as `TSID=...`. An optional `sudo[pid]: ` or `sudo: ` prefix is stripped.

| Sudo message | Normalized event |
| --- | --- |
| Leading relevant segment is `TTY=...` or `NOTTY`, with non-empty `USER=` and `COMMAND=` | Code `1003`, outcome `success`, category `["process"]`. |
| Leading relevant segment is denial or requirement text such as `a password is required`, `NOT in sudoers`, or other non-metadata text, with non-empty `USER=` and `COMMAND=` | Code `1004`, outcome `failure`, category `["process"]`. |
| PAM/session messages (`pam_unix(sudo:session): session opened/closed ...`), authentication failures without the command format, missing/empty `USER=` or `COMMAND=` | Ignored; no fact is created. |
| Journal entry with an identifier other than `sshd`, `sshd-session` or `sudo` | Unsupported identifier; no fact is created. |

Fields on both sudo outcomes:

- `user.name`: invoking user before ` : `.
- `process.name`: basename of the executable (first token of `COMMAND=`, respecting leading single/double quotes).
- `process.executable`: that first token as written (for example `/usr/bin/nmap`).
- `process.command_line`: full `COMMAND=` text.
- `process.effective_user`: `USER=` value; `process.elevated` is `true` when it equals `root` case-insensitively.
- `process.pid`: journal `_PID` when it parses as `u32`.
- `sentinel.provider` is `"sudo"`, `sentinel.source` is `"linux.journal"`; `source.ip` and `source.logon_type` are absent, and `process.parent_name` is absent.

Example normalized sudo failure (`1004`):

```json
{
  "schema_version": 1,
  "@timestamp": "2026-12-24T11:29:00.000Z",
  "event": {
    "id": "b3f7d4e0-4b6e-5c5e-9d1d-5f1c4f8d2a11",
    "kind": "event",
    "category": ["process"],
    "code": "1004",
    "outcome": "failure"
  },
  "host": {"name": "edge-01", "os": {"type": "linux"}},
  "user": {"name": "andresl"},
  "process": {
    "name": "nmap",
    "executable": "/usr/bin/nmap",
    "command_line": "/usr/bin/nmap -sS 198.51.100.0/24",
    "pid": 3001,
    "elevated": true,
    "effective_user": "root"
  },
  "sentinel": {
    "source": "linux.journal",
    "provider": "sudo",
    "record_id": "s=demo-exec;i=8001;b=demo",
    "source_generation": "exec-demo-1",
    "parser_version": "1.0.0"
  }
}
```

Health probes always query the **global** journal without these `--identifier` filters (see below).

## Synthetic Linux demos

`sentinel-replay --linux-demo` builds 21 synthetic OpenSSH journal entries relative to the current time, runs them through the real Linux parser and admits them through the same store path:

```bash
cargo run -p sentinel-agent --bin sentinel-replay -- --database sentinel.db --linux-demo
```

The dataset includes normal publickey/password logins and a five-failure burst followed by a successful login for `j.doe` from `203.0.113.45`; it raises one critical incident with six evidence links.

`sentinel-replay --exec-demo` builds 6 synthetic `sudo` journal entries on `edge-01` relative to the current time and admits them through the same parser/store path:

```bash
cargo run -p sentinel-agent --bin sentinel-replay -- --database sentinel.db --exec-demo
```

The dataset has 5 successful `1003` executions (benign `systemctl restart nginx`, sensitive `nmap -sS 198.51.100.0/24`, sensitive `crontab -e`, benign `id`, benign `systemctl status sentinel-api`) and 1 denied `1004` execution (`a password is required` with `nmap -sS 198.51.100.0/24`, which does not alert). It admits 6 facts and prints `admitted=6 facts=6 alerts=2 incidents=1`: the two elevated sensitive commands create two `sensitive_command_execution` alerts (one `trigger` evidence link each) and group into one high-severity `execution` incident for `edge-01`/`andresl` with risk score `65`. The explorer's code filter includes the `1001`, `1002`, `1003` and `1004` checkboxes (plus Windows `4624`/`4625`).

## Verification status and limits

- Unit tests cover message parsing, `invalid user` handling, byte-array messages, deterministic UUIDs, malformed records, NDJSON parsing, fake-`journalctl` tail/resume behavior, stale cursor detection, error-to-gap-reason mapping and gap deduplication/resolution. Sudo parser tests cover successful commands with arguments/spaces, `NOTTY` and extra metadata segments, denial variants, quoted executables and prefixes, ignored non-command/PAM/malformed messages, normalization to process events, deterministic IDs and validation, and the three queried identifiers (`sshd`, `sshd-session`, `sudo`). Health unit tests cover exact boundary behavior, disabled thresholds, both-reasons ordering, fake global queries without identifier filters, missing coverage/silence, health command/parse error propagation and health-gap deduplication/independence from poll and stale-bookmark gaps.
- The Linux integration test `apps/agent/tests/linux_agent.rs` runs the compiled `sentinel-agent` binary with `--once --journalctl <fake script>` (and one continuous interval test) and checks the resulting SQLite database: six admitted SSH facts (five failures plus one success), one critical alert and incident, persisted bookmark resume, stale-bookmark recovery with a new generation and `stale_bookmark` gap, a failing journal recording `journal_unavailable` with a new `source_state` then recovering on a later run (gap resolved, facts admitted), healthy journal with no health gaps, `journal_coverage_low` opening and resolving when history returns, `journal_silence` deduplicating and resolving on new entries, disabled health checks avoiding health queries/gaps, and health probes respecting the interval in continuous mode.
- `sentinel-agent --once` was smoke-tested on CachyOS with a readable journal; `sshd` was inactive there, so the batch was empty.
- The systemd units are provided but clean-host install/restore and `systemd-analyze verify` on a live host are not yet part of CI.
- Not covered yet: journal rotation/retention/vacuum exercised on a live sshd host (including real journald retention and silence transitions), non-systemd `auth.log` tailing, non-OpenSSH SSH daemons, and process telemetry outside sudo command messages (no auditd, eBPF, raw process start/exit or protected-file write collection).
