# Agent operations · current increment

This describes what the code in this repository does today, not the final Windows service design. It is deliberately narrower than [LOCAL_PROFILE.md](LOCAL_PROFILE.md).

## Run

```text
sentinel-agent --database sentinel.db --generation local-1 --channel Security --timeout-ms 1000
```

All flags are optional; the values above are the defaults. The process runs until stopped, reads eligible 4624/4625 records from the channel and commits each normalized record with its bookmark in one SQLite transaction.

The service identity must be able to read the Security channel. The documented target is membership in `Event Log Readers` **without** `SeSecurityPrivilege`, which would also allow clearing the log and changing audit policy. That privilege matrix has not yet been verified on a clean VM. The channel should be raised to 256 MB (`wevtutil sl Security /ms:268435456`) before collection; the local database is not the binding limit.

## State and recovery

One SQLite file in WAL mode holds facts (12 months), compressed raw XML (30 days), the channel bookmark, source generation, gaps and a local audit table. `raw` entries are deleted by day and expired facts become daily counts; deletion is recorded and followed by `PRAGMA incremental_vacuum`.

- On first start, subscription begins at the current tail and records that coverage boundary.
- On restart, the persisted bookmark resumes after the last admitted record.
- If the bookmark is rejected, the agent starts a new source generation at the current tail and records `stale_bookmark` with an **unknown** loss count. Record numbers can restart after a channel clear, so they are never treated as globally unique.
- Channel health is degraded below 64 MB of configured size or below 24 hours of coverage; the reason is recorded as a gap and cleared on recovery. A smaller channel or shorter horizon can destroy unread evidence during downtime.

## Synthetic replay

`sentinel-replay` is a cross-platform helper that admits XML fixtures or a generated demo dataset through the same `Store::admit` path as the collector:

```bash
sentinel-replay --database sentinel.db --demo
sentinel-replay --database sentinel.db --generation lab-1 fixture-4624.xml fixture-4625.xml
```

The generated dataset contains 33 events across roughly ten hours, including a five-failure burst inside five minutes followed by a successful logon nine minutes later for the same account and IP. Replay prints `alerts=1 incidents=1`; the match is evaluated in the same transaction as admission, producing one critical incident with six evidence links. It is synthetic demo data, not evidence about a real Windows channel.

## Detection and incident workflow

Admission evaluates the versioned authentication rule (see [DETECTION_RULES.md](DETECTION_RULES.md)) inside the spool transaction. Late failures re-evaluate later successes in their window, duplicate records keep the deterministic alert fingerprint idempotent, and risk components (`base_rule_impact`, corroboration, asset criticality) are stored with severity. Alerts group into incidents by host, account and rule family within a rolling 30-minute gap; a closed incident stays closed. Analyst notes and status transitions (`open -> investigating -> resolved -> closed`, reopen requires a reason) are append-only timeline entries guarded by an expected revision. Time-boxed suppressions are scoped by rule/host/account, audited, and never delete existing evidence. All evaluation and workflow state lives in the same local SQLite file; there is no background worker or central server in the local profile.

## Loopback API and explorer

`sentinel-api --database sentinel.db` opens SQLite and serves an embedded analyst explorer on `127.0.0.1:8787` by default. Non-loopback bind addresses are refused. API routes require a bearer token stored in `<database>.token` with mode `0600` on Unix; the CLI prints a one-time URL with the token in the fragment so the UI can store it in `sessionStorage`. The analyzer can filter by occurrence or receipt window, code, outcome, account, source IP and generation, page with keyset cursors, inspect normalized and raw evidence, review gap records, triage incidents (notes and status transitions) and manage maintenance suppressions. See [LOOPBACK_API.md](LOOPBACK_API.md) for the contract.

## Not implemented yet

Windows service installation and removal, Windows ACL configuration for the token file, clean-VM privilege and rollover verification, backup/restore tooling, Linux journal collection, non-authentication detection rules (sensitive execution, elevation/file changes), advanced telemetry, anomaly scoring, a multi-analyst server identity and measured resource budgets. Native Windows collection has only been compiled and tested in CI here; it still requires the clean-VM privilege and rollover tests described in the [testing strategy](TESTING_STRATEGY.md) before release acceptance.
