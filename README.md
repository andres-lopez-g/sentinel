# Sentinel

Sentinel is a self-hosted security information and event management platform for Windows and Linux. The first release helps an analyst answer a concrete question: **which Windows logons succeeded or failed, on which endpoint, and was collection healthy at the time?**

**Status · Phase 1 local profile.** Working today on Linux and Windows builds:

- `crates/protocol` — v1 event model, validation and Windows 4624/4625 XML parser.
- `crates/detection` — versioned rule definitions, authentication burst–success matching and explainable risk scoring.
- `crates/agent-core` — WAL SQLite spool, atomic bookmarks, source generations, gap accounting, retention, filtered keyset queries, alerts, incidents, evidence links, analyst notes/status history and suppressions.
- `crates/windows-source` — Windows Event Log pull subscription and channel health (native Windows code is compiled in Windows CI).
- `crates/linux-source` — systemd journal adapter for OpenSSH `sshd`/`sshd-session` authentication events with cursor bookmarks (`1001` success, `1002` failure).
- `apps/agent` — Windows and Linux collector loops plus the cross-platform `sentinel-replay` demo/fixture tool (`--demo`, `--linux-demo`), `sentinel-backup` online snapshot helper and `sentinel-bench` reproducible local spool benchmark.
- `apps/api` + `apps/web` — loopback HTTP API with bearer-token auth, request IDs, detection/incident workflow and an embedded analyst explorer.
- `packaging/systemd` — hardened systemd units for the Linux collector and loopback API.

Still pending: Windows service packaging and clean-VM privilege/rollover verification, Windows token-file ACL hardening, live Linux service installation verification and live journal rotation/retention behavior on a real sshd host, additional detection families, and measured performance budgets for Windows endpoint cost and the fleet server profile. A local SQLite benchmark baseline is measured in [docs/BENCHMARKS.md](docs/BENCHMARKS.md); it is not a Windows or fleet gate. See [agent operations](docs/AGENT_OPERATIONS.md), [backup and restore](docs/BACKUP_RESTORE.md), [Linux collector](docs/LINUX_COLLECTOR.md), [systemd packaging](packaging/systemd/README.md), [loopback API](docs/LOOPBACK_API.md) and [detection rules](docs/DETECTION_RULES.md) for what the code does today.

## Quick start (synthetic demo)

```bash
# Generate 33 synthetic Windows-shaped logon events for the last ~10 hours.
# Includes a failed burst followed by a success that raises one critical incident.
cargo run -p sentinel-agent --bin sentinel-replay -- --database sentinel.db --demo

# Or 21 synthetic OpenSSH journal events normalized by the Linux parser;
# raises one critical incident for the same burst-then-success pattern
cargo run -p sentinel-agent --bin sentinel-replay -- --database sentinel.db --linux-demo

# Write a consistent online snapshot while the collector/API may be running
cargo run -p sentinel-agent --bin sentinel-backup -- --database sentinel.db --output sentinel-backup.db

# Start the loopback API and embedded explorer; open the printed URL
cargo run -p sentinel-api -- --database sentinel.db
```

The explorer URL contains a one-time token in the URL fragment (`#token=...`), which the UI stores in `sessionStorage`. The API refuses non-loopback bind addresses. The explorer shows collector health, gaps, the detected incident with evidence links, and a triage workflow for notes and status changes. See [docs/LOOPBACK_API.md](docs/LOOPBACK_API.md) for routes, filters, cursor pagination, error format and security details, and [docs/DETECTION_RULES.md](docs/DETECTION_RULES.md) for rule semantics and scoring.

## Verify

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets
python3 tools/check_docs.py
```

| Read first | Decision it supports |
| --- | --- |
| [Project vision](docs/PROJECT_VISION.md) | Audience, release scope and evidence for the portfolio |
| [Local profile](docs/LOCAL_PROFILE.md) | Why the first release has one host and no server |
| [Agent operations](docs/AGENT_OPERATIONS.md) | Current collector CLI, replay tool, identity and channel prerequisites |
| [Backup and restore](docs/BACKUP_RESTORE.md) | Consistent WAL snapshots with `sentinel-backup`, verification, restore and retention |
| [Linux collector](docs/LINUX_COLLECTOR.md) | OpenSSH journal mapping, cursor recovery and Linux run modes |
| [Loopback API](docs/LOOPBACK_API.md) | Implemented local HTTP routes, explorer, auth and retention behavior |
| [Detection rules](docs/DETECTION_RULES.md) | Implemented authentication rule, scoring, incidents, notes, suppressions and limits |
| [Requirements and MVP acceptance](docs/REQUIREMENTS.md) | What a Windows pilot must demonstrate |
| [Architecture](docs/ARCHITECTURE.md) and [technology choices](docs/TECH_STACK.md) | Trust boundaries, delivery and operating costs |
| [Threat model](docs/THREAT_MODEL.md) | Which claims an analyst can trust |
| [Data model](docs/DATA_MODEL.md) and [API contract](docs/API_SPECIFICATION.md) | Event identity, durable receipts and fleet analyst access |
| [Roadmap](docs/ROADMAP.md) | Phase gates from collection to detection and release |
| [Repository structure](docs/REPOSITORY_STRUCTURE.md) | Component boundaries and engineering standards |
| [Local benchmark baseline](docs/BENCHMARKS.md) | Repro harness, measured Linux baseline and limits of local SQLite measurements |
| [Testing strategy](docs/TESTING_STRATEGY.md) | Reproducible evidence and proposed performance budgets |

See [contribution guidelines](CONTRIBUTING.md) and the [MIT license](LICENSE).
