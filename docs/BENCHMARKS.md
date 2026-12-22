# Local benchmark baseline

`sentinel-bench` is a reproducible synthetic workload for the single-host local profile. It seeds a fresh SQLite WAL spool through `Store::open` and `Store::admit`, then prints admission throughput, explorer query latency, on-disk size and health counters. This page records what the harness measures, what it does not measure, and one measured Linux baseline.

The local profile is defined in [LOCAL_PROFILE.md](LOCAL_PROFILE.md). The fleet ingestion, latency, recovery and database-growth budgets in [TESTING_STRATEGY.md](TESTING_STRATEGY.md) do not apply to this profile.

## What it measures

The binary is `apps/agent/src/bin/sentinel-bench.rs` in the `sentinel-agent` crate. It always creates a new database and fails if the target path already exists, so benchmark runs cannot mix with collector data.

- **Admission**: `N` events are generated deterministically and admitted one by one through `Store::admit`, the same transactional path the collector uses. Detection rules run inside each admission transaction. The summary reports total admission time, events per second and the number of admitted events.
- **Event generation**: a fixed-seed SplitMix64 PRNG and deterministic key assignment produce a mixture of Windows `4624`/`4625` and Linux OpenSSH `1001`/`1002` normalized events spread over the previous 24 hours. The dataset uses 4 Windows hosts, 4 Linux hosts, 16 accounts, 8 documentation-range IPs, varied logon types, roughly 15% failures, `received_at` 150–850 ms after occurrence, and synthetic raw payloads between 0.5 and 1 KiB (Windows-shaped XML or a `journalctl -o json` line). Each `(host, account, source IP)` authentication key repeats at most once per six minutes, so the five-minute burst rules do not fire on the normal dataset. `alerts` and `incidents` are still reported so an accidental change is visible.
- **Queries**: `M` explorer queries with `limit = 50` rotate across an account filter, failure-code/outcome filter, source-IP filter, six-hour occurrence window, unfiltered page and cursor-paginated account filter. The summary reports nearest-rank p50 and p95 latency in milliseconds.
- **Storage and health**: `db_bytes` is the sum of the main SQLite file and its `-wal` and `-shm` companions when present, measured after the store is closed. `fact_count`, `raw_bytes` (sum of uncompressed raw payload lengths) and `open_gaps` come from `Store::health`. `alerts` and `incidents` come from the stored alert and incident tables.

Machine-readable output is one JSON object on stdout when `--json` is passed:

```json
{"admit_ms":2837.187,"alerts":0,"db_bytes":16486400,"events":10000,"events_per_second":3524.6,"fact_count":10000,"incidents":0,"open_gaps":0,"query_iterations":200,"query_p50_ms":3.239,"query_p95_ms":4.487,"raw_bytes":8987641}
```

Keys are stable: `events`, `admit_ms`, `events_per_second`, `query_iterations`, `query_p50_ms`, `query_p95_ms`, `db_bytes`, `fact_count`, `raw_bytes`, `open_gaps`, `alerts`, `incidents`.

## What it does not measure

- No Windows Event Log channel access, bookmark validation, channel rollover, gap recovery, Security log permissions or real Windows XML parsing.
- No Windows service CPU or private working set, idle baseline, memory peaks or clean-VM installation behavior.
- No central server, fleet ingestion, PostgreSQL, TLS, network latency or concurrent workers; those remain [TESTING_STRATEGY.md](TESTING_STRATEGY.md) scope for a later gate.
- No long-duration retention, compression over a real 30-day raw corpus, `incremental_vacuum`, backup/restore or WAL checkpoint behavior under a live service.
- No concurrency or multi-process contention on one SQLite file.
- It is a benchmark snapshot, not a pass/fail gate. Tests assert JSON shape, counts, validation and invariants, not timing thresholds.

## Local profile budget

[LOCAL_PROFILE.md](LOCAL_PROFILE.md) replaces the server budgets with a per-machine local budget. Its storage model currently treats these as hypotheses to replace with measurements from synthetic Windows 11 fixtures:

- A `fact` row is estimated at about 128 bytes with its index.
- `raw` retention is 30 days; the storage table estimates about 1.5 KiB per record after compression, with the uncompressed XML larger.
- The expected database envelope is 150–400 MB per machine, below 80 MB is unlikely, and 2 GB is the ceiling for the raw year-round case.

Its measurement plan asks for bytes per fact and per raw record against fixtures from at least two Windows 11 builds, and its release gate is a clean VM with the pilot audit policy collecting for 24 hours while the database stays under 50 MB, the service stays under 64 MiB private working set, and a forced channel rollover produces the expected gap count. The Linux benchmark below only exercises the local SQLite schema and synthetic payloads; it does not replace that Windows fixture measurement or the 24-hour clean-VM gate.

## Reproduce and compare

Use `--release` for any number recorded here; debug builds measure unoptimized compression and SQLite paths. Pass a fresh database path, then delete the database and its `-wal`/`-shm` files afterwards:

```bash
cargo run --release -p sentinel-agent --bin sentinel-bench -- \
  --database /tmp/sentinel-bench.db --events 10000 --query-iterations 200 --json
```

Defaults are `--database sentinel-bench.db`, `--events 10000`, `--query-iterations 200` and human-readable output; `--json` prints only the single JSON line. `sentinel-bench --help` prints usage. `--events` accepts 1–200000 and `--query-iterations` accepts 1–1000000. Existing database files are rejected.

To compare commits, keep the CPU, operating system, filesystem, Rust toolchain and event/query counts the same, record the commit hash and run each revision on a fresh database. Do not compare a tmpfs run with a disk-backed run. Run more than once when tracking a change because page cache, background load and filesystem writeback add variance; report the raw output rather than only a chosen best run.

## Measured baseline (2026-12-22, Linux)

This is one snapshot, not a gate or a statistical distribution.

- **CPU**: Intel(R) Core(TM) i7-14700HX, 28 logical CPUs (`nproc` = 28)
- **Memory**: 15 GiB RAM
- **OS**: CachyOS, kernel `Linux 7.3.9-1-cachyos x86_64`
- **Rust**: `rustc 1.100.1 (20ddd0171 2026-11-25)` (Arch Linux `1:1.100.1-2`)
- **Storage**: the documented run used `/tmp/opencode`, which is a `tmpfs` memory-backed filesystem on this machine. `/home` is btrfs on `/dev/nvme0n1p2`; the disk-backed spot check below used `/home`.
- **Harness commit**: `eb250fe` (`feat(agent): add reproducible local spool benchmark harness`), before this documentation commit.

Documented command and observed line:

```bash
cargo run --release -p sentinel-agent --bin sentinel-bench -- \
  --database /tmp/opencode/sentinel-bench-baseline.db --events 10000 --query-iterations 200 --json
```

```json
{"admit_ms":2837.187,"alerts":0,"db_bytes":16486400,"events":10000,"events_per_second":3524.6,"fact_count":10000,"incidents":0,"open_gaps":0,"query_iterations":200,"query_p50_ms":3.239,"query_p95_ms":4.487,"raw_bytes":8987641}
```

The same release binary and arguments with `--database /home/andresl/sentinel-bench-home-check.db` on btrfs produced:

```json
{"admit_ms":19286.416,"alerts":0,"db_bytes":16486400,"events":10000,"events_per_second":518.5,"fact_count":10000,"incidents":0,"open_gaps":0,"query_iterations":200,"query_p50_ms":3.023,"query_p95_ms":4.014,"raw_bytes":8987641}
```

Both temporary databases were removed after measuring.

Interpretation:

- In the tmpfs run, 10,000 admissions took 2,837.187 ms (3,524.6 events/s). The btrfs run took 19,286.416 ms (518.5 events/s). The difference is dominated by SQLite transaction durability on the real filesystem; the memory-backed number should not be read as typical endpoint ingestion rate.
- The spool occupied 16,486,400 bytes (about 16.5 MB) for 10,000 events, roughly 1,649 bytes per event across facts, normalized JSON, indexes, compressed raw payloads and SQLite overhead. `raw_bytes` reports 8,987,641 bytes of uncompressed synthetic raw payload, about 899 bytes per event; this is smaller than the ~1.5 KiB compressed estimate for real Windows XML in [LOCAL_PROFILE.md](LOCAL_PROFILE.md) and is not a replacement measurement.
- `fact_count` matched `events` (10,000), and `open_gaps`, `alerts` and `incidents` were all zero as designed.
- At 10,000 facts, query p50 was 3.239 ms and p95 4.487 ms on tmpfs (3.023 ms and 4.014 ms on btrfs). These cover single-process filtered pages with `limit = 50`, not concurrent analyst traffic.
- This run does not validate 24-hour collection, Windows fixtures, retention deletion, memory use or the local-profile release gate.
