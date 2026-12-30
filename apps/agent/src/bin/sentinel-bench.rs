//! Reproducible local-profile spool benchmark.
//!
//! Usage:
//!   sentinel-bench --database bench.db --events 10000 --query-iterations 200 --json
//!
//! Seeds a fresh SQLite spool with deterministic synthetic authentication
//! events through `Store::admit`, then measures admission throughput, query
//! latency, database bytes and health counters. It never reuses an existing
//! database file.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use sentinel_agent_core::{Admission, EventCursor, EventQuery, Store};
use sentinel_protocol::model::HostOs;
use sentinel_protocol::{
    EventCategory, EventFields, EventKind, HostFields, LogonType, NormalizedEvent, OsType, Outcome,
    SentinelFields, SourceFields, UserFields, PARSER_VERSION, SCHEMA_VERSION,
};
use serde_json::json;

const DEFAULT_DATABASE: &str = "sentinel-bench.db";
const DEFAULT_EVENTS: usize = 10_000;
const DEFAULT_QUERY_ITERATIONS: usize = 200;
const MAX_EVENTS: usize = 200_000;
const MAX_QUERY_ITERATIONS: usize = 1_000_000;
const GENERATION: &str = "bench-local-1";

const HOSTS: [(&str, OsType); 8] = [
    ("WIN-FIN-01", OsType::Windows),
    ("WIN-HR-02", OsType::Windows),
    ("WIN-DEV-03", OsType::Windows),
    ("WIN-OPS-04", OsType::Windows),
    ("edge-01", OsType::Linux),
    ("edge-02", OsType::Linux),
    ("build-01", OsType::Linux),
    ("lab-01", OsType::Linux),
];

const ACCOUNTS: [&str; 16] = [
    "alice",
    "bob",
    "carol",
    "dave",
    "erin",
    "frank",
    "grace",
    "heidi",
    "ivan",
    "judy",
    "ops",
    "svc-backup",
    "svc-web",
    "deploy",
    "usuario",
    "j.doe",
];

const SOURCE_IPS: [&str; 8] = [
    "192.0.2.10",
    "192.0.2.14",
    "192.0.2.25",
    "198.51.100.7",
    "198.51.100.20",
    "203.0.113.9",
    "203.0.113.45",
    "203.0.113.77",
];

#[derive(Debug, Clone, PartialEq, Eq)]
struct Options {
    database: PathBuf,
    events: usize,
    query_iterations: usize,
    json: bool,
}

fn usage() -> String {
    format!(
        "usage: sentinel-bench [--database FILE] [--events N] [--query-iterations N] [--json] [--help] [--version]\n\
         \n\
         --database defaults to {DEFAULT_DATABASE} and must not already exist; the tool fails\n\
         instead of mixing benchmark data into an existing spool.\n\
         --events defaults to {DEFAULT_EVENTS} (1..={MAX_EVENTS}) and controls how many\n\
         deterministic synthetic Windows 4624/4625 and Linux 1001/1002 records are admitted.\n\
         --query-iterations defaults to {DEFAULT_QUERY_ITERATIONS} (1..={MAX_QUERY_ITERATIONS})\n\
         and controls how many filtered explorer queries are timed for p50/p95 latency.\n\
         --json prints one compact JSON summary line and nothing else on stdout.\n\
         -h, --help prints this help to stdout and exits.\n\
         -V, --version prints the version to stdout and exits.\n\
         \n\
         Admission and query timings are local measurements only; they do not validate\n\
         Windows Event Log collection, fleet ingestion or server budgets."
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Parsed {
    Run(Options),
    Help,
    Version,
}

fn parse_positive(value: &str, flag: &str, max: usize) -> Result<usize, String> {
    let parsed = value
        .parse::<usize>()
        .map_err(|_| format!("{flag} must be a positive integer, got {value}"))?;
    if parsed == 0 || parsed > max {
        return Err(format!("{flag} must be between 1 and {max}, got {parsed}"));
    }
    Ok(parsed)
}

fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Parsed, String> {
    let mut database = PathBuf::from(DEFAULT_DATABASE);
    let mut events = DEFAULT_EVENTS;
    let mut query_iterations = DEFAULT_QUERY_ITERATIONS;
    let mut json = false;
    let mut args = args.into_iter();
    while let Some(argument) = args.next() {
        match argument.as_str() {
            "--database" => {
                let value = args.next().ok_or("--database needs a value")?;
                if value.is_empty() {
                    return Err("--database needs a non-empty path".to_string());
                }
                database = PathBuf::from(value);
            }
            "--events" => {
                let value = args.next().ok_or("--events needs a value")?;
                events = parse_positive(&value, "--events", MAX_EVENTS)?;
            }
            "--query-iterations" => {
                let value = args.next().ok_or("--query-iterations needs a value")?;
                query_iterations =
                    parse_positive(&value, "--query-iterations", MAX_QUERY_ITERATIONS)?;
            }
            "--json" => json = true,
            "--help" | "-h" => return Ok(Parsed::Help),
            "--version" | "-V" => return Ok(Parsed::Version),
            other => return Err(format!("unknown option {other}")),
        }
    }
    Ok(Parsed::Run(Options {
        database,
        events,
        query_iterations,
        json,
    }))
}

/// SplitMix64: tiny fixed-seed PRNG so synthetic input is reproducible across
/// platforms and Rust versions without adding a dependency.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut value = self.0;
        value = (value ^ (value >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        value ^ (value >> 31)
    }
}

struct GeneratedEvent {
    event: NormalizedEvent,
    raw: String,
    received_at: DateTime<Utc>,
}

struct SyntheticGenerator {
    count: usize,
    index: usize,
    start: DateTime<Utc>,
    span_ms: i64,
    key_count: usize,
    rng: Rng,
}

impl SyntheticGenerator {
    const SEED: u64 = 0x5EED_BEEF_1234_5678;

    fn new(count: usize, now: DateTime<Utc>) -> Self {
        let start = now - Duration::hours(24) + Duration::seconds(60);
        let end = now - Duration::seconds(60);
        let span_ms = (end - start).num_milliseconds();
        // Same (host, account, source IP) key repeats only after key_count
        // events. With key_count >= count/240 and a 24-hour span, repeats are
        // at least six minutes apart, so the five-minute auth burst rules
        // never fire on normal benchmark data.
        let key_count = count.div_ceil(240).max(64);
        Self {
            count,
            index: 0,
            start,
            span_ms,
            key_count,
            rng: Rng::new(Self::SEED),
        }
    }

    fn occurred_at(&self, index: usize) -> DateTime<Utc> {
        if self.count <= 1 {
            return self.start;
        }
        let offset_ms = (index as i64 * self.span_ms) / (self.count as i64 - 1);
        self.start + Duration::milliseconds(offset_ms)
    }

    fn next_event(&mut self) -> Option<GeneratedEvent> {
        if self.index >= self.count {
            return None;
        }
        let index = self.index;
        self.index += 1;

        let key_index = index % self.key_count;
        let host_index = key_index % HOSTS.len();
        let account_index = (key_index / HOSTS.len()) % ACCOUNTS.len();
        let ip_index = (key_index / (HOSTS.len() * ACCOUNTS.len())) % SOURCE_IPS.len();

        let (host, os_type) = HOSTS[host_index];
        let account = ACCOUNTS[account_index];
        let ip = SOURCE_IPS[ip_index];
        let is_windows = os_type == OsType::Windows;

        let failure = self.rng.next_u64() % 100 < 15;
        let logon_type = if is_windows {
            match self.rng.next_u64() % 5 {
                0 => LogonType::INTERACTIVE,
                1 => LogonType::NETWORK,
                2 => LogonType::SERVICE,
                3 => LogonType::BATCH,
                _ => LogonType::REMOTE_INTERACTIVE,
            }
        } else {
            LogonType::NETWORK
        };
        let received_delay_ms = 150 + (self.rng.next_u64() % 700) as i64;
        let port = 32768 + (self.rng.next_u64() % 28000) as u32;
        let occurred = self.occurred_at(index);
        let received_at = occurred + Duration::milliseconds(received_delay_ms);
        let record_id = (1000 + index).to_string();

        let (code, outcome) = match (is_windows, failure) {
            (true, false) => ("4624", Outcome::Success),
            (true, true) => ("4625", Outcome::Failure),
            (false, false) => ("1001", Outcome::Success),
            (false, true) => ("1002", Outcome::Failure),
        };
        let event_id = format!("00000000-0000-4000-8000-{:012x}", index + 1)
            .parse()
            .expect("synthetic event id is a valid UUID");

        let user_id = if is_windows {
            format!("S-1-5-21-100-200-300-{}", 1000 + account_index)
        } else {
            format!("{}", 1000 + account_index)
        };
        let identifier = if index.is_multiple_of(4) {
            "sshd-session"
        } else {
            "sshd"
        };
        let (source_name, provider) = if is_windows {
            ("windows.security", "Microsoft-Windows-Security-Auditing")
        } else {
            ("linux.journal", identifier)
        };

        let event = NormalizedEvent {
            schema_version: SCHEMA_VERSION,
            timestamp: occurred,
            event: EventFields {
                id: event_id,
                kind: EventKind::Event,
                category: vec![EventCategory::Authentication],
                code: code.to_string(),
                outcome,
            },
            host: HostFields {
                name: host.to_string(),
                os: HostOs { os_type },
            },
            user: UserFields {
                name: Some(account.to_string()),
                id: Some(user_id.clone()),
            },
            source: SourceFields {
                ip: Some(ip.parse().expect("synthetic IP is valid")),
                logon_type: Some(logon_type),
            },
            process: None,
            file: None,
            sentinel: SentinelFields {
                source: source_name.to_string(),
                provider: provider.to_string(),
                record_id: record_id.clone(),
                source_generation: GENERATION.to_string(),
                parser_version: PARSER_VERSION.to_string(),
            },
        };

        let raw = if is_windows {
            windows_raw(
                occurred, &record_id, host, account, &user_id, ip, port, code, logon_type, index,
            )
        } else {
            linux_raw(
                occurred, &record_id, host, account, ip, port, identifier, failure, index,
            )
        };

        Some(GeneratedEvent {
            event,
            raw,
            received_at,
        })
    }
}

impl Iterator for SyntheticGenerator {
    type Item = GeneratedEvent;

    fn next(&mut self) -> Option<Self::Item> {
        self.next_event()
    }
}

#[allow(clippy::too_many_arguments)]
fn windows_raw(
    occurred: DateTime<Utc>,
    record_id: &str,
    host: &str,
    account: &str,
    user_id: &str,
    ip: &str,
    port: u32,
    code: &str,
    logon_type: LogonType,
    index: usize,
) -> String {
    let time = occurred.to_rfc3339_opts(SecondsFormat::Millis, true);
    let logon_id = 0x10_000u64 + index as u64;
    format!(
        "<Event xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\">\
         <System><Provider Name=\"Microsoft-Windows-Security-Auditing\" \
         Guid=\"{{54849625-5478-4994-a5ba-3e3b0328c30d}}\"/>\
         <EventID>{code}</EventID><Version>0</Version><Level>0</Level>\
         <Task>12544</Task><Opcode>0</Opcode><Keywords>0x8020000000000000</Keywords>\
         <TimeCreated SystemTime=\"{time}\"/><EventRecordID>{record_id}</EventRecordID>\
         <Correlation ActivityID=\"{{00000000-0000-0000-0000-000000000000}}\"/>\
         <Execution ProcessID=\"4\" ThreadID=\"8\"/><Channel>Security</Channel>\
         <Computer>{host}</Computer><Security/></System>\
         <EventData><Data Name=\"SubjectUserSid\">{user_id}</Data>\
         <Data Name=\"SubjectUserName\">{host}$</Data>\
         <Data Name=\"TargetUserName\">{account}</Data>\
         <Data Name=\"TargetDomainName\">LAB</Data>\
         <Data Name=\"TargetLogonId\">0x{logon_id:x}</Data>\
         <Data Name=\"LogonType\">{logon_type}</Data>\
         <Data Name=\"IpAddress\">{ip}</Data><Data Name=\"IpPort\">{port}</Data>\
         <Data Name=\"WorkstationName\">{host}</Data>\
         <Data Name=\"LogonProcessName\">Kerberos</Data>\
         <Data Name=\"AuthenticationPackageName\">Kerberos</Data>\
         <Data Name=\"ProcessName\">-</Data></EventData></Event>"
    )
}

#[allow(clippy::too_many_arguments)]
fn linux_raw(
    occurred: DateTime<Utc>,
    record_id: &str,
    host: &str,
    account: &str,
    ip: &str,
    port: u32,
    identifier: &str,
    failure: bool,
    index: usize,
) -> String {
    let message = if failure {
        format!("Failed password for {account} from {ip} port {port} ssh2")
    } else {
        format!("Accepted publickey for {account} from {ip} port {port} ssh2")
    };
    let pid = 2000 + (index % 500);
    let realtime = occurred.timestamp_micros();
    json!({
        "__CURSOR": format!("s=bench;i={record_id};b=bench"),
        "__REALTIME_TIMESTAMP": realtime.to_string(),
        "_HOSTNAME": host,
        "SYSLOG_IDENTIFIER": identifier,
        "_PID": pid.to_string(),
        "_UID": "0",
        "_GID": "0",
        "_COMM": "sshd",
        "_TRANSPORT": "journal",
        "PRIORITY": "6",
        "_BOOT_ID": "bench-boot",
        "_MACHINE_ID": "bench-machine",
        "_SYSTEMD_UNIT": "ssh.service",
        "_SYSTEMD_SLICE": "system.slice",
        "_SYSTEMD_CGROUP": "/system.slice/ssh.service",
        "_SYSTEMD_INVOCATION_ID": "bench-invocation",
        "_AUDIT_SESSION": "12",
        "_AUDIT_LOGINUID": "0",
        "_CAP_EFFECTIVE": "1ffffffffff",
        "_SOURCE_REALTIME_TIMESTAMP": realtime.to_string(),
        "_SOURCE_MONOTONIC_TIMESTAMP": realtime.to_string(),
        "MESSAGE": message,
    })
    .to_string()
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct Summary {
    events: usize,
    admit_ms: f64,
    events_per_second: f64,
    query_iterations: usize,
    query_p50_ms: f64,
    query_p95_ms: f64,
    db_bytes: u64,
    fact_count: i64,
    raw_bytes: i64,
    open_gaps: i64,
    alerts: usize,
    incidents: usize,
}

impl Summary {
    fn to_json(self) -> serde_json::Value {
        json!({
            "events": self.events,
            "admit_ms": self.admit_ms,
            "events_per_second": self.events_per_second,
            "query_iterations": self.query_iterations,
            "query_p50_ms": self.query_p50_ms,
            "query_p95_ms": self.query_p95_ms,
            "db_bytes": self.db_bytes,
            "fact_count": self.fact_count,
            "raw_bytes": self.raw_bytes,
            "open_gaps": self.open_gaps,
            "alerts": self.alerts,
            "incidents": self.incidents,
        })
    }

    fn print_human(self) {
        println!("events: {}", self.events);
        println!("admit_ms: {:.3}", self.admit_ms);
        println!("events_per_second: {:.1}", self.events_per_second);
        println!("query_iterations: {}", self.query_iterations);
        println!("query_p50_ms: {:.3}", self.query_p50_ms);
        println!("query_p95_ms: {:.3}", self.query_p95_ms);
        println!("db_bytes: {}", self.db_bytes);
        println!("fact_count: {}", self.fact_count);
        println!("raw_bytes: {}", self.raw_bytes);
        println!("open_gaps: {}", self.open_gaps);
        println!("alerts: {}", self.alerts);
        println!("incidents: {}", self.incidents);
    }
}

fn round_to(value: f64, decimals: i32) -> f64 {
    let scale = 10_f64.powi(decimals);
    (value * scale).round() / scale
}

fn percentile(sorted: &[f64], percentile: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let rank = ((percentile / 100.0) * sorted.len() as f64).ceil() as usize;
    let index = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted[index]
}

fn query_latencies(
    store: &Store,
    iterations: usize,
    now: DateTime<Utc>,
) -> Result<Vec<f64>, String> {
    let mut latencies = Vec::with_capacity(iterations);
    let mut page_cursor: Option<EventCursor> = None;
    for iteration in 0..iterations {
        let mut query = EventQuery::default();
        match iteration % 6 {
            0 => query.account = Some("alice".to_string()),
            1 => {
                query.codes = vec!["4625".to_string(), "1002".to_string()];
                query.outcome = Some("failure".to_string());
            }
            2 => query.source_ip = Some("203.0.113.45".to_string()),
            3 => query.occurred_from = Some(now - Duration::hours(6)),
            4 => {}
            _ => {
                query.account = Some("bob".to_string());
                query.cursor = page_cursor.clone();
            }
        }
        let start = Instant::now();
        let page = store
            .query_events(&query)
            .map_err(|error| format!("query failed: {error}"))?;
        latencies.push(start.elapsed().as_secs_f64() * 1000.0);
        if iteration % 6 == 5 {
            page_cursor = page.next_cursor;
        }
    }
    Ok(latencies)
}

fn path_with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

/// Total SQLite footprint on disk: main file plus WAL and shared-memory files
/// when they exist.
fn database_bytes(path: &Path) -> u64 {
    [
        path.to_path_buf(),
        path_with_suffix(path, "-wal"),
        path_with_suffix(path, "-shm"),
    ]
    .iter()
    .filter_map(|candidate| fs::metadata(candidate).ok())
    .map(|metadata| metadata.len())
    .sum()
}

fn ensure_fresh_database(path: &Path) -> Result<(), String> {
    if path.exists() {
        return Err(format!(
            "database already exists: {}; pass a fresh path",
            path.display()
        ));
    }
    Ok(())
}

fn run_benchmark(options: &Options) -> Result<Summary, String> {
    ensure_fresh_database(&options.database)?;
    let now = Utc::now();
    let mut store = Store::open(&options.database)
        .map_err(|error| format!("cannot open {}: {error}", options.database.display()))?;

    let mut generator = SyntheticGenerator::new(options.events, now);
    let admit_start = Instant::now();
    let mut admitted = 0usize;
    for generated in generator.by_ref() {
        match store
            .admit(&generated.event, &generated.raw, generated.received_at)
            .map_err(|error| format!("admission failed: {error}"))?
        {
            Admission::Inserted => admitted += 1,
            Admission::Duplicate => {
                return Err(format!(
                    "unexpected duplicate record {}",
                    generated.event.sentinel.record_id
                ));
            }
            Admission::Conflict => {
                return Err(format!(
                    "unexpected conflicting record {}",
                    generated.event.sentinel.record_id
                ));
            }
        }
    }
    if admitted != options.events {
        return Err(format!(
            "admitted {admitted} events; expected {}",
            options.events
        ));
    }
    let admit_seconds = admit_start.elapsed().as_secs_f64();
    let admit_ms = admit_seconds * 1000.0;
    let events_per_second = if admit_seconds > 0.0 {
        admitted as f64 / admit_seconds
    } else {
        0.0
    };

    let health = store
        .health()
        .map_err(|error| format!("cannot read health: {error}"))?;
    let alerts = store
        .alerts(None, 200)
        .map_err(|error| format!("cannot read alerts: {error}"))?;
    let incidents = store
        .incidents(200)
        .map_err(|error| format!("cannot read incidents: {error}"))?;

    let mut latencies = query_latencies(&store, options.query_iterations, now)?;
    latencies.sort_by(|left, right| left.partial_cmp(right).unwrap_or(std::cmp::Ordering::Equal));
    let query_p50_ms = percentile(&latencies, 50.0);
    let query_p95_ms = percentile(&latencies, 95.0);

    drop(store);
    let db_bytes = database_bytes(&options.database);

    Ok(Summary {
        events: admitted,
        admit_ms: round_to(admit_ms, 3),
        events_per_second: round_to(events_per_second, 1),
        query_iterations: options.query_iterations,
        query_p50_ms: round_to(query_p50_ms, 3),
        query_p95_ms: round_to(query_p95_ms, 3),
        db_bytes,
        fact_count: health.fact_count,
        raw_bytes: health.raw_bytes,
        open_gaps: health.open_gaps,
        alerts: alerts.len(),
        incidents: incidents.len(),
    })
}

fn main() -> ExitCode {
    let options = match parse_args(env::args().skip(1)) {
        Ok(Parsed::Run(options)) => options,
        Ok(Parsed::Help) => {
            print!("{}", usage());
            return ExitCode::SUCCESS;
        }
        Ok(Parsed::Version) => {
            println!("sentinel-bench {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Err(message) => {
            eprintln!("sentinel-bench: {message}");
            eprint!("{}", usage());
            return ExitCode::FAILURE;
        }
    };

    match run_benchmark(&options) {
        Ok(summary) => {
            if options.json {
                println!("{}", summary.to_json());
            } else {
                summary.print_human();
            }
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("sentinel-bench: {message}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| value.to_string()).collect()
    }

    fn run_options(values: &[&str]) -> Result<Options, String> {
        match parse_args(args(values))? {
            Parsed::Run(options) => Ok(options),
            other => Err(format!("expected run options, got {other:?}")),
        }
    }

    #[test]
    fn defaults_are_local_and_bounded() {
        let options = run_options(&[]).unwrap();
        assert_eq!(options.database, PathBuf::from("sentinel-bench.db"));
        assert_eq!(options.events, 10_000);
        assert_eq!(options.query_iterations, 200);
        assert!(!options.json);
    }

    #[test]
    fn parses_custom_options() {
        let options = run_options(&[
            "--database",
            "custom.db",
            "--events",
            "100",
            "--query-iterations",
            "5",
            "--json",
        ])
        .unwrap();
        assert_eq!(options.database, PathBuf::from("custom.db"));
        assert_eq!(options.events, 100);
        assert_eq!(options.query_iterations, 5);
        assert!(options.json);
    }

    #[test]
    fn rejects_invalid_options() {
        assert_eq!(parse_args(args(&["--help"])).unwrap(), Parsed::Help);
        assert_eq!(parse_args(args(&["-h"])).unwrap(), Parsed::Help);
        assert_eq!(parse_args(args(&["--version"])).unwrap(), Parsed::Version);
        assert_eq!(parse_args(args(&["-V"])).unwrap(), Parsed::Version);
        assert!(run_options(&["--database"])
            .unwrap_err()
            .contains("--database"));
        assert!(run_options(&["--events"]).unwrap_err().contains("--events"));
        assert!(run_options(&["--events", "0"])
            .unwrap_err()
            .contains("between 1"));
        assert!(run_options(&["--events", "abc"])
            .unwrap_err()
            .contains("positive integer"));
        assert!(run_options(&["--events", "200001"])
            .unwrap_err()
            .contains("between 1"));
        assert!(run_options(&["--query-iterations", "0"])
            .unwrap_err()
            .contains("--query-iterations"));
        assert!(run_options(&["--json", "--bogus"])
            .unwrap_err()
            .contains("unknown option"));
        assert!(usage().contains("--version"));
        assert!(usage().contains("--help"));
    }

    #[test]
    fn generator_is_deterministic() {
        let now = "2026-12-22T12:00:00Z".parse::<DateTime<Utc>>().unwrap();
        let first: Vec<_> = SyntheticGenerator::new(100, now).collect();
        let second: Vec<_> = SyntheticGenerator::new(100, now).collect();
        assert_eq!(first.len(), 100);
        assert_eq!(second.len(), 100);
        for (left, right) in first.iter().zip(second.iter()) {
            assert_eq!(left.event, right.event);
            assert_eq!(left.raw, right.raw);
            assert_eq!(left.received_at, right.received_at);
        }
    }

    #[test]
    fn generated_events_validate_and_mix_sources() {
        let now = "2026-12-22T12:00:00Z".parse::<DateTime<Utc>>().unwrap();
        let generated: Vec<_> = SyntheticGenerator::new(200, now).collect();
        let mut windows_success = 0;
        let mut windows_failure = 0;
        let mut linux_success = 0;
        let mut linux_failure = 0;
        for item in &generated {
            sentinel_protocol::validate(&item.event).unwrap();
            assert_eq!(item.event.sentinel.source_generation, GENERATION);
            assert!(item.event.timestamp >= now - Duration::hours(24));
            assert!(item.event.timestamp <= now);
            assert!(item.received_at >= item.event.timestamp);
            assert!(item.received_at <= item.event.timestamp + Duration::seconds(1));
            assert!(
                (512..=1200).contains(&item.raw.len()),
                "unexpected raw payload size {}",
                item.raw.len()
            );
            match (
                item.event.host.os.os_type,
                item.event.event.code.as_str(),
                item.event.event.outcome,
            ) {
                (OsType::Windows, "4624", Outcome::Success) => windows_success += 1,
                (OsType::Windows, "4625", Outcome::Failure) => windows_failure += 1,
                (OsType::Linux, "1001", Outcome::Success) => linux_success += 1,
                (OsType::Linux, "1002", Outcome::Failure) => linux_failure += 1,
                other => panic!("unexpected generated event shape: {other:?}"),
            }
        }
        assert!(windows_success > 0);
        assert!(windows_failure > 0);
        assert!(linux_success > 0);
        assert!(linux_failure > 0);
    }

    #[test]
    fn generated_auth_keys_stay_more_than_five_minutes_apart() {
        let now = "2026-12-22T12:00:00Z".parse::<DateTime<Utc>>().unwrap();
        let mut last_seen = std::collections::BTreeMap::new();
        for item in SyntheticGenerator::new(1_000, now) {
            let key = (
                item.event.host.name.clone(),
                item.event.user.name.clone().unwrap_or_default(),
                item.event
                    .source
                    .ip
                    .map(|ip| ip.to_string())
                    .unwrap_or_default(),
            );
            if let Some(previous) = last_seen.insert(key, item.event.timestamp) {
                assert!(
                    item.event.timestamp - previous > Duration::minutes(5),
                    "same auth key repeated inside five minutes"
                );
            }
        }
    }

    #[test]
    fn percentiles_use_nearest_rank() {
        assert_eq!(percentile(&[], 50.0), 0.0);
        assert_eq!(percentile(&[1.0, 2.0, 3.0, 4.0], 50.0), 2.0);
        assert_eq!(percentile(&[1.0, 2.0, 3.0, 4.0], 95.0), 4.0);
        assert_eq!(percentile(&[5.0], 95.0), 5.0);
    }

    #[test]
    fn fresh_database_check_rejects_existing_path() {
        let dir = env::temp_dir().join(format!("sentinel-bench-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("existing.db");
        fs::write(&path, b"x").unwrap();
        let error = ensure_fresh_database(&path).unwrap_err();
        assert!(error.contains("already exists"));
        let missing = dir.join("missing.db");
        assert!(ensure_fresh_database(&missing).is_ok());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn summary_json_has_stable_keys() {
        let summary = Summary {
            events: 10,
            admit_ms: 1.25,
            events_per_second: 8000.0,
            query_iterations: 2,
            query_p50_ms: 0.5,
            query_p95_ms: 0.75,
            db_bytes: 4096,
            fact_count: 10,
            raw_bytes: 7000,
            open_gaps: 0,
            alerts: 0,
            incidents: 0,
        };
        let value = summary.to_json();
        for key in [
            "events",
            "admit_ms",
            "events_per_second",
            "query_iterations",
            "query_p50_ms",
            "query_p95_ms",
            "db_bytes",
            "fact_count",
            "raw_bytes",
            "open_gaps",
            "alerts",
            "incidents",
        ] {
            assert!(value.get(key).is_some(), "missing key {key}");
        }
        assert_eq!(value["events"], 10);
        assert_eq!(value["alerts"], 0);
    }
}
