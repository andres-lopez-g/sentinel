//! Synthetic replay tool for local demos and analyst-explorer development.
//!
//! Usage:
//!   sentinel-replay --database sentinel.db --demo
//!   sentinel-replay --database sentinel.db --linux-demo
//!   sentinel-replay --database sentinel.db --generation lab-1 event1.xml event2.xml

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use sentinel_agent_core::{Admission, Store};
use sentinel_linux_source::{normalize_journal_entry, JournalEntry};
use sentinel_protocol::parse_event_xml;
use serde_json::json;

const LOGON_SUCCESS_TEMPLATE: &str =
    include_str!("../../../../crates/protocol/tests/fixtures/4624.xml");
const LOGON_FAILURE_TEMPLATE: &str =
    include_str!("../../../../crates/protocol/tests/fixtures/4625.xml");

const USAGE: &str = "\
usage: sentinel-replay --database FILE [--generation NAME] --demo | --linux-demo | FILE.xml... [--help] [--version]

--database defaults to sentinel.db.
--demo generates a fresh synthetic Windows dataset (successful/failed logons
and a failed-burst-then-success sequence) covering the last few hours.
--linux-demo generates an equivalent synthetic dataset of OpenSSH journal
records normalized through the Linux source parser.
-h, --help     print this help to stdout and exit
-V, --version  print version to stdout and exit";

#[derive(Debug, PartialEq, Eq)]
struct Options {
    database: PathBuf,
    generation: String,
    demo: bool,
    linux_demo: bool,
    files: Vec<PathBuf>,
}

#[derive(Debug, PartialEq, Eq)]
enum Parsed {
    Run(Options),
    Help,
    Version,
}

fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Parsed, String> {
    let mut database = PathBuf::from("sentinel.db");
    let mut generation: Option<String> = None;
    let mut demo = false;
    let mut linux_demo = false;
    let mut files = Vec::new();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--database" => {
                let value = args.next().ok_or("--database needs a value")?;
                database = PathBuf::from(value);
            }
            "--generation" => {
                generation = Some(args.next().ok_or("--generation needs a value")?);
            }
            "--demo" => demo = true,
            "--linux-demo" => linux_demo = true,
            "--help" | "-h" => return Ok(Parsed::Help),
            "--version" | "-V" => return Ok(Parsed::Version),
            other if other.starts_with("--") => return Err(format!("unknown option {other}")),
            path => files.push(PathBuf::from(path)),
        }
    }
    let modes = usize::from(demo) + usize::from(linux_demo) + usize::from(!files.is_empty());
    if modes == 0 {
        return Err("provide --demo, --linux-demo or one or more XML files".to_string());
    }
    if modes > 1 {
        return Err("choose only one of --demo, --linux-demo or XML files".to_string());
    }
    let generation =
        generation.unwrap_or_else(|| format!("demo-{}", Utc::now().timestamp_millis()));
    Ok(Parsed::Run(Options {
        database,
        generation,
        demo,
        linux_demo,
        files,
    }))
}

#[derive(Debug, Clone, Copy)]
enum DemoOutcome {
    Success,
    Failure,
}

struct DemoEvent {
    offset_minutes: i64,
    outcome: DemoOutcome,
    account: &'static str,
    account_id: &'static str,
    logon_type: &'static str,
    ip: &'static str,
}

/// Deterministic scripted dataset relative to `now` so it is always inside
/// the explorer's default time window. Includes a five-failure burst followed
/// by a success for the same account/IP to exercise investigation workflows.
fn demo_script() -> Vec<DemoEvent> {
    let mut events = Vec::new();
    let mut push = |offset: i64,
                    outcome: DemoOutcome,
                    account: &'static str,
                    account_id: &'static str,
                    logon_type: &'static str,
                    ip: &'static str| {
        events.push(DemoEvent {
            offset_minutes: offset,
            outcome,
            account,
            account_id,
            logon_type,
            ip,
        });
    };

    // Normal background activity over the last ~10 hours.
    let success_accounts = [
        ("alice", "S-1-5-21-100-200-300-1001", "2", "192.0.2.14"),
        ("svc-backup", "S-1-5-21-100-200-300-1003", "5", "-"),
        ("admin", "S-1-5-21-100-200-300-500", "10", "198.51.100.7"),
        ("usuario", "S-1-5-21-100-200-300-1004", "2", "192.0.2.15"),
    ];
    let mut minute = 600;
    for (index, _) in (0..24).enumerate() {
        let (account, sid, logon, ip) = success_accounts[index % success_accounts.len()];
        push(minute, DemoOutcome::Success, account, sid, logon, ip);
        minute -= 17 + (index as i64 % 7) * 3;
    }

    // Occasional isolated failures by other users.
    push(232, DemoOutcome::Failure, "guest", "-", "3", "-");
    push(
        141,
        DemoOutcome::Failure,
        "usuario",
        "S-1-5-21-100-200-300-1004",
        "10",
        "203.0.113.9",
    );

    // Attack-like sequence: five failures in five minutes then a success
    // within ten minutes from one IP for the same account.
    for step in 0..5 {
        push(
            62 - step,
            DemoOutcome::Failure,
            "j.doe",
            "S-1-5-21-100-200-300-1002",
            "3",
            "203.0.113.45",
        );
    }
    push(
        49,
        DemoOutcome::Success,
        "j.doe",
        "S-1-5-21-100-200-300-1002",
        "3",
        "203.0.113.45",
    );

    // A recent normal interactive logon.
    push(
        5,
        DemoOutcome::Success,
        "alice",
        "S-1-5-21-100-200-300-1001",
        "2",
        "192.0.2.14",
    );
    events.sort_by_key(|event| event.offset_minutes);
    events
}

fn render_xml(
    template: &str,
    record_id: u64,
    occurred: DateTime<Utc>,
    event: &DemoEvent,
) -> String {
    let time = occurred.to_rfc3339_opts(SecondsFormat::Millis, true);
    template
        .replace(
            "<EventRecordID>1729</EventRecordID>",
            &format!("<EventRecordID>{record_id}</EventRecordID>"),
        )
        .replace(
            "<EventRecordID>1730</EventRecordID>",
            &format!("<EventRecordID>{record_id}</EventRecordID>"),
        )
        .replace("2026-01-10T15:04:05.123456700Z", &time)
        .replace("2026-01-10T15:06:11.5000000Z", &time)
        .replace("sample-user", event.account)
        .replace("bad-user", event.account)
        .replace("S-1-5-21-100-200-300-1001", event.account_id)
        .replace("S-1-5-21-100-200-300-1002", event.account_id)
        .replace(
            "<Data Name=\"LogonType\">2</Data>",
            &format!("<Data Name=\"LogonType\">{}</Data>", event.logon_type),
        )
        .replace(
            "<Data Name=\"LogonType\">3</Data>",
            &format!("<Data Name=\"LogonType\">{}</Data>", event.logon_type),
        )
        .replace("192.0.2.14", event.ip)
        .replace(
            "<Data Name=\"IpAddress\">-</Data>",
            &format!("<Data Name=\"IpAddress\">{}</Data>", event.ip),
        )
}

fn demo_events(now: DateTime<Utc>, generation: &str) -> Vec<(String, DateTime<Utc>)> {
    demo_script()
        .into_iter()
        .enumerate()
        .map(|(index, event)| {
            let template = match event.outcome {
                DemoOutcome::Success => LOGON_SUCCESS_TEMPLATE,
                DemoOutcome::Failure => LOGON_FAILURE_TEMPLATE,
            };
            let record_id = 4000 + index as u64;
            let occurred = now - Duration::minutes(event.offset_minutes);
            let xml = render_xml(template, record_id, occurred, &event);
            // Validate every generated record before handing it to the store.
            parse_event_xml(&xml, generation).expect("demo fixture must parse");
            let received = occurred + Duration::milliseconds(250 + index as i64);
            (xml, received)
        })
        .collect()
}

#[derive(Debug, Clone, Copy)]
struct LinuxDemoEvent {
    offset_minutes: i64,
    success: bool,
    user: &'static str,
    ip: &'static str,
    method: &'static str,
    invalid_user: bool,
}

/// Deterministic OpenSSH journal script relative to `now`. Mirrors the
/// Windows demo's five-failure burst followed by a success for `j.doe`.
fn linux_demo_script() -> Vec<LinuxDemoEvent> {
    let mut events = Vec::new();
    let background = [
        ("alice", "203.0.113.10", "publickey", false),
        ("deploy", "198.51.100.20", "publickey", false),
        ("usuario", "203.0.113.11", "password", false),
    ];
    let mut minute = 600;
    for (index, _) in (0..12).enumerate() {
        let (user, ip, method, invalid_user) = background[index % background.len()];
        events.push(LinuxDemoEvent {
            offset_minutes: minute,
            success: true,
            user,
            ip,
            method,
            invalid_user,
        });
        minute -= 41 + (index as i64 % 3) * 13;
    }

    events.push(LinuxDemoEvent {
        offset_minutes: 232,
        success: false,
        user: "root",
        ip: "198.51.100.7",
        method: "password",
        invalid_user: true,
    });
    events.push(LinuxDemoEvent {
        offset_minutes: 141,
        success: false,
        user: "deploy",
        ip: "203.0.113.9",
        method: "publickey",
        invalid_user: false,
    });

    for step in 0..5 {
        events.push(LinuxDemoEvent {
            offset_minutes: 62 - step,
            success: false,
            user: "j.doe",
            ip: "203.0.113.45",
            method: "password",
            invalid_user: false,
        });
    }
    events.push(LinuxDemoEvent {
        offset_minutes: 49,
        success: true,
        user: "j.doe",
        ip: "203.0.113.45",
        method: "password",
        invalid_user: false,
    });
    events.push(LinuxDemoEvent {
        offset_minutes: 5,
        success: true,
        user: "alice",
        ip: "203.0.113.10",
        method: "publickey",
        invalid_user: false,
    });

    events.sort_by_key(|event| event.offset_minutes);
    events
}

fn linux_demo_entries(now: DateTime<Utc>, generation: &str) -> Vec<(JournalEntry, DateTime<Utc>)> {
    linux_demo_script()
        .into_iter()
        .enumerate()
        .map(|(index, event)| {
            let occurred = now - Duration::minutes(event.offset_minutes);
            let port = 40000 + index;
            let message = if event.success {
                format!(
                    "Accepted {} for {} from {} port {port} ssh2",
                    event.method, event.user, event.ip
                )
            } else if event.invalid_user {
                format!(
                    "Failed {} for invalid user {} from {} port {port} ssh2",
                    event.method, event.user, event.ip
                )
            } else {
                format!(
                    "Failed {} for {} from {} port {port} ssh2",
                    event.method, event.user, event.ip
                )
            };
            let sequence = 7000 + index;
            let entry = JournalEntry {
                cursor: format!("s=demo;i={sequence};b=demo"),
                realtime_timestamp: occurred.timestamp_micros().to_string(),
                hostname: Some("edge-01".to_string()),
                identifier: Some(
                    if index % 4 == 0 {
                        "sshd-session"
                    } else {
                        "sshd"
                    }
                    .to_string(),
                ),
                message: Some(json!(message)),
                boot_id: Some("demo-boot".to_string()),
                seqnum: Some(sequence.to_string()),
                pid: Some((1000 + index).to_string()),
            };
            let parsed = normalize_journal_entry(&entry, generation)
                .expect("linux demo fixture must parse")
                .expect("linux demo fixture must be an auth event");
            let _ = parsed;
            let received = occurred + Duration::milliseconds(180 + index as i64);
            (entry, received)
        })
        .collect()
}

fn main() -> ExitCode {
    let options = match parse_args(env::args().skip(1)) {
        Ok(Parsed::Run(options)) => options,
        Ok(Parsed::Help) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Ok(Parsed::Version) => {
            println!("sentinel-replay {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Err(message) => {
            eprintln!("sentinel-replay: {message}");
            eprintln!("{USAGE}");
            return ExitCode::FAILURE;
        }
    };
    let mut store = match Store::open(&options.database) {
        Ok(store) => store,
        Err(error) => {
            eprintln!("cannot open {}: {error}", options.database.display());
            return ExitCode::FAILURE;
        }
    };

    let mut admitted = 0usize;
    let mut duplicates = 0usize;
    let mut conflicts = 0usize;
    let mut failed = 0usize;

    if options.demo {
        let now = Utc::now();
        for (xml, received) in demo_events(now, &options.generation) {
            let event = match parse_event_xml(&xml, &options.generation) {
                Ok(event) => event,
                Err(error) => {
                    eprintln!("cannot parse generated demo record: {error}");
                    failed += 1;
                    continue;
                }
            };
            match store.admit(&event, &xml, received) {
                Ok(Admission::Inserted) => admitted += 1,
                Ok(Admission::Duplicate) => duplicates += 1,
                Ok(Admission::Conflict) => conflicts += 1,
                Err(error) => {
                    eprintln!("cannot admit demo record: {error}");
                    failed += 1;
                }
            }
        }
    } else if options.linux_demo {
        let now = Utc::now();
        for (entry, received) in linux_demo_entries(now, &options.generation) {
            let raw = match serde_json::to_string(&entry) {
                Ok(raw) => raw,
                Err(error) => {
                    eprintln!("cannot serialize generated demo record: {error}");
                    failed += 1;
                    continue;
                }
            };
            let event = match normalize_journal_entry(&entry, &options.generation) {
                Ok(Some(event)) => event,
                Ok(None) => continue,
                Err(error) => {
                    eprintln!("cannot normalize generated demo record: {error}");
                    failed += 1;
                    continue;
                }
            };
            match store.admit(&event, &raw, received) {
                Ok(Admission::Inserted) => admitted += 1,
                Ok(Admission::Duplicate) => duplicates += 1,
                Ok(Admission::Conflict) => conflicts += 1,
                Err(error) => {
                    eprintln!("cannot admit demo record: {error}");
                    failed += 1;
                }
            }
        }
    } else {
        for path in &options.files {
            let xml = match fs::read_to_string(path) {
                Ok(xml) => xml,
                Err(error) => {
                    eprintln!("cannot read {}: {error}", path.display());
                    failed += 1;
                    continue;
                }
            };
            let event = match parse_event_xml(&xml, &options.generation) {
                Ok(event) => event,
                Err(error) => {
                    eprintln!("cannot parse {}: {error}", path.display());
                    failed += 1;
                    continue;
                }
            };
            match store.admit(&event, &xml, Utc::now()) {
                Ok(Admission::Inserted) => admitted += 1,
                Ok(Admission::Duplicate) => duplicates += 1,
                Ok(Admission::Conflict) => conflicts += 1,
                Err(error) => {
                    eprintln!("cannot admit {}: {error}", path.display());
                    failed += 1;
                }
            }
        }
    }

    match store.health() {
        Ok(health) => {
            let alerts = store
                .alerts(None, 200)
                .map(|items| items.len())
                .unwrap_or(0);
            let incidents = store.incidents(200).map(|items| items.len()).unwrap_or(0);
            println!(
                "generation={} admitted={} duplicates={} conflicts={} failed={} facts={} open_gaps={} alerts={} incidents={}",
                health.generation,
                admitted,
                duplicates,
                conflicts,
                failed,
                health.fact_count,
                health.open_gaps,
                alerts,
                incidents
            );
        }
        Err(error) => eprintln!("cannot read health: {error}"),
    }
    if failed > 0 {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| value.to_string()).collect()
    }

    #[test]
    fn cli_parses_help_version_and_replay_modes() {
        assert_eq!(parse_args(args(&["--help"])).unwrap(), Parsed::Help);
        assert_eq!(parse_args(args(&["-h"])).unwrap(), Parsed::Help);
        assert_eq!(parse_args(args(&["--version"])).unwrap(), Parsed::Version);
        assert_eq!(parse_args(args(&["-V"])).unwrap(), Parsed::Version);

        let Parsed::Run(options) = parse_args(args(&[
            "--database",
            "demo.db",
            "--generation",
            "lab-2",
            "--linux-demo",
        ]))
        .unwrap() else {
            panic!("expected run options");
        };
        assert_eq!(options.database, PathBuf::from("demo.db"));
        assert_eq!(options.generation, "lab-2");
        assert!(options.linux_demo);
        assert!(!options.demo);

        assert!(parse_args(args(&[]))
            .unwrap_err()
            .contains("provide --demo"));
        assert!(parse_args(args(&["--demo", "--linux-demo"]))
            .unwrap_err()
            .contains("choose only one"));
        assert!(parse_args(args(&["--bogus"]))
            .unwrap_err()
            .contains("unknown option"));
        assert!(USAGE.contains("--version"));
        assert!(USAGE.contains("--help"));
    }

    #[test]
    fn demo_dataset_parses_and_contains_investigation_sequence() {
        let now = "2026-12-22T12:00:00Z".parse::<DateTime<Utc>>().unwrap();
        let generated = demo_events(now, "demo-test");
        assert!(generated.len() >= 30);

        let mut events = Vec::new();
        for (xml, received) in &generated {
            let event = parse_event_xml(xml, "demo-test").unwrap();
            assert!(*received <= now);
            assert!(event.timestamp <= now);
            events.push(event);
        }

        let jdoe: Vec<_> = events
            .iter()
            .filter(|event| event.user.name.as_deref() == Some("j.doe"))
            .collect();
        assert_eq!(jdoe.len(), 6);
        let failures_before_success = jdoe
            .iter()
            .filter(|event| event.event.outcome == sentinel_protocol::Outcome::Failure)
            .count();
        assert_eq!(failures_before_success, 5);
        assert!(jdoe
            .iter()
            .any(|event| event.event.outcome == sentinel_protocol::Outcome::Success));
        assert!(jdoe.iter().all(
            |event| event.source.ip.map(|ip| ip.to_string()).as_deref() == Some("203.0.113.45")
        ));
    }

    #[test]
    fn linux_demo_dataset_contains_investigation_sequence() {
        let now = "2026-12-22T12:00:00Z".parse::<DateTime<Utc>>().unwrap();
        let generated = linux_demo_entries(now, "linux-demo-test");
        assert!(generated.len() >= 18);

        let mut events = Vec::new();
        for (entry, received) in &generated {
            let raw = serde_json::to_string(entry).unwrap();
            let roundtrip: JournalEntry = serde_json::from_str(&raw).unwrap();
            assert_eq!(&roundtrip, entry);
            let event = normalize_journal_entry(entry, "linux-demo-test")
                .unwrap()
                .unwrap();
            assert!(*received <= now);
            assert!(event.timestamp <= now);
            assert_eq!(event.sentinel.source, "linux.journal");
            assert_eq!(event.host.name, "edge-01");
            events.push(event);
        }

        let jdoe: Vec<_> = events
            .iter()
            .filter(|event| event.user.name.as_deref() == Some("j.doe"))
            .collect();
        assert_eq!(jdoe.len(), 6);
        assert_eq!(
            jdoe.iter()
                .filter(|event| event.event.code == "1002")
                .count(),
            5
        );
        assert_eq!(
            jdoe.iter()
                .filter(|event| event.event.code == "1001")
                .count(),
            1
        );
        assert!(jdoe.iter().all(|event| event.event.outcome
            == if event.event.code == "1001" {
                sentinel_protocol::Outcome::Success
            } else {
                sentinel_protocol::Outcome::Failure
            }));
        assert!(jdoe.iter().all(|event| {
            event.source.ip.map(|ip| ip.to_string()).as_deref() == Some("203.0.113.45")
        }));
    }

    #[test]
    fn linux_demo_dataset_creates_one_incident_with_complete_evidence() {
        let now = "2026-12-22T12:00:00Z".parse::<DateTime<Utc>>().unwrap();
        let path = std::env::temp_dir().join(format!(
            "sentinel-replay-linux-demo-{}-{}.db",
            std::process::id(),
            now.timestamp_millis()
        ));
        let mut store = Store::open(&path).unwrap();
        for (entry, received) in linux_demo_entries(now, "linux-demo-test") {
            let raw = serde_json::to_string(&entry).unwrap();
            let event = normalize_journal_entry(&entry, "linux-demo-test")
                .unwrap()
                .unwrap();
            store.admit(&event, &raw, received).unwrap();
        }
        let incidents = store.incidents(10).unwrap();
        assert_eq!(incidents.len(), 1);
        assert_eq!(incidents[0].host, "edge-01");
        assert_eq!(incidents[0].account, "j.doe");
        let alert = store.alerts(None, 10).unwrap()[0].clone();
        assert_eq!(alert.rule_id, "auth_failure_burst_then_success");
        assert_eq!(alert.matched_count, 5);
        assert_eq!(alert.trigger_generation, "linux-demo-test");
        let detail = store.incident_detail(incidents[0].id).unwrap().unwrap();
        assert_eq!(detail.alerts[0].evidence.len(), 6);
        assert!(detail.alerts[0]
            .evidence
            .iter()
            .any(|link| link.role == "trigger" && link.record_id.starts_with("s=demo;i=")));
        drop(store);
        for suffix in ["", "-wal", "-shm"] {
            let mut file = path.clone().into_os_string();
            file.push(suffix);
            let _ = fs::remove_file(PathBuf::from(file));
        }
    }

    #[test]
    fn rendered_templates_keep_absent_ip_absent() {
        let now = Utc::now();
        let generated = demo_events(now, "demo-test");
        let guest = generated
            .iter()
            .find(|(xml, _)| xml.contains(">guest<"))
            .expect("guest failure in demo");
        let event = parse_event_xml(&guest.0, "demo-test").unwrap();
        assert_eq!(event.user.name.as_deref(), Some("guest"));
        assert_eq!(event.source.ip, None);
    }

    #[test]
    fn demo_dataset_creates_one_incident_with_complete_evidence() {
        let now = "2026-12-22T12:00:00Z".parse::<DateTime<Utc>>().unwrap();
        let path = std::env::temp_dir().join(format!(
            "sentinel-replay-demo-{}-{}.db",
            std::process::id(),
            now.timestamp_millis()
        ));
        let mut store = Store::open(&path).unwrap();
        for (xml, received) in demo_events(now, "demo-test") {
            let event = parse_event_xml(&xml, "demo-test").unwrap();
            store.admit(&event, &xml, received).unwrap();
        }
        let incidents = store.incidents(10).unwrap();
        assert_eq!(incidents.len(), 1);
        assert_eq!(incidents[0].account, "j.doe");
        let alert = store.alerts(None, 10).unwrap()[0].clone();
        assert_eq!(alert.rule_id, "auth_failure_burst_then_success");
        assert_eq!(alert.matched_count, 5);
        let detail = store.incident_detail(incidents[0].id).unwrap().unwrap();
        assert_eq!(detail.alerts[0].evidence.len(), 6);
        drop(store);
        for suffix in ["", "-wal", "-shm"] {
            let mut file = path.clone().into_os_string();
            file.push(suffix);
            let _ = fs::remove_file(PathBuf::from(file));
        }
    }
}
