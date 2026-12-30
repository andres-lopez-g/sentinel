//! Synthetic replay tool for local demos and analyst-explorer development.
//!
//! Usage:
//!   sentinel-replay --database sentinel.db --demo
//!   sentinel-replay --database sentinel.db --linux-demo
//!   sentinel-replay --database sentinel.db --exec-demo
//!   sentinel-replay --database sentinel.db --win-exec-demo
//!   sentinel-replay --database sentinel.db --win-file-demo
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
const PROCESS_CREATION_TEMPLATE: &str =
    include_str!("../../../../crates/protocol/tests/fixtures/4688.xml");
const FILE_ACCESS_TEMPLATE: &str =
    include_str!("../../../../crates/protocol/tests/fixtures/4663.xml");

const USAGE: &str = "\
usage: sentinel-replay --database FILE [--generation NAME] --demo | --linux-demo | --exec-demo | --win-exec-demo | --win-file-demo | FILE.xml... [--help] [--version]

--database defaults to sentinel.db.
--demo generates a fresh synthetic Windows dataset (successful/failed logons
and a failed-burst-then-success sequence) covering the last few hours.
--linux-demo generates an equivalent synthetic dataset of OpenSSH journal
records normalized through the Linux source parser.
--exec-demo generates a synthetic sudo journal dataset with benign and
sensitive command executions normalized through the Linux source parser.
--win-exec-demo generates a synthetic Windows 4688 process-creation dataset
with benign and sensitive command executions parsed from Event Log XML.
--win-file-demo generates a synthetic Windows 4663 file-access dataset paired
with 4688 process creation to demo protected-file changes and the
elevation-to-file chain.
-h, --help     print this help to stdout and exit
-V, --version  print version to stdout and exit";

#[derive(Debug, PartialEq, Eq)]
struct Options {
    database: PathBuf,
    generation: String,
    demo: bool,
    linux_demo: bool,
    exec_demo: bool,
    win_exec_demo: bool,
    win_file_demo: bool,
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
    let mut exec_demo = false;
    let mut win_exec_demo = false;
    let mut win_file_demo = false;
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
            "--exec-demo" => exec_demo = true,
            "--win-exec-demo" => win_exec_demo = true,
            "--win-file-demo" => win_file_demo = true,
            "--help" | "-h" => return Ok(Parsed::Help),
            "--version" | "-V" => return Ok(Parsed::Version),
            other if other.starts_with("--") => return Err(format!("unknown option {other}")),
            path => files.push(PathBuf::from(path)),
        }
    }
    let modes = usize::from(demo)
        + usize::from(linux_demo)
        + usize::from(exec_demo)
        + usize::from(win_exec_demo)
        + usize::from(win_file_demo)
        + usize::from(!files.is_empty());
    if modes == 0 {
        return Err(
            "provide --demo, --linux-demo, --exec-demo, --win-exec-demo, --win-file-demo or one or more XML files"
                .to_string(),
        );
    }
    if modes > 1 {
        return Err(
            "choose only one of --demo, --linux-demo, --exec-demo, --win-exec-demo, --win-file-demo or XML files"
                .to_string(),
        );
    }
    let generation =
        generation.unwrap_or_else(|| format!("demo-{}", Utc::now().timestamp_millis()));
    Ok(Parsed::Run(Options {
        database,
        generation,
        demo,
        linux_demo,
        exec_demo,
        win_exec_demo,
        win_file_demo,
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

struct ExecDemoEvent {
    offset_minutes: i64,
    user: &'static str,
    message: &'static str,
}

/// Deterministic sudo journal script relative to `now`. Mixes benign commands,
/// one failed privileged attempt and two sensitive elevated executions for the
/// same host/account so they group into one execution incident.
fn exec_demo_script() -> Vec<ExecDemoEvent> {
    vec![
        ExecDemoEvent {
            offset_minutes: 44,
            user: "andresl",
            message: "andresl : TTY=pts/0 ; PWD=/home/andresl ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx",
        },
        ExecDemoEvent {
            offset_minutes: 31,
            user: "andresl",
            message: "andresl : a password is required ; PWD=/home/andresl ; USER=root ; COMMAND=/usr/bin/nmap -sS 198.51.100.0/24",
        },
        ExecDemoEvent {
            offset_minutes: 20,
            user: "andresl",
            message: "andresl : TTY=pts/1 ; PWD=/home/andresl ; USER=root ; COMMAND=/usr/bin/nmap -sS 198.51.100.0/24",
        },
        ExecDemoEvent {
            offset_minutes: 16,
            user: "andresl",
            message: "andresl : TTY=pts/1 ; PWD=/home/andresl ; USER=root ; COMMAND=/usr/bin/crontab -e",
        },
        ExecDemoEvent {
            offset_minutes: 8,
            user: "alice",
            message: "alice : TTY=pts/2 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id",
        },
        ExecDemoEvent {
            offset_minutes: 3,
            user: "alice",
            message: "alice : TTY=pts/2 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/systemctl status sentinel-api",
        },
    ]
}

fn exec_demo_entries(now: DateTime<Utc>, generation: &str) -> Vec<(JournalEntry, DateTime<Utc>)> {
    exec_demo_script()
        .into_iter()
        .enumerate()
        .map(|(index, event)| {
            let occurred = now - Duration::minutes(event.offset_minutes);
            let sequence = 8000 + index;
            let entry = JournalEntry {
                cursor: format!("s=demo-exec;i={sequence};b=demo"),
                realtime_timestamp: occurred.timestamp_micros().to_string(),
                hostname: Some("edge-01".to_string()),
                identifier: Some("sudo".to_string()),
                message: Some(json!(event.message)),
                boot_id: Some("demo-boot".to_string()),
                seqnum: Some(sequence.to_string()),
                pid: Some((3000 + index).to_string()),
            };
            let parsed = normalize_journal_entry(&entry, generation)
                .expect("exec demo fixture must parse")
                .expect("exec demo fixture must be a process event");
            assert_eq!(parsed.user.name.as_deref(), Some(event.user));
            let received = occurred + Duration::milliseconds(180 + index as i64);
            (entry, received)
        })
        .collect()
}

struct WinExecDemoEvent {
    offset_minutes: i64,
    account: &'static str,
    account_id: &'static str,
    process_name: &'static str,
    command_line: &'static str,
    parent_name: &'static str,
    elevation: &'static str,
}

/// Deterministic Windows 4688 process-creation script relative to `now`.
/// Mixes benign processes with elevated and limited sensitive commands for the
/// same host/account so they group into one execution incident.
fn win_exec_demo_script() -> Vec<WinExecDemoEvent> {
    vec![
        WinExecDemoEvent {
            offset_minutes: 45,
            account: "j.doe",
            account_id: "S-1-5-21-100-200-300-1002",
            process_name: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            command_line: r#""C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -Command Get-ChildItem"#,
            parent_name: r"C:\Windows\explorer.exe",
            elevation: "%%1936",
        },
        WinExecDemoEvent {
            offset_minutes: 33,
            account: "j.doe",
            account_id: "S-1-5-21-100-200-300-1002",
            process_name: r"C:\Tools\nmap.exe",
            command_line: r#""C:\Tools\nmap.exe" -sS 198.51.100.0/24"#,
            parent_name: r"C:\Windows\System32\cmd.exe",
            elevation: "%%1937",
        },
        WinExecDemoEvent {
            offset_minutes: 21,
            account: "j.doe",
            account_id: "S-1-5-21-100-200-300-1002",
            process_name: r"C:\Windows\System32\curl.exe",
            command_line: r#""C:\Windows\System32\curl.exe" -s https://example.invalid/collect -o out.bin"#,
            parent_name: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            elevation: "%%1937",
        },
        WinExecDemoEvent {
            offset_minutes: 12,
            account: "j.doe",
            account_id: "S-1-5-21-100-200-300-1002",
            process_name: r"C:\Program Files\Git\mingw64\bin\wget.exe",
            command_line: r#""C:\Program Files\Git\mingw64\bin\wget.exe" https://example.invalid/tools.zip"#,
            parent_name: r"C:\Windows\System32\cmd.exe",
            elevation: "%%1938",
        },
        WinExecDemoEvent {
            offset_minutes: 7,
            account: "j.doe",
            account_id: "S-1-5-21-100-200-300-1002",
            process_name: r"C:\Windows\System32\notepad.exe",
            command_line: r#""C:\Windows\System32\notepad.exe" notes.txt"#,
            parent_name: r"C:\Windows\explorer.exe",
            elevation: "%%1936",
        },
        WinExecDemoEvent {
            offset_minutes: 4,
            account: "alice",
            account_id: "S-1-5-21-100-200-300-1001",
            process_name: r"C:\Windows\System32\notepad.exe",
            command_line: r#""C:\Windows\System32\notepad.exe""#,
            parent_name: r"C:\Windows\explorer.exe",
            elevation: "%%1936",
        },
        WinExecDemoEvent {
            offset_minutes: 2,
            account: "j.doe",
            account_id: "S-1-5-21-100-200-300-1002",
            process_name: r"C:\Windows\System32\systeminfo.exe",
            command_line: r#""C:\Windows\System32\systeminfo.exe""#,
            parent_name: r"C:\Windows\System32\cmd.exe",
            elevation: "%%1936",
        },
    ]
}

fn render_4688_xml(record_id: u64, occurred: DateTime<Utc>, event: &WinExecDemoEvent) -> String {
    let time = occurred.to_rfc3339_opts(SecondsFormat::Millis, true);
    PROCESS_CREATION_TEMPLATE
        .replace(
            "<EventRecordID>1732</EventRecordID>",
            &format!("<EventRecordID>{record_id}</EventRecordID>"),
        )
        .replace("2026-01-10T15:08:22.2500000Z", &time)
        .replace(
            "<Data Name=\"SubjectUserSid\">S-1-5-21-100-200-300-1001</Data>",
            &format!("<Data Name=\"SubjectUserSid\">{}</Data>", event.account_id),
        )
        .replace(
            "<Data Name=\"SubjectUserName\">j.doe</Data>",
            &format!("<Data Name=\"SubjectUserName\">{}</Data>", event.account),
        )
        .replace(
            "<Data Name=\"NewProcessId\">0x1f40</Data>",
            &format!(
                "<Data Name=\"NewProcessId\">0x{:x}</Data>",
                0x1f40 + record_id - 5000
            ),
        )
        .replace(
            "<Data Name=\"NewProcessName\">C:\\Tools\\nmap.exe</Data>",
            &format!(
                "<Data Name=\"NewProcessName\">{}</Data>",
                event.process_name
            ),
        )
        .replace(
            "<Data Name=\"TokenElevationType\">%%1937</Data>",
            &format!(
                "<Data Name=\"TokenElevationType\">{}</Data>",
                event.elevation
            ),
        )
        .replace(
            "<Data Name=\"CommandLine\">C:\\Tools\\nmap.exe -sS 198.51.100.0/24</Data>",
            &format!("<Data Name=\"CommandLine\">{}</Data>", event.command_line),
        )
        .replace(
            "<Data Name=\"ParentProcessName\">C:\\Windows\\System32\\cmd.exe</Data>",
            &format!(
                "<Data Name=\"ParentProcessName\">{}</Data>",
                event.parent_name
            ),
        )
}

fn win_exec_demo_events(now: DateTime<Utc>, generation: &str) -> Vec<(String, DateTime<Utc>)> {
    win_exec_demo_script()
        .into_iter()
        .enumerate()
        .map(|(index, event)| {
            let record_id = 5000 + index as u64;
            let occurred = now - Duration::minutes(event.offset_minutes);
            let xml = render_4688_xml(record_id, occurred, &event);
            let parsed = parse_event_xml(&xml, generation).expect("4688 demo fixture must parse");
            assert_eq!(parsed.user.name.as_deref(), Some(event.account));
            let received = occurred + Duration::milliseconds(240 + index as i64);
            (xml, received)
        })
        .collect()
}

enum WinFileDemoEvent {
    Process {
        offset_minutes: i64,
        account: &'static str,
        account_id: &'static str,
        process_name: &'static str,
        command_line: &'static str,
        parent_name: &'static str,
        pid: u32,
        elevation: &'static str,
    },
    File {
        offset_minutes: i64,
        account: &'static str,
        account_id: &'static str,
        object_path: &'static str,
        access_list: &'static str,
        access_mask: &'static str,
        process_name: &'static str,
        pid: u32,
    },
}

/// Deterministic Windows 4663 file-access script paired with 4688 process
/// creation. Produces one filesystem incident for lab-win-01/j.doe with five
/// alerts: SAM write by an elevated PowerShell (standalone + elevation chain),
/// hosts write by a limited updater, Startup link write and scheduled-task
/// delete; a SECURITY read and a temp-file write stay silent.
fn win_file_demo_script() -> Vec<WinFileDemoEvent> {
    vec![
        WinFileDemoEvent::Process {
            offset_minutes: 25,
            account: "j.doe",
            account_id: "S-1-5-21-100-200-300-1002",
            process_name: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            command_line: "powershell.exe -NoProfile -EncodedCommand SQBFAFgA",
            parent_name: r"C:\Windows\System32\cmd.exe",
            pid: 0x2a10,
            elevation: "%%1937",
        },
        WinFileDemoEvent::File {
            offset_minutes: 22,
            account: "j.doe",
            account_id: "S-1-5-21-100-200-300-1002",
            object_path: r"C:\Windows\System32\config\SAM",
            access_list: "%%4417 %%4420",
            access_mask: "0x12",
            process_name: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            pid: 0x2a10,
        },
        WinFileDemoEvent::Process {
            offset_minutes: 18,
            account: "j.doe",
            account_id: "S-1-5-21-100-200-300-1002",
            process_name: r"C:\Tools\update.exe",
            command_line: "C:\\Tools\\update.exe --silent",
            parent_name: r"C:\Windows\System32\cmd.exe",
            pid: 0x2b00,
            elevation: "%%1938",
        },
        WinFileDemoEvent::File {
            offset_minutes: 15,
            account: "j.doe",
            account_id: "S-1-5-21-100-200-300-1002",
            object_path: r"C:\Windows\System32\drivers\etc\hosts",
            access_list: "%%4417",
            access_mask: "0x2",
            process_name: r"C:\Tools\update.exe",
            pid: 0x2b00,
        },
        WinFileDemoEvent::File {
            offset_minutes: 12,
            account: "j.doe",
            account_id: "S-1-5-21-100-200-300-1002",
            object_path: r"C:\Windows\System32\config\SECURITY",
            access_list: "%%4416",
            access_mask: "0x1",
            process_name: r"C:\Windows\System32\notepad.exe",
            pid: 0x1c00,
        },
        WinFileDemoEvent::Process {
            offset_minutes: 11,
            account: "j.doe",
            account_id: "S-1-5-21-100-200-300-1002",
            process_name: r"C:\Windows\System32\notepad.exe",
            command_line: "notepad.exe notes.txt",
            parent_name: r"C:\Windows\explorer.exe",
            pid: 0x1c00,
            elevation: "%%1936",
        },
        WinFileDemoEvent::File {
            offset_minutes: 10,
            account: "j.doe",
            account_id: "S-1-5-21-100-200-300-1002",
            object_path: r"C:\Users\j.doe\AppData\Local\Temp\report.txt",
            access_list: "%%4417",
            access_mask: "0x2",
            process_name: r"C:\Tools\update.exe",
            pid: 0x2b00,
        },
        WinFileDemoEvent::File {
            offset_minutes: 7,
            account: "j.doe",
            account_id: "S-1-5-21-100-200-300-1002",
            object_path: r"C:\Users\j.doe\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\updater.lnk",
            access_list: "%%4417 %%4420",
            access_mask: "0x12",
            process_name: r"C:\Windows\explorer.exe",
            pid: 0x1d00,
        },
        WinFileDemoEvent::File {
            offset_minutes: 4,
            account: "j.doe",
            account_id: "S-1-5-21-100-200-300-1002",
            object_path: r"C:\Windows\System32\Tasks\UpdaterCheck",
            access_list: "%%4425",
            access_mask: "0x10000",
            process_name: r"C:\Windows\explorer.exe",
            pid: 0x1d00,
        },
    ]
}

#[allow(clippy::too_many_arguments)]
fn render_4688_file_demo_xml(
    record_id: u64,
    occurred: DateTime<Utc>,
    account: &str,
    account_id: &str,
    process_name: &str,
    command_line: &str,
    parent_name: &str,
    pid: u32,
    elevation: &str,
) -> String {
    let time = occurred.to_rfc3339_opts(SecondsFormat::Millis, true);
    PROCESS_CREATION_TEMPLATE
        .replace(
            "<EventRecordID>1732</EventRecordID>",
            &format!("<EventRecordID>{record_id}</EventRecordID>"),
        )
        .replace("2026-01-10T15:08:22.2500000Z", &time)
        .replace(
            "<Data Name=\"SubjectUserSid\">S-1-5-21-100-200-300-1001</Data>",
            &format!("<Data Name=\"SubjectUserSid\">{account_id}</Data>"),
        )
        .replace(
            "<Data Name=\"SubjectUserName\">j.doe</Data>",
            &format!("<Data Name=\"SubjectUserName\">{account}</Data>"),
        )
        .replace(
            "<Data Name=\"NewProcessId\">0x1f40</Data>",
            &format!("<Data Name=\"NewProcessId\">0x{pid:x}</Data>"),
        )
        .replace(
            r#"<Data Name="NewProcessName">C:\Tools\nmap.exe</Data>"#,
            &format!("<Data Name=\"NewProcessName\">{process_name}</Data>"),
        )
        .replace(
            "<Data Name=\"TokenElevationType\">%%1937</Data>",
            &format!("<Data Name=\"TokenElevationType\">{elevation}</Data>"),
        )
        .replace(
            r#"<Data Name="CommandLine">C:\Tools\nmap.exe -sS 198.51.100.0/24</Data>"#,
            &format!("<Data Name=\"CommandLine\">{command_line}</Data>"),
        )
        .replace(
            r#"<Data Name="ParentProcessName">C:\Windows\System32\cmd.exe</Data>"#,
            &format!("<Data Name=\"ParentProcessName\">{parent_name}</Data>"),
        )
}

#[allow(clippy::too_many_arguments)]
fn render_4663_file_demo_xml(
    record_id: u64,
    occurred: DateTime<Utc>,
    account: &str,
    account_id: &str,
    object_path: &str,
    access_list: &str,
    access_mask: &str,
    process_name: &str,
    pid: u32,
) -> String {
    let time = occurred.to_rfc3339_opts(SecondsFormat::Millis, true);
    FILE_ACCESS_TEMPLATE
        .replace(
            "<EventRecordID>1740</EventRecordID>",
            &format!("<EventRecordID>{record_id}</EventRecordID>"),
        )
        .replace("2026-01-10T15:09:44.1200000Z", &time)
        .replace(
            "<Data Name=\"SubjectUserSid\">S-1-5-21-100-200-300-1001</Data>",
            &format!("<Data Name=\"SubjectUserSid\">{account_id}</Data>"),
        )
        .replace(
            "<Data Name=\"SubjectUserName\">j.doe</Data>",
            &format!("<Data Name=\"SubjectUserName\">{account}</Data>"),
        )
        .replace(
            r#"<Data Name="ObjectName">C:\Windows\System32\config\SAM</Data>"#,
            &format!("<Data Name=\"ObjectName\">{object_path}</Data>"),
        )
        .replace(
            "<Data Name=\"AccessList\">%%4417 %%4420</Data>",
            &format!("<Data Name=\"AccessList\">{access_list}</Data>"),
        )
        .replace(
            "<Data Name=\"AccessMask\">0x12</Data>",
            &format!("<Data Name=\"AccessMask\">{access_mask}</Data>"),
        )
        .replace(
            "<Data Name=\"ProcessId\">0x2a10</Data>",
            &format!("<Data Name=\"ProcessId\">0x{pid:x}</Data>"),
        )
        .replace(
            r#"<Data Name="ProcessName">C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe</Data>"#,
            &format!("<Data Name=\"ProcessName\">{process_name}</Data>"),
        )
}

fn win_file_demo_events(now: DateTime<Utc>, generation: &str) -> Vec<(String, DateTime<Utc>)> {
    win_file_demo_script()
        .into_iter()
        .enumerate()
        .map(|(index, event)| {
            let record_id = 6000 + index as u64;
            let (offset_minutes, xml) = match event {
                WinFileDemoEvent::Process {
                    offset_minutes,
                    account,
                    account_id,
                    process_name,
                    command_line,
                    parent_name,
                    pid,
                    elevation,
                } => {
                    let occurred = now - Duration::minutes(offset_minutes);
                    let xml = render_4688_file_demo_xml(
                        record_id,
                        occurred,
                        account,
                        account_id,
                        process_name,
                        command_line,
                        parent_name,
                        pid,
                        elevation,
                    );
                    (offset_minutes, xml)
                }
                WinFileDemoEvent::File {
                    offset_minutes,
                    account,
                    account_id,
                    object_path,
                    access_list,
                    access_mask,
                    process_name,
                    pid,
                } => {
                    let occurred = now - Duration::minutes(offset_minutes);
                    let xml = render_4663_file_demo_xml(
                        record_id,
                        occurred,
                        account,
                        account_id,
                        object_path,
                        access_list,
                        access_mask,
                        process_name,
                        pid,
                    );
                    (offset_minutes, xml)
                }
            };
            let occurred = now - Duration::minutes(offset_minutes);
            let parsed =
                parse_event_xml(&xml, generation).expect("win-file demo fixture must parse");
            if matches!(
                parsed.event.category.as_slice(),
                [sentinel_protocol::EventCategory::File]
            ) {
                let file = parsed.file.as_ref().expect("file fields");
                assert!(file.path.is_some(), "file demo must set path");
            } else {
                assert!(parsed.process.is_some(), "process demo must set process");
            }
            let received = occurred + Duration::milliseconds(240 + index as i64);
            (xml, received)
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
    } else if options.exec_demo {
        let now = Utc::now();
        for (entry, received) in exec_demo_entries(now, &options.generation) {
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
    } else if options.win_exec_demo {
        let now = Utc::now();
        for (xml, received) in win_exec_demo_events(now, &options.generation) {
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
    } else if options.win_file_demo {
        let now = Utc::now();
        for (xml, received) in win_file_demo_events(now, &options.generation) {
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
    use sentinel_agent_core::{EventQuery, RiskLevel};
    use sentinel_protocol::{EventCategory, Outcome};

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
        assert!(!options.exec_demo);

        let Parsed::Run(exec_options) =
            parse_args(args(&["--database", "exec.db", "--exec-demo"])).unwrap()
        else {
            panic!("expected run options");
        };
        assert_eq!(exec_options.database, PathBuf::from("exec.db"));
        assert!(exec_options.exec_demo);
        assert!(!exec_options.demo);
        assert!(!exec_options.linux_demo);
        assert!(exec_options.files.is_empty());

        let Parsed::Run(win_exec_options) =
            parse_args(args(&["--database", "win-exec.db", "--win-exec-demo"])).unwrap()
        else {
            panic!("expected run options");
        };
        assert_eq!(win_exec_options.database, PathBuf::from("win-exec.db"));
        assert!(win_exec_options.win_exec_demo);
        assert!(!win_exec_options.demo);
        assert!(!win_exec_options.linux_demo);
        assert!(!win_exec_options.exec_demo);
        assert!(win_exec_options.files.is_empty());

        let Parsed::Run(win_file_options) =
            parse_args(args(&["--database", "win-file.db", "--win-file-demo"])).unwrap()
        else {
            panic!("expected run options");
        };
        assert_eq!(win_file_options.database, PathBuf::from("win-file.db"));
        assert!(win_file_options.win_file_demo);
        assert!(!win_file_options.demo);
        assert!(!win_file_options.linux_demo);
        assert!(!win_file_options.exec_demo);
        assert!(!win_file_options.win_exec_demo);
        assert!(win_file_options.files.is_empty());

        assert!(parse_args(args(&[]))
            .unwrap_err()
            .contains("provide --demo"));
        assert!(parse_args(args(&["--demo", "--linux-demo"]))
            .unwrap_err()
            .contains("choose only one"));
        assert!(parse_args(args(&["--demo", "--exec-demo"]))
            .unwrap_err()
            .contains("choose only one"));
        assert!(parse_args(args(&["--linux-demo", "--exec-demo"]))
            .unwrap_err()
            .contains("choose only one"));
        assert!(parse_args(args(&["--exec-demo", "event.xml"]))
            .unwrap_err()
            .contains("choose only one"));
        assert!(parse_args(args(&["--win-exec-demo", "--exec-demo"]))
            .unwrap_err()
            .contains("choose only one"));
        assert!(parse_args(args(&["--win-exec-demo", "event.xml"]))
            .unwrap_err()
            .contains("choose only one"));
        assert!(parse_args(args(&["--win-file-demo", "--win-exec-demo"]))
            .unwrap_err()
            .contains("choose only one"));
        assert!(parse_args(args(&["--win-file-demo", "event.xml"]))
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

    #[test]
    fn exec_demo_dataset_parses_and_contains_expected_codes() {
        let now = "2026-12-22T12:00:00Z".parse::<DateTime<Utc>>().unwrap();
        let generated = exec_demo_entries(now, "exec-demo-test");
        assert_eq!(generated.len(), 6);

        let mut events = Vec::new();
        for (entry, received) in &generated {
            let raw = serde_json::to_string(entry).unwrap();
            let roundtrip: JournalEntry = serde_json::from_str(&raw).unwrap();
            assert_eq!(&roundtrip, entry);
            let event = normalize_journal_entry(entry, "exec-demo-test")
                .unwrap()
                .unwrap();
            assert!(*received <= now);
            assert!(event.timestamp <= now);
            assert_eq!(event.sentinel.source, "linux.journal");
            assert_eq!(event.sentinel.provider, "sudo");
            assert_eq!(event.host.name, "edge-01");
            assert!(event.event.category.contains(&EventCategory::Process));
            events.push(event);
        }

        let codes: Vec<&str> = events
            .iter()
            .map(|event| event.event.code.as_str())
            .collect();
        assert_eq!(codes, ["1003", "1004", "1003", "1003", "1003", "1003"]);
        assert_eq!(
            events
                .iter()
                .filter(|event| event.user.name.as_deref() == Some("andresl"))
                .count(),
            4
        );
        assert_eq!(
            events
                .iter()
                .filter(|event| event.user.name.as_deref() == Some("alice"))
                .count(),
            2
        );
        let nmap = events
            .iter()
            .find(|event| {
                event.process.as_ref().and_then(|p| p.name.as_deref()) == Some("nmap")
                    && event.event.outcome == Outcome::Success
            })
            .expect("elevated nmap event");
        let process = nmap.process.as_ref().unwrap();
        assert_eq!(process.elevated, Some(true));
        assert_eq!(process.effective_user.as_deref(), Some("root"));
    }

    #[test]
    fn exec_demo_dataset_creates_one_execution_incident_with_two_alerts() {
        let now = "2026-12-22T12:00:00Z".parse::<DateTime<Utc>>().unwrap();
        let path = std::env::temp_dir().join(format!(
            "sentinel-replay-exec-demo-{}-{}.db",
            std::process::id(),
            now.timestamp_millis()
        ));
        let mut store = Store::open(&path).unwrap();
        for (entry, received) in exec_demo_entries(now, "exec-demo-test") {
            let raw = serde_json::to_string(&entry).unwrap();
            let event = normalize_journal_entry(&entry, "exec-demo-test")
                .unwrap()
                .unwrap();
            assert_eq!(
                store.admit(&event, &raw, received).unwrap(),
                Admission::Inserted
            );
        }
        let health = store.health().unwrap();
        assert_eq!(health.fact_count, 6);
        assert_eq!(health.open_gaps, 0);
        let code_1003 = store
            .query_events(&EventQuery {
                codes: vec!["1003".to_string()],
                limit: 200,
                ..EventQuery::default()
            })
            .unwrap();
        let code_1004 = store
            .query_events(&EventQuery {
                codes: vec!["1004".to_string()],
                limit: 200,
                ..EventQuery::default()
            })
            .unwrap();
        assert_eq!(code_1003.items.len(), 5);
        assert_eq!(code_1004.items.len(), 1);

        let incidents = store.incidents(10).unwrap();
        assert_eq!(incidents.len(), 1);
        assert_eq!(incidents[0].host, "edge-01");
        assert_eq!(incidents[0].account, "andresl");
        assert_eq!(incidents[0].rule_family, "execution");
        assert_eq!(incidents[0].severity, RiskLevel::High);
        assert_eq!(incidents[0].risk_score, 65);
        assert_eq!(incidents[0].alert_count, 2);

        let alerts = store.alerts(None, 10).unwrap();
        assert_eq!(alerts.len(), 2);
        assert!(alerts
            .iter()
            .all(|alert| alert.rule_id == "sensitive_command_execution"));
        assert!(alerts.iter().all(|alert| alert.matched_count == 1));
        let detail = store.incident_detail(incidents[0].id).unwrap().unwrap();
        assert_eq!(detail.alerts.len(), 2);
        for alert in &detail.alerts {
            assert_eq!(alert.evidence.len(), 1);
            assert_eq!(alert.evidence[0].role, "trigger");
            assert_eq!(alert.alert.source_ip, "");
        }
        drop(store);
        for suffix in ["", "-wal", "-shm"] {
            let mut file = path.clone().into_os_string();
            file.push(suffix);
            let _ = fs::remove_file(PathBuf::from(file));
        }
    }
    #[test]
    fn win_exec_demo_dataset_parses_4688_source_records() {
        let now = "2026-12-22T12:00:00Z".parse::<DateTime<Utc>>().unwrap();
        let generated = win_exec_demo_events(now, "win-exec-test");
        assert_eq!(generated.len(), 7);

        let mut events = Vec::new();
        for (xml, received) in &generated {
            let event = parse_event_xml(xml, "win-exec-test").unwrap();
            assert!(*received <= now);
            assert!(event.timestamp <= now);
            assert_eq!(event.event.code, "4688");
            assert_eq!(event.event.outcome, Outcome::Success);
            assert!(event.event.category.contains(&EventCategory::Process));
            assert_eq!(event.sentinel.source, "windows.security");
            assert_eq!(
                event.sentinel.provider,
                "Microsoft-Windows-Security-Auditing"
            );
            assert_eq!(event.host.name, "lab-win-01");
            assert_eq!(event.source.ip, None);
            assert!(event.process.is_some());
            events.push(event);
        }

        let nmap = events
            .iter()
            .find(|event| {
                event.process.as_ref().and_then(|p| p.name.as_deref()) == Some("nmap.exe")
            })
            .expect("nmap process event");
        let process = nmap.process.as_ref().unwrap();
        assert_eq!(process.name.as_deref(), Some("nmap.exe"));
        assert_eq!(process.executable.as_deref(), Some(r"C:\Tools\nmap.exe"));
        assert_eq!(process.elevated, Some(true));
        assert_eq!(process.parent_name.as_deref(), Some("cmd.exe"));
        assert_eq!(nmap.user.name.as_deref(), Some("j.doe"));

        let limited_wget = events
            .iter()
            .find(|event| {
                event.process.as_ref().and_then(|p| p.name.as_deref()) == Some("wget.exe")
            })
            .expect("wget process event");
        assert_eq!(limited_wget.process.as_ref().unwrap().elevated, Some(false));
        assert_eq!(limited_wget.user.name.as_deref(), Some("j.doe"));

        let alice = events
            .iter()
            .filter(|event| event.user.name.as_deref() == Some("alice"))
            .count();
        assert_eq!(alice, 1);
    }

    #[test]
    fn win_exec_demo_dataset_creates_one_execution_incident_with_three_alerts() {
        let now = "2026-12-22T12:00:00Z".parse::<DateTime<Utc>>().unwrap();
        let path = std::env::temp_dir().join(format!(
            "sentinel-replay-win-exec-demo-{}-{}.db",
            std::process::id(),
            now.timestamp_millis()
        ));
        let mut store = Store::open(&path).unwrap();
        for (xml, received) in win_exec_demo_events(now, "win-exec-test") {
            let event = parse_event_xml(&xml, "win-exec-test").unwrap();
            assert_eq!(
                store.admit(&event, &xml, received).unwrap(),
                Admission::Inserted
            );
        }
        let health = store.health().unwrap();
        assert_eq!(health.fact_count, 7);
        assert_eq!(health.open_gaps, 0);

        let code_4688 = store
            .query_events(&EventQuery {
                codes: vec!["4688".to_string()],
                limit: 200,
                ..EventQuery::default()
            })
            .unwrap();
        assert_eq!(code_4688.items.len(), 7);

        let incidents = store.incidents(10).unwrap();
        assert_eq!(incidents.len(), 1);
        assert_eq!(incidents[0].host, "lab-win-01");
        assert_eq!(incidents[0].account, "j.doe");
        assert_eq!(incidents[0].rule_family, "execution");
        assert_eq!(incidents[0].severity, RiskLevel::High);
        assert_eq!(incidents[0].risk_score, 65);
        assert_eq!(incidents[0].alert_count, 3);

        let alerts = store.alerts(None, 10).unwrap();
        assert_eq!(alerts.len(), 3);
        assert!(alerts
            .iter()
            .all(|alert| alert.rule_id == "sensitive_command_execution"));
        assert!(alerts.iter().all(|alert| alert.matched_count == 1));
        assert!(alerts.iter().all(|alert| alert.source_ip.is_empty()));
        let muted = alerts
            .iter()
            .find(|alert| alert.account == "j.doe" && alert.risk_level == RiskLevel::Medium)
            .expect("limited wget alert");
        assert_eq!(muted.risk_score, 50);

        let detail = store.incident_detail(incidents[0].id).unwrap().unwrap();
        assert_eq!(detail.alerts.len(), 3);
        for alert in &detail.alerts {
            assert_eq!(alert.evidence.len(), 1);
            assert_eq!(alert.evidence[0].role, "trigger");
        }
        drop(store);
        for suffix in ["", "-wal", "-shm"] {
            let mut file = path.clone().into_os_string();
            file.push(suffix);
            let _ = fs::remove_file(PathBuf::from(file));
        }
    }
    #[test]
    fn win_file_demo_dataset_parses_4663_and_4688_source_records() {
        let now = "2026-12-22T12:00:00Z".parse::<DateTime<Utc>>().unwrap();
        let generated = win_file_demo_events(now, "win-file-test");
        assert_eq!(generated.len(), 9);

        let mut events = Vec::new();
        for (xml, received) in &generated {
            let event = parse_event_xml(xml, "win-file-test").unwrap();
            assert!(*received <= now);
            assert!(event.timestamp <= now);
            assert_eq!(event.sentinel.source, "windows.security");
            assert_eq!(
                event.sentinel.provider,
                "Microsoft-Windows-Security-Auditing"
            );
            assert_eq!(event.host.name, "lab-win-01");
            assert_eq!(event.user.name.as_deref(), Some("j.doe"));
            assert_eq!(event.source.ip, None);
            events.push(event);
        }
        assert_eq!(
            events
                .iter()
                .filter(|event| event.event.code == "4688")
                .count(),
            3
        );
        assert_eq!(
            events
                .iter()
                .filter(|event| event.event.code == "4663")
                .count(),
            6
        );

        let sam = events
            .iter()
            .find(|event| {
                event.file.as_ref().and_then(|file| file.path.as_deref())
                    == Some(r"C:\Windows\System32\config\SAM")
            })
            .expect("SAM file event");
        assert_eq!(sam.event.category, vec![EventCategory::File]);
        assert_eq!(sam.event.outcome, Outcome::Success);
        let file = sam.file.as_ref().unwrap();
        assert_eq!(
            file.operation,
            Some(sentinel_protocol::FileOperation::Write)
        );
        assert_eq!(file.process_name.as_deref(), Some("powershell.exe"));
        assert_eq!(file.pid, Some(0x2a10));
        assert!(sam.process.is_none());

        let read = events
            .iter()
            .find(|event| {
                event.file.as_ref().and_then(|file| file.path.as_deref())
                    == Some(r"C:\Windows\System32\config\SECURITY")
            })
            .expect("SECURITY read event");
        assert_eq!(
            read.file.as_ref().unwrap().operation,
            Some(sentinel_protocol::FileOperation::Read)
        );

        let delete = events
            .iter()
            .find(|event| {
                event.file.as_ref().and_then(|file| file.path.as_deref())
                    == Some(r"C:\Windows\System32\Tasks\UpdaterCheck")
            })
            .expect("task delete event");
        assert_eq!(
            delete.file.as_ref().unwrap().operation,
            Some(sentinel_protocol::FileOperation::Delete)
        );
    }

    #[test]
    fn win_file_demo_dataset_creates_one_filesystem_incident_with_five_alerts() {
        let now = "2026-12-22T12:00:00Z".parse::<DateTime<Utc>>().unwrap();
        let path = std::env::temp_dir().join(format!(
            "sentinel-replay-win-file-demo-{}-{}.db",
            std::process::id(),
            now.timestamp_millis()
        ));
        let mut store = Store::open(&path).unwrap();
        for (xml, received) in win_file_demo_events(now, "win-file-test") {
            let event = parse_event_xml(&xml, "win-file-test").unwrap();
            assert_eq!(
                store.admit(&event, &xml, received).unwrap(),
                Admission::Inserted
            );
        }
        let health = store.health().unwrap();
        assert_eq!(health.fact_count, 9);
        assert_eq!(health.open_gaps, 0);

        let code_4663 = store
            .query_events(&EventQuery {
                codes: vec!["4663".to_string()],
                limit: 200,
                ..EventQuery::default()
            })
            .unwrap();
        assert_eq!(code_4663.items.len(), 6);

        let incidents = store.incidents(10).unwrap();
        assert_eq!(incidents.len(), 1);
        assert_eq!(incidents[0].host, "lab-win-01");
        assert_eq!(incidents[0].account, "j.doe");
        assert_eq!(incidents[0].rule_family, "filesystem");
        assert_eq!(incidents[0].severity, RiskLevel::High);
        assert_eq!(incidents[0].risk_score, 65);
        assert_eq!(incidents[0].alert_count, 5);

        let alerts = store.alerts(None, 10).unwrap();
        assert_eq!(alerts.len(), 5);
        assert_eq!(
            alerts
                .iter()
                .filter(|alert| alert.rule_id == "protected_file_change")
                .count(),
            4
        );
        assert_eq!(
            alerts
                .iter()
                .filter(|alert| alert.rule_id == "elevation_to_protected_file")
                .count(),
            1
        );
        let chain = alerts
            .iter()
            .find(|alert| alert.rule_id == "elevation_to_protected_file")
            .unwrap();
        assert_eq!(chain.risk_score, 65);
        assert_eq!(chain.risk_level, RiskLevel::High);
        assert_eq!(chain.score.corroboration, 15);
        assert_eq!(chain.matched_count, 2);
        assert!(alerts.iter().all(|alert| alert.source_ip.is_empty()));
        assert!(alerts
            .iter()
            .filter(|alert| alert.rule_id == "protected_file_change")
            .all(|alert| alert.risk_score == 50
                && alert.risk_level == RiskLevel::Medium
                && alert.matched_count == 1));

        let detail = store.incident_detail(incidents[0].id).unwrap().unwrap();
        assert_eq!(detail.alerts.len(), 5);
        let chain_detail = detail
            .alerts
            .iter()
            .find(|alert| alert.alert.rule_id == "elevation_to_protected_file")
            .unwrap();
        assert_eq!(chain_detail.evidence.len(), 2);
        assert_eq!(
            chain_detail
                .evidence
                .iter()
                .filter(|item| item.role == "precursor")
                .count(),
            1
        );
        assert_eq!(
            chain_detail
                .evidence
                .iter()
                .filter(|item| item.role == "trigger")
                .count(),
            1
        );
        for alert in detail
            .alerts
            .iter()
            .filter(|alert| alert.alert.rule_id == "protected_file_change")
        {
            assert_eq!(alert.evidence.len(), 1);
            assert_eq!(alert.evidence[0].role, "trigger");
        }
        drop(store);
        for suffix in ["", "-wal", "-shm"] {
            let mut file = path.clone().into_os_string();
            file.push(suffix);
            let _ = fs::remove_file(PathBuf::from(file));
        }
    }
}
