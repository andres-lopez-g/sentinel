//! Local collector loop for the single-host profile.
//!
//! On Windows it reads the Security channel; on Linux it reads the systemd
//! journal for OpenSSH authentication messages. Both normalize eligible logon
//! events and commit each record with its bookmark in one local transaction.

#[cfg(target_os = "linux")]
mod linux_runner {
    use std::env;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;
    use std::time::Duration;

    use chrono::Utc;
    use sentinel_agent_core::{Admission, Store, StoreError};
    use sentinel_linux_source::{normalize_journal_entry, JournalSource, SourceError};
    use thiserror::Error;

    #[derive(Debug, Error)]
    enum AgentError {
        #[error("store: {0}")]
        Store(#[from] StoreError),
        #[error("source: {0}")]
        Source(#[from] SourceError),
        #[error("json: {0}")]
        Json(#[from] serde_json::Error),
        #[error("configuration: {0}")]
        Configuration(String),
    }

    #[derive(Debug)]
    struct Options {
        database: PathBuf,
        generation: String,
        timeout_ms: u64,
        once: bool,
        journalctl: Option<PathBuf>,
    }

    impl Default for Options {
        fn default() -> Self {
            Self {
                database: PathBuf::from("sentinel.db"),
                generation: "local-1".to_string(),
                timeout_ms: 1000,
                once: false,
                journalctl: None,
            }
        }
    }

    fn usage() {
        eprintln!(
            "usage: sentinel-agent [--database FILE] [--generation NAME] [--timeout-ms N] [--once] [--journalctl PATH]"
        );
        eprintln!(
            "  --journalctl PATH  override the journalctl executable (tests and advanced operation; Linux only)"
        );
    }

    fn options() -> Result<Options, AgentError> {
        let mut options = Options::default();
        let mut args = env::args().skip(1);
        while let Some(flag) = args.next() {
            match flag.as_str() {
                "--once" => options.once = true,
                "--help" | "-h" => {
                    usage();
                    return Err(AgentError::Configuration("help".to_string()));
                }
                other => {
                    let value = args.next().ok_or_else(|| {
                        AgentError::Configuration(format!("{other} needs a value"))
                    })?;
                    match other {
                        "--database" => options.database = PathBuf::from(value),
                        "--generation" => options.generation = value,
                        "--journalctl" => options.journalctl = Some(PathBuf::from(value)),
                        "--timeout-ms" => {
                            options.timeout_ms = value.parse::<u64>().map_err(|_| {
                                AgentError::Configuration("invalid --timeout-ms".to_string())
                            })?;
                        }
                        _ => {
                            usage();
                            return Err(AgentError::Configuration(format!(
                                "unknown option {other}"
                            )));
                        }
                    }
                }
            }
        }
        if options.timeout_ms == 0 {
            return Err(AgentError::Configuration(
                "--timeout-ms must be positive".to_string(),
            ));
        }
        if let Some(journalctl) = &options.journalctl {
            if journalctl.as_os_str().is_empty() {
                return Err(AgentError::Configuration(
                    "--journalctl must not be empty".to_string(),
                ));
            }
        }
        Ok(options)
    }

    fn open_source(
        command: Option<&Path>,
        bookmark: Option<&str>,
    ) -> Result<JournalSource, SourceError> {
        match command {
            Some(command) => JournalSource::with_command(command.to_path_buf(), bookmark),
            None => JournalSource::open(bookmark),
        }
    }

    pub fn main() -> ExitCode {
        match run() {
            Ok(()) => ExitCode::SUCCESS,
            Err(AgentError::Configuration(message)) if message == "help" => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("sentinel-agent stopped: {error}");
                ExitCode::FAILURE
            }
        }
    }

    fn run() -> Result<(), AgentError> {
        let options = options()?;
        let mut store = Store::open(&options.database)?;
        let state = store.source_state()?;
        let generation = state
            .map(|value| value.generation)
            .unwrap_or_else(|| options.generation.clone());
        let bookmark = store.bookmark()?;
        let last_record_id = store.source_state()?.and_then(|value| value.last_record_id);

        let command = options.journalctl.as_deref();
        let (generation, source) = match open_source(command, bookmark.as_deref()) {
            Ok(source) => (generation, source),
            Err(error) if bookmark.is_some() => {
                // Like the Windows collector: a cursor the journal no longer
                // accepts starts a new generation with an unknown-size gap.
                // Reopen with the same configured executable.
                eprintln!("journal cursor is unusable, starting a new generation: {error}");
                let next = format!("{}-{}", generation, Utc::now().timestamp_millis());
                store.begin_generation(&next, Utc::now())?;
                store.record_gap("stale_bookmark", last_record_id, None, Utc::now())?;
                let source = open_source(command, None)?;
                (next, source)
            }
            Err(error) => return Err(error.into()),
        };
        collect_loop(&mut store, &generation, &options, source)
    }

    fn collect_loop(
        store: &mut Store,
        generation: &str,
        options: &Options,
        mut source: JournalSource,
    ) -> Result<(), AgentError> {
        loop {
            let entries = source.next_batch()?;
            for entry in entries {
                match normalize_journal_entry(&entry, generation) {
                    Ok(Some(event)) => {
                        let raw = serde_json::to_string(&entry)?;
                        match store.admit_with_bookmark(
                            &event,
                            &raw,
                            Some(entry.cursor()),
                            Utc::now(),
                        ) {
                            Ok(Admission::Inserted) => {
                                println!("admitted {} (record {})", event.event.id, entry.cursor());
                            }
                            Ok(_) => {}
                            Err(error) => {
                                eprintln!("cannot admit record {}: {error}", entry.cursor());
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(error) => {
                        eprintln!("cannot normalize record {}: {error}", entry.cursor());
                    }
                }
            }
            if options.once {
                break;
            }
            std::thread::sleep(Duration::from_millis(options.timeout_ms));
        }
        Ok(())
    }
}

#[cfg(windows)]
mod windows_runner {
    use std::env;
    use std::path::PathBuf;
    use std::process::ExitCode;

    use chrono::Utc;
    use sentinel_agent_core::{Admission, Store, StoreError};
    use sentinel_protocol::{parse_event_xml, ParseError};
    use sentinel_windows_source::{EventLogSource, SourceError, SECURITY_CHANNEL};
    use thiserror::Error;

    #[derive(Debug, Error)]
    enum AgentError {
        #[error("store: {0}")]
        Store(#[from] StoreError),
        #[error("source: {0}")]
        Source(#[from] SourceError),
        #[error("parse: {0}")]
        Parse(#[from] ParseError),
        #[error("configuration: {0}")]
        Configuration(String),
    }

    #[derive(Debug)]
    struct Options {
        database: PathBuf,
        generation: String,
        channel: String,
        timeout_ms: u32,
    }

    impl Default for Options {
        fn default() -> Self {
            Self {
                database: PathBuf::from("sentinel.db"),
                generation: "local-1".to_string(),
                channel: SECURITY_CHANNEL.to_string(),
                timeout_ms: 1000,
            }
        }
    }

    fn usage() {
        eprintln!(
            "usage: sentinel-agent [--database FILE] [--generation NAME] [--channel NAME] [--timeout-ms N]"
        );
    }

    fn options() -> Result<Options, AgentError> {
        let mut options = Options::default();
        let mut args = env::args().skip(1);
        while let Some(flag) = args.next() {
            let value = args
                .next()
                .ok_or_else(|| AgentError::Configuration(format!("{flag} needs a value")))?;
            match flag.as_str() {
                "--database" => options.database = PathBuf::from(value),
                "--generation" => options.generation = value,
                "--channel" => options.channel = value,
                "--timeout-ms" => {
                    options.timeout_ms = value.parse::<u32>().map_err(|_| {
                        AgentError::Configuration("invalid --timeout-ms".to_string())
                    })?;
                }
                other => {
                    usage();
                    return Err(AgentError::Configuration(format!("unknown option {other}")));
                }
            }
        }
        if options.timeout_ms == 0 {
            return Err(AgentError::Configuration(
                "--timeout-ms must be positive".to_string(),
            ));
        }
        Ok(options)
    }

    pub fn main() -> ExitCode {
        match run() {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("sentinel-agent stopped: {error}");
                ExitCode::FAILURE
            }
        }
    }

    fn run() -> Result<(), AgentError> {
        let options = options()?;
        let mut store = Store::open(&options.database)?;
        let state = store.source_state()?;
        let generation = state
            .map(|value| value.generation)
            .unwrap_or_else(|| options.generation.clone());
        let bookmark = store.bookmark()?;
        let last_record_id = store.source_state()?.and_then(|value| value.last_record_id);

        let mut source = match EventLogSource::open(&options.channel, bookmark.as_deref()) {
            Ok(source) => source,
            Err(error) if bookmark.is_some() => {
                // A stale bookmark cannot be rewound. Start a new source
                // generation at the current tail and label the gap as unknown.
                eprintln!("bookmark is unusable, starting a new generation: {error}");
                let next = format!("{}-{}", generation, Utc::now().timestamp_millis());
                store.begin_generation(&next, Utc::now())?;
                store.record_gap("stale_bookmark", last_record_id, None, Utc::now())?;
                EventLogSource::open(&options.channel, None)?
            }
            Err(error) => return Err(error.into()),
        };

        let mut last_reason: Option<String> = None;
        let mut open_gap: Option<i64> = None;

        loop {
            match source.health() {
                Ok(health) if health.degraded => {
                    let reason = health.reasons.join(",");
                    if last_reason.as_deref() != Some(reason.as_str()) {
                        if let Some(id) = open_gap.take() {
                            store.resolve_gap(id, Utc::now())?;
                        }
                        let last_good =
                            store.source_state()?.and_then(|value| value.last_record_id);
                        open_gap = Some(store.record_gap(&reason, last_good, None, Utc::now())?);
                        last_reason = Some(reason);
                    }
                }
                Ok(_) => {
                    if let Some(id) = open_gap.take() {
                        store.resolve_gap(id, Utc::now())?;
                    }
                    last_reason = None;
                }
                Err(error) => eprintln!("channel health unavailable: {error}"),
            }

            let batch = source.next_batch(64, options.timeout_ms)?;
            for rendered in batch {
                let event = match parse_event_xml(&rendered.xml, &generation) {
                    Ok(event) => event,
                    Err(error) => {
                        eprintln!("cannot parse record {}: {error}", rendered.record_id);
                        continue;
                    }
                };
                let bookmark_xml = source.bookmark_xml()?;
                match store.admit_with_bookmark(
                    &event,
                    &rendered.xml,
                    Some(&bookmark_xml),
                    Utc::now(),
                ) {
                    Ok(Admission::Inserted) => {
                        println!(
                            "admitted {} (record {})",
                            event.event.id, rendered.record_id
                        );
                    }
                    Ok(_) => {}
                    Err(error) => eprintln!("cannot admit record {}: {error}", rendered.record_id),
                }
            }
        }
    }
}

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    windows_runner::main()
}

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    linux_runner::main()
}

#[cfg(not(any(windows, target_os = "linux")))]
fn main() -> std::process::ExitCode {
    eprintln!("sentinel-agent supports Windows Event Log and Linux systemd journal");
    std::process::ExitCode::FAILURE
}
