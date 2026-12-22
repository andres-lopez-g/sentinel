//! Local collector loop for the single-host profile.
//!
//! On Windows it reads the Security channel; on Linux it reads the systemd
//! journal for OpenSSH authentication messages. Both normalize eligible logon
//! events and commit each record with its bookmark in one local transaction.

#[cfg(target_os = "linux")]
mod linux_runner {
    use std::collections::{BTreeMap, BTreeSet};
    use std::env;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;
    use std::time::{Duration, Instant};

    use chrono::Utc;
    use sentinel_agent_core::{Admission, Store, StoreError};
    use sentinel_linux_source::{
        normalize_journal_entry, JournalHealthThresholds, JournalSource, SourceError,
        JOURNAL_COVERAGE_LOW, JOURNAL_SILENCE,
    };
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

    #[derive(Debug, PartialEq, Eq)]
    struct Options {
        database: PathBuf,
        generation: String,
        timeout_ms: u64,
        once: bool,
        journalctl: Option<PathBuf>,
        min_coverage_hours: u32,
        max_silence_hours: u32,
        health_interval_seconds: u64,
    }

    impl Default for Options {
        fn default() -> Self {
            Self {
                database: PathBuf::from("sentinel.db"),
                generation: "local-1".to_string(),
                timeout_ms: 1000,
                once: false,
                journalctl: None,
                min_coverage_hours: 24,
                max_silence_hours: 24,
                health_interval_seconds: 60,
            }
        }
    }

    const USAGE: &str = "\
usage: sentinel-agent [--database FILE] [--generation NAME] [--timeout-ms N] [--once] [--journalctl PATH] [--min-coverage-hours N] [--max-silence-hours N] [--health-interval-seconds N] [--help] [--version]
  --database FILE            SQLite spool path (default sentinel.db)
  --generation NAME          source generation label (default local-1)
  --timeout-ms N             poll/sleep interval in milliseconds (default 1000, must be positive)
  --once                     run one journal poll cycle and exit
  --journalctl PATH          override the journalctl executable (tests and advanced operation; Linux only)
  --min-coverage-hours N     require journal history older than N hours (default 24; 0 disables)
  --max-silence-hours N      degrade when the newest journal entry is older than N hours (default 24; 0 disables)
  --health-interval-seconds N  seconds between journal health checks (default 60, must be positive)
  -h, --help                 print this help to stdout and exit
  -V, --version              print version to stdout and exit
";

    #[derive(Debug, PartialEq, Eq)]
    enum Parsed {
        Run(Options),
        Help,
        Version,
    }

    fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Parsed, AgentError> {
        let mut options = Options::default();
        let mut args = args.into_iter();
        while let Some(flag) = args.next() {
            match flag.as_str() {
                "--help" | "-h" => return Ok(Parsed::Help),
                "--version" | "-V" => return Ok(Parsed::Version),
                "--once" => options.once = true,
                "--database"
                | "--generation"
                | "--timeout-ms"
                | "--journalctl"
                | "--min-coverage-hours"
                | "--max-silence-hours"
                | "--health-interval-seconds" => {
                    let value = args.next().ok_or_else(|| {
                        AgentError::Configuration(format!("{flag} needs a value"))
                    })?;
                    match flag.as_str() {
                        "--database" => options.database = PathBuf::from(value),
                        "--generation" => options.generation = value,
                        "--journalctl" => options.journalctl = Some(PathBuf::from(value)),
                        "--timeout-ms" => {
                            options.timeout_ms = value.parse::<u64>().map_err(|_| {
                                AgentError::Configuration("invalid --timeout-ms".to_string())
                            })?;
                        }
                        "--min-coverage-hours" => {
                            options.min_coverage_hours = value.parse::<u32>().map_err(|_| {
                                AgentError::Configuration(
                                    "invalid --min-coverage-hours".to_string(),
                                )
                            })?;
                        }
                        "--max-silence-hours" => {
                            options.max_silence_hours = value.parse::<u32>().map_err(|_| {
                                AgentError::Configuration("invalid --max-silence-hours".to_string())
                            })?;
                        }
                        "--health-interval-seconds" => {
                            options.health_interval_seconds =
                                value.parse::<u64>().map_err(|_| {
                                    AgentError::Configuration(
                                        "invalid --health-interval-seconds".to_string(),
                                    )
                                })?;
                        }
                        _ => unreachable!("value flag matched above"),
                    }
                }
                other => {
                    return Err(AgentError::Configuration(format!("unknown option {other}")));
                }
            }
        }
        if options.timeout_ms == 0 {
            return Err(AgentError::Configuration(
                "--timeout-ms must be positive".to_string(),
            ));
        }
        if options.health_interval_seconds == 0 {
            return Err(AgentError::Configuration(
                "--health-interval-seconds must be positive".to_string(),
            ));
        }
        if let Some(journalctl) = &options.journalctl {
            if journalctl.as_os_str().is_empty() {
                return Err(AgentError::Configuration(
                    "--journalctl must not be empty".to_string(),
                ));
            }
        }
        Ok(Parsed::Run(options))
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

    const JOURNAL_UNAVAILABLE: &str = "journal_unavailable";
    const JOURNAL_PARSE_FAILED: &str = "journal_parse_failed";
    const STALE_BOOKMARK: &str = "stale_bookmark";

    fn gap_reason(error: &SourceError) -> &'static str {
        match error {
            SourceError::Command(_) | SourceError::Io(_) => JOURNAL_UNAVAILABLE,
            SourceError::Parse(_) => JOURNAL_PARSE_FAILED,
            SourceError::StaleBookmark(_) => STALE_BOOKMARK,
        }
    }

    fn is_journal_failure_reason(reason: &str) -> bool {
        matches!(reason, JOURNAL_UNAVAILABLE | JOURNAL_PARSE_FAILED)
    }

    fn health_reason(reason: &str) -> Option<&'static str> {
        match reason {
            JOURNAL_SILENCE => Some(JOURNAL_SILENCE),
            JOURNAL_COVERAGE_LOW => Some(JOURNAL_COVERAGE_LOW),
            _ => None,
        }
    }

    /// Tracks the currently open journal health gap so repeated poll failures
    /// do not flood the gap table. A stale-bookmark gap is historical loss and
    /// is deliberately left open; only read/parse failures resolve on success.
    #[derive(Debug, Default)]
    struct GapTracker {
        last_reason: Option<String>,
        open_gap: Option<i64>,
    }

    impl GapTracker {
        fn from_store(store: &Store) -> Result<Self, StoreError> {
            let open = store.gaps(true)?;
            let existing = open
                .into_iter()
                .find(|gap| is_journal_failure_reason(&gap.reason));
            Ok(match existing {
                Some(gap) => Self {
                    last_reason: Some(gap.reason),
                    open_gap: Some(gap.id),
                },
                None => Self::default(),
            })
        }

        fn observe_error(&mut self, store: &mut Store, reason: &str) -> Result<(), StoreError> {
            if self.last_reason.as_deref() == Some(reason) {
                return Ok(());
            }
            if let Some(id) = self.open_gap.take() {
                store.resolve_gap(id, Utc::now())?;
            }
            for gap in store.gaps(true)? {
                if is_journal_failure_reason(&gap.reason) {
                    store.resolve_gap(gap.id, Utc::now())?;
                }
            }
            let last_good = store.source_state()?.and_then(|value| value.last_record_id);
            self.open_gap = Some(store.record_gap(reason, last_good, None, Utc::now())?);
            self.last_reason = Some(reason.to_string());
            Ok(())
        }

        fn observe_success(&mut self, store: &mut Store) -> Result<(), StoreError> {
            if let Some(id) = self.open_gap.take() {
                store.resolve_gap(id, Utc::now())?;
            }
            for gap in store.gaps(true)? {
                if is_journal_failure_reason(&gap.reason) {
                    store.resolve_gap(gap.id, Utc::now())?;
                }
            }
            self.last_reason = None;
            Ok(())
        }
    }

    /// Tracks coverage/silence gaps independently from poll failures. Exactly
    /// one open gap is kept per active health reason, changing reasons resolves
    /// the previous one, and a healthy assessment resolves them all. Poll
    /// successes never touch these gaps, and `stale_bookmark` stays open.
    #[derive(Debug, Default)]
    struct HealthGapTracker {
        open: BTreeMap<&'static str, i64>,
    }

    impl HealthGapTracker {
        fn from_store(store: &Store) -> Result<Self, StoreError> {
            let mut tracker = Self::default();
            for gap in store.gaps(true)? {
                if let Some(reason) = health_reason(&gap.reason) {
                    tracker.open.entry(reason).or_insert(gap.id);
                }
            }
            Ok(tracker)
        }

        fn observe(
            &mut self,
            store: &mut Store,
            reasons: &[&'static str],
        ) -> Result<(), StoreError> {
            let at = Utc::now();
            let target: BTreeSet<&'static str> = reasons.iter().copied().collect();
            let mut existing = BTreeMap::new();
            for gap in store.gaps(true)? {
                let Some(reason) = health_reason(&gap.reason) else {
                    continue;
                };
                if target.contains(reason) && !existing.contains_key(reason) {
                    existing.insert(reason, gap.id);
                } else {
                    // Inactive health gap or a duplicate open gap for the
                    // same reason.
                    store.resolve_gap(gap.id, at)?;
                }
            }
            // Drop cached ids that are no longer open (for example, resolved
            // by another process).
            self.open
                .retain(|reason, id| existing.get(reason) == Some(id));

            let mut next = BTreeMap::new();
            for &reason in reasons {
                if next.contains_key(reason) {
                    continue;
                }
                let id = match existing.get(reason) {
                    Some(&id) => id,
                    None => {
                        let last_good =
                            store.source_state()?.and_then(|value| value.last_record_id);
                        store.record_gap(reason, last_good, None, at)?
                    }
                };
                next.insert(reason, id);
            }
            self.open = next;
            Ok(())
        }
    }

    fn check_journal_health(
        store: &mut Store,
        source: &JournalSource,
        tracker: &mut HealthGapTracker,
        thresholds: &JournalHealthThresholds,
    ) -> Result<(), AgentError> {
        match source.health(Utc::now(), thresholds) {
            Ok(health) => {
                if health.degraded {
                    eprintln!("journal health degraded: {}", health.reasons.join(","));
                }
                tracker.observe(store, &health.reasons)?;
            }
            Err(error) => {
                // The regular poll path records command/parse failures as
                // journal_unavailable/journal_parse_failed; a health probe
                // failure is logged and leaves existing health gaps intact.
                eprintln!("journal health check failed: {error}");
            }
        }
        Ok(())
    }

    pub fn main() -> ExitCode {
        match parse_args(env::args().skip(1)) {
            Ok(Parsed::Help) => {
                print!("{USAGE}");
                ExitCode::SUCCESS
            }
            Ok(Parsed::Version) => {
                println!("sentinel-agent {}", env!("CARGO_PKG_VERSION"));
                ExitCode::SUCCESS
            }
            Ok(Parsed::Run(options)) => match run(options) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("sentinel-agent stopped: {error}");
                    ExitCode::FAILURE
                }
            },
            Err(error) => {
                eprintln!("sentinel-agent: {error}");
                eprint!("{USAGE}");
                ExitCode::FAILURE
            }
        }
    }

    fn run(options: Options) -> Result<(), AgentError> {
        let mut store = Store::open(&options.database)?;
        let state = store.source_state()?;
        let generation = state
            .map(|value| value.generation)
            .unwrap_or_else(|| options.generation.clone());
        let bookmark = store.bookmark()?;
        let last_record_id = store.source_state()?.and_then(|value| value.last_record_id);
        store.ensure_source_state("linux.journal", &generation, Utc::now())?;

        let command = options.journalctl.as_deref();
        let (generation, source) = match open_source(command, bookmark.as_deref()) {
            Ok(source) => (generation, Some(source)),
            Err(error) if bookmark.is_some() => {
                // Like the Windows collector: a cursor the journal no longer
                // accepts starts a new generation with an unknown-size gap.
                // Reopen with the same configured executable.
                eprintln!("journal cursor is unusable, starting a new generation: {error}");
                let next = format!("{}-{}", generation, Utc::now().timestamp_millis());
                store.begin_generation(&next, Utc::now())?;
                store.record_gap(STALE_BOOKMARK, last_record_id, None, Utc::now())?;
                let source = match open_source(command, None) {
                    Ok(source) => Some(source),
                    Err(error) => {
                        eprintln!("cannot open journal: {error}");
                        None
                    }
                };
                (next, source)
            }
            Err(error) => {
                eprintln!("cannot open journal: {error}");
                (generation, None)
            }
        };
        let mut source = source;
        let tracker = GapTracker::from_store(&store)?;
        let health_tracker = HealthGapTracker::from_store(&store)?;
        collect_loop(
            &mut store,
            &generation,
            &options,
            command,
            &mut source,
            tracker,
            health_tracker,
        )
    }

    fn collect_loop(
        store: &mut Store,
        generation: &str,
        options: &Options,
        command: Option<&Path>,
        source: &mut Option<JournalSource>,
        mut tracker: GapTracker,
        mut health_tracker: HealthGapTracker,
    ) -> Result<(), AgentError> {
        let thresholds = JournalHealthThresholds {
            min_coverage_hours: options.min_coverage_hours,
            max_silence_hours: options.max_silence_hours,
        };
        let health_enabled = thresholds.min_coverage_hours > 0 || thresholds.max_silence_hours > 0;
        let health_interval = Duration::from_secs(options.health_interval_seconds);
        let mut last_health_check: Option<Instant> = None;
        loop {
            if source.is_none() {
                match open_source(command, None) {
                    Ok(opened) => *source = Some(opened),
                    Err(error) => {
                        let reason = gap_reason(&error);
                        eprintln!("journal unavailable: {error}");
                        tracker.observe_error(store, reason)?;
                        if options.once {
                            return Err(error.into());
                        }
                        std::thread::sleep(Duration::from_millis(options.timeout_ms));
                        continue;
                    }
                }
            }
            if health_enabled {
                let due = options.once
                    || last_health_check
                        .map(|last| last.elapsed() >= health_interval)
                        .unwrap_or(true);
                if due {
                    check_journal_health(
                        store,
                        source.as_ref().expect("source opened"),
                        &mut health_tracker,
                        &thresholds,
                    )?;
                    last_health_check = Some(Instant::now());
                }
            }
            let entries = match source.as_mut().expect("source opened").next_batch() {
                Ok(entries) => {
                    tracker.observe_success(store)?;
                    entries
                }
                Err(error) => {
                    let reason = gap_reason(&error);
                    eprintln!("journal poll failed ({reason}): {error}");
                    tracker.observe_error(store, reason)?;
                    if options.once {
                        return Err(error.into());
                    }
                    std::thread::sleep(Duration::from_millis(options.timeout_ms));
                    continue;
                }
            };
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

    #[cfg(test)]
    mod tests {
        use super::*;
        use sentinel_linux_source::LinuxParseError;
        use std::time::{SystemTime, UNIX_EPOCH};

        struct TempDb {
            path: PathBuf,
        }

        impl TempDb {
            fn new() -> Self {
                let nanos = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos();
                Self {
                    path: std::env::temp_dir().join(format!(
                        "sentinel-agent-gap-{}-{nanos}.db",
                        std::process::id()
                    )),
                }
            }
        }

        impl Drop for TempDb {
            fn drop(&mut self) {
                for suffix in ["", "-wal", "-shm"] {
                    let mut path = self.path.clone().into_os_string();
                    path.push(suffix);
                    let _ = std::fs::remove_file(PathBuf::from(path));
                }
            }
        }

        fn cli_args(values: &[&str]) -> Vec<String> {
            values.iter().map(|value| value.to_string()).collect()
        }

        #[test]
        fn cli_parses_help_version_and_collector_options() {
            assert_eq!(parse_args(cli_args(&["--help"])).unwrap(), Parsed::Help);
            assert_eq!(parse_args(cli_args(&["-h"])).unwrap(), Parsed::Help);
            assert_eq!(
                parse_args(cli_args(&["--version"])).unwrap(),
                Parsed::Version
            );
            assert_eq!(parse_args(cli_args(&["-V"])).unwrap(), Parsed::Version);
            assert_eq!(
                parse_args(cli_args(&[])).unwrap(),
                Parsed::Run(Options::default())
            );
            assert_eq!(
                parse_args(cli_args(&[
                    "--database",
                    "custom.db",
                    "--generation",
                    "edge-2",
                    "--timeout-ms",
                    "250",
                    "--once",
                    "--journalctl",
                    "/usr/bin/journalctl",
                    "--min-coverage-hours",
                    "12",
                    "--max-silence-hours",
                    "6",
                    "--health-interval-seconds",
                    "30",
                ]))
                .unwrap(),
                Parsed::Run(Options {
                    database: PathBuf::from("custom.db"),
                    generation: "edge-2".to_string(),
                    timeout_ms: 250,
                    once: true,
                    journalctl: Some(PathBuf::from("/usr/bin/journalctl")),
                    min_coverage_hours: 12,
                    max_silence_hours: 6,
                    health_interval_seconds: 30,
                })
            );
            assert!(parse_args(cli_args(&["--health-interval-seconds", "0"]))
                .unwrap_err()
                .to_string()
                .contains("must be positive"));
            assert!(parse_args(cli_args(&["--database"]))
                .unwrap_err()
                .to_string()
                .contains("needs a value"));
            assert!(parse_args(cli_args(&["--bogus"]))
                .unwrap_err()
                .to_string()
                .contains("unknown option"));
            assert!(USAGE.contains("--version"));
            assert!(USAGE.contains("--help"));
        }

        #[test]
        fn source_errors_map_to_stable_gap_reasons() {
            assert_eq!(
                gap_reason(&SourceError::Command("Permission denied".to_string())),
                "journal_unavailable"
            );
            assert_eq!(
                gap_reason(&SourceError::Io(std::io::Error::other("missing binary"))),
                "journal_unavailable"
            );
            assert_eq!(
                gap_reason(&SourceError::Parse(LinuxParseError::Json(
                    "bad".to_string()
                ))),
                "journal_parse_failed"
            );
            assert_eq!(
                gap_reason(&SourceError::StaleBookmark("cursor".to_string())),
                "stale_bookmark"
            );
        }

        #[test]
        fn gap_tracker_records_one_gap_per_reason_and_resolves_on_success() {
            let db = TempDb::new();
            let mut store = Store::open(&db.path).unwrap();
            let at = Utc::now();
            store
                .ensure_source_state("linux.journal", "local-1", at)
                .unwrap();
            let mut tracker = GapTracker::from_store(&store).unwrap();

            tracker
                .observe_error(&mut store, JOURNAL_UNAVAILABLE)
                .unwrap();
            tracker
                .observe_error(&mut store, JOURNAL_UNAVAILABLE)
                .unwrap();
            let open = store.gaps(true).unwrap();
            assert_eq!(open.len(), 1);
            assert_eq!(open[0].reason, "journal_unavailable");
            assert_eq!(
                store.health().unwrap().degraded_reason.as_deref(),
                Some("journal_unavailable")
            );

            // A new failure reason closes the old gap and opens the new one.
            tracker
                .observe_error(&mut store, JOURNAL_PARSE_FAILED)
                .unwrap();
            let open = store.gaps(true).unwrap();
            assert_eq!(open.len(), 1);
            assert_eq!(open[0].reason, "journal_parse_failed");
            assert_eq!(store.gaps(false).unwrap().len(), 2);
            assert!(store.gaps(false).unwrap()[0].recovered_at.is_some());

            // Success resolves the open gap even in a fresh tracker/process.
            let mut restarted = GapTracker::from_store(&store).unwrap();
            assert!(!store.gaps(true).unwrap().is_empty());
            restarted.observe_success(&mut store).unwrap();
            assert!(store.gaps(true).unwrap().is_empty());
            assert_eq!(store.health().unwrap().degraded_reason, None);

            tracker.observe_success(&mut store).unwrap();
            assert!(store.gaps(true).unwrap().is_empty());
        }

        fn prepared_store() -> (TempDb, Store) {
            let db = TempDb::new();
            let mut store = Store::open(&db.path).unwrap();
            store
                .ensure_source_state("linux.journal", "local-1", Utc::now())
                .unwrap();
            (db, store)
        }

        #[test]
        fn health_gap_tracker_keeps_one_gap_per_reason_and_resolves_on_recovery() {
            let (_db, mut store) = prepared_store();
            let mut tracker = HealthGapTracker::from_store(&store).unwrap();

            tracker.observe(&mut store, &[JOURNAL_SILENCE]).unwrap();
            let first_id = store.gaps(true).unwrap()[0].id;
            tracker.observe(&mut store, &[JOURNAL_SILENCE]).unwrap();
            assert_eq!(store.gaps(true).unwrap().len(), 1);
            assert_eq!(store.gaps(true).unwrap()[0].id, first_id);
            assert_eq!(store.gaps(false).unwrap().len(), 1);
            assert_eq!(
                store.health().unwrap().degraded_reason.as_deref(),
                Some(JOURNAL_SILENCE)
            );

            // Both reasons can be open at once, one row each.
            tracker
                .observe(&mut store, &[JOURNAL_SILENCE, JOURNAL_COVERAGE_LOW])
                .unwrap();
            let open = store.gaps(true).unwrap();
            assert_eq!(open.len(), 2);
            assert_eq!(open[0].reason, JOURNAL_SILENCE);
            assert_eq!(open[0].id, first_id);
            assert_eq!(open[1].reason, JOURNAL_COVERAGE_LOW);
            tracker
                .observe(&mut store, &[JOURNAL_SILENCE, JOURNAL_COVERAGE_LOW])
                .unwrap();
            assert_eq!(store.gaps(true).unwrap().len(), 2);
            assert_eq!(store.gaps(false).unwrap().len(), 2);

            // Changing reasons resolves the reason that disappeared.
            tracker
                .observe(&mut store, &[JOURNAL_COVERAGE_LOW])
                .unwrap();
            let open = store.gaps(true).unwrap();
            assert_eq!(open.len(), 1);
            assert_eq!(open[0].reason, JOURNAL_COVERAGE_LOW);
            assert_eq!(
                store.health().unwrap().degraded_reason.as_deref(),
                Some(JOURNAL_COVERAGE_LOW)
            );
            assert_eq!(store.gaps(false).unwrap().len(), 2);
            assert!(store.gaps(false).unwrap()[0].recovered_at.is_some());

            // Switching back opens the missing reason again without
            // duplicating the still-open one.
            tracker.observe(&mut store, &[JOURNAL_SILENCE]).unwrap();
            let open = store.gaps(true).unwrap();
            assert_eq!(open.len(), 1);
            assert_eq!(open[0].reason, JOURNAL_SILENCE);
            assert_eq!(store.gaps(false).unwrap().len(), 3);
            assert_eq!(
                store.health().unwrap().degraded_reason.as_deref(),
                Some(JOURNAL_SILENCE)
            );

            // A restarted tracker adopts the open gap instead of duplicating.
            let mut restarted = HealthGapTracker::from_store(&store).unwrap();
            restarted.observe(&mut store, &[JOURNAL_SILENCE]).unwrap();
            assert_eq!(store.gaps(true).unwrap().len(), 1);
            assert_eq!(store.gaps(false).unwrap().len(), 3);

            // Healthy resolves every health gap.
            restarted.observe(&mut store, &[]).unwrap();
            assert!(store.gaps(true).unwrap().is_empty());
            assert_eq!(store.health().unwrap().degraded_reason, None);
        }

        #[test]
        fn poll_success_and_health_success_do_not_resolve_each_others_gaps() {
            let (_db, mut store) = prepared_store();
            let mut poll_tracker = GapTracker::from_store(&store).unwrap();
            let mut health_tracker = HealthGapTracker::from_store(&store).unwrap();

            health_tracker
                .observe(&mut store, &[JOURNAL_SILENCE])
                .unwrap();
            poll_tracker
                .observe_error(&mut store, JOURNAL_UNAVAILABLE)
                .unwrap();
            store
                .record_gap(STALE_BOOKMARK, None, None, Utc::now())
                .unwrap();
            assert_eq!(store.gaps(true).unwrap().len(), 3);

            // A successful poll resolves read failures only.
            poll_tracker.observe_success(&mut store).unwrap();
            let open = store.gaps(true).unwrap();
            assert_eq!(open.len(), 2);
            assert!(open.iter().all(|gap| gap.reason != JOURNAL_UNAVAILABLE));
            assert!(open.iter().any(|gap| gap.reason == JOURNAL_SILENCE));
            assert!(open.iter().any(|gap| gap.reason == STALE_BOOKMARK));

            // A healthy journal check resolves health gaps only.
            health_tracker.observe(&mut store, &[]).unwrap();
            let open = store.gaps(true).unwrap();
            assert_eq!(open.len(), 1);
            assert_eq!(open[0].reason, STALE_BOOKMARK);
            assert_eq!(
                store.health().unwrap().degraded_reason.as_deref(),
                Some(STALE_BOOKMARK)
            );
        }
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

    const USAGE: &str = "\
usage: sentinel-agent [--database FILE] [--generation NAME] [--channel NAME] [--timeout-ms N] [--help] [--version]
  --database FILE    SQLite spool path (default sentinel.db)
  --generation NAME  source generation label (default local-1)
  --channel NAME     Windows Event Log channel (default Security)
  --timeout-ms N     pull wait timeout in milliseconds (default 1000, must be positive)
  -h, --help         print this help to stdout and exit
  -V, --version      print version to stdout and exit
";

    enum Parsed {
        Run(Options),
        Help,
        Version,
    }

    fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Parsed, AgentError> {
        let mut options = Options::default();
        let mut args = args.into_iter();
        while let Some(flag) = args.next() {
            match flag.as_str() {
                "--help" | "-h" => return Ok(Parsed::Help),
                "--version" | "-V" => return Ok(Parsed::Version),
                "--database" | "--generation" | "--channel" | "--timeout-ms" => {
                    let value = args.next().ok_or_else(|| {
                        AgentError::Configuration(format!("{flag} needs a value"))
                    })?;
                    match flag.as_str() {
                        "--database" => options.database = PathBuf::from(value),
                        "--generation" => options.generation = value,
                        "--channel" => options.channel = value,
                        "--timeout-ms" => {
                            options.timeout_ms = value.parse::<u32>().map_err(|_| {
                                AgentError::Configuration("invalid --timeout-ms".to_string())
                            })?;
                        }
                        _ => unreachable!("value flag matched above"),
                    }
                }
                other => {
                    return Err(AgentError::Configuration(format!("unknown option {other}")));
                }
            }
        }
        if options.timeout_ms == 0 {
            return Err(AgentError::Configuration(
                "--timeout-ms must be positive".to_string(),
            ));
        }
        Ok(Parsed::Run(options))
    }

    pub fn main() -> ExitCode {
        match parse_args(env::args().skip(1)) {
            Ok(Parsed::Help) => {
                print!("{USAGE}");
                ExitCode::SUCCESS
            }
            Ok(Parsed::Version) => {
                println!("sentinel-agent {}", env!("CARGO_PKG_VERSION"));
                ExitCode::SUCCESS
            }
            Ok(Parsed::Run(options)) => match run(options) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("sentinel-agent stopped: {error}");
                    ExitCode::FAILURE
                }
            },
            Err(error) => {
                eprintln!("sentinel-agent: {error}");
                eprint!("{USAGE}");
                ExitCode::FAILURE
            }
        }
    }

    fn run(options: Options) -> Result<(), AgentError> {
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
