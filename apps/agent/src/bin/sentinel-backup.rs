//! Consistent online backup helper for a local Sentinel SQLite spool.
//!
//! Usage:
//!   sentinel-backup [--database sentinel.db] --output sentinel-backup.db

use std::env;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use sentinel_agent_core::Store;

#[derive(Debug, PartialEq, Eq)]
struct Options {
    database: PathBuf,
    output: PathBuf,
}

fn usage() {
    eprintln!(
        "usage: sentinel-backup [--database FILE] --output FILE\n\
         \n\
         --database defaults to sentinel.db and must already exist; the tool does not\n\
         create a new database. --output is required, must not already exist and its\n\
         parent directories are created when missing.\n\
         \n\
         Writes a consistent online snapshot using SQLite's backup API, safe while\n\
         the collector or API has the database open in WAL mode. The API token file\n\
         (<database>.token) is not copied."
    );
}

fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Options, String> {
    let mut database = PathBuf::from("sentinel.db");
    let mut output: Option<PathBuf> = None;
    let mut args = args.into_iter();
    while let Some(argument) = args.next() {
        match argument.as_str() {
            "--database" => {
                database = PathBuf::from(args.next().ok_or("--database needs a value")?);
            }
            "--output" => {
                output = Some(PathBuf::from(args.next().ok_or("--output needs a value")?));
            }
            "--help" | "-h" => return Err("help".to_string()),
            other => return Err(format!("unknown option {other}")),
        }
    }
    let output = output.ok_or("--output is required")?;
    Ok(Options { database, output })
}

fn check_database(path: &Path) -> Result<(), String> {
    if !path.is_file() {
        return Err(format!(
            "database does not exist or is not a file: {}",
            path.display()
        ));
    }
    Ok(())
}

fn main() -> ExitCode {
    let options = match parse_args(env::args().skip(1)) {
        Ok(options) => options,
        Err(message) => {
            if message != "help" {
                eprintln!("sentinel-backup: {message}");
                usage();
            } else {
                usage();
            }
            return if message == "help" {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            };
        }
    };

    if let Err(message) = check_database(&options.database) {
        eprintln!("sentinel-backup: {message}");
        return ExitCode::FAILURE;
    }

    let store = match Store::open(&options.database) {
        Ok(store) => store,
        Err(error) => {
            eprintln!(
                "sentinel-backup: cannot open {}: {error}",
                options.database.display()
            );
            return ExitCode::FAILURE;
        }
    };

    if let Err(error) = store.backup_to(&options.output) {
        eprintln!(
            "sentinel-backup: cannot back up {} to {}: {error}",
            options.database.display(),
            options.output.display()
        );
        return ExitCode::FAILURE;
    }

    let health = match store.health() {
        Ok(health) => health,
        Err(error) => {
            eprintln!("sentinel-backup: cannot read health: {error}");
            return ExitCode::FAILURE;
        }
    };
    let incidents = match store.incidents(i64::MAX as usize) {
        Ok(incidents) => incidents.len(),
        Err(error) => {
            eprintln!("sentinel-backup: cannot read incidents: {error}");
            return ExitCode::FAILURE;
        }
    };
    println!(
        "backup={} facts={} incidents={} raw_bytes={}",
        options.output.display(),
        health.fact_count,
        incidents,
        health.raw_bytes
    );
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| value.to_string()).collect()
    }

    #[test]
    fn database_defaults_to_sentinel_db() {
        let options = parse_args(args(&["--output", "copy.db"])).unwrap();
        assert_eq!(options.database, PathBuf::from("sentinel.db"));
        assert_eq!(options.output, PathBuf::from("copy.db"));
    }

    #[test]
    fn parses_explicit_database_and_output() {
        let options = parse_args(args(&["--database", "local.db", "--output", "out.db"])).unwrap();
        assert_eq!(options.database, PathBuf::from("local.db"));
        assert_eq!(options.output, PathBuf::from("out.db"));
    }

    #[test]
    fn rejects_missing_output_and_bad_options() {
        assert!(parse_args(args(&[])).unwrap_err().contains("--output"));
        assert!(parse_args(args(&["--database"]))
            .unwrap_err()
            .contains("--database"));
        assert!(parse_args(args(&["--output"]))
            .unwrap_err()
            .contains("--output"));
        assert!(parse_args(args(&["--bogus"]))
            .unwrap_err()
            .contains("unknown option"));
        assert_eq!(parse_args(args(&["--help"])).unwrap_err(), "help");
    }
}
