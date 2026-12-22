//! Sentinel loopback API and analyst explorer entry point.

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use sentinel_agent_core::Store;
use sentinel_api::{build_router, load_or_create_token, validate_bind, AppState};

const USAGE: &str = "\
usage: sentinel-api [--database FILE] [--bind 127.0.0.1:8787] [--token-file FILE] [--help] [--version]

--database defaults to sentinel.db.
--bind defaults to 127.0.0.1:8787; only loopback bind addresses are accepted.
--token-file defaults to <database>.token.
-h, --help     print this help to stdout and exit
-V, --version  print version to stdout and exit

Serves the embedded analyst explorer and the loopback JSON API.";

#[derive(Debug, PartialEq, Eq)]
struct Options {
    database: PathBuf,
    bind: String,
    token_file: PathBuf,
}

#[derive(Debug, PartialEq, Eq)]
enum Parsed {
    Run(Options),
    Help,
    Version,
}

impl Default for Options {
    fn default() -> Self {
        let database = PathBuf::from("sentinel.db");
        let token_file = default_token_path(&database);
        Self {
            database,
            bind: "127.0.0.1:8787".to_string(),
            token_file,
        }
    }
}

fn default_token_path(database: &std::path::Path) -> PathBuf {
    let mut path = database.as_os_str().to_os_string();
    path.push(".token");
    PathBuf::from(path)
}

fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Parsed, String> {
    let mut options = Options::default();
    let mut explicit_token = false;
    let mut args = args.into_iter();
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--database" => {
                options.database = PathBuf::from(args.next().ok_or("--database needs a value")?);
                if !explicit_token {
                    options.token_file = default_token_path(&options.database);
                }
            }
            "--bind" => options.bind = args.next().ok_or("--bind needs a value")?,
            "--token-file" => {
                options.token_file =
                    PathBuf::from(args.next().ok_or("--token-file needs a value")?);
                explicit_token = true;
            }
            "--help" | "-h" => return Ok(Parsed::Help),
            "--version" | "-V" => return Ok(Parsed::Version),
            other => return Err(format!("unknown option {other}")),
        }
    }
    Ok(Parsed::Run(options))
}

#[tokio::main]
async fn main() -> ExitCode {
    let options = match parse_args(env::args().skip(1)) {
        Ok(Parsed::Run(options)) => options,
        Ok(Parsed::Help) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Ok(Parsed::Version) => {
            println!("sentinel-api {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Err(message) => {
            eprintln!("sentinel-api: {message}");
            eprintln!("{USAGE}");
            return ExitCode::FAILURE;
        }
    };

    let bind = match validate_bind(&options.bind) {
        Ok(bind) => bind,
        Err(message) => {
            eprintln!("sentinel-api: {message}");
            return ExitCode::FAILURE;
        }
    };
    let token = match load_or_create_token(&options.token_file) {
        Ok(token) => token,
        Err(error) => {
            eprintln!("sentinel-api: {error}");
            return ExitCode::FAILURE;
        }
    };
    let store = match Store::open(&options.database) {
        Ok(store) => store,
        Err(error) => {
            eprintln!("sentinel-api: cannot open database: {error}");
            return ExitCode::FAILURE;
        }
    };
    let state = Arc::new(AppState {
        store: Mutex::new(store),
        token: token.clone(),
    });
    let listener = match tokio::net::TcpListener::bind(bind).await {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!("sentinel-api: cannot bind {bind}: {error}");
            return ExitCode::FAILURE;
        }
    };
    let address = match listener.local_addr() {
        Ok(address) => address,
        Err(error) => {
            eprintln!("sentinel-api: cannot read local address: {error}");
            return ExitCode::FAILURE;
        }
    };
    println!("Sentinel explorer: http://{address}/#token={token}");
    println!("Token file (mode 0600): {}", options.token_file.display());
    println!("Database: {}", options.database.display());

    let app = build_router(state);
    if let Err(error) = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
    {
        eprintln!("sentinel-api stopped: {error}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| value.to_string()).collect()
    }

    #[test]
    fn parses_help_and_version_as_commands() {
        assert_eq!(parse_args(args(&["--help"])).unwrap(), Parsed::Help);
        assert_eq!(parse_args(args(&["-h"])).unwrap(), Parsed::Help);
        assert_eq!(parse_args(args(&["--version"])).unwrap(), Parsed::Version);
        assert_eq!(parse_args(args(&["-V"])).unwrap(), Parsed::Version);
        assert!(USAGE.contains("--version"));
        assert!(USAGE.contains("--help"));
    }

    #[test]
    fn derives_token_path_from_custom_database_unless_explicit() {
        let Parsed::Run(options) = parse_args(args(&["--database", "demo.db"])).unwrap() else {
            panic!("expected run options");
        };
        assert_eq!(options.database, PathBuf::from("demo.db"));
        assert_eq!(options.bind, "127.0.0.1:8787");
        assert_eq!(options.token_file, PathBuf::from("demo.db.token"));

        let Parsed::Run(options) = parse_args(args(&[
            "--database",
            "demo.db",
            "--token-file",
            "custom.token",
            "--bind",
            "[::1]:9000",
        ]))
        .unwrap() else {
            panic!("expected run options");
        };
        assert_eq!(options.token_file, PathBuf::from("custom.token"));
        assert_eq!(options.bind, "[::1]:9000");
    }

    #[test]
    fn rejects_missing_values_and_unknown_options() {
        assert!(parse_args(args(&["--database"]))
            .unwrap_err()
            .contains("--database"));
        assert!(parse_args(args(&["--bind"]))
            .unwrap_err()
            .contains("--bind"));
        assert!(parse_args(args(&["--bogus"]))
            .unwrap_err()
            .contains("unknown option"));
    }
}
