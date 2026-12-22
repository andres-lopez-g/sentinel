//! Sentinel loopback API and analyst explorer entry point.

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use sentinel_agent_core::Store;
use sentinel_api::{build_router, load_or_create_token, validate_bind, AppState};

struct Options {
    database: PathBuf,
    bind: String,
    token_file: PathBuf,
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

fn usage() {
    eprintln!(
        "usage: sentinel-api [--database FILE] [--bind 127.0.0.1:8787] [--token-file FILE]\n\
         \n\
         Serves the embedded analyst explorer and the loopback JSON API.\n\
         Only loopback bind addresses are accepted."
    );
}

fn parse_options() -> Result<Options, String> {
    let mut options = Options::default();
    let mut explicit_token = false;
    let mut args = env::args().skip(1);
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
            "--help" | "-h" => return Err("help".to_string()),
            other => return Err(format!("unknown option {other}")),
        }
    }
    Ok(options)
}

#[tokio::main]
async fn main() -> ExitCode {
    let options = match parse_options() {
        Ok(options) => options,
        Err(message) => {
            if message != "help" {
                eprintln!("sentinel-api: {message}");
            }
            usage();
            return if message == "help" {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            };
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
