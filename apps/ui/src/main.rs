#![forbid(unsafe_code)]

//! `sentinel-ui` — native Rune desktop console for the Sentinel loopback API.
//!
//! Run with `sentinel-ui [--url http://127.0.0.1:8787] [--token-file FILE] [--token TOKEN]`.
//! Debug builds also accept Rune's headless tooling flags (`--snap`, `--scene`, `--tree`,
//! `--list-scenes`, `--size`) for deterministic scene renders and tests.

use std::env;
use std::process::ExitCode;

use sentinel_ui::cli::{EnvDefaults, Parsed, USAGE, parse_args, resolve_config};
use sentinel_ui::gfx::Gfx;
use sentinel_ui::state::{LaunchConfig, State, State as UiState};
use sentinel_ui::view;

fn main() -> ExitCode {
    let parsed = match parse_args(env::args().skip(1)) {
        Ok(parsed) => parsed,
        Err(message) => {
            eprintln!("sentinel-ui: {message}");
            eprintln!("{USAGE}");
            return ExitCode::FAILURE;
        }
    };
    let config = match parsed {
        Parsed::Help => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Parsed::Version => {
            println!("sentinel-ui {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Parsed::Run(options) => {
            let cwd = match env::current_dir() {
                Ok(path) => path,
                Err(error) => {
                    eprintln!("sentinel-ui: no se pudo leer el directorio actual: {error}");
                    return ExitCode::FAILURE;
                }
            };
            let env_defaults = EnvDefaults {
                api_url: env::var("SENTINEL_API_URL").ok(),
                token: env::var("SENTINEL_TOKEN").ok(),
            };
            match resolve_config(options, env_defaults, &cwd) {
                Ok(config) => config,
                Err(message) => {
                    eprintln!("sentinel-ui: {message}");
                    return ExitCode::FAILURE;
                }
            }
        }
    };

    let mut spec = rune::AppSpec::<UiState>::new(
        "Sentinel",
        (1280.0, 840.0),
        || State::new(LaunchConfig::default()),
        view::view,
    );
    spec.min_size = Some((920.0, 620.0));
    spec.scenes = view::SCENES;
    spec.setup = Some(State::setup);
    spec.poll = Some(State::poll);

    let app = rune::App::new(spec).compositor(Gfx::default());
    let handle = app.handle();
    let init_config = config;
    app.init(move || State::new(init_config))
        .on_ready(move |_| {
            handle.update(|s, tx| {
                s.on_ready();
                tx.instant();
            });
        })
        .run();
    ExitCode::SUCCESS
}
