//! Command-line parsing and credential resolution for `sentinel-ui`.
//!
//! Only the flags owned by the app are interpreted here; Rune's headless
//! tooling flags (`--snap`, `--scene`, `--tree`, `--size`, ...) are left for
//! `App::run` to parse in debug builds. The token value is never printed.

use std::path::{Path, PathBuf};

use crate::client::BaseUrl;
use crate::demo::DEMO_URL;
use crate::state::LaunchConfig;

pub const USAGE: &str = "\
usage: sentinel-ui [OPTIONS] [RUNE TOOLING FLAGS]

Native Rune desktop analyst console for the Sentinel loopback API.

Options:
  --url URL          Base URL of the Sentinel loopback API (default http://127.0.0.1:8787)
  --token TOKEN      Bearer token (prefer --token-file or SENTINEL_TOKEN)
  --token-file FILE  File containing the bearer token (default sentinel.db.token)
  -h, --help         Print this help to stdout and exit
  -V, --version      Print sentinel-ui <version> to stdout and exit

Environment:
  SENTINEL_API_URL   Default for --url
  SENTINEL_TOKEN     Bearer token when --token/--token-file are not given

The default URL is http://127.0.0.1:8787 and the default token file is
sentinel.db.token in the current directory. If no token is available the app
opens the connection screen where the token can be pasted; it is kept in memory
only and never written to disk. URLs must be loopback (127.0.0.1, ::1 or
localhost); the client speaks plain HTTP only.

Debug builds expose Rune's headless tooling flags:
  --snap PNG [--scene NAME] [--size WxH] [--settle]  render a scene to PNG
  --tree FILE                                         dump the layout/a11y tree
  --list-scenes                                       list built-in demo scenes
Scenes: dashboard, incident, events, event-detail, suppressions, degraded,
token, connection-error.
";

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Options {
    pub url: Option<String>,
    pub token: Option<String>,
    pub token_file: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parsed {
    Run(Options),
    Help,
    Version,
}

#[derive(Debug, Clone, Default)]
pub struct EnvDefaults {
    pub api_url: Option<String>,
    pub token: Option<String>,
}

/// Parses app-owned flags; unknown flags stay for Rune's own CLI parser.
pub fn parse_args<I>(args: I) -> Result<Parsed, String>
where
    I: IntoIterator<Item = String>,
{
    let mut options = Options::default();
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--help" | "-h" => return Ok(Parsed::Help),
            "--version" | "-V" => return Ok(Parsed::Version),
            "--url" => {
                options.url = Some(
                    iter.next()
                        .ok_or_else(|| "--url necesita un valor".to_string())?,
                );
            }
            "--token" => {
                options.token = Some(
                    iter.next()
                        .ok_or_else(|| "--token necesita un valor".to_string())?,
                );
            }
            "--token-file" => {
                options.token_file =
                    Some(PathBuf::from(iter.next().ok_or_else(|| {
                        "--token-file necesita un valor".to_string()
                    })?));
            }
            other if other.starts_with("--url=") => {
                options.url = Some(other["--url=".len()..].to_string());
            }
            other if other.starts_with("--token=") => {
                options.token = Some(other["--token=".len()..].to_string());
            }
            other if other.starts_with("--token-file=") => {
                options.token_file = Some(PathBuf::from(&other["--token-file=".len()..]));
            }
            _ => {}
        }
    }
    Ok(Parsed::Run(options))
}

fn clean_token(raw: &str) -> Result<String, String> {
    let token = raw.trim();
    if token.is_empty() {
        return Err("el token está vacío".to_string());
    }
    if token.contains(['\r', '\n', '\0']) {
        return Err("el token contiene caracteres de control no permitidos".to_string());
    }
    Ok(token.to_string())
}

fn read_token_file(path: &Path) -> Result<String, String> {
    let raw = std::fs::read_to_string(path).map_err(|error| {
        format!(
            "no se pudo leer el archivo de token {}: {error}",
            path.display()
        )
    })?;
    clean_token(&raw).map_err(|error| format!("{}: {error}", path.display()))
}

/// Resolves URL and token precedence: flags, environment, then token file.
pub fn resolve_config(
    options: Options,
    env: EnvDefaults,
    cwd: &Path,
) -> Result<LaunchConfig, String> {
    let raw_url = options
        .url
        .or(env.api_url)
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| DEMO_URL.to_string());
    let base = BaseUrl::parse(&raw_url).map_err(|error| error.message())?;

    let token = if let Some(raw) = options.token {
        Some(clean_token(&raw)?)
    } else if let Some(raw) = env.token.filter(|value| !value.trim().is_empty()) {
        Some(clean_token(&raw)?)
    } else if let Some(path) = options.token_file {
        Some(read_token_file(&path)?)
    } else {
        let default = cwd.join("sentinel.db.token");
        if default.exists() {
            Some(read_token_file(&default)?)
        } else {
            return Ok(LaunchConfig {
                url: base.as_string(),
                token: None,
                gate_notice: Some(format!(
                    "No se encontró {} en el directorio actual. Pega el token Bearer o usa --token-file.",
                    default.display()
                )),
            });
        }
    };

    Ok(LaunchConfig {
        url: base.as_string(),
        token,
        gate_notice: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn temp_dir() -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "sentinel-ui-cli-{}-{nanos}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|value| (*value).to_string()).collect()
    }

    #[test]
    fn help_and_version_take_precedence() {
        assert_eq!(parse_args(strings(&["--help"])).unwrap(), Parsed::Help);
        assert_eq!(parse_args(strings(&["-h"])).unwrap(), Parsed::Help);
        assert_eq!(
            parse_args(strings(&["--version"])).unwrap(),
            Parsed::Version
        );
        assert_eq!(parse_args(strings(&["-V"])).unwrap(), Parsed::Version);
        assert_eq!(
            parse_args(strings(&["--scene", "dashboard", "--help"])).unwrap(),
            Parsed::Help
        );
    }

    #[test]
    fn parses_app_flags_and_ignores_rune_flags() {
        let parsed = parse_args(strings(&[
            "--url",
            "http://127.0.0.1:9000",
            "--snap",
            "out.png",
            "--scene",
            "events",
            "--token-file",
            "custom.token",
            "--token=abc",
        ]))
        .unwrap();
        let Parsed::Run(options) = parsed else {
            panic!("expected run");
        };
        assert_eq!(options.url.as_deref(), Some("http://127.0.0.1:9000"));
        assert_eq!(options.token_file, Some(PathBuf::from("custom.token")));
        assert_eq!(options.token.as_deref(), Some("abc"));
        assert!(parse_args(strings(&["--url"])).is_err());
        assert!(parse_args(strings(&["--token-file"])).is_err());
    }

    #[test]
    fn resolves_defaults_env_and_missing_default_token() {
        let dir = temp_dir();
        let config = resolve_config(Options::default(), EnvDefaults::default(), &dir).unwrap();
        assert_eq!(config.url, "http://127.0.0.1:8787");
        assert!(config.token.is_none());
        assert!(
            config
                .gate_notice
                .as_deref()
                .unwrap()
                .contains("sentinel.db.token")
        );

        let config = resolve_config(
            Options::default(),
            EnvDefaults {
                api_url: Some("http://localhost:9001/".into()),
                token: Some("env-token".into()),
            },
            &dir,
        )
        .unwrap();
        assert_eq!(config.url, "http://127.0.0.1:9001");
        assert_eq!(config.token.as_deref(), Some("env-token"));

        let config = resolve_config(
            Options {
                token: Some("flag-token".into()),
                ..Options::default()
            },
            EnvDefaults {
                api_url: None,
                token: Some("env-token".into()),
            },
            &dir,
        )
        .unwrap();
        assert_eq!(config.token.as_deref(), Some("flag-token"));
    }

    #[test]
    fn reads_default_and_explicit_token_files_without_printing_token() {
        let dir = temp_dir();
        let default_path = dir.join("sentinel.db.token");
        std::fs::write(&default_path, "token-from-default-file\n").unwrap();
        let config = resolve_config(Options::default(), EnvDefaults::default(), &dir).unwrap();
        assert_eq!(config.token.as_deref(), Some("token-from-default-file"));
        assert!(!format!("{config:?}").contains("token-from-default-file"));

        let explicit = dir.join("explicit.token");
        std::fs::write(&explicit, "  explicit-secret  \n").unwrap();
        let config = resolve_config(
            Options {
                token_file: Some(explicit.clone()),
                ..Options::default()
            },
            EnvDefaults::default(),
            &dir,
        )
        .unwrap();
        assert_eq!(config.token.as_deref(), Some("explicit-secret"));

        let missing = resolve_config(
            Options {
                token_file: Some(dir.join("missing.token")),
                ..Options::default()
            },
            EnvDefaults::default(),
            &dir,
        )
        .unwrap_err();
        assert!(missing.contains("no se pudo leer"), "{missing}");
        let debug = format!("{missing:?}");
        assert!(!debug.contains("secret"));

        let bad_url = resolve_config(
            Options {
                url: Some("http://192.0.2.1:8787".into()),
                ..Options::default()
            },
            EnvDefaults::default(),
            &dir,
        )
        .unwrap_err();
        assert!(bad_url.contains("loopback"), "{bad_url}");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
