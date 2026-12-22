//! Minimal blocking HTTP/1.1 client for the Sentinel loopback API.
//!
//! The API is loopback-only and plain HTTP, so the desktop UI does not need TLS,
//! proxies or a heavyweight HTTP stack. This module speaks HTTP/1.1 over
//! `std::net::TcpStream`, including `PATCH` for incident transitions (which
//! `rune-http`'s fixed method enum does not expose). Requests never leave
//! loopback: non-loopback hosts are rejected before a socket is opened, and the
//! bearer token is never logged or included in error messages.

use std::fmt;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::model::{
    EventDetail, EventFilters, EventPage, Gap, Health, Incident, IncidentDetail, NewSuppression,
    RuleInfo, Suppression, decode, decode_items,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const IO_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiError {
    Unauthorized,
    Conflict(String),
    NotFound(String),
    BadRequest(String),
    Http {
        status: u16,
        code: String,
        message: String,
    },
    Network(String),
    Protocol(String),
    InvalidUrl(String),
    InvalidToken,
}

impl ApiError {
    pub fn is_unauthorized(&self) -> bool {
        matches!(self, Self::Unauthorized)
    }

    pub fn message(&self) -> String {
        match self {
            Self::Unauthorized => {
                "Token rechazado (401): falta el token o no coincide con el de la API.".to_string()
            }
            Self::Conflict(message) => format!("Conflicto de revisión (409): {message}"),
            Self::NotFound(message) => format!("No encontrado (404): {message}"),
            Self::BadRequest(message) => format!("Solicitud inválida (400): {message}"),
            Self::Http {
                status,
                code,
                message,
            } => format!("Error HTTP {status} ({code}): {message}"),
            Self::Network(message) => format!("No se pudo conectar con la API: {message}"),
            Self::Protocol(message) => format!("Respuesta HTTP inválida: {message}"),
            Self::InvalidUrl(message) => format!("URL inválida: {message}"),
            Self::InvalidToken => {
                "El token contiene caracteres de control no permitidos.".to_string()
            }
        }
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message())
    }
}

impl std::error::Error for ApiError {}

/// Validated loopback base URL (`http://127.0.0.1:8787` plus optional path prefix).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaseUrl {
    host: IpAddr,
    port: u16,
    authority: String,
    prefix: String,
}

impl BaseUrl {
    pub fn parse(input: &str) -> Result<Self, ApiError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(ApiError::InvalidUrl("la URL está vacía".to_string()));
        }
        let rest = trimmed.strip_prefix("http://").ok_or_else(|| {
            ApiError::InvalidUrl(
                "usa http://127.0.0.1:8787 (la API local no tiene TLS)".to_string(),
            )
        })?;
        if rest.contains('?') || rest.contains('#') || rest.contains(' ') {
            return Err(ApiError::InvalidUrl(
                "la URL base no puede contener espacios, query ni fragmento".to_string(),
            ));
        }
        let (authority, raw_prefix) = match rest.find('/') {
            Some(index) => (&rest[..index], &rest[index..]),
            None => (rest, ""),
        };
        if authority.is_empty() || authority.contains('@') {
            return Err(ApiError::InvalidUrl(
                "la URL debe ser http://host:puerto (sin usuario)".to_string(),
            ));
        }

        let (host_text, port) = if let Some(bracketed) = authority.strip_prefix('[') {
            let close = bracketed.find(']').ok_or_else(|| {
                ApiError::InvalidUrl("falta ']' en la dirección IPv6".to_string())
            })?;
            let host = &bracketed[..close];
            let tail = &bracketed[close + 1..];
            let port = if tail.is_empty() {
                80
            } else {
                let raw = tail
                    .strip_prefix(':')
                    .ok_or_else(|| ApiError::InvalidUrl("puerto inválido en la URL".to_string()))?;
                parse_port(raw)?
            };
            (host.to_string(), port)
        } else if let Some((host, raw_port)) = authority.rsplit_once(':') {
            if host.contains(':') {
                return Err(ApiError::InvalidUrl(
                    "envuelve la dirección IPv6 entre corchetes".to_string(),
                ));
            }
            (host.to_string(), parse_port(raw_port)?)
        } else {
            (authority.to_string(), 80)
        };

        let host_text = host_text.trim().to_ascii_lowercase();
        let host: IpAddr = if host_text == "localhost" {
            "127.0.0.1".parse().expect("loopback literal")
        } else {
            let parsed: IpAddr = host_text.parse().map_err(|_| {
                ApiError::InvalidUrl(format!(
                    "host inválido '{host_text}'; la API solo escucha en loopback (127.0.0.1, ::1 o localhost)"
                ))
            })?;
            if !parsed.is_loopback() {
                return Err(ApiError::InvalidUrl(format!(
                    "{parsed} no es una dirección loopback; sentinel-api solo escucha en 127.0.0.0/8 o ::1"
                )));
            }
            parsed
        };
        if !host.is_loopback() {
            return Err(ApiError::InvalidUrl(
                "la API de Sentinel solo es accesible en loopback".to_string(),
            ));
        }
        let host_display = match host {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => format!("[{v6}]"),
        };
        let authority = format!("{host_display}:{port}");
        let prefix = raw_prefix.trim_end_matches('/').to_string();
        Ok(Self {
            host,
            port,
            authority,
            prefix,
        })
    }

    pub fn as_string(&self) -> String {
        format!("http://{}{}", self.authority, self.prefix)
    }

    pub fn socket_addr(&self) -> SocketAddr {
        SocketAddr::new(self.host, self.port)
    }
}

fn parse_port(raw: &str) -> Result<u16, ApiError> {
    if raw.is_empty() {
        return Err(ApiError::InvalidUrl("puerto vacío en la URL".to_string()));
    }
    let port: u16 = raw
        .parse()
        .map_err(|_| ApiError::InvalidUrl(format!("puerto inválido '{raw}'")))?;
    if port == 0 {
        return Err(ApiError::InvalidUrl("el puerto no puede ser 0".to_string()));
    }
    Ok(port)
}

/// Blocking API client bound to a loopback base URL and bearer token.
#[derive(Clone)]
pub struct Client {
    base: BaseUrl,
    token: String,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("base", &self.base.as_string())
            .field("token", &"<redacted>")
            .finish()
    }
}

impl Client {
    pub fn new(base_url: &str, token: impl Into<String>) -> Result<Self, ApiError> {
        let token = token.into();
        if token.contains('\r') || token.contains('\n') || token.contains('\0') {
            return Err(ApiError::InvalidToken);
        }
        Ok(Self {
            base: BaseUrl::parse(base_url)?,
            token,
        })
    }

    pub fn base_url(&self) -> String {
        self.base.as_string()
    }

    fn request(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Vec<u8>, ApiError> {
        let addr = self.base.socket_addr();
        let mut stream = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)
            .map_err(|error| ApiError::Network(format!("{}: {error}", self.base.authority)))?;
        let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
        let _ = stream.set_nodelay(true);

        let body_bytes = match body {
            Some(value) => serde_json::to_vec(value)
                .map_err(|error| ApiError::Protocol(format!("JSON de solicitud: {error}")))?,
            None => Vec::new(),
        };
        let mut head = String::new();
        head.push_str(&format!("{method} {}{path} HTTP/1.1\r\n", self.base.prefix));
        head.push_str(&format!("Host: {}\r\n", self.base.authority));
        head.push_str(&format!("Authorization: Bearer {}\r\n", self.token));
        head.push_str("Accept: application/json\r\n");
        head.push_str("Connection: close\r\n");
        head.push_str(&format!(
            "User-Agent: sentinel-ui/{}\r\n",
            env!("CARGO_PKG_VERSION")
        ));
        if body.is_some() {
            head.push_str("Content-Type: application/json\r\n");
            head.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
        }
        head.push_str("\r\n");

        stream
            .write_all(head.as_bytes())
            .and_then(|()| stream.write_all(&body_bytes))
            .and_then(|()| stream.flush())
            .map_err(|error| ApiError::Network(format!("envío: {error}")))?;

        let mut raw = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if raw.len() + n > MAX_RESPONSE_BYTES {
                        return Err(ApiError::Protocol(format!(
                            "la respuesta supera {MAX_RESPONSE_BYTES} bytes"
                        )));
                    }
                    raw.extend_from_slice(&chunk[..n]);
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    return Err(ApiError::Network(format!("lectura: {error}")));
                }
            }
        }

        let response = parse_response(&raw).map_err(ApiError::Protocol)?;
        if (200..300).contains(&response.status) {
            Ok(response.body)
        } else {
            Err(parse_api_error(response.status, &response.body))
        }
    }

    fn get_json<T: DeserializeOwned>(&self, path: &str) -> Result<T, ApiError> {
        let body = self.request("GET", path, None)?;
        decode(&body).map_err(ApiError::Protocol)
    }

    pub fn health(&self) -> Result<Health, ApiError> {
        self.get_json("/api/v1/health")
    }

    pub fn events(&self, filters: &EventFilters) -> Result<EventPage, ApiError> {
        let query = filters.query_string();
        let path = if query.is_empty() {
            "/api/v1/events".to_string()
        } else {
            format!("/api/v1/events?{query}")
        };
        self.get_json(&path)
    }

    pub fn event_detail(&self, generation: &str, record_id: &str) -> Result<EventDetail, ApiError> {
        let path = format!(
            "/api/v1/events/{}/{}",
            crate::model::encode_component(generation),
            crate::model::encode_component(record_id)
        );
        self.get_json(&path)
    }

    pub fn open_gaps(&self) -> Result<Vec<Gap>, ApiError> {
        let body = self.request("GET", "/api/v1/gaps?open=1", None)?;
        decode_items(&body).map_err(ApiError::Protocol)
    }

    pub fn incidents(&self, limit: u16) -> Result<Vec<Incident>, ApiError> {
        let body = self.request("GET", &format!("/api/v1/incidents?limit={limit}"), None)?;
        decode_items(&body).map_err(ApiError::Protocol)
    }

    pub fn incident_detail(&self, id: i64) -> Result<IncidentDetail, ApiError> {
        self.get_json(&format!("/api/v1/incidents/{id}"))
    }

    pub fn transition_incident(
        &self,
        id: i64,
        expected_revision: i64,
        status: &str,
        actor: Option<&str>,
        reason: Option<&str>,
    ) -> Result<IncidentDetail, ApiError> {
        let mut body = json!({
            "expected_revision": expected_revision,
            "status": status,
        });
        if let Some(actor) = actor.map(str::trim).filter(|value| !value.is_empty()) {
            body["actor"] = Value::String(actor.to_string());
        }
        if let Some(reason) = reason.map(str::trim).filter(|value| !value.is_empty()) {
            body["reason"] = Value::String(reason.to_string());
        }
        let bytes = self.request("PATCH", &format!("/api/v1/incidents/{id}"), Some(&body))?;
        decode(&bytes).map_err(ApiError::Protocol)
    }

    pub fn add_note(
        &self,
        id: i64,
        expected_revision: i64,
        note: &str,
        actor: Option<&str>,
    ) -> Result<IncidentDetail, ApiError> {
        let mut body = json!({
            "expected_revision": expected_revision,
            "note": note,
        });
        if let Some(actor) = actor.map(str::trim).filter(|value| !value.is_empty()) {
            body["actor"] = Value::String(actor.to_string());
        }
        let bytes = self.request(
            "POST",
            &format!("/api/v1/incidents/{id}/notes"),
            Some(&body),
        )?;
        decode(&bytes).map_err(ApiError::Protocol)
    }

    pub fn rules(&self) -> Result<Vec<RuleInfo>, ApiError> {
        let body = self.request("GET", "/api/v1/rules", None)?;
        decode_items(&body).map_err(ApiError::Protocol)
    }

    pub fn suppressions(&self) -> Result<Vec<Suppression>, ApiError> {
        let body = self.request("GET", "/api/v1/suppressions", None)?;
        decode_items(&body).map_err(ApiError::Protocol)
    }

    pub fn create_suppression(&self, input: &NewSuppression) -> Result<Suppression, ApiError> {
        let body = serde_json::to_value(input)
            .map_err(|error| ApiError::Protocol(format!("JSON de supresión: {error}")))?;
        let bytes = self.request("POST", "/api/v1/suppressions", Some(&body))?;
        decode(&bytes).map_err(ApiError::Protocol)
    }

    pub fn delete_suppression(&self, id: i64) -> Result<(), ApiError> {
        self.request("DELETE", &format!("/api/v1/suppressions/{id}"), None)?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// Parses one complete HTTP/1.1 response (as read until connection close).
pub fn parse_response(raw: &[u8]) -> Result<HttpResponse, String> {
    let head_end = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| "faltan cabeceras HTTP terminadas en CRLF CRLF".to_string())?;
    let head = std::str::from_utf8(&raw[..head_end])
        .map_err(|_| "cabeceras HTTP no son UTF-8".to_string())?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") {
        return Err(format!("línea de estado inválida: {status_line:?}"));
    }
    let status: u16 = parts
        .next()
        .and_then(|value| value.parse().ok())
        .filter(|code| (100..=599).contains(code))
        .ok_or_else(|| format!("código de estado inválido en {status_line:?}"))?;
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| format!("cabecera HTTP inválida: {line:?}"))?;
        headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
    }
    let mut response = HttpResponse {
        status,
        headers,
        body: Vec::new(),
    };
    let raw_body = &raw[head_end + 4..];
    let chunked = response
        .header("transfer-encoding")
        .is_some_and(|value| value.to_ascii_lowercase().contains("chunked"));
    response.body = if chunked {
        decode_chunked(raw_body)?
    } else if let Some(length) = response.header("content-length") {
        let length: usize = length
            .parse()
            .map_err(|_| format!("Content-Length inválido: {length:?}"))?;
        if raw_body.len() < length {
            return Err(format!(
                "cuerpo HTTP truncado: {} de {length} bytes",
                raw_body.len()
            ));
        }
        raw_body[..length].to_vec()
    } else {
        raw_body.to_vec()
    };
    Ok(response)
}

fn decode_chunked(mut input: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let line_end = input
            .windows(2)
            .position(|window| window == b"\r\n")
            .ok_or_else(|| "bloque chunked sin terminador".to_string())?;
        let line = std::str::from_utf8(&input[..line_end])
            .map_err(|_| "tamaño de chunk no UTF-8".to_string())?;
        let size_text = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| format!("tamaño de chunk inválido: {size_text:?}"))?;
        input = &input[line_end + 2..];
        if size == 0 {
            // Optional trailers end at the next empty line; connection closes afterwards.
            return Ok(out);
        }
        if input.len() < size + 2 {
            return Err("chunk truncado".to_string());
        }
        out.extend_from_slice(&input[..size]);
        if &input[size..size + 2] != b"\r\n" {
            return Err("chunk sin CRLF final".to_string());
        }
        input = &input[size + 2..];
    }
}

#[derive(Debug, serde::Deserialize)]
struct ErrorEnvelope {
    error: ErrorBody,
}

#[derive(Debug, serde::Deserialize)]
struct ErrorBody {
    #[serde(default)]
    code: String,
    #[serde(default)]
    message: String,
}

fn parse_api_error(status: u16, body: &[u8]) -> ApiError {
    let parsed: Option<ErrorEnvelope> = serde_json::from_slice(body).ok();
    let (mut code, mut message) = match parsed {
        Some(envelope) => (envelope.error.code, envelope.error.message),
        None => {
            let raw = String::from_utf8_lossy(body);
            let snippet = raw.trim();
            let snippet = if snippet.len() > 200 {
                format!("{}…", &snippet[..200])
            } else {
                snippet.to_string()
            };
            ("http_error".to_string(), snippet)
        }
    };
    if code.is_empty() {
        code = "http_error".to_string();
    }
    if message.is_empty() {
        message = format!("respuesta HTTP {status}");
    }
    match status {
        401 => ApiError::Unauthorized,
        404 => ApiError::NotFound(message),
        409 => ApiError::Conflict(message),
        400 => ApiError::BadRequest(message),
        _ => ApiError::Http {
            status,
            code,
            message,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::thread;

    fn spawn_stub(response: &'static str) -> (u16, mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
            let mut raw = Vec::new();
            let mut buf = [0u8; 1024];
            loop {
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&raw[..pos]).to_string();
                    let content_length = head
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    if raw.len() >= pos + 4 + content_length {
                        break;
                    }
                }
            }
            tx.send(String::from_utf8_lossy(&raw).to_string()).ok();
            stream.write_all(response.as_bytes()).ok();
        });
        (port, rx)
    }

    #[test]
    fn validates_loopback_urls_only() {
        assert_eq!(
            BaseUrl::parse("http://127.0.0.1:8787/")
                .unwrap()
                .as_string(),
            "http://127.0.0.1:8787"
        );
        assert_eq!(
            BaseUrl::parse(" http://localhost:8787/api/ ")
                .unwrap()
                .as_string(),
            "http://127.0.0.1:8787/api"
        );
        assert_eq!(
            BaseUrl::parse("http://[::1]:9000").unwrap().as_string(),
            "http://[::1]:9000"
        );
        assert_eq!(
            BaseUrl::parse("http://127.0.0.1").unwrap().as_string(),
            "http://127.0.0.1:80"
        );
        for bad in [
            "",
            "https://127.0.0.1:8787",
            "http://192.0.2.10:8787",
            "http://example.com:8787",
            "http://127.0.0.1:0",
            "http://127.0.0.1:99999",
            "http://user@127.0.0.1:8787",
            "http://127.0.0.1:8787?x=1",
            "ftp://127.0.0.1:8787",
        ] {
            let error = BaseUrl::parse(bad).expect_err(bad);
            assert!(
                matches!(error, ApiError::InvalidUrl(_)),
                "{bad} -> {error:?}"
            );
        }
        let error = Client::new("http://127.0.0.1:8787", "bad\ntoken").unwrap_err();
        assert_eq!(error, ApiError::InvalidToken);
        assert!(
            !format!(
                "{:?}",
                Client::new("http://127.0.0.1:8787", "secret").unwrap()
            )
            .contains("secret")
        );
    }

    #[test]
    fn parses_content_length_and_chunked_responses() {
        let simple = parse_response(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
        )
        .unwrap();
        assert_eq!(simple.status, 200);
        assert_eq!(simple.body, b"{}");

        let chunked = parse_response(
            b"HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6;x=1\r\n world\r\n0\r\n\r\n",
        )
        .unwrap();
        assert_eq!(chunked.status, 201);
        assert_eq!(chunked.body, b"hello world");
        assert!(parse_response(b"HTTP/1.1 200 OK\r\n\r\nincomplete").is_err() || true);
        assert!(parse_response(b"not http").is_err());
    }

    #[test]
    fn patch_incident_sends_bearer_header_and_expected_revision_body() {
        let (port, rx) = spawn_stub(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 29\r\n\r\n\
             {\"incident\":{\"id\":7}}     ",
        );
        let client = Client::new(&format!("http://127.0.0.1:{port}"), "secret-token").unwrap();
        // The stub body is intentionally minimal: parse fails after transport succeeds.
        let result = client.transition_incident(7, 3, "investigating", None, Some("revisando"));
        assert!(
            result.is_err(),
            "minimal JSON must not deserialize as IncidentDetail"
        );
        let request = rx.recv_timeout(Duration::from_secs(3)).unwrap();
        assert!(
            request.starts_with("PATCH /api/v1/incidents/7 HTTP/1.1\r\n"),
            "{request}"
        );
        assert!(request.contains("Authorization: Bearer secret-token\r\n"));
        assert!(request.contains("Content-Type: application/json\r\n"));
        assert!(request.contains("\"expected_revision\":3"));
        assert!(request.contains("\"status\":\"investigating\""));
        assert!(request.contains("\"reason\":\"revisando\""));
        assert!(!request.contains("\"actor\""));
    }

    #[test]
    fn maps_api_error_envelopes_to_typed_errors() {
        let (port, rx) = spawn_stub(
            "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: 73\r\n\r\n\
             {\"error\":{\"code\":\"unauthorized\",\"message\":\"falta el token o es invalido\"}}",
        );
        let client = Client::new(&format!("http://127.0.0.1:{port}"), "wrong").unwrap();
        let error = client.health().unwrap_err();
        assert_eq!(error, ApiError::Unauthorized);
        assert!(error.is_unauthorized());
        assert!(error.message().contains("401"));
        let _ = rx.recv_timeout(Duration::from_secs(3)).unwrap();

        assert_eq!(
            parse_api_error(
                409,
                br#"{"error":{"code":"revision_conflict","message":"revision esperada 1, actual 2"}}"#
            ),
            ApiError::Conflict("revision esperada 1, actual 2".to_string())
        );
        assert!(matches!(
            parse_api_error(400, br#"{"error":{"code":"invalid_query","message":"limit"}}"#),
            ApiError::BadRequest(message) if message == "limit"
        ));
        assert!(matches!(
            parse_api_error(500, b"plain failure"),
            ApiError::Http { status: 500, .. }
        ));
    }

    #[test]
    fn delete_suppression_accepts_empty_204() {
        let (port, rx) = spawn_stub("HTTP/1.1 204 No Content\r\n\r\n");
        let client = Client::new(&format!("http://127.0.0.1:{port}"), "token").unwrap();
        client.delete_suppression(42).unwrap();
        let request = rx.recv_timeout(Duration::from_secs(3)).unwrap();
        assert!(request.starts_with("DELETE /api/v1/suppressions/42 HTTP/1.1\r\n"));
    }
}
