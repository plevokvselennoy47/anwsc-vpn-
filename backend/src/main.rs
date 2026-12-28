//! Компаньон-бэкенд ANWSC™(ZPN) для контейнера.
//!
//! Слушает только loopback (либо 0.0.0.0 внутри контейнера, где публикация
//! порта ограничена Compose), требует токен и session id, выданные приложением,
//! и имеет TTL: если приложение исчезло без корректного выхода, процесс сам
//! завершится. Без этих переменных сервис не стартует — отдельно он бесполезен.

use serde_json::{json, Value};
use std::env;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process;
use std::time::{Duration, Instant};

mod config {
    use std::path::PathBuf;

    pub fn config_dir() -> PathBuf {
        std::env::var("XDG_CONFIG_HOME")
            .ok()
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var("HOME")
                    .ok()
                    .map(|home| PathBuf::from(home).join(".config"))
            })
            .unwrap_or_else(|| PathBuf::from("/tmp"))
            .join("anwsc-zpn")
    }

    /// Порт `config::is_valid_dns_server` из src-tauri (для vpn_singbox).
    pub(crate) fn is_valid_dns_server(value: &str) -> bool {
        if value.trim().is_empty() || value.len() > 253 {
            return false;
        }
        if let Ok(address) = value.parse::<std::net::IpAddr>() {
            return !address.is_unspecified();
        }
        super::settings::is_valid_hostname(value)
    }
}

#[path = "../../src-tauri/src/vpn_profile.rs"]
mod vpn_profile;
#[path = "../../src-tauri/src/vpn_singbox.rs"]
mod vpn_singbox;
#[path = "../../src-tauri/src/vpn_import.rs"]
mod vpn_import;
#[path = "../../src-tauri/src/updater.rs"]
mod updater;
#[path = "../../src-tauri/src/network.rs"]
mod network;
#[path = "../../src-tauri/src/settings.rs"]
mod settings;
#[path = "../../src-tauri/src/vpn_manager.rs"]
mod vpn_manager;
#[path = "../../src-tauri/src/config.rs"]
mod app_config;

/// Мост: `vpn_manager` обращается к `crate::config::AppConfig`, который в
/// контейнерном бэкенде живёт в модуле `app_config` (модуль `config` занят
/// локальным `config_dir()`).
#[allow(dead_code)]
mod config_shim {
    pub use crate::app_config::AppConfig;
}
use config_shim as config_real;

const VERSION: &str = "1.0.0";
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;

fn main() {
    let token = env::var("ANWSC_BACKEND_TOKEN").unwrap_or_default();
    let session = env::var("ANWSC_SESSION_ID").unwrap_or_default();
    if token.len() < 16 || session.is_empty() {
        eprintln!("ANWSC backend requires ANWSC_BACKEND_TOKEN and ANWSC_SESSION_ID from the app");
        process::exit(2);
    }

    let bind = env::var("ANWSC_BACKEND_BIND").unwrap_or_else(|_| "127.0.0.1:8787".into());
    let container_mode = env::var("ANWSC_CONTAINER_MODE").ok().as_deref() == Some("1");
    if !valid_bind(&bind, container_mode) {
        eprintln!("Refusing to bind {bind}: backend must stay loopback-only");
        process::exit(2);
    }

    let ttl = env::var("ANWSC_SESSION_TTL_SECONDS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(3600)
        .clamp(60, 86_400);

    let listener = match TcpListener::bind(&bind) {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!("Cannot bind {bind}: {error}");
            process::exit(1);
        }
    };

    println!("ANWSC™(ZPN) backend session {session} listening on {bind}");
    let started = Instant::now();
    let ttl_seconds = ttl;

    // TTL должен работать и без новых подключений: иначе осиротевший бэкенд
    // с открытым listener никогда не завершится.
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(ttl_seconds));
        eprintln!("Session TTL expired, stopping orphaned backend");
        process::exit(0);
    });

    for incoming in listener.incoming() {
        if started.elapsed() >= Duration::from_secs(ttl) {
            eprintln!("Session TTL expired, stopping orphaned backend");
            break;
        }
        match incoming {
            Ok(stream) => handle(stream, &token, &session),
            Err(error) => eprintln!("Connection error: {error}"),
        }
    }
}

fn valid_bind(bind: &str, container_mode: bool) -> bool {
    let (host, port) = match bind.rsplit_once(':') {
        Some(pair) => pair,
        None => return false,
    };
    if port.parse::<u16>().is_err() {
        return false;
    }
    let host = host.trim_matches(['[', ']']);
    if host == "127.0.0.1" || host == "::1" {
        return true;
    }
    container_mode && host == "0.0.0.0"
}

fn handle(mut stream: TcpStream, token: &str, session: &str) {
    stream.set_read_timeout(Some(Duration::from_secs(10))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(10))).ok();

    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        match stream.read(&mut chunk) {
            Ok(0) => return,
            Ok(size) => {
                buffer.extend_from_slice(&chunk[..size]);
                if buffer.len() > MAX_HEADER_BYTES {
                    send(&mut stream, 431, json!({ "error": "headers too large" }));
                    return;
                }
                if let Some(position) = find_subslice(&buffer, b"\r\n\r\n") {
                    break position + 4;
                }
            }
            Err(error) => {
                eprintln!("Read error: {error}");
                return;
            }
        }
    };

    let headers = String::from_utf8_lossy(&buffer[..header_end]).to_string();
    let authorized = headers.lines().any(|line| {
        match line.split_once(':') {
            Some((name, value))
                if name.eq_ignore_ascii_case("x-anwsc-token") && value.trim() == token =>
            {
                true
            }
            _ => false,
        }
    });
    if !authorized {
        send(&mut stream, 401, json!({ "error": "unauthorized" }));
        return;
    }

    let content_length = headers
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.eq_ignore_ascii_case("content-length") {
                value.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    if content_length > MAX_BODY_BYTES {
        send(&mut stream, 413, json!({ "error": "body too large" }));
        return;
    }

    let mut body = buffer[header_end..].to_vec();
    if body.len() > content_length {
        body.truncate(content_length);
    }
    while body.len() < content_length {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(size) => {
                let remaining = content_length - body.len();
                body.extend_from_slice(&chunk[..size.min(remaining)]);
            }
            Err(error) => {
                eprintln!("Read error: {error}");
                return;
            }
        }
    }

    let request_line = headers.lines().next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    let (status, response) = route(method, path, &body, session);
    send(&mut stream, status, response);
}

fn route(method: &str, path: &str, body: &[u8], session: &str) -> (u16, Value) {
    match (method, path) {
        ("GET", "/health") => (
            200,
            json!({
                "ok": true,
                "service": "anwsc-zpn-backend",
                "version": VERSION,
                "session": session,
            }),
        ),
        ("GET", "/v1/session") => (
            200,
            json!({ "session": session, "version": VERSION }),
        ),
        ("POST", "/v1/analyze") => {
            let input = match json_field(body, "input") {
                Ok(value) => value,
                Err(response) => return (400, response),
            };
            match vpn_import::analyze(&input) {
                Ok(profile) => match serde_json::to_value(profile) {
                    Ok(value) => (200, value),
                    Err(error) => (500, json!({ "error": error.to_string() })),
                },
                Err(error) => (422, json!({ "error": error })),
            }
        }
        ("POST", "/v1/fetch") => {
            let url = match json_field(body, "url") {
                Ok(value) => value,
                Err(response) => return (400, response),
            };
            match vpn_import::fetch(&url) {
                Ok(content) => (200, json!({ "content": content })),
                Err(error) => (422, json!({ "error": error })),
            }
        }
        ("POST", "/v1/updates") => {
            let current = json_field(body, "current").unwrap_or_else(|_| VERSION.to_string());
            let url = match json_field(body, "url") {
                Ok(value) => value,
                Err(response) => return (400, response),
            };
            match updater::check(&current, &url) {
                Ok(info) => match serde_json::to_value(info) {
                    Ok(value) => (200, value),
                    Err(error) => (500, json!({ "error": error.to_string() })),
                },
                Err(error) => (422, json!({ "error": error })),
            }
        }
        ("GET", "/v1/network-test") => match serde_json::to_value(network::test_connectivity()) {
            Ok(value) => (200, value),
            Err(error) => (500, json!({ "error": error.to_string() })),
        },
        ("POST", "/v1/settings/normalize") => {
            let raw: Value = match serde_json::from_slice(body) {
                Ok(value) => value,
                Err(error) => {
                    return (400, json!({ "error": error.to_string() }));
                }
            };
            let normalized = settings::normalize_settings(Some(&raw));
            match serde_json::to_value(normalized) {
                Ok(value) => (200, value),
                Err(error) => (500, json!({ "error": error.to_string() })),
            }
        }
        ("POST", "/v1/settings/to-backend") => {
            let raw: Value = match serde_json::from_slice(body) {
                Ok(value) => value,
                Err(error) => {
                    return (400, json!({ "error": error.to_string() }));
                }
            };
            let normalized = settings::normalize_settings(Some(&raw));
            (200, settings::to_backend_config(&normalized))
        }
        ("POST", "/v1/settings/from-backend") => {
            let raw: Value = match serde_json::from_slice(body) {
                Ok(value) => value,
                Err(error) => {
                    return (400, json!({ "error": error.to_string() }));
                }
            };
            match serde_json::to_value(settings::from_backend_config(&raw)) {
                Ok(value) => (200, value),
                Err(error) => (500, json!({ "error": error.to_string() })),
            }
        }
        _ => (404, json!({ "error": "not found" })),
    }
}

fn json_field(body: &[u8], key: &str) -> Result<String, Value> {
    let value: Value = serde_json::from_slice(body).map_err(|error| json!({ "error": error.to_string() }))?;
    value
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| json!({ "error": format!("missing string field: {key}") }))
}

fn send(stream: &mut TcpStream, status: u16, body: Value) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        413 => "Payload Too Large",
        422 => "Unprocessable Entity",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        _ => "Error",
    };
    let payload = body.to_string();
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: application/json; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Connection: close\r\n\r\n",
        payload.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(payload.as_bytes());
    let _ = stream.flush();
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|window| window == needle)
}
