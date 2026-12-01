use serde::{Deserialize, Serialize};
use std::net::{TcpStream, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::fs;
#[cfg(any(target_os = "macos", target_os = "windows"))]
use std::process::Command;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
const TEST_ENDPOINT: &str = "1.1.1.1:53";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestResult {
    pub ok: bool,
    pub latency_ms: u32,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct NetworkInfo {
    pub local_ip: String,
    pub interface: String,
    pub gateway: String,
    pub dns_server: String,
    pub endpoint: String,
}

/// Проверяем доступность публичного DNS-резолвера по TCP:53.
pub fn test_connectivity() -> TestResult {
    let start = Instant::now();

    let address = match TEST_ENDPOINT.to_socket_addrs() {
        Ok(mut addresses) => match addresses.next() {
            Some(address) => address,
            None => {
                return TestResult {
                    ok: false,
                    latency_ms: 0,
                    message: "Не удалось определить адрес сервера проверки".to_string(),
                }
            }
        },
        Err(error) => {
            return TestResult {
                ok: false,
                latency_ms: 0,
                message: format!("Ошибка резолвинга: {error}"),
            }
        }
    };

    match TcpStream::connect_timeout(&address, CONNECT_TIMEOUT) {
        Ok(_) => TestResult {
            ok: true,
            latency_ms: start.elapsed().as_millis().min(u32::MAX as u128) as u32,
            message: "Соединение установлено".to_string(),
        },
        Err(error) => TestResult {
            ok: false,
            latency_ms: 0,
            message: format!("Нет соединения: {error}"),
        },
    }
}

/// Локальный IP получаем без отправки пакетов: UDP connect только выбирает маршрут.
pub fn gather(configured_dns: &str) -> NetworkInfo {
    let local_ip = UdpSocket::bind("0.0.0.0:0")
        .and_then(|socket| {
            socket.connect(TEST_ENDPOINT)?;
            socket.local_addr()
        })
        .map(|address| address.ip().to_string())
        .unwrap_or_else(|_| "не определён".to_string());

    let (interface, gateway) = default_route();

    let dns_server = if configured_dns.trim().is_empty() {
        system_dns_server().unwrap_or_else(|| "1.1.1.1".to_string())
    } else {
        configured_dns.trim().to_string()
    };

    NetworkInfo {
        local_ip,
        interface,
        gateway,
        dns_server,
        endpoint: TEST_ENDPOINT.to_string(),
    }
}

#[cfg(target_os = "linux")]
fn default_route() -> (String, String) {
    let route = fs::read_to_string("/proc/net/route")
        .ok()
        .and_then(|contents| parse_linux_default_route(&contents));
    route.unwrap_or_else(|| ("не определён".to_string(), "не определён".to_string()))
}

#[cfg(any(target_os = "linux", test))]
fn parse_linux_default_route(contents: &str) -> Option<(String, String)> {
    for line in contents.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 || fields[1] != "00000000" {
            continue;
        }
        let gateway = parse_route_ipv4(fields[2])?;
        return Some((fields[0].to_string(), gateway));
    }
    None
}

#[cfg(target_os = "macos")]
fn default_route() -> (String, String) {
    let output = Command::new("route")
        .args(["-n", "get", "default"])
        .output()
        .ok()
        .filter(|output| output.status.success());
    let Some(output) = output else {
        return ("не определён".to_string(), "не определён".to_string());
    };

    let text = String::from_utf8_lossy(&output.stdout);
    let mut gateway = None;
    let mut interface = None;
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("gateway:") {
            gateway = Some(value.trim().to_string());
        }
        if let Some(value) = line.strip_prefix("interface:") {
            interface = Some(value.trim().to_string());
        }
    }
    (
        interface.unwrap_or_else(|| "не определён".to_string()),
        gateway.unwrap_or_else(|| "не определён".to_string()),
    )
}

#[cfg(target_os = "windows")]
fn default_route() -> (String, String) {
    let output = Command::new("route")
        .args(["print", "-4"])
        .output()
        .ok()
        .filter(|output| output.status.success());
    let Some(output) = output else {
        return ("не определён".to_string(), "не определён".to_string());
    };

    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 4 && fields[0] == "0.0.0.0" && fields[1] == "0.0.0.0" {
            return (fields[3].to_string(), fields[2].to_string());
        }
    }
    ("не определён".to_string(), "не определён".to_string())
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn default_route() -> (String, String) {
    ("не определён".to_string(), "не определён".to_string())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn system_dns_server() -> Option<String> {
    let contents = fs::read_to_string("/etc/resolv.conf").ok()?;
    contents.lines().find_map(|line| {
        let line = line.trim();
        let value = line.strip_prefix("nameserver")?.trim();
        (!value.is_empty()).then(|| value.to_string())
    })
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn system_dns_server() -> Option<String> {
    None
}

fn parse_route_ipv4(value: &str) -> Option<String> {
    let value = u32::from_str_radix(value, 16).ok()?;
    let bytes = value.to_le_bytes();
    Some(format!(
        "{}.{}.{}.{}",
        bytes[0], bytes[1], bytes[2], bytes[3]
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_linux_route_gateway_endianness() {
        assert_eq!(parse_route_ipv4("0100A8C0").as_deref(), Some("192.168.0.1"));
    }

    #[test]
    fn parses_linux_default_route() {
        let table =
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
                     eth0\t00000000\t0100A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n";
        assert_eq!(
            parse_linux_default_route(table),
            Some(("eth0".to_string(), "192.168.0.1".to_string()))
        );
    }
}
