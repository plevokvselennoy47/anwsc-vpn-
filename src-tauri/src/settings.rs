//! Порт `src/lib/settings.ts` на Rust.
//!
//! Нормализация, валидация и конвертация настроек приложения
//! (`AppSettings`) в snake_case-конфиг Tauri-команды `update_config`
//! и обратно — 1:1 с оригинальной TypeScript-логикой.

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const SETTINGS_STORAGE_KEY: &str = "anwsc-zpn.settings.v1";

/// Значения desync-режимов, допустимые для сохранения (порядок совпадает с TS).
pub const DESYNC_MODE_VALUES: [&str; 5] = ["fake", "disorder", "split", "split2", "fake+split"];

/// Значения VPN-протоколов, допустимые для сохранения (порядок совпадает с TS).
pub const VPN_PROTOCOL_VALUES: [&str; 11] = [
    "none",
    "wireguard",
    "ikev2",
    "openvpn",
    "softether",
    "vless-reality",
    "trojan",
    "shadowsocks",
    "hysteria2",
    "amneziawg",
    "xray",
];

const MAX_FAKE_SNI_LENGTH: usize = 253;
const MAX_PORTS_LENGTH: usize = 512;
const MAX_PORT_RANGES: usize = 32;
const MAX_CUSTOM_DOMAINS: usize = 256;
const MAX_DOMAIN_LENGTH: usize = 253;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppSettings {
    pub auto_start: bool,
    pub auto_reconnect: bool,
    pub start_minimized: bool,
    pub notifications: bool,
    pub dark_theme: bool,
    pub dns_over_https: bool,
    pub dns_server: String,
    pub ipv6_support: bool,
    pub split_tunnel: bool,
    pub split_tunnel_mode: String,
    pub split_tunnel_cidrs: String,
    pub kill_switch: bool,
    pub queue_num: u32,
    pub mtu: u32,
    pub buffer_size: u32,
    pub ttl: u32,
    pub desync_mode: String,
    pub fake_sni: String,
    pub ports: String,
    pub custom_domains: String,
    pub vpn_protocol: String,
    pub gray_traffic: bool,
    pub encrypt_traffic: bool,
    pub vpn_profile_name: String,
    pub update_url: String,
    pub container_backend: bool,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            auto_start: true,
            auto_reconnect: true,
            start_minimized: false,
            notifications: true,
            dark_theme: true,
            dns_over_https: true,
            dns_server: "https://1.1.1.1/dns-query".to_string(),
            ipv6_support: false,
            split_tunnel: false,
            split_tunnel_mode: "exclude".to_string(),
            split_tunnel_cidrs: String::new(),
            // Kill switch отключён: привилегированные firewall-правила не имеют
            // crash-safe владельца (см. комментарий в оригинале).
            kill_switch: false,
            queue_num: 200,
            mtu: 1500,
            buffer_size: 16384,
            ttl: 8,
            desync_mode: "fake".to_string(),
            fake_sni: "www.microsoft.com".to_string(),
            ports: "443,80".to_string(),
            custom_domains: "youtube.com\ndiscord.com\ninstagram.com\ntelegram.org\nlinkedin.com"
                .to_string(),
            vpn_protocol: "none".to_string(),
            gray_traffic: true,
            encrypt_traffic: true,
            vpn_profile_name: String::new(),
            update_url: String::new(),
            container_backend: true,
        }
    }
}

fn is_ascii_hex(ch: char) -> bool {
    ch.is_ascii_digit() || matches!(ch.to_ascii_lowercase(), 'a'..='f')
}

/// Порт `isValidDnsServerUrl`: https-only DoH-сервер, хост — IPv4 или IPv6,
/// без учётных данных, query, hash и пробелов/обратных слэшей.
pub fn is_valid_dns_server_url(value: &str) -> bool {
    if value.chars().any(|c| c.is_whitespace() || c == '\\') {
        return false;
    }
    let rest = match value.strip_prefix("https://") {
        Some(rest) => rest,
        None => return false,
    };
    // Без query/hash; путь обязателен и начинается с '/'.
    if rest.contains('?') || rest.contains('#') {
        return false;
    }
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => return false,
    };
    if !path.starts_with('/') {
        return false;
    }
    // Не поддерживаем user:pass@host и port — как URL в браузере их оставляем
    // невалидными только при наличии username/password; порт допустим.
    let host_part = match authority.rsplit_once('@') {
        Some((userinfo, host)) => {
            if !userinfo.is_empty() {
                return false;
            }
            host
        }
        None => authority,
    };
    let host = host_part.trim_matches(|c| c == '[' || c == ']');
    let is_ipv4 = {
        let parts: Vec<&str> = host.split('.').collect();
        parts.len() == 4
            && parts.iter().all(|part| {
                !part.is_empty()
                    && part.len() <= 3
                    && part.bytes().all(|b| b.is_ascii_digit())
                    && part.parse::<u32>().map_or(false, |n| n <= 255)
            })
    };
    let is_ipv6 = host.contains(':') && !host.is_empty() && host.chars().all(is_ascii_hex_or_sep);
    is_ipv4 || is_ipv6
}

fn is_ascii_hex_or_sep(ch: char) -> bool {
    is_ascii_hex(ch) || ch == ':' || ch == '.'
}

/// Порт `isValidPorts`: список портов и диапазонов вида `N` или `N-M`.
pub fn is_valid_ports(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() || value.chars().count() > MAX_PORTS_LENGTH {
        return false;
    }
    let parts: Vec<&str> = trimmed.split(',').collect();
    if parts.len() > MAX_PORT_RANGES {
        return false;
    }
    parts.iter().all(|part| {
        let item = part.trim();
        if item.is_empty() {
            return false;
        }
        let (start_str, end_str) = match item.split_once('-') {
            Some(pair) => pair,
            None => (item, ""),
        };
        if !is_numeric_upto(start_str, 5) {
            return false;
        }
        if end_str.is_empty() && !item.contains('-') {
            let start = start_str.parse::<u32>().unwrap_or(0);
            return (1..=65535).contains(&start);
        }
        if !is_numeric_upto(end_str, 5) {
            return false;
        }
        let start = start_str.parse::<u32>().unwrap_or(0);
        let end = end_str.parse::<u32>().unwrap_or(0);
        (1..=65535).contains(&start) && (1..=65535).contains(&end) && end >= start
    })
}

fn is_numeric_upto(value: &str, max_len: usize) -> bool {
    !value.is_empty() && value.len() <= max_len && value.bytes().all(|b| b.is_ascii_digit())
}

/// Порт `isValidHostname`: ярлыки DNS по RFC-подобным ограничениям.
pub fn is_valid_hostname(value: &str) -> bool {
    let normalized = trim_end_matching(value.trim(), '.');
    if normalized.is_empty() || normalized.chars().count() > MAX_DOMAIN_LENGTH {
        return false;
    }
    normalized.split('.').all(|label| {
        let len = label.chars().count();
        len > 0
            && len <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn trim_end_matching(value: &str, pattern: char) -> String {
    let mut result = value.to_string();
    while result.ends_with(pattern) {
        result.pop();
    }
    result
}

fn as_bool(raw: &Value) -> Option<bool> {
    raw.as_bool()
}

fn as_string(raw: &Value) -> Option<String> {
    raw.as_str().map(str::to_string)
}

fn clamp_number(raw: Option<&Value>, min: u64, max: u64, fallback: u64) -> u32 {
    let parsed: Option<f64> = match raw {
        Some(value) => value.as_f64().or_else(|| {
            value
                .as_str()
                .and_then(|text| text.trim().parse::<f64>().ok())
        }),
        None => None,
    };
    match parsed {
        Some(number) if number.is_finite() => {
            let rounded = number.round().clamp(min as f64, max as f64);
            rounded as u32
        }
        _ => fallback as u32,
    }
}

/// Порт `normalizeDomains`: дедупликация, приведение к нижнему регистру,
/// обрезка точек, лимит количества и порядка.
fn normalize_domains(value: Option<&Value>, default: &str) -> String {
    let candidates: Vec<String> = match value {
        None => return default.to_string(),
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|item| item.as_str().map(str::to_string))
            .collect(),
        Some(Value::String(text)) => text.split('\n').map(str::to_string).collect(),
        _ => Vec::new(),
    };

    let mut domains: Vec<String> = Vec::new();
    for part in candidates {
        let domain = trim_end_matching(part.trim().trim_start_matches('.'), '.').to_lowercase();
        if domain.is_empty() || !is_valid_hostname(&domain) || domains.contains(&domain) {
            continue;
        }
        domains.push(domain);
        if domains.len() >= MAX_CUSTOM_DOMAINS {
            break;
        }
    }
    domains.join("\n")
}

/// Порт `normalizeSettings`: принимает произвольный JSON и возвращает
/// гарантированно валидные настройки.
pub fn normalize_settings(input: Option<&Value>) -> AppSettings {
    let empty = Value::Null;
    let raw: &Value = match input {
        Some(value) if value.is_object() => value,
        _ => &empty,
    };
    let get = |key: &str| -> Option<&Value> { raw.get(key) };
    let defaults = AppSettings::default();
    let mut result = defaults.clone();

    for key in [
        "autoStart",
        "autoReconnect",
        "startMinimized",
        "notifications",
        "darkTheme",
        "dnsOverHttps",
        "ipv6Support",
        "splitTunnel",
        "grayTraffic",
        "encryptTraffic",
        "containerBackend",
    ] {
        if let Some(flag) = get(key).and_then(as_bool) {
            match key {
                "autoStart" => result.auto_start = flag,
                "autoReconnect" => result.auto_reconnect = flag,
                "startMinimized" => result.start_minimized = flag,
                "notifications" => result.notifications = flag,
                "darkTheme" => result.dark_theme = flag,
                "dnsOverHttps" => result.dns_over_https = flag,
                "ipv6Support" => result.ipv6_support = flag,
                "splitTunnel" => result.split_tunnel = flag,
                "grayTraffic" => result.gray_traffic = flag,
                "encryptTraffic" => result.encrypt_traffic = flag,
                "containerBackend" => result.container_backend = flag,
                _ => {}
            }
        }
    }

    result.queue_num = clamp_number(get("queueNum"), 1, 65535, defaults.queue_num.into());
    result.mtu = clamp_number(get("mtu"), 576, 9000, defaults.mtu.into());
    result.buffer_size = clamp_number(get("bufferSize"), 1024, 65536, defaults.buffer_size.into());
    result.ttl = clamp_number(get("ttl"), 1, 255, defaults.ttl.into());

    let mode = get("desyncMode").and_then(as_string).unwrap_or_default();
    result.desync_mode = if DESYNC_MODE_VALUES.contains(&mode.as_str()) {
        mode
    } else {
        defaults.desync_mode.clone()
    };

    let fake_sni = trim_end_matching(
        get("fakeSni").and_then(as_string).unwrap_or_default().trim(),
        '.',
    )
    .to_lowercase();
    result.fake_sni = if fake_sni.chars().count() <= MAX_FAKE_SNI_LENGTH
        && is_valid_hostname(&fake_sni)
    {
        fake_sni
    } else {
        defaults.fake_sni.clone()
    };

    result.ports = match get("ports").and_then(as_string) {
        Some(ports) if is_valid_ports(&ports) => ports.trim().to_string(),
        _ => defaults.ports.clone(),
    };

    result.custom_domains = normalize_domains(get("customDomains"), &defaults.custom_domains);

    result.dns_server = match get("dnsServer").and_then(as_string) {
        Some(server) => server.trim().chars().take(2048).collect(),
        None => defaults.dns_server.clone(),
    };

    result.split_tunnel_mode = if get("splitTunnelMode").and_then(as_string).as_deref()
        == Some("include")
    {
        "include".to_string()
    } else {
        "exclude".to_string()
    };

    result.split_tunnel_cidrs = get("splitTunnelCidrs")
        .and_then(as_string)
        .map(|cidrs| cidrs.chars().take(8192).collect())
        .unwrap_or_default();

    // Состояние firewall намеренно неизменяемо, пока не появится crash-safe владелец.
    result.kill_switch = false;

    let vpn_protocol = get("vpnProtocol").and_then(as_string).unwrap_or_default();
    result.vpn_protocol = if VPN_PROTOCOL_VALUES.contains(&vpn_protocol.as_str()) {
        vpn_protocol
    } else {
        defaults.vpn_protocol.clone()
    };

    result.vpn_profile_name = get("vpnProfileName")
        .and_then(as_string)
        .map(|name| name.chars().take(255).collect::<String>())
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_default();

    result.update_url = get("updateUrl")
        .and_then(as_string)
        .map(|url| url.trim().chars().take(2048).collect())
        .unwrap_or_default();

    result
}

/// Порт `loadSettings` (без localStorage — чтение из строки JSON).
pub fn load_settings_from_json(raw: Option<&str>) -> AppSettings {
    match raw {
        Some(text) => match serde_json::from_str::<Value>(text) {
            Ok(value) => normalize_settings(Some(&value)),
            Err(_) => AppSettings::default(),
        },
        None => AppSettings::default(),
    }
}

/// Порт `persistSettings`: сериализация в JSON-строку для хранилища.
pub fn persist_settings(settings: &AppSettings) -> Result<String, String> {
    serde_json::to_string(settings).map_err(|error| error.to_string())
}

/// Порт `toBackendConfig`: camelCase → snake_case для `update_config`.
pub fn to_backend_config(settings: &AppSettings) -> Value {
    serde_json::json!({
        "auto_start": settings.auto_start,
        "auto_reconnect": settings.auto_reconnect,
        "start_minimized": settings.start_minimized,
        "notifications": settings.notifications,
        "dark_theme": settings.dark_theme,
        "log_level": "info",
        "dns_over_https": settings.dns_over_https,
        "dns_server": settings.dns_server,
        "ipv6_support": settings.ipv6_support,
        "split_tunnel": settings.split_tunnel,
        "split_tunnel_mode": settings.split_tunnel_mode,
        "split_tunnel_cidrs": settings
            .split_tunnel_cidrs
            .split('\n')
            .map(str::trim)
            .filter(|cidr| !cidr.is_empty())
            .collect::<Vec<_>>(),
        "kill_switch": false,
        "queue_num": settings.queue_num,
        "mtu": settings.mtu,
        "buffer_size": settings.buffer_size,
        "ttl": settings.ttl,
        "desync_mode": settings.desync_mode,
        "fake_sni": settings.fake_sni,
        "ports": settings.ports,
        "custom_domains": settings
            .custom_domains
            .split('\n')
            .map(|domain| domain.trim().to_lowercase())
            .filter(|domain| !domain.is_empty())
            .collect::<Vec<_>>(),
        "vpn_protocol": settings.vpn_protocol,
        "gray_traffic": settings.gray_traffic,
        "encrypt_traffic": settings.encrypt_traffic,
        "vpn_profile_name": settings.vpn_profile_name,
        "update_url": settings.update_url,
        "container_backend": settings.container_backend,
    })
}

/// Порт `fromBackendConfig`: snake_case-конфиг бэкенда → нормализованные настройки.
pub fn from_backend_config(raw: &Value) -> AppSettings {
    let split_cidrs = raw
        .get("split_tunnel_cidrs")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str())
                .collect::<Vec<_>>()
                .join("\n")
        });

    let mut mapped = serde_json::json!({
        "autoStart": raw.get("auto_start"),
        "autoReconnect": raw.get("auto_reconnect"),
        "startMinimized": raw.get("start_minimized"),
        "notifications": raw.get("notifications"),
        "darkTheme": raw.get("dark_theme"),
        "dnsOverHttps": raw.get("dns_over_https"),
        "dnsServer": raw.get("dns_server"),
        "ipv6Support": raw.get("ipv6_support"),
        "splitTunnel": raw.get("split_tunnel"),
        "splitTunnelMode": raw.get("split_tunnel_mode"),
        "killSwitch": false,
        "queueNum": raw.get("queue_num"),
        "mtu": raw.get("mtu"),
        "bufferSize": raw.get("buffer_size"),
        "ttl": raw.get("ttl"),
        "desyncMode": raw.get("desync_mode"),
        "fakeSni": raw.get("fake_sni"),
        "ports": raw.get("ports"),
        "customDomains": raw.get("custom_domains"),
        "vpnProtocol": raw.get("vpn_protocol"),
        "grayTraffic": raw.get("gray_traffic"),
        "encryptTraffic": raw.get("encrypt_traffic"),
        "vpnProfileName": raw.get("vpn_profile_name"),
        "updateUrl": raw.get("update_url"),
        "containerBackend": raw.get("container_backend"),
    });

    if let Some(cidrs) = split_cidrs {
        mapped["splitTunnelCidrs"] = Value::String(cidrs);
    } else {
        mapped["splitTunnelCidrs"] = Value::String(String::new());
    }
    // В TS отсутствующие поля проходят через normalize так же, как Null.
    normalize_settings(Some(&mapped))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn defaults_match_typescript() {
        let settings = normalize_settings(None);
        assert_eq!(settings, AppSettings::default());
        assert_eq!(settings.dns_server, "https://1.1.1.1/dns-query");
        assert_eq!(settings.queue_num, 200);
        assert!(!settings.kill_switch);
    }

    #[test]
    fn clamps_numbers_and_forces_kill_switch_off() {
        let settings = normalize_settings(Some(&json!({
            "queueNum": 99999,
            "mtu": 10,
            "ttl": 1000,
            "killSwitch": true,
        })));
        assert_eq!(settings.queue_num, 65535);
        assert_eq!(settings.mtu, 576);
        assert_eq!(settings.ttl, 255);
        assert!(!settings.kill_switch);
    }

    #[test]
    fn rejects_unknown_enum_values() {
        let settings = normalize_settings(Some(&json!({
            "desyncMode": "bogus",
            "vpnProtocol": "bogus",
        })));
        assert_eq!(settings.desync_mode, "fake");
        assert_eq!(settings.vpn_protocol, "none");
    }

    #[test]
    fn validates_dns_urls() {
        assert!(is_valid_dns_server_url("https://1.1.1.1/dns-query"));
        assert!(is_valid_dns_server_url("https://[2606:4700:4700::64]/dns-query"));
        assert!(!is_valid_dns_server_url("http://1.1.1.1/dns-query"));
        assert!(!is_valid_dns_server_url("https://cloudflare-dns.com/dns-query"));
        assert!(!is_valid_dns_server_url("https://1.1.1.1/dns-query?x=1"));
    }

    #[test]
    fn validates_ports() {
        assert!(is_valid_ports("443,80"));
        assert!(is_valid_ports("1-65535"));
        assert!(!is_valid_ports("0"));
        assert!(!is_valid_ports("80-"));
        assert!(!is_valid_ports("443-80"));
        assert!(!is_valid_ports(""));
    }

    #[test]
    fn normalizes_domains() {
        let settings = normalize_settings(Some(&json!({
            "customDomains": ".YouTube.com\nyoutube.com\nnot a domain\n\ndiscord.com",
        })));
        assert_eq!(settings.custom_domains, "youtube.com\ndiscord.com");
    }

    #[test]
    fn backend_config_roundtrip() {
        let settings = AppSettings::default();
        let config = to_backend_config(&settings);
        let restored = from_backend_config(&config);
        assert_eq!(restored, settings);
    }
}
