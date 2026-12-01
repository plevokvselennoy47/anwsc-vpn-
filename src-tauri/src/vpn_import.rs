//! Импорт VPN-конфигов из файла, текста, HTTPS-подписки и QR-кода.
//!
//! Фронтенд передаёт только строку (содержимое файла, текст, URL или то, что
//! было декодировано из QR). Здесь строка нормализуется, определяется
//! протокол, собирается готовый профиль и сразу проверяется через
//! `vpn_profile::validate`. Секреты обратно в UI не возвращаются — только
//! метаданные: протокол, имя, endpoint и количество найденных записей.

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::net::{IpAddr, ToSocketAddrs};
use std::process::Command;

const MAX_INPUT_BYTES: usize = 1_048_576;
const MAX_URL_BYTES: usize = 2_048;
const FETCH_TIMEOUT_SECONDS: &str = "20";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectedProfile {
    /// Протокол, который нужно передать в `import_vpn_profile`.
    pub protocol: String,
    /// Человекочитаемое имя (из фрагмента ссылки или имени файла).
    pub name: String,
    /// Endpoint, который удалось извлечь при валидации.
    pub endpoint: String,
    /// Готовое содержимое профиля для безопасной записи на диск.
    pub content: String,
    /// Сколько конфигов было в подписке (для wireguard/сырого конфига — 1).
    pub entries: usize,
}

#[derive(Debug, Clone)]
pub struct ParsedSubscription {
    pub nodes: Vec<DetectedProfile>,
    pub rejected_entries: usize,
}

/// Загрузить подписку по HTTPS без shell и без локальных/приватных адресов.
pub fn fetch(url: &str) -> Result<String, String> {
    if url.len() > MAX_URL_BYTES {
        return Err(format!(
            "Ссылка превышает допустимую длину {MAX_URL_BYTES} байт."
        ));
    }
    validate_https_url(url)?;
    ensure_public_dns(url)?;

    let output = Command::new("curl")
        .arg("--silent")
        .arg("--show-error")
        .arg("--location")
        .arg("--fail")
        .arg("--max-time")
        .arg(FETCH_TIMEOUT_SECONDS)
        .arg("--proto")
        .arg("=https")
        .arg("--proto-redir")
        .arg("=https")
        .arg("--max-filesize")
        .arg(MAX_INPUT_BYTES.to_string())
        .arg("--write-out")
        .arg("\nANWSC_HTTP_STATUS:%{http_code}")
        .arg(url)
        .output()
        .map_err(|_| "не удалось запустить HTTPS-загрузчик".to_string())?;

    if !output.status.success() {
        let output = String::from_utf8_lossy(&output.stdout);
        let status = output
            .rsplit_once("ANWSC_HTTP_STATUS:")
            .and_then(|(_, value)| value.trim().parse::<u16>().ok())
            .unwrap_or_default();
        return Err(match status {
            401 | 403 => "Сервер отклонил загрузку подписки. Проверьте ссылку и доступ.".into(),
            404 => "Подписка не найдена (HTTP 404). Проверьте ссылку.".into(),
            410 => "Подписка истекла (HTTP 410). Получите у провайдера новую ссылку.".into(),
            _ => "Не удалось загрузить подписку по HTTPS. Проверьте сеть и ссылку.".into(),
        });
    }
    let response = String::from_utf8(output.stdout)
        .map_err(|_| "ответ подписки не является текстом UTF-8".to_string())?;
    let (body, status) = response
        .rsplit_once("\nANWSC_HTTP_STATUS:")
        .ok_or_else(|| "не удалось проверить HTTP-ответ подписки".to_string())?;
    if status.trim() != "200" {
        return Err(match status.trim() {
            "401" | "403" => "Сервер отклонил загрузку подписки. Проверьте ссылку и доступ.".into(),
            "404" => "Подписка не найдена (HTTP 404). Проверьте ссылку.".into(),
            "410" => "Подписка истекла (HTTP 410). Получите у провайдера новую ссылку.".into(),
            _ => "Сервер вернул ошибку при загрузке подписки.".into(),
        });
    }
    if body.len() > MAX_INPUT_BYTES {
        return Err(format!(
            "конфиг слишком большой (более {MAX_INPUT_BYTES} байт)"
        ));
    }
    Ok(body.to_string())
}

/// Определить протокол и собрать готовый профиль из любого источника.
pub fn analyze(input: &str) -> Result<DetectedProfile, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("конфиг пуст".into());
    }
    if trimmed.len() > MAX_INPUT_BYTES {
        return Err(format!(
            "конфиг слишком большой (более {MAX_INPUT_BYTES} байт)"
        ));
    }

    let text = if is_https_url(trimmed) {
        fetch(trimmed)?
    } else {
        trimmed.to_string()
    };
    let expanded = expand_subscription(&text)?;
    let expanded = expanded.trim();
    if expanded.len() > MAX_INPUT_BYTES {
        return Err(format!(
            "конфиг слишком большой (более {MAX_INPUT_BYTES} байт)"
        ));
    }

    // QR-код часто содержит просто ссылку на подписку — загружаем её один раз.
    if is_https_url(expanded) && expanded != trimmed {
        let body = fetch(expanded)?;
        let expanded = expand_subscription(&body)?;
        return detect_from_text(&expanded);
    }

    detect_from_text(expanded)
}

fn detect_from_text(text: &str) -> Result<DetectedProfile, String> {
    let mut entries = 0usize;
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
        entries += 1;
        if let Some(detected) = parse_link(line)? {
            return finalize(detected, entries);
        }
    }
    if let Some(mut detected) = detect_raw_profile(text)? {
        detected.entries = 1;
        return finalize(detected, 1);
    }

    Err("не удалось определить формат конфига. Поддерживаются WireGuard, OpenVPN, Xray/VLESS Reality, VMess, Trojan, Shadowsocks, Socks, Hysteria2 и HTTPS-подписки".into())
}

/// Разобрать подписку целиком, не возвращая содержимое профилей через IPC.
/// Некорректные строки пропускаются, если в подписке есть другие валидные узлы.
pub fn analyze_subscription(input: &str) -> Result<ParsedSubscription, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("Подписка пуста.".into());
    }
    if trimmed.len() > MAX_INPUT_BYTES {
        return Err(format!("Подписка превышает лимит {MAX_INPUT_BYTES} байт."));
    }

    let source = if is_https_url(trimmed) {
        fetch(trimmed)?
    } else {
        trimmed.to_string()
    };
    let expanded = expand_subscription(&source)?;
    if expanded.len() > MAX_INPUT_BYTES {
        return Err(format!("Подписка превышает лимит {MAX_INPUT_BYTES} байт."));
    }

    if let Some(mut profile) = detect_raw_profile(&expanded)? {
        profile.entries = 1;
        return Ok(ParsedSubscription {
            nodes: vec![finalize(profile, 1)?],
            rejected_entries: 0,
        });
    }

    let mut nodes = Vec::new();
    let mut rejected_entries = 0;
    for line in expanded
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        if line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        match parse_link(line) {
            Ok(Some(profile)) => match finalize(profile, 1) {
                Ok(profile) => nodes.push(profile),
                Err(_) => rejected_entries += 1,
            },
            Ok(None) | Err(_) => rejected_entries += 1,
        }
    }

    if nodes.is_empty() {
        return Err(if rejected_entries > 0 {
            format!("Не найдено ни одного корректного узла; отклонено записей: {rejected_entries}.")
        } else {
            "Подписка не содержит поддерживаемых узлов.".into()
        });
    }

    Ok(ParsedSubscription {
        nodes,
        rejected_entries,
    })
}

fn finalize(mut detected: DetectedProfile, entries: usize) -> Result<DetectedProfile, String> {
    detected.name = sanitize_name(&detected.name);
    detected.entries = entries.max(1);
    if detected.content.is_empty() || detected.content.len() > 65_536 {
        return Err("размер профиля должен быть от 1 до 65536 байт".into());
    }
    let validated_endpoint = crate::vpn_profile::validate(&detected.protocol, &detected.content)?;
    if detected.endpoint.is_empty() {
        detected.endpoint = validated_endpoint;
    }
    Ok(detected)
}

fn parse_link(line: &str) -> Result<Option<DetectedProfile>, String> {
    if line.starts_with("vless://") {
        return parse_vless(line).map(Some);
    }
    if line.starts_with("vmess://") {
        return parse_vmess(line).map(Some);
    }
    if line.starts_with("trojan://") {
        return parse_trojan(line).map(Some);
    }
    if line.starts_with("ss://") {
        return parse_shadowsocks(line).map(Some);
    }
    if line.starts_with("socks://")
        || line.starts_with("socks5://")
        || line.starts_with("socks5h://")
    {
        return parse_socks(line).map(Some);
    }
    if line.starts_with("hysteria2://") || line.starts_with("hy2://") {
        return parse_hysteria2(line).map(Some);
    }
    if line.starts_with("hysteria://") {
        return parse_hysteria1(line).map(Some);
    }
    // Ссылка на другую подписку внутри списка обрабатывается в `analyze`.
    Ok(None)
}

fn detect_raw_profile(text: &str) -> Result<Option<DetectedProfile>, String> {
    let lower = text.to_ascii_lowercase();
    let trimmed = text.trim();

    if trimmed.starts_with('{') && trimmed.contains("\"outbounds\"") {
        let protocol = if lower.contains("vless") && lower.contains("reality") {
            "xray"
        } else {
            "xray"
        };
        return Ok(Some(DetectedProfile {
            protocol: protocol.into(),
            name: "xray".into(),
            endpoint: String::new(),
            content: trimmed.to_string(),
            entries: 1,
        }));
    }

    if trimmed.contains("[Interface]") && trimmed.contains("[Peer]") {
        let protocol = if lower.contains("amnezia") || lower.contains("obfuscation") {
            "amneziawg"
        } else {
            "wireguard"
        };
        return Ok(Some(DetectedProfile {
            protocol: protocol.into(),
            name: format!("{protocol}.conf"),
            endpoint: String::new(),
            content: trimmed.to_string(),
            entries: 1,
        }));
    }

    if trimmed.contains("remote ") && (trimmed.contains("dev ") || trimmed.contains("client")) {
        return Ok(Some(DetectedProfile {
            protocol: "openvpn".into(),
            name: "openvpn.ovpn".into(),
            endpoint: String::new(),
            content: trimmed.to_string(),
            entries: 1,
        }));
    }

    if lower.contains("conn ") && lower.contains("ikev2") {
        return Ok(Some(DetectedProfile {
            protocol: "ikev2".into(),
            name: "ikev2.conf".into(),
            endpoint: String::new(),
            content: trimmed.to_string(),
            entries: 1,
        }));
    }

    if trimmed.contains("Server") && trimmed.contains("Connection") {
        return Ok(Some(DetectedProfile {
            protocol: "softether".into(),
            name: "softether.conf".into(),
            endpoint: String::new(),
            content: trimmed.to_string(),
            entries: 1,
        }));
    }

    if lower.contains("server:") && lower.contains("auth:") {
        return Ok(Some(DetectedProfile {
            protocol: "hysteria2".into(),
            name: "hysteria2.yaml".into(),
            endpoint: String::new(),
            content: trimmed.to_string(),
            entries: 1,
        }));
    }

    Ok(None)
}

// ---------- Общие парсеры ----------

fn is_https_url(value: &str) -> bool {
    value.starts_with("https://")
}

fn expand_subscription(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("vless://")
        || lower.starts_with("vmess://")
        || lower.starts_with("trojan://")
        || lower.starts_with("ss://")
        || lower.starts_with("hysteria2://")
        || lower.starts_with("hy2://")
        || lower.starts_with("hysteria://")
        || trimmed.contains("[Interface]")
        || trimmed.starts_with('{')
        || trimmed.contains("remote ")
    {
        return Ok(trimmed.to_string());
    }

    if !trimmed.is_empty()
        && trimmed
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"+/=\r\n\t ".contains(&byte))
        && trimmed.len() >= 16
    {
        if let Ok(decoded) = decode_base64(trimmed) {
            let text = String::from_utf8_lossy(&decoded).to_string();
            let lower = text.to_ascii_lowercase();
            if lower.contains("://") || text.contains("[Interface]") || text.starts_with('{') {
                return Ok(text);
            }
        }
    }

    Ok(trimmed.to_string())
}

/// Достать хост и порт из HTTPS-URL. Используется и валидацией, и проверкой DNS.
fn https_authority(url: &str) -> Result<(&str, Option<&str>), String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| "поддерживаются только HTTPS-ссылки".to_string())?;
    let authority = rest
        .split(|c| matches!(c, '/' | '?' | '#'))
        .next()
        .unwrap_or("");
    if authority.is_empty() {
        return Err("в URL отсутствует хост".into());
    }
    if authority.contains('@') {
        return Err("логин/пароль в URL запрещены".into());
    }

    if let Some(inside) = authority.strip_prefix('[') {
        let end = inside
            .find(']')
            .ok_or_else(|| "некорректный IPv6-адрес в URL".to_string())?;
        let after = &inside[end + 1..];
        return Ok((&inside[..end], after.strip_prefix(':')));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) => Ok((host, Some(port))),
        None => Ok((authority, None)),
    }
}

/// Проверить HTTPS-URL перед загрузкой подписки или release-манифеста.
pub fn validate_https_url(url: &str) -> Result<(), String> {
    let (host, port) = https_authority(url)?;

    if host.is_empty() {
        return Err("в URL отсутствует хост".into());
    }
    let lower = host.to_ascii_lowercase();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
    {
        return Err("локальные/internal-хосты запрещены".into());
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_non_public_ip(ip) {
            return Err("приватные IP-адреса в URL запрещены".into());
        }
    }
    if let Some(port) = port {
        if port.is_empty() || port.parse::<u16>().map(|value| value == 0).unwrap_or(true) {
            return Err("некорректный порт в URL".into());
        }
    }

    Ok(())
}

/// Hostname может резолвиться в приватный адрес даже без IP-литерала в URL.
/// Проверяем результат DNS до передачи ссылки в `curl`.
fn ensure_public_dns(url: &str) -> Result<(), String> {
    let (host, port) = https_authority(url)?;
    let port = match port {
        Some(value) => value
            .parse::<u16>()
            .map_err(|error| format!("некорректный порт в URL: {error}"))?,
        None => 443,
    };
    if port == 0 {
        return Err("некорректный порт в URL".into());
    }

    let addresses = (host, port)
        .to_socket_addrs()
        .map_err(|error| format!("не удалось разрешить хост {host}: {error}"))?
        .map(|address| address.ip())
        .collect::<Vec<_>>();
    if addresses.is_empty() {
        return Err(format!("хост {host} не разрешился ни в один адрес"));
    }
    if let Some(ip) = addresses
        .into_iter()
        .find(|address| is_non_public_ip(*address))
    {
        return Err(format!("хост {host} разрешается в приватный адрес {ip}"));
    }
    Ok(())
}

fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(address) => {
            address.is_loopback()
                || address.is_private()
                || address.is_link_local()
                || address.is_unspecified()
                || {
                    let octets = address.octets();
                    // 100.64.0.0/10 (CGNAT), 198.18.0.0/15 и 240.0.0.0/4.
                    (octets[0] == 100 && octets[1] & 0xc0 == 64)
                        || (octets[0] == 198 && octets[1] & 0xfe == 18)
                        || octets[0] >= 240
                }
                || address.is_multicast()
                || address.is_broadcast()
        }
        IpAddr::V6(address) => {
            address.is_loopback()
                || address.is_unspecified()
                || address.is_unique_local()
                || address.is_unicast_link_local()
                || address.is_multicast()
        }
    }
}

fn parse_authority(authority: &str) -> Result<(String, u16), String> {
    let (host, port) = if authority.starts_with('[') {
        let end = authority
            .find(']')
            .ok_or_else(|| "некорректный IPv6-адрес в конфиге".to_string())?;
        let host = &authority[1..end];
        let rest = &authority[end + 1..];
        let port = rest
            .strip_prefix(':')
            .ok_or_else(|| "отсутствует порт после IPv6-адреса".to_string())?;
        (host, port)
    } else {
        authority
            .rsplit_once(':')
            .ok_or_else(|| "ожидается host:port".to_string())?
    };
    if host.is_empty() {
        return Err("пустой хост в конфиге".into());
    }
    let port = port
        .parse::<u16>()
        .map_err(|_| format!("некорректный порт: {port}"))?;
    if port == 0 {
        return Err("порт 0 недопустим".into());
    }
    Ok((host.to_string(), port))
}

fn split_query_fragment(value: &str) -> (&str, &str) {
    value.split_once('#').unwrap_or((value, ""))
}

/// Разделить `host:port?query#fragment` на три части. Фрагмент может быть
/// без query (`host:port#name`), поэтому сначала отделяем `#`, затем `?`.
fn split_link_tail(value: &str) -> (&str, &str, &str) {
    let (before_fragment, fragment) = value.split_once('#').unwrap_or((value, ""));
    let (authority, query) = before_fragment
        .split_once('?')
        .unwrap_or((before_fragment, ""));
    (authority, query, fragment)
}

fn parse_query(query: &str) -> HashMap<String, String> {
    let mut params = HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode(key).unwrap_or_else(|_| key.to_string());
        let value = percent_decode(value).unwrap_or_else(|_| value.to_string());
        params.insert(key, value);
    }
    params
}

fn percent_decode(input: &str) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0usize;
    while index < bytes.len() {
        match bytes[index] {
            b'%' => {
                if index + 2 >= bytes.len() {
                    return Err("некорректный percent-escape в ссылке".into());
                }
                let mut byte = 0u32;
                for offset in 1..=2 {
                    let digit = (bytes[index + offset] as char)
                        .to_digit(16)
                        .ok_or_else(|| "некорректный percent-escape в ссылке".to_string())?;
                    byte = byte * 16 + digit;
                }
                output.push(byte as u8);
                index += 3;
            }
            byte => {
                output.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(output).map_err(|error| format!("некорректная UTF-8 строка: {error}"))
}

fn decode_base64(input: &str) -> Result<Vec<u8>, String> {
    let mut values = Vec::with_capacity(input.len());
    for byte in input.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => continue,
            b'\r' | b'\n' | b' ' | b'\t' => continue,
            _ => return Err("ссылка содержит недопустимые символы base64".into()),
        };
        values.push(value);
    }
    if values.len() % 4 == 1 {
        return Err("некорректная длина base64-строки".into());
    }

    let mut output = Vec::with_capacity(values.len() * 3 / 4);
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for value in values {
        buffer = (buffer << 6) | value as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            output.push((buffer >> bits) as u8);
            buffer &= (1u32 << bits) - 1;
        }
    }
    Ok(output)
}

fn sanitize_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .filter(|character| !character.is_control())
        .take(80)
        .collect();
    let cleaned = cleaned.trim();
    if cleaned.is_empty() {
        "VPN-профиль".to_string()
    } else {
        cleaned.to_string()
    }
}

fn yaml_string(value: &str) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| format!("\"{}\"", value.replace('"', "\\\"")))
}

fn build_xray_config(outbound: Value) -> Result<String, String> {
    let config = json!({
        "log": { "loglevel": "warning" },
        "inbounds": [
            {
                "tag": "socks-in",
                "port": 1080,
                "listen": "127.0.0.1",
                "protocol": "socks",
                "settings": { "auth": "noauth", "udp": true }
            },
            {
                "tag": "http-in",
                "port": 1081,
                "listen": "127.0.0.1",
                "protocol": "http",
                "settings": { "auth": "noauth" }
            }
        ],
        "outbounds": [
            outbound,
            { "tag": "direct", "protocol": "freedom" },
            { "tag": "block", "protocol": "blackhole" }
        ],
        "routing": {
            "rules": [{ "type": "field", "outboundTag": "direct", "ip": ["geoip:private"] }]
        }
    });
    serde_json::to_string_pretty(&config).map_err(|error| error.to_string())
}

fn make_stream(
    network: &str,
    security: &str,
    params: &HashMap<String, String>,
    default_sni: &str,
) -> Map<String, Value> {
    let mut stream = Map::new();
    stream.insert("network".into(), json!(network));
    stream.insert("security".into(), json!(security));

    let sni = params
        .get("sni")
        .cloned()
        .unwrap_or_else(|| default_sni.to_string());
    let fingerprint = params
        .get("fp")
        .cloned()
        .unwrap_or_else(|| "chrome".to_string());
    if security == "reality" {
        stream.insert(
            "realitySettings".into(),
            json!({
                "serverName": sni,
                "publicKey": params.get("pbk").cloned().unwrap_or_default(),
                "shortId": params.get("sid").cloned().unwrap_or_default(),
                "fingerprint": fingerprint
            }),
        );
    } else if security == "tls" {
        stream.insert(
            "tlsSettings".into(),
            json!({
                "serverName": sni,
                "fingerprint": fingerprint,
                "allowInsecure": false
            }),
        );
    }

    let path = params
        .get("path")
        .cloned()
        .unwrap_or_else(|| "/".to_string());
    let host_header = params.get("host").cloned().unwrap_or_else(|| sni.clone());
    match network {
        "grpc" => {
            stream.insert(
                "grpcSettings".into(),
                json!({
                    "serviceName": params.get("serviceName").cloned().unwrap_or_else(|| "GunService".to_string()),
                    "multiMode": params.get("mode").map(|value| value == "multi").unwrap_or(false)
                }),
            );
        }
        "xhttp" => {
            stream.insert(
                "xhttpSettings".into(),
                json!({ "path": path, "host": host_header, "mode": params.get("mode").cloned().unwrap_or_default() }),
            );
        }
        "http" => {
            stream.insert(
                "httpSettings".into(),
                json!({ "path": path, "host": [host_header] }),
            );
        }
        "ws" => {
            stream.insert(
                "wsSettings".into(),
                json!({ "path": path, "headers": { "Host": host_header } }),
            );
        }
        "tcp" => {
            if let Some(header_type) = params.get("headerType") {
                stream.insert(
                    "tcpSettings".into(),
                    json!({ "header": { "type": header_type } }),
                );
            }
        }
        _ => {}
    }

    stream
}

// ---------- Парсеры ссылок ----------

fn parse_vless(line: &str) -> Result<DetectedProfile, String> {
    let rest = line
        .strip_prefix("vless://")
        .ok_or_else(|| "ожидается vless://".to_string())?;
    let (userinfo, tail) = rest
        .split_once('@')
        .ok_or_else(|| "в VLESS-ссылке отсутствует UUID".to_string())?;
    let id = percent_decode(userinfo)?;
    let (authority, query, fragment) = split_link_tail(tail);
    let (host, port) = parse_authority(authority)?;
    let params = parse_query(query);

    let network = params
        .get("type")
        .cloned()
        .unwrap_or_else(|| "tcp".to_string());
    let security = params
        .get("security")
        .cloned()
        .unwrap_or_else(|| "none".to_string());
    let stream = make_stream(&network, &security, &params, &host);

    let mut user = Map::new();
    user.insert("id".into(), json!(id));
    user.insert("encryption".into(), json!("none"));
    if let Some(flow) = params.get("flow") {
        user.insert("flow".into(), json!(flow));
    } else if network == "tcp" && security == "reality" {
        user.insert("flow".into(), json!("xtls-rprx-vision"));
    }

    let outbound = json!({
        "tag": "proxy",
        "protocol": "vless",
        "settings": {
            "vnext": [{
                "address": host,
                "port": port,
                "users": [user]
            }]
        },
        "streamSettings": stream,
        "mux": { "enabled": false }
    });
    let name = percent_decode(fragment).unwrap_or_else(|_| format!("VLESS {host}:{port}"));

    Ok(DetectedProfile {
        protocol: if security == "reality" {
            "vless-reality".into()
        } else {
            "xray".into()
        },
        name,
        endpoint: format!("{host}:{port}"),
        content: build_xray_config(outbound)?,
        entries: 1,
    })
}

fn parse_vmess(line: &str) -> Result<DetectedProfile, String> {
    let encoded = line
        .strip_prefix("vmess://")
        .ok_or_else(|| "ожидается vmess://".to_string())?;
    let bytes = decode_base64(encoded)?;
    let raw: Value = serde_json::from_slice(&bytes)
        .map_err(|error| format!("некорректный VMess JSON: {error}"))?;
    let host = raw["add"]
        .as_str()
        .ok_or_else(|| "в VMess отсутствует поле add".to_string())?
        .to_string();
    let port = match &raw["port"] {
        Value::String(value) => value.clone(),
        Value::Number(value) => value.to_string(),
        _ => return Err("в VMess отсутствует корректный port".into()),
    };
    let port = port
        .parse::<u16>()
        .map_err(|_| format!("некорректный VMess port: {port}"))?;
    if port == 0 {
        return Err("порт 0 недопустим".into());
    }
    let id = raw["id"]
        .as_str()
        .ok_or_else(|| "в VMess отсутствует id".to_string())?
        .to_string();

    let mut params = HashMap::new();
    for (source, target) in [
        ("net", "type"),
        ("tls", "security"),
        ("sni", "sni"),
        ("host", "host"),
        ("path", "path"),
        ("fp", "fp"),
    ] {
        if let Some(value) = raw[source].as_str() {
            params.insert(target.to_string(), value.to_string());
        }
    }

    let network = params
        .get("type")
        .cloned()
        .unwrap_or_else(|| "tcp".to_string());
    let security = params
        .get("security")
        .cloned()
        .unwrap_or_else(|| "none".to_string());
    let stream = make_stream(&network, &security, &params, &host);

    let outbound = json!({
        "tag": "proxy",
        "protocol": "vmess",
        "settings": {
            "vnext": [{
                "address": host,
                "port": port,
                "users": [{
                    "id": id,
                    "alterId": 0,
                    "security": raw["scy"].as_str().unwrap_or("auto")
                }]
            }]
        },
        "streamSettings": stream,
        "mux": { "enabled": false }
    });
    let name = raw["ps"]
        .as_str()
        .map(sanitize_name)
        .unwrap_or_else(|| format!("VMess {host}:{port}"));

    Ok(DetectedProfile {
        protocol: "xray".into(),
        name,
        endpoint: format!("{host}:{port}"),
        content: build_xray_config(outbound)?,
        entries: 1,
    })
}

fn parse_trojan(line: &str) -> Result<DetectedProfile, String> {
    let rest = line
        .strip_prefix("trojan://")
        .ok_or_else(|| "ожидается trojan://".to_string())?;
    let (password, tail) = rest
        .split_once('@')
        .ok_or_else(|| "в Trojan-ссылке отсутствует пароль".to_string())?;
    let (authority, query, fragment) = split_link_tail(tail);
    let (host, port) = parse_authority(authority)?;
    let params = parse_query(query);
    if params.keys().any(|key| {
        !matches!(
            key.as_str(),
            "sni" | "peer" | "fp" | "security" | "type" | "allowInsecure"
        )
    }) || params.get("security").is_some_and(|value| value != "tls")
        || params.get("type").is_some_and(|value| value != "tcp")
        || params
            .get("allowInsecure")
            .is_some_and(|value| value != "0" && !value.eq_ignore_ascii_case("false"))
    {
        return Err("в Trojan-ссылке есть неподдерживаемые параметры".into());
    }

    let mut tls_params = HashMap::new();
    if let Some(sni) = params.get("sni").or_else(|| params.get("peer")) {
        tls_params.insert("sni".to_string(), sni.clone());
    }
    if let Some(fp) = params.get("fp") {
        tls_params.insert("fp".to_string(), fp.clone());
    }
    let stream = make_stream("tcp", "tls", &tls_params, &host);

    let outbound = json!({
        "tag": "proxy",
        "protocol": "trojan",
        "settings": {
            "servers": [{
                "address": host,
                "port": port,
                "password": percent_decode(password)?,
                "level": 0
            }]
        },
        "streamSettings": stream
    });
    let name = percent_decode(fragment).unwrap_or_else(|_| format!("Trojan {host}:{port}"));

    Ok(DetectedProfile {
        protocol: "trojan".into(),
        name,
        endpoint: format!("{host}:{port}"),
        content: build_xray_config(outbound)?,
        entries: 1,
    })
}

fn parse_shadowsocks(line: &str) -> Result<DetectedProfile, String> {
    let rest = line
        .strip_prefix("ss://")
        .ok_or_else(|| "ожидается ss://".to_string())?;
    let (before_fragment, fragment) = rest.split_once('#').unwrap_or((rest, ""));
    let (main, query) = before_fragment
        .split_once('?')
        .unwrap_or((before_fragment, ""));
    if !query.is_empty() {
        return Err(
            "Shadowsocks-плагины и дополнительные query-параметры не поддерживаются".into(),
        );
    }

    // SIP002: ss://base64(method:password)@host:port#name.
    // Legacy: ss://base64(method:password@host:port)#name.
    let (userinfo, authority, legacy) = if let Some((userinfo, authority)) = main.rsplit_once('@') {
        (userinfo.to_string(), authority.to_string(), false)
    } else {
        let decoded = decode_base64(main)
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .ok_or_else(|| "в SS-ссылке отсутствуют метод и пароль".to_string())?;
        let (userinfo, authority) = decoded
            .rsplit_once('@')
            .ok_or_else(|| "в SS-ссылке отсутствует host:port".to_string())?;
        (userinfo.to_string(), authority.to_string(), true)
    };
    let (host, port) = parse_authority(&authority)?;

    let credentials = if legacy {
        let decoded = decode_base64(main)
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .ok_or_else(|| "в SS-ссылке отсутствуют метод и пароль".to_string())?;
        let (credentials, _) = decoded
            .rsplit_once('@')
            .ok_or_else(|| "в SS-ссылке отсутствует host:port".to_string())?;
        credentials.to_string()
    } else {
        decode_base64(&userinfo)
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .unwrap_or_else(|| percent_decode(&userinfo).unwrap_or_else(|_| userinfo.to_string()))
    };
    let (method, password) = credentials
        .split_once(':')
        .ok_or_else(|| "SS-ссылка должна содержать method:password".to_string())?;

    let outbound = json!({
        "tag": "proxy",
        "protocol": "shadowsocks",
        "settings": {
            "servers": [{
                "address": host,
                "port": port,
                "method": method,
                "password": password
            }]
        },
        "streamSettings": { "network": "tcp", "security": "none" }
    });
    let name = percent_decode(fragment).unwrap_or_else(|_| format!("SS {host}:{port}"));

    Ok(DetectedProfile {
        protocol: "shadowsocks".into(),
        name,
        endpoint: format!("{host}:{port}"),
        content: build_xray_config(outbound)?,
        entries: 1,
    })
}

/// Socks/Socks5-ссылки: `socks://user:pass@host:port#name`.
/// Преобразуются в outbound Xray с протоколом `socks`.
fn parse_socks(line: &str) -> Result<DetectedProfile, String> {
    let rest = line
        .strip_prefix("socks5h://")
        .or_else(|| line.strip_prefix("socks5://"))
        .or_else(|| line.strip_prefix("socks://"))
        .ok_or_else(|| "ожидается socks://, socks5:// или socks5h://".to_string())?;

    let split_at = rest.find(['?', '#']).unwrap_or(rest.len());
    let (authority_part, suffix) = rest.split_at(split_at);
    let (userinfo, authority) = match authority_part.rsplit_once('@') {
        Some((userinfo, authority)) => (Some(userinfo), authority),
        None => (None, authority_part),
    };
    let (host, port) = parse_authority(authority)?;
    let (_query, fragment) = split_query_fragment(suffix);

    let mut server = Map::new();
    server.insert("address".into(), json!(host));
    server.insert("port".into(), json!(port));
    if let Some(raw_userinfo) = userinfo {
        let decoded = percent_decode(raw_userinfo)?;
        let (user, pass) = decoded.split_once(':').unwrap_or((decoded.as_str(), ""));
        server.insert(
            "users".into(),
            json!([{ "user": user.to_string(), "pass": pass.to_string() }]),
        );
    }

    let outbound = json!({
        "tag": "proxy",
        "protocol": "socks",
        "settings": { "servers": [server] },
        "streamSettings": { "network": "tcp", "security": "none" }
    });
    let name = percent_decode(fragment).unwrap_or_else(|_| format!("Socks {host}:{port}"));

    Ok(DetectedProfile {
        protocol: "xray".into(),
        name,
        endpoint: format!("{host}:{port}"),
        content: build_xray_config(outbound)?,
        entries: 1,
    })
}

fn parse_hysteria2(line: &str) -> Result<DetectedProfile, String> {
    let rest = line
        .strip_prefix("hysteria2://")
        .or_else(|| line.strip_prefix("hy2://"))
        .ok_or_else(|| "ожидается hysteria2:// или hy2://".to_string())?;
    let (password, tail) = rest
        .split_once('@')
        .ok_or_else(|| "в Hysteria2 отсутствует пароль".to_string())?;
    let (authority, query, fragment) = split_link_tail(tail);
    let (host, port) = parse_authority(authority)?;
    let params = parse_query(query);
    if params.keys().any(|key| {
        !matches!(
            key.as_str(),
            "sni" | "peer" | "insecure" | "obfs" | "obfs-password"
        )
    }) {
        return Err("в Hysteria2-ссылке есть неподдерживаемые параметры".into());
    }
    let sni = params
        .get("sni")
        .cloned()
        .unwrap_or_else(|| params.get("peer").cloned().unwrap_or(host.clone()));
    let insecure = params
        .get("insecure")
        .map(|value| value == "1" || value.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let mut content = format!(
        "server: {}\nauth: {}\ntls:\n  serverName: {}\n  insecure: {}\n",
        yaml_string(&format_endpoint(&host, port)),
        yaml_string(&percent_decode(password)?),
        yaml_string(&sni),
        insecure
    );
    if let Some(obfs) = params.get("obfs") {
        if obfs != "salamander" {
            return Err("поддерживается только Hysteria2 obfs salamander".into());
        }
        let password = params
            .get("obfs-password")
            .filter(|value| !value.is_empty())
            .ok_or_else(|| "для Hysteria2 salamander требуется obfs-password".to_string())?;
        content.push_str(&format!(
            "obfs:\n  type: {}\n  password: {}\n",
            yaml_string(obfs),
            yaml_string(password)
        ));
    } else if params.contains_key("obfs-password") {
        return Err("Hysteria2 obfs-password указан без obfs".into());
    }
    let name = percent_decode(fragment).unwrap_or_else(|_| format!("Hysteria2 {host}:{port}"));

    Ok(DetectedProfile {
        protocol: "hysteria2".into(),
        name,
        endpoint: format!("{host}:{port}"),
        content,
        entries: 1,
    })
}

fn format_endpoint(host: &str, port: u16) -> String {
    if host.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6()) {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn parse_hysteria1(_line: &str) -> Result<DetectedProfile, String> {
    Err(
        "Hysteria1 не поддерживается: импортируйте Hysteria2-ссылку (hysteria2:// или hy2://)"
            .into(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const WG: &str = "[Interface]\nPrivateKey = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\nAddress = 10.99.0.2\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=\nAllowedIps = 0.0.0.0/0\nEndpoint = vpn.example.test:51820\nPersistentKeepalive = 21\n";

    #[test]
    fn detects_wireguard_config() {
        let detected = analyze(WG).unwrap();
        assert_eq!(detected.protocol, "wireguard");
        assert_eq!(detected.endpoint, "vpn.example.test:51820");
        assert_eq!(detected.entries, 1);
    }

    #[test]
    fn parses_vless_reality_link() {
        let link = "vless://0544a49d-54cf-e5de-0875-1f51e3bdbcc0@157.22.19.5:8443?security=reality&type=grpc&serviceName=TunService&mode=gun&sni=download.nvidia.com&fp=chrome&pbk=wcOBPSgoOKptWa9ZHpFpmbrPfLqobBNpCgLH88Ptjhk#%F0%9F%87%A8%20CN-01";
        let detected = analyze(link).unwrap();
        assert_eq!(detected.protocol, "vless-reality");
        assert_eq!(detected.endpoint, "157.22.19.5:8443");
        assert!(crate::vpn_singbox::supported_protocol(&detected.protocol));
        assert!(crate::vpn_manager::requires_route_consent(
            &detected.protocol
        ));
        if cfg!(target_os = "linux") {
            assert!(crate::vpn_manager::is_supported_on_this_platform(
                &detected.protocol
            ));
        }
        assert!(detected.name.contains("CN-01"));
        assert!(detected.content.contains("\"protocol\": \"vless\""));
        assert!(detected.content.contains("\"realitySettings\""));
        assert!(detected.content.contains("\"serviceName\": \"TunService\""));
    }

    #[test]
    fn parses_hysteria2_link() {
        let link = "hysteria2://secret@203.0.113.7:443?sni=example.com#%F0%9F%87%A8%20HY2";
        let detected = analyze(link).unwrap();
        assert_eq!(detected.protocol, "hysteria2");
        assert_eq!(detected.endpoint, "203.0.113.7:443");
        assert!(detected.content.contains("server: \"203.0.113.7:443\""));
        assert!(detected.content.contains("auth: \"secret\""));
    }

    #[test]
    fn preserves_supported_hysteria2_obfuscation_and_rejects_unsupported_options() {
        let link = "hysteria2://secret@198.51.100.10:443?sni=edge.example.com&obfs=salamander&obfs-password=mask#hy2";
        let detected = analyze(link).unwrap();
        assert!(detected.content.contains("type: \"salamander\""));
        assert!(detected.content.contains("password: \"mask\""));
        assert!(analyze(
            "hysteria2://secret@198.51.100.10:443?sni=edge.example.com&pinSHA256=abcdef"
        )
        .is_err());
        assert!(analyze("trojan://secret@198.51.100.10:443?type=ws").is_err());
        assert!(
            analyze("ss://Y2hhY2hhMjAtcG9seTEzMDU6cHc=@198.51.100.10:443?plugin=obfs").is_err()
        );
    }

    #[test]
    fn parses_fragment_only_links() {
        let vless = analyze("vless://id@198.51.100.4:443#VLESS%20Name").unwrap();
        assert_eq!(vless.name, "VLESS Name");

        let trojan = analyze("trojan://p+a@198.51.100.5:443#Trojan%20Name").unwrap();
        assert_eq!(trojan.name, "Trojan Name");
        assert!(trojan.content.contains("\"password\": \"p+a\""));

        let hysteria = analyze("hysteria2://pw@198.51.100.6:443#HY2%20Name").unwrap();
        assert_eq!(hysteria.name, "HY2 Name");
    }

    #[test]
    fn rejects_hysteria1_links() {
        let error = analyze("hysteria://host.example.com:443?auth=x#H1").unwrap_err();
        assert!(error.contains("Hysteria1 не поддерживается"));
    }

    #[test]
    fn parses_shadowsocks_links() {
        let sip002 = format!(
            "ss://{}@198.51.100.7:8388#SS%20Name",
            encode_base64_for_test(b"aes-256-gcm:pass")
        );
        let detected = analyze(&sip002).unwrap();
        assert_eq!(detected.protocol, "shadowsocks");
        assert_eq!(detected.endpoint, "198.51.100.7:8388");
        assert_eq!(detected.name, "SS Name");
        assert!(detected.content.contains("\"method\": \"aes-256-gcm\""));
        assert!(detected.content.contains("\"password\": \"pass\""));

        let legacy = format!(
            "ss://{}#SS%20Legacy",
            encode_base64_for_test(b"aes-256-gcm:pass@198.51.100.8:8388")
        );
        let detected = analyze(&legacy).unwrap();
        assert_eq!(detected.protocol, "shadowsocks");
        assert_eq!(detected.endpoint, "198.51.100.8:8388");
        assert_eq!(detected.name, "SS Legacy");
    }

    #[test]
    fn parses_socks5_link_with_auth() {
        let link = "socks5://user%40name:p%40ss@198.51.100.9:1080#Demo%20Socks";
        let detected = analyze(link).unwrap();
        assert_eq!(detected.protocol, "xray");
        assert_eq!(detected.endpoint, "198.51.100.9:1080");
        assert_eq!(detected.name, "Demo Socks");
        assert!(detected.content.contains("\"protocol\": \"socks\""));
        assert!(detected.content.contains("\"user\": \"user@name\""));
        assert!(detected.content.contains("\"pass\": \"p@ss\""));
    }

    #[test]
    fn parses_socks_link_without_auth() {
        let link = "socks://proxy.example.com:1080";
        let detected = analyze(link).unwrap();
        assert_eq!(detected.protocol, "xray");
        assert_eq!(detected.endpoint, "proxy.example.com:1080");
        assert!(detected.content.contains("\"protocol\": \"socks\""));
        assert!(!detected.content.contains("\"users\""));
    }

    #[test]
    fn expands_base64_subscription() {
        let line =
            "vless://0544a49d-54cf-e5de-0875-1f51e3bdbcc0@198.51.100.4:443?security=reality&type=tcp&pbk=wcOBPSgoOKptWa9ZHpFpmbrPfLqobBNpCgLH88Ptjhk&sni=example.com#TEST";
        let encoded = encode_base64_for_test(line.as_bytes());
        let detected = analyze(&encoded).unwrap();
        assert_eq!(detected.protocol, "vless-reality");
        assert_eq!(detected.endpoint, "198.51.100.4:443");
    }

    #[test]
    fn parses_all_valid_nodes_and_counts_malformed_entries() {
        let input = [
            "vless://0544a49d-54cf-e5de-0875-1f51e3bdbcc0@198.51.100.4:443?security=reality&type=tcp&pbk=wcOBPSgoOKptWa9ZHpFpmbrPfLqobBNpCgLH88Ptjhk&sni=example.com#Node%20One",
            "not-a-supported-entry",
            "trojan://secret@198.51.100.5:443#Node%20Two",
            "vless://invalid@host:bad#Broken",
        ]
        .join("\n");
        let parsed = analyze_subscription(&input).unwrap();
        assert_eq!(parsed.nodes.len(), 2);
        assert_eq!(parsed.nodes[0].name, "Node One");
        assert_eq!(parsed.nodes[1].name, "Node Two");
        assert_eq!(parsed.rejected_entries, 2);
    }

    #[test]
    fn parses_single_profile_as_one_subscription_node() {
        let parsed = analyze_subscription(WG).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert_eq!(parsed.nodes[0].protocol, "wireguard");
        assert_eq!(parsed.rejected_entries, 0);
    }

    #[test]
    fn rejects_insecure_urls() {
        assert!(validate_https_url("http://example.com/sub").is_err());
        assert!(validate_https_url("https://localhost/sub").is_err());
        assert!(validate_https_url("https://127.0.0.1/sub").is_err());
        assert!(validate_https_url("https://user:pass@example.com/sub").is_err());
        assert!(validate_https_url("https://unlckmy.net/sub/test").is_ok());
    }

    #[test]
    fn rejects_private_ranges_after_dns() {
        assert!(ensure_public_dns("https://127.0.0.1/").is_err());
        for ip in ["100.64.0.1", "198.18.0.1", "240.0.0.1", "224.0.0.1"] {
            assert!(is_non_public_ip(ip.parse::<IpAddr>().unwrap()), "{ip}");
        }
        assert!(!is_non_public_ip("8.8.8.8".parse::<IpAddr>().unwrap()));
    }

    #[test]
    fn parses_authority_without_port() {
        assert_eq!(
            https_authority("https://example.com/path").unwrap(),
            ("example.com", None)
        );
        assert_eq!(
            https_authority("https://[::1]:8443/x").unwrap().1,
            Some("8443")
        );
    }

    #[test]
    #[ignore = "needs ANWSC_TEST_CONFIG_FILE"]
    fn analyzes_config_from_env_file() {
        let path = std::env::var("ANWSC_TEST_CONFIG_FILE").unwrap();
        let input = fs::read_to_string(path).unwrap();
        let detected = analyze(&input).unwrap();
        assert!(!detected.protocol.is_empty());
        assert!(!detected.endpoint.is_empty());
        assert!(!detected.content.is_empty());
    }

    #[test]
    #[ignore = "needs ANWSC_TEST_SUB_URL and network"]
    fn fetches_and_analyzes_real_subscription() {
        let url = std::env::var("ANWSC_TEST_SUB_URL").unwrap();
        let body = fetch(&url).unwrap();
        let detected = analyze(&body).unwrap();
        assert_eq!(detected.protocol, "vless-reality");
        assert!(crate::vpn_singbox::supported_protocol(&detected.protocol));
        assert!(detected.content.contains("\"protocol\": \"vless\""));
    }

    fn encode_base64_for_test(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut output = String::new();
        for chunk in input.chunks(3) {
            let value = ((chunk[0] as u32) << 16)
                | ((chunk.get(1).copied().unwrap_or(0) as u32) << 8)
                | (chunk.get(2).copied().unwrap_or(0) as u32);
            output.push(TABLE[((value >> 18) & 63) as usize] as char);
            output.push(TABLE[((value >> 12) & 63) as usize] as char);
            output.push(if chunk.len() > 1 {
                TABLE[((value >> 6) & 63) as usize] as char
            } else {
                '='
            });
            output.push(if chunk.len() > 2 {
                TABLE[(value & 63) as usize] as char
            } else {
                '='
            });
        }
        output
    }
}
