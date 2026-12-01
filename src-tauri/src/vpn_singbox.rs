//! Builds a small, application-owned sing-box TUN configuration from the
//! supported imported profile formats. Arbitrary Xray or YAML config is never
//! passed to the runtime.

use serde_json::{json, Value};
use std::net::IpAddr;

pub const MIN_VERSION: (u64, u64, u64) = (1, 12, 0);
pub const TUN_INTERFACE: &str = "anwsc0";
const TUN_ADDRESS: &str = "172.19.0.1/30";
const TUN_IPV6_ADDRESS: &str = "fdfe:dcba:9876::1/126";
const TUN_MTU: u16 = 1400;

pub fn supported_protocol(protocol: &str) -> bool {
    matches!(
        protocol,
        "vless-reality" | "trojan" | "shadowsocks" | "hysteria2"
    )
}

fn valid_fingerprint(value: &str) -> bool {
    matches!(
        value,
        "chrome" | "firefox" | "safari" | "ios" | "android" | "edge" | "randomized"
    )
}

pub fn parse_version(output: &str) -> Option<(u64, u64, u64)> {
    output
        .split(|character: char| !character.is_ascii_digit() && character != '.')
        .find_map(|part| {
            let mut pieces = part.split('.');
            let major = pieces.next()?.parse().ok()?;
            let minor = pieces.next()?.parse().ok()?;
            let patch = pieces.next()?.parse().ok()?;
            if pieces.next().is_some() {
                return None;
            }
            Some((major, minor, patch))
        })
}

pub fn meets_minimum_version(version: (u64, u64, u64)) -> bool {
    version >= MIN_VERSION
}

pub fn generate_config(protocol: &str, profile: &str) -> Result<Value, String> {
    generate_config_with_policy(
        protocol,
        profile,
        "https://1.1.1.1/dns-query",
        false,
        "exclude",
        &[],
    )
}

pub fn generate_config_with_policy(
    protocol: &str,
    profile: &str,
    dns_server: &str,
    split_tunnel: bool,
    split_tunnel_mode: &str,
    split_tunnel_cidrs: &[String],
) -> Result<Value, String> {
    if !supported_protocol(protocol) {
        return Err("этот профиль не поддерживается адаптером sing-box".into());
    }
    if !crate::config::is_valid_dns_server(dns_server) {
        return Err(
            "DNS-сервер должен быть безопасным HTTPS URL с корректным хостом и путём".into(),
        );
    }

    let (dns_host, dns_port, dns_path) = parse_dns_server(dns_server)?;
    let mut dns_server_config = json!({
        "type": "https",
        "tag": "dns-remote",
        "server": dns_host,
        "path": dns_path,
        "detour": "proxy"
    });
    if let Some(port) = dns_port {
        dns_server_config["server_port"] = json!(port);
    }
    let mut route_rules = vec![json!({
        "protocol": "dns",
        "action": "hijack-dns"
    })];
    let route_final = if split_tunnel {
        if !matches!(split_tunnel_mode, "include" | "exclude") {
            return Err("режим split tunneling должен быть include или exclude".into());
        }
        if split_tunnel_cidrs.is_empty() || split_tunnel_cidrs.len() > 128 {
            return Err("split tunneling требует от 1 до 128 CIDR-сетей".into());
        }
        let cidrs = split_tunnel_cidrs
            .iter()
            .map(|cidr| normalize_cidr(cidr))
            .collect::<Result<Vec<_>, _>>()?;
        route_rules.push(json!({
            "ip_cidr": cidrs,
            "outbound": if split_tunnel_mode == "include" { "proxy" } else { "direct" }
        }));
        if split_tunnel_mode == "include" {
            "direct"
        } else {
            "proxy"
        }
    } else {
        "proxy"
    };

    let outbound = match protocol {
        "vless-reality" | "trojan" | "shadowsocks" => {
            let source: Value = serde_json::from_str(profile).map_err(|_| {
                "профиль proxy повреждён или имеет неподдерживаемый формат".to_string()
            })?;
            xray_outbound(protocol, &source)?
        }
        "hysteria2" => hysteria2_outbound(profile)?,
        _ => return Err("неподдерживаемый протокол".into()),
    };

    Ok(json!({
        "log": { "level": "error", "timestamp": false },
        "dns": {
            "servers": [dns_server_config],
            "final": "dns-remote",
            "strategy": "prefer_ipv4"
        },
        "inbounds": [{
            "type": "tun",
            "tag": "anwsc-tun",
            "interface_name": TUN_INTERFACE,
            "address": [TUN_ADDRESS, TUN_IPV6_ADDRESS],
            "mtu": TUN_MTU,
            "auto_route": true,
            "strict_route": true,
            "stack": "system"
        }],
        "outbounds": [
            outbound,
            { "type": "direct", "tag": "direct" }
        ],
        "route": {
            "rules": route_rules,
            "auto_detect_interface": true,
            "final": route_final
        }
    }))
}

fn parse_dns_server(value: &str) -> Result<(String, Option<u16>, String), String> {
    if !crate::config::is_valid_dns_server(value) {
        return Err(
            "DNS-сервер должен быть безопасным HTTPS URL с корректным хостом и путём".into(),
        );
    }
    let rest = value.strip_prefix("https://").unwrap_or_default();
    let (authority, path) = rest.split_once('/').unwrap_or_default();
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, suffix) = bracketed.split_once(']').unwrap_or_default();
        let port = if suffix.is_empty() {
            None
        } else {
            suffix
                .strip_prefix(':')
                .and_then(|value| value.parse::<u16>().ok())
        };
        (host, port)
    } else if authority.parse::<IpAddr>().is_ok() {
        (authority, None)
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => (host, port.parse::<u16>().ok()),
            None => (authority, None),
        }
    };
    if host.is_empty() {
        return Err("DNS-сервер имеет некорректный адрес".into());
    }
    Ok((host.to_string(), port, format!("/{path}")))
}

/// Validates and canonicalizes a literal IPv4/IPv6 CIDR. No shell or route
/// command syntax is accepted, and host bits are cleared for stable settings.
pub fn normalize_cidr(value: &str) -> Result<String, String> {
    let (address, prefix) = value
        .trim()
        .split_once('/')
        .ok_or_else(|| "маршрут должен быть CIDR-сетью (например, 192.0.2.0/24)".to_string())?;
    let prefix = prefix
        .parse::<u8>()
        .map_err(|_| "префикс CIDR должен быть числом".to_string())?;
    let ip = address
        .parse::<IpAddr>()
        .map_err(|_| "маршрут должен содержать только IP-адрес и префикс CIDR".to_string())?;
    match ip {
        IpAddr::V4(address) if prefix <= 32 => {
            let bits = u32::from(address);
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            Ok(format!(
                "{}/{}",
                std::net::Ipv4Addr::from(bits & mask),
                prefix
            ))
        }
        IpAddr::V6(address) if prefix <= 128 => {
            let bits = u128::from(address);
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            Ok(format!(
                "{}/{}",
                std::net::Ipv6Addr::from(bits & mask),
                prefix
            ))
        }
        IpAddr::V4(_) => Err("IPv4-префикс CIDR должен быть от 0 до 32".into()),
        IpAddr::V6(_) => Err("IPv6-префикс CIDR должен быть от 0 до 128".into()),
    }
}

pub fn validate_profile(protocol: &str, profile: &str) -> Result<String, String> {
    let config = generate_config(protocol, profile)?;
    let outbound = config["outbounds"]
        .as_array()
        .and_then(|items| items.first())
        .ok_or_else(|| "не удалось сформировать outbound".to_string())?;
    let host = outbound["server"]
        .as_str()
        .ok_or_else(|| "в профиле отсутствует адрес сервера".to_string())?
        .to_string();
    let port = outbound["server_port"]
        .as_u64()
        .and_then(|value| u16::try_from(value).ok())
        .ok_or_else(|| "в профиле отсутствует корректный порт".to_string())?;
    validate_host(&host)?;
    if port == 0 {
        return Err("порт сервера должен быть от 1 до 65535".into());
    }
    Ok(format_endpoint(&host, port))
}

fn xray_outbound(protocol: &str, source: &Value) -> Result<Value, String> {
    let outbounds = source["outbounds"]
        .as_array()
        .ok_or_else(|| "в proxy-профиле отсутствует outbound".to_string())?;
    let matching = outbounds
        .iter()
        .filter(|item| item["tag"].as_str() == Some("proxy"))
        .collect::<Vec<_>>();
    if matching.len() != 1 {
        return Err("профиль должен содержать ровно один proxy outbound".into());
    }
    let item = matching[0];
    if item["protocol"].as_str() != Some(protocol_name(protocol)) {
        return Err("протокол outbound не совпадает с типом профиля".into());
    }

    match protocol {
        "vless-reality" => {
            let server = one_item(&item["settings"]["vnext"], "VLESS vnext")?;
            let user = one_item(&server["users"], "VLESS user")?;
            let stream = &item["streamSettings"];
            if stream["security"].as_str() != Some("reality") {
                return Err("поддерживаются только VLESS Reality-профили".into());
            }
            let network = stream["network"].as_str().unwrap_or("tcp");
            let mut outbound = json!({
                "type": "vless",
                "tag": "proxy",
                "server": required_string(server, "address")?,
                "server_port": required_port(server, "port")?,
                "uuid": required_string(user, "id")?,
                "tls": {
                    "enabled": true,
                    "server_name": required_string(&stream["realitySettings"], "serverName")?,
                    "utls": {
                        "enabled": true,
                        "fingerprint": required_string(&stream["realitySettings"], "fingerprint")?
                    },
                    "reality": {
                        "enabled": true,
                        "public_key": required_string(&stream["realitySettings"], "publicKey")?,
                        "short_id": stream["realitySettings"]["shortId"].as_str().unwrap_or("")
                    }
                }
            });
            let uuid = outbound["uuid"].as_str().unwrap_or_default();
            if !valid_uuid(uuid) {
                return Err("в VLESS профиле некорректный UUID".into());
            }
            validate_host(outbound["server"].as_str().unwrap_or_default())?;
            validate_host(outbound["tls"]["server_name"].as_str().unwrap_or_default())?;
            let reality = &outbound["tls"]["reality"];
            validate_public_key(reality["public_key"].as_str().unwrap_or_default())?;
            validate_short_id(reality["short_id"].as_str().unwrap_or_default())?;
            let fingerprint = outbound["tls"]["utls"]["fingerprint"]
                .as_str()
                .unwrap_or_default();
            if !valid_fingerprint(fingerprint) {
                return Err("неподдерживаемый TLS fingerprint".into());
            }
            match network {
                "tcp" => {
                    if stream["tcpSettings"]["header"]["type"]
                        .as_str()
                        .is_some_and(|header| header != "none")
                    {
                        return Err("VLESS Reality TCP header obfuscation is not supported".into());
                    }
                }
                "grpc" => {
                    let grpc = &stream["grpcSettings"];
                    let service_name = grpc["serviceName"]
                        .as_str()
                        .filter(|value| !value.is_empty() && value.len() <= 256)
                        .ok_or_else(|| {
                            "в VLESS gRPC-профиле отсутствует serviceName".to_string()
                        })?;
                    let mut transport = json!({
                        "type": "grpc",
                        "service_name": service_name
                    });
                    if grpc["multiMode"].as_bool() == Some(true) {
                        transport["idle_timeout"] = json!("15s");
                        transport["ping_timeout"] = json!("15s");
                    }
                    outbound["transport"] = transport;
                }
                _ => return Err("поддерживаются только VLESS Reality TCP и gRPC".into()),
            }
            if let Some(flow) = user["flow"].as_str().filter(|value| !value.is_empty()) {
                if flow != "xtls-rprx-vision" {
                    return Err("неподдерживаемый VLESS flow".into());
                }
                outbound["flow"] = json!(flow);
            }
            Ok(outbound)
        }
        "trojan" => {
            let server = one_item(&item["settings"]["servers"], "Trojan server")?;
            let stream = &item["streamSettings"];
            if stream["security"].as_str() != Some("tls")
                || stream["network"].as_str().unwrap_or("tcp") != "tcp"
                || stream["tlsSettings"]["allowInsecure"].as_bool() == Some(true)
            {
                return Err(
                    "поддерживаются только Trojan TLS/TCP без отключения проверки сертификата"
                        .into(),
                );
            }
            let mut outbound = json!({
                "type": "trojan",
                "tag": "proxy",
                "server": required_string(server, "address")?,
                "server_port": required_port(server, "port")?,
                "password": required_string(server, "password")?,
                "tls": {
                    "enabled": true,
                    "server_name": stream["tlsSettings"]["serverName"].as_str().unwrap_or("")
                }
            });
            validate_host(outbound["server"].as_str().unwrap_or_default())?;
            validate_host(outbound["tls"]["server_name"].as_str().unwrap_or_default())?;
            if let Some(fingerprint) = stream["tlsSettings"]["fingerprint"]
                .as_str()
                .filter(|value| !value.is_empty())
            {
                if !valid_fingerprint(fingerprint) {
                    return Err("неподдерживаемый Trojan TLS fingerprint".into());
                }
                outbound["tls"]["utls"] = json!({ "enabled": true, "fingerprint": fingerprint });
            }
            Ok(outbound)
        }
        "shadowsocks" => {
            let server = one_item(&item["settings"]["servers"], "Shadowsocks server")?;
            if item["streamSettings"]["network"].as_str().unwrap_or("tcp") != "tcp" {
                return Err("поддерживается только Shadowsocks TCP".into());
            }
            let method = required_string(server, "method")?;
            if !matches!(
                method.as_str(),
                "aes-128-gcm"
                    | "aes-256-gcm"
                    | "chacha20-poly1305"
                    | "2022-blake3-aes-128-gcm"
                    | "2022-blake3-aes-256-gcm"
                    | "2022-blake3-chacha20-poly1305"
            ) {
                return Err("неподдерживаемый или небезопасный Shadowsocks cipher".into());
            }
            let outbound = json!({
                "type": "shadowsocks",
                "tag": "proxy",
                "server": required_string(server, "address")?,
                "server_port": required_port(server, "port")?,
                "method": method,
                "password": required_string(server, "password")?
            });
            validate_host(outbound["server"].as_str().unwrap_or_default())?;
            Ok(outbound)
        }
        _ => Err("неподдерживаемый протокол".into()),
    }
}

fn hysteria2_outbound(profile: &str) -> Result<Value, String> {
    let mut section = String::new();
    let mut fields = std::collections::BTreeMap::new();
    for (index, line) in profile.lines().enumerate() {
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        let text = line.trim();
        if let Some(name) = text.strip_suffix(':') {
            if indent == 0 && matches!(name, "tls" | "obfs") {
                section = name.to_string();
                continue;
            }
            return Err(format!(
                "неподдерживаемая секция YAML в строке {}",
                index + 1
            ));
        }
        let (key, value) = text
            .split_once(':')
            .ok_or_else(|| format!("некорректное поле YAML в строке {}", index + 1))?;
        let key = if indent == 0 {
            section.clear();
            key.to_string()
        } else {
            format!("{section}.{key}")
        };
        if !matches!(
            key.as_str(),
            "server" | "auth" | "tls.serverName" | "tls.insecure" | "obfs.type" | "obfs.password"
        ) || fields.contains_key(&key)
        {
            return Err(format!("неподдерживаемое или повторное поле YAML «{key}»"));
        }
        fields.insert(key, parse_yaml_scalar(value.trim())?);
    }
    let (server, port) = parse_server(
        fields
            .get("server")
            .ok_or_else(|| "в Hysteria2 профиле отсутствует server".to_string())?,
    )?;
    let auth = fields
        .get("auth")
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "в Hysteria2 профиле отсутствует auth".to_string())?;
    let server_name = fields
        .get("tls.serverName")
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "в Hysteria2 профиле отсутствует tls.serverName".to_string())?;
    if fields.get("tls.insecure").is_some_and(|value| {
        !value.eq_ignore_ascii_case("true") && !value.eq_ignore_ascii_case("false")
    }) {
        return Err("tls.insecure должен иметь значение true или false".into());
    }
    if fields
        .get("tls.insecure")
        .is_some_and(|value| value.eq_ignore_ascii_case("true"))
    {
        return Err("Hysteria2-профиль не должен отключать проверку сертификата".into());
    }
    validate_host(&server)?;
    validate_host(server_name)?;
    let mut outbound = json!({
        "type": "hysteria2",
        "tag": "proxy",
        "server": server,
        "server_port": port,
        "password": auth,
        "tls": { "enabled": true, "server_name": server_name }
    });
    match (fields.get("obfs.type"), fields.get("obfs.password")) {
        (None, None) => {}
        (Some(kind), Some(password)) if kind == "salamander" && !password.is_empty() => {
            outbound["obfs"] = json!({ "type": kind, "password": password });
        }
        _ => return Err("некорректная Hysteria2 obfs-конфигурация".into()),
    }
    Ok(outbound)
}

fn parse_yaml_scalar(value: &str) -> Result<String, String> {
    if value.starts_with('"') {
        return serde_json::from_str(value).map_err(|_| "некорректная YAML-строка".to_string());
    }
    if value.starts_with('\'') && value.ends_with('\'') && value.len() >= 2 {
        return Ok(value[1..value.len() - 1].replace("''", "'"));
    }
    if value.is_empty() || value.contains('#') {
        return Err("пустые или неоднозначные YAML-значения не поддерживаются".into());
    }
    Ok(value.to_string())
}

fn one_item<'a>(value: &'a Value, field: &str) -> Result<&'a Value, String> {
    let items = value
        .as_array()
        .filter(|items| items.len() == 1)
        .ok_or_else(|| format!("поддерживается ровно один {field}"))?;
    Ok(&items[0])
}

fn required_string(value: &Value, key: &str) -> Result<String, String> {
    value[key]
        .as_str()
        .filter(|value| !value.is_empty() && value.len() <= 4096)
        .map(str::to_string)
        .ok_or_else(|| format!("в профиле отсутствует корректное поле {key}"))
}

fn required_port(value: &Value, key: &str) -> Result<u16, String> {
    let port = value[key]
        .as_u64()
        .and_then(|value| u16::try_from(value).ok())
        .filter(|value| *value != 0)
        .ok_or_else(|| format!("в профиле отсутствует корректный порт {key}"))?;
    Ok(port)
}

fn protocol_name(protocol: &str) -> &'static str {
    match protocol {
        "vless-reality" => "vless",
        "trojan" => "trojan",
        "shadowsocks" => "shadowsocks",
        _ => "",
    }
}

fn valid_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if [8, 13, 18, 23].contains(&index) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

fn validate_public_key(value: &str) -> Result<(), String> {
    if value.len() < 32
        || value.len() > 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return Err("некорректный Reality public key".into());
    }
    Ok(())
}

fn validate_short_id(value: &str) -> Result<(), String> {
    if value.len() > 16
        || value.len() % 2 != 0
        || !value.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err("некорректный Reality short ID".into());
    }
    Ok(())
}

fn validate_host(host: &str) -> Result<(), String> {
    if host.is_empty() || host.len() > 253 || host.chars().any(char::is_control) {
        return Err("некорректный адрес сервера".into());
    }
    if host.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    if host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label.as_bytes()[0].is_ascii_alphanumeric()
            && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    }) {
        return Ok(());
    }
    Err("некорректное DNS-имя сервера".into())
}

fn parse_server(value: &str) -> Result<(String, u16), String> {
    let (host, port) = if let Some(value) = value.strip_prefix('[') {
        let end = value
            .find(']')
            .ok_or_else(|| "некорректный IPv6 endpoint".to_string())?;
        let host = &value[..end];
        let port = value[end + 1..]
            .strip_prefix(':')
            .ok_or_else(|| "в endpoint отсутствует порт".to_string())?;
        if host.parse::<IpAddr>().ok().is_none_or(|ip| !ip.is_ipv6()) {
            return Err("некорректный IPv6 endpoint".into());
        }
        (host, port)
    } else {
        value
            .rsplit_once(':')
            .ok_or_else(|| "endpoint должен иметь вид host:port".to_string())?
    };
    validate_host(host)?;
    let port = port
        .parse::<u16>()
        .ok()
        .filter(|port| *port > 0)
        .ok_or_else(|| "endpoint содержит некорректный порт".to_string())?;
    Ok((host.to_string(), port))
}

fn format_endpoint(host: &str, port: u16) -> String {
    if host.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6()) {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VLESS: &str = r#"{"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"edge.example.org","port":443,"users":[{"id":"0544a49d-54cf-e5de-0875-1f51e3bdbcc0","flow":"xtls-rprx-vision"}]}]},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"serverName":"cdn.example.org","publicKey":"wcOBPSgoOKptWa9ZHpFpmbrPfLqobBNpCgLH88Ptjhk","shortId":"a1b2","fingerprint":"chrome"}}}]}"#;
    const TROJAN: &str = r#"{"outbounds":[{"tag":"proxy","protocol":"trojan","settings":{"servers":[{"address":"edge.example.org","port":443,"password":"secret"}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"edge.example.org","fingerprint":"chrome","allowInsecure":false}}}]}"#;
    const SS: &str = r#"{"outbounds":[{"tag":"proxy","protocol":"shadowsocks","settings":{"servers":[{"address":"edge.example.org","port":8388,"method":"chacha20-poly1305","password":"secret"}]},"streamSettings":{"network":"tcp"}}]}"#;
    const HY2: &str = "server: \"edge.example.org:443\"\nauth: \"secret\"\ntls:\n  serverName: \"edge.example.org\"\n  insecure: false\n";

    #[test]
    fn generates_constrained_tun_configs_for_supported_protocols() {
        for (protocol, profile) in [
            ("vless-reality", VLESS),
            ("trojan", TROJAN),
            ("shadowsocks", SS),
            ("hysteria2", HY2),
        ] {
            let config = generate_config(protocol, profile).unwrap();
            assert_eq!(config["inbounds"][0]["type"], "tun");
            assert_eq!(config["inbounds"][0]["interface_name"], TUN_INTERFACE);
            assert_eq!(config["inbounds"][0]["auto_route"], true);
            assert_eq!(config["inbounds"][0]["address"][1], TUN_IPV6_ADDRESS);
            assert_eq!(config["route"]["final"], "proxy");
            assert_eq!(config["route"]["rules"][0]["action"], "hijack-dns");
            assert_eq!(config["dns"]["servers"][0]["type"], "https");
            assert_eq!(config["dns"]["servers"][0]["detour"], "proxy");
            assert_eq!(
                config["outbounds"][0]["type"],
                match protocol {
                    "vless-reality" => "vless",
                    "trojan" => "trojan",
                    "shadowsocks" => "shadowsocks",
                    _ => "hysteria2",
                }
            );
        }
        let trojan = generate_config("trojan", TROJAN).unwrap();
        assert_eq!(
            trojan["outbounds"][0]["tls"]["utls"]["fingerprint"],
            "chrome"
        );
    }

    #[test]
    fn generates_explicit_include_and_exclude_route_policies() {
        let cidrs = vec!["192.0.2.19/24".to_string(), "2001:db8::1/32".to_string()];
        let include = generate_config_with_policy(
            "trojan",
            TROJAN,
            "https://203.0.113.53/dns-query",
            true,
            "include",
            &cidrs,
        )
        .unwrap();
        assert_eq!(include["route"]["final"], "direct");
        assert_eq!(include["route"]["rules"][1]["outbound"], "proxy");
        assert_eq!(
            include["route"]["rules"][1]["ip_cidr"],
            json!(["192.0.2.0/24", "2001:db8::/32"])
        );
        assert_eq!(include["dns"]["servers"][0]["server"], "203.0.113.53");
        assert_eq!(include["dns"]["servers"][0]["path"], "/dns-query");
        let custom_port = generate_config_with_policy(
            "trojan",
            TROJAN,
            "https://[2001:db8::53]:8443/dns-query",
            false,
            "exclude",
            &[],
        )
        .unwrap();
        assert_eq!(custom_port["dns"]["servers"][0]["server"], "2001:db8::53");
        assert_eq!(custom_port["dns"]["servers"][0]["server_port"], 8443);

        let exclude = generate_config_with_policy(
            "trojan",
            TROJAN,
            "https://1.1.1.1/dns-query",
            true,
            "exclude",
            &cidrs,
        )
        .unwrap();
        assert_eq!(exclude["route"]["final"], "proxy");
        assert_eq!(exclude["route"]["rules"][1]["outbound"], "direct");
    }

    #[test]
    fn rejects_invalid_route_rules_and_dns_endpoints() {
        for value in ["0.0.0.0/129", "192.0.2.1/24; ip route", "not-a-network"] {
            assert!(normalize_cidr(value).is_err());
        }
        assert!(generate_config_with_policy(
            "trojan",
            TROJAN,
            "https://user:secret@dns.example.test/dns-query",
            false,
            "exclude",
            &[],
        )
        .is_err());
        assert!(generate_config_with_policy(
            "trojan",
            TROJAN,
            "https://dns.example.test/dns-query",
            false,
            "exclude",
            &[],
        )
        .is_err());
        assert!(generate_config_with_policy(
            "trojan",
            TROJAN,
            "https://1.1.1.1/dns-query",
            true,
            "shell",
            &["192.0.2.0/24".into()],
        )
        .is_err());
    }

    #[test]
    fn rejects_arbitrary_or_malformed_profiles_and_unsafe_hosts() {
        assert!(generate_config("xray", VLESS).is_err());
        assert!(generate_config("vless-reality", r#"{"outbounds":[]}"#).is_err());
        assert!(generate_config(
            "vless-reality",
            &VLESS.replace("edge.example.org", "bad host")
        )
        .is_err());
        assert!(generate_config("shadowsocks", &SS.replace("chacha20-poly1305", "none")).is_err());
        assert!(generate_config(
            "hysteria2",
            &HY2.replace("insecure: false", "insecure: true")
        )
        .is_err());
        assert!(generate_config(
            "hysteria2",
            &HY2.replace("edge.example.org:443", "127.0.0.1:0")
        )
        .is_err());
    }

    #[test]
    fn extracts_safe_endpoints_and_validates_runtime_versions() {
        assert_eq!(
            validate_profile("hysteria2", HY2).unwrap(),
            "edge.example.org:443"
        );
        assert_eq!(
            parse_version("sing-box version 1.12.3").unwrap(),
            (1, 12, 3)
        );
        assert!(meets_minimum_version((1, 12, 0)));
        assert!(!meets_minimum_version((1, 9, 9)));
        assert_eq!(
            parse_version("sing-box development version").is_none(),
            true
        );
    }

    #[test]
    fn validates_hysteria2_obfuscation_and_strict_boolean_fields() {
        let obfuscated =
            format!("{HY2}obfs:\n  type: \"salamander\"\n  password: \"obfuscation-secret\"\n");
        let config = generate_config("hysteria2", &obfuscated).unwrap();
        assert_eq!(config["outbounds"][0]["obfs"]["type"], "salamander");
        assert!(generate_config(
            "hysteria2",
            &HY2.replace("insecure: false", "insecure: maybe")
        )
        .is_err());
        assert!(generate_config(
            "hysteria2",
            &format!("{HY2}obfs:\n  type: \"unknown\"\n  password: \"pw\"\n")
        )
        .is_err());
    }
}
