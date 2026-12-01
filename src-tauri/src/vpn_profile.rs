//! Хранилище VPN-профилей.
//!
//! Профили содержат приватные ключи и пароли, поэтому они не сериализуются
//! в общий конфиг и не отправляются обратно в frontend. Файлы создаются с
//! режимом 0600 и atomic rename.

use serde::Serialize;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

pub const PROTOCOLS: &[&str] = &[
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

const MAX_PROFILE_BYTES: usize = 65_536;

#[derive(Debug, Clone, Serialize)]
pub struct ProfileMeta {
    pub protocol: String,
    pub endpoint: String,
    pub valid: bool,
    pub has_secret: bool,
    pub bytes: usize,
}

pub fn is_supported(protocol: &str) -> bool {
    PROTOCOLS.contains(&protocol)
}

fn file_name(protocol: &str) -> Option<&'static str> {
    match protocol {
        "wireguard" => Some("wireguard.conf"),
        "amneziawg" => Some("amneziawg.conf"),
        "ikev2" => Some("ikev2.conf"),
        "openvpn" => Some("openvpn.ovpn"),
        "softether" => Some("softether.conf"),
        "vless-reality" => Some("vless-reality.json"),
        "trojan" => Some("trojan.json"),
        "shadowsocks" => Some("shadowsocks.json"),
        "hysteria2" => Some("hysteria2.yaml"),
        "xray" => Some("xray.json"),
        _ => None,
    }
}

pub fn path(protocol: &str) -> Option<PathBuf> {
    file_name(protocol).map(|name| crate::config::config_dir().join("vpn").join(name))
}

pub fn store(protocol: &str, content: &str) -> Result<ProfileMeta, String> {
    if !is_supported(protocol) || protocol == "none" {
        return Err(format!("неподдерживаемый протокол: {protocol}"));
    }
    if content.is_empty() || content.len() > MAX_PROFILE_BYTES {
        return Err(format!(
            "профиль должен быть от 1 до {MAX_PROFILE_BYTES} байт"
        ));
    }
    if content
        .chars()
        .any(|character| character.is_control() && !matches!(character, '\n' | '\r' | '\t'))
    {
        return Err("профиль содержит управляющие символы".to_string());
    }

    let endpoint = validate(protocol, content)?;
    let has_secret = detect_secret(content);
    let destination = path(protocol).expect("protocol уже проверен");
    write_private(&destination, content.as_bytes())?;

    Ok(ProfileMeta {
        protocol: protocol.to_string(),
        endpoint,
        valid: true,
        has_secret,
        bytes: content.len(),
    })
}

pub fn load(protocol: &str) -> Option<String> {
    let path = path(protocol)?;
    fs::read_to_string(path).ok()
}

pub fn remove(protocol: &str) -> Result<(), String> {
    let Some(path) = path(protocol) else {
        return Ok(());
    };
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.to_string()),
    }
}

pub fn validate(protocol: &str, content: &str) -> Result<String, String> {
    let endpoint = match protocol {
        "wireguard" | "amneziawg" => {
            require(
                content,
                &["[Interface]", "[Peer]", "PrivateKey", "PublicKey"],
            )?;
            parse_wireguard_endpoint(content)?
        }
        "ikev2" => {
            require(content, &["conn ", "ikev2"])?;
            extract_first_value(content, "right").unwrap_or_else(|| "не указан".to_string())
        }
        "openvpn" => {
            require(content, &["remote"])?;
            extract_first_value(content, "remote").unwrap_or_else(|| "не указан".to_string())
        }
        "softether" => {
            require(content, &["Server", "Connection"])?;
            extract_first_value(content, "Server").unwrap_or_else(|| "не указан".to_string())
        }
        "vless-reality" | "trojan" | "shadowsocks" => {
            crate::vpn_singbox::validate_profile(protocol, content)?
        }
        "xray" => {
            require(content, &["{", "address"])?;
            extract_json_string(content, "address").unwrap_or_else(|| "не указан".to_string())
        }
        "hysteria2" => crate::vpn_singbox::validate_profile(protocol, content)?,
        _ => "нет".to_string(),
    };
    Ok(endpoint)
}

fn require(content: &str, markers: &[&str]) -> Result<(), String> {
    for marker in markers {
        if !content.contains(marker) {
            return Err(format!(
                "в профиле отсутствует обязательное поле «{marker}»"
            ));
        }
    }
    Ok(())
}

fn parse_wireguard_endpoint(content: &str) -> Result<String, String> {
    let value = extract_first_value(content, "Endpoint")
        .ok_or_else(|| "отсутствует Endpoint в секции [Peer]".to_string())?;
    let (host, port) = value
        .rsplit_once(':')
        .ok_or_else(|| "Endpoint должен иметь вид host:port".to_string())?;
    if host.is_empty() || port.parse::<u16>().map(|p| p == 0).unwrap_or(true) {
        return Err("некорректный Endpoint: ожидается host:port".to_string());
    }
    Ok(value)
}

fn extract_first_value(content: &str, key: &str) -> Option<String> {
    content.lines().find_map(|line| {
        let (left, right) = line.split_once('=')?;
        if left.trim().eq_ignore_ascii_case(key) {
            let value = right.trim().trim_matches('"').to_string();
            (!value.is_empty()).then_some(value)
        } else {
            None
        }
    })
}

fn extract_json_string(content: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let start = content.find(&needle)? + needle.len();
    let rest = &content[start..];
    let colon = rest.find(':')?;
    let rest = rest[colon + 1..].trim_start();
    if !rest.starts_with('"') {
        return None;
    }
    rest[1..].find('"').map(|end| rest[1..1 + end].to_string())
}

pub fn detect_secret(content: &str) -> bool {
    [
        "PrivateKey",
        "password",
        "secret",
        "token",
        "auth",
        "publicKey",
        "\"id\"",
    ]
    .iter()
    .any(|marker| {
        content.lines().any(|line| {
            line.to_ascii_lowercase()
                .contains(&marker.to_ascii_lowercase())
        })
    })
}

pub(crate) fn write_private(path: &std::path::Path, contents: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| error.to_string())?;
        let metadata = fs::symlink_metadata(parent).map_err(|error| error.to_string())?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err("каталог профилей должен быть обычной директорией".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
                .map_err(|error| error.to_string())?;
        }
    }

    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let name = path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("profile");
    let temporary = path.with_file_name(format!(".{name}.{}.{stamp}.tmp", std::process::id()));

    let result = (|| {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&temporary)
            .map_err(|error| error.to_string())?;
        file.write_all(contents)
            .map_err(|error| error.to_string())?;
        file.sync_all().map_err(|error| error.to_string())?;
        drop(file);

        fs::rename(&temporary, path).map_err(|error| error.to_string())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    const WG_PROFILE: &str = "[Interface]\nPrivateKey = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\nAddress = 10.99.0.2\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=\nAllowedIps = 0.0.0.0/0\nEndpoint = vpn.example.test:51820\nPersistentKeepalive = 21\n";

    #[test]
    fn validates_wireguard_profile() {
        let meta = parse_test("wireguard", WG_PROFILE).unwrap();
        assert_eq!(meta.endpoint, "vpn.example.test:51820");
        assert!(meta.has_secret);
    }

    #[test]
    fn rejects_bad_wireguard_endpoint() {
        let bad = WG_PROFILE.replace("vpn.example.test:51820", "bad-endpoint");
        assert!(parse_test("wireguard", &bad).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn stores_profiles_in_private_directories_with_private_files() {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!(
            "anwsc-vpn-profile-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let profile = root.join("vpn").join("profile.conf");
        write_private(&profile, b"private profile").unwrap();

        let directory_mode = fs::metadata(profile.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let file_mode = fs::metadata(&profile).unwrap().permissions().mode() & 0o777;
        assert_eq!(directory_mode, 0o700);
        assert_eq!(file_mode, 0o600);

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_unknown_protocol() {
        assert!(parse_test("telnet", "anything").is_err());
    }

    fn parse_test(protocol: &str, content: &str) -> Result<ProfileMeta, String> {
        if !is_supported(protocol) {
            return Err("unsupported".to_string());
        }
        let endpoint = validate(protocol, content)?;
        Ok(ProfileMeta {
            protocol: protocol.to_string(),
            endpoint,
            valid: true,
            has_secret: detect_secret(content),
            bytes: content.len(),
        })
    }
}
