use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

const MAX_CUSTOM_DOMAINS: usize = 256;
const MAX_DOMAIN_LEN: usize = 253;
const MAX_PORTS_LEN: usize = 512;
const MAX_PORT_RANGES: usize = 32;
const MAX_FAKE_SNI_LEN: usize = 253;
const MAX_DNS_SERVER_LEN: usize = 2048;
const MAX_SPLIT_TUNNEL_CIDRS: usize = 128;

#[derive(Error, Debug)]
pub enum ConfigError {
    #[error("Ошибка чтения конфигурации: {0}")]
    ReadError(String),
    #[error("Ошибка записи конфигурации: {0}")]
    WriteError(String),
    #[error("Ошибка парсинга: {0}")]
    ParseError(String),
    #[error("Некорректное значение параметра: {0}")]
    Validation(String),
}

/// Разрешены только DNS-имена в ASCII/Punycode. Это защищает от передачи
/// управляющих символов и мусорных значений в SNI и правила фильтра.
fn is_valid_hostname(value: &str) -> bool {
    let value = value.trim().trim_end_matches('.');
    if value.is_empty() || value.len() > MAX_DOMAIN_LEN {
        return false;
    }
    value.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || character == '-')
    })
}

pub(crate) fn is_valid_dns_server(value: &str) -> bool {
    let value = value.trim();
    if value.len() > MAX_DNS_SERVER_LEN || !value.starts_with("https://") {
        return false;
    }
    let rest = &value["https://".len()..];
    let Some((authority, path)) = rest.split_once('/') else {
        return false;
    };
    if authority.is_empty()
        || authority.contains(['@', '?', '#', '\\'])
        || path.is_empty()
        || path.contains(['?', '#', '\\'])
        || path.chars().any(|character| {
            character.is_whitespace()
                || character.is_control()
                || !(character.is_ascii_alphanumeric() || "-._~!$&'()*+,;=:@%/".contains(character))
        })
    {
        return false;
    }

    let host = if let Some(after_bracket) = authority.strip_prefix('[') {
        let Some((address, suffix)) = after_bracket.split_once(']') else {
            return false;
        };
        if address.parse::<std::net::Ipv6Addr>().is_err()
            || (!suffix.is_empty()
                && (!suffix.starts_with(':')
                    || suffix[1..].parse::<u16>().map_or(true, |port| port == 0)))
        {
            return false;
        }
        return true;
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        if port.parse::<u16>().map_or(true, |port| port == 0) {
            return false;
        }
        host
    } else {
        authority
    };

    // Keep resolver bootstrap independent of the host's configured DNS.
    host.parse::<std::net::IpAddr>().is_ok()
}

fn normalize_domain(value: &str) -> String {
    value
        .trim()
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_lowercase()
}

/// Конфигурация приложения.
///
/// `config_path` намеренно исключён из (де)сериализации: фронтенд не должен
/// иметь возможности перенаправить запись конфига в произвольный файл.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub auto_start: bool,
    pub auto_reconnect: bool,
    pub start_minimized: bool,
    pub notifications: bool,
    pub dark_theme: bool,
    pub log_level: String,

    pub dns_over_https: bool,
    pub dns_server: String,
    pub ipv6_support: bool,
    pub split_tunnel: bool,
    /// CIDR policy used by the sing-box TUN adapter when split_tunnel is enabled.
    pub split_tunnel_mode: String,
    pub split_tunnel_cidrs: Vec<String>,
    /// Reserved setting; stays false until crash-safe firewall ownership exists.
    pub kill_switch: bool,
    pub queue_num: u16,
    pub mtu: u16,
    pub buffer_size: u32,
    pub ttl: u8,

    pub desync_mode: String,
    pub fake_sni: String,
    pub ports: String,
    pub custom_domains: Vec<String>,

    pub vpn_protocol: String,
    pub gray_traffic: bool,
    pub encrypt_traffic: bool,
    pub vpn_profile_name: String,
    /// HTTPS-URL release-манифеста для проверки обновлений.
    pub update_url: String,
    /// Поднимать контейнерный бэкенд вместе с приложением.
    pub container_backend: bool,

    #[serde(skip)]
    pub config_path: PathBuf,
}

/// Каталог конфигурации приложения для текущей ОС.
pub fn config_dir() -> PathBuf {
    dirs_next::config_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("anwsc-zpn")
}

impl Default for AppConfig {
    fn default() -> Self {
        let config_dir = config_dir();

        Self {
            auto_start: true,
            auto_reconnect: true,
            start_minimized: false,
            notifications: true,
            dark_theme: true,
            log_level: "info".to_string(),
            dns_over_https: true,
            dns_server: "https://1.1.1.1/dns-query".to_string(),
            ipv6_support: false,
            split_tunnel: false,
            split_tunnel_mode: "exclude".to_string(),
            split_tunnel_cidrs: Vec::new(),
            kill_switch: false,
            queue_num: 200,
            mtu: 1500,
            buffer_size: 16384,
            ttl: 8,
            desync_mode: "fake".to_string(),
            fake_sni: "www.microsoft.com".to_string(),
            ports: "443,80".to_string(),
            custom_domains: vec![
                "youtube.com".to_string(),
                "discord.com".to_string(),
                "instagram.com".to_string(),
                "telegram.org".to_string(),
                "linkedin.com".to_string(),
            ],
            vpn_protocol: "none".to_string(),
            gray_traffic: true,
            encrypt_traffic: true,
            vpn_profile_name: String::new(),
            update_url: String::new(),
            container_backend: true,
            config_path: config_dir.join("config.toml"),
        }
    }
}

impl AppConfig {
    pub fn load() -> Result<Self, ConfigError> {
        let default = Self::default();
        let path = default.config_path.clone();

        if !path.exists() {
            let mut config = default;
            config.config_path = path.clone();
            config.save()?;
            return Ok(config);
        }

        let content =
            fs::read_to_string(&path).map_err(|e| ConfigError::ReadError(e.to_string()))?;
        let mut config: Self =
            toml::from_str(&content).map_err(|e| ConfigError::ParseError(e.to_string()))?;
        config.config_path = path;
        if config.split_tunnel && config.split_tunnel_cidrs.is_empty() {
            // Older versions used this flag only for an unrelated domain
            // filter; never reinterpret it as an active network route policy.
            config.split_tunnel = false;
        }
        config.normalize();
        config
            .validate()
            .map_err(|error| ConfigError::ParseError(error.to_string()))?;
        Ok(config)
    }

    pub fn save(&self) -> Result<(), ConfigError> {
        // Конфиг, пришедший из фронтенда, имеет пустой config_path (serde(skip)).
        // Не допускаем записи в пустой путь — используем каталог по умолчанию.
        let fallback;
        let path = if self.config_path.as_os_str().is_empty() {
            fallback = config_dir().join("config.toml");
            &fallback
        } else {
            &self.config_path
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| ConfigError::WriteError(e.to_string()))?;
        }

        let contents =
            toml::to_string_pretty(self).map_err(|e| ConfigError::ParseError(e.to_string()))?;
        write_atomic(path, contents.as_bytes())?;

        log::info!("Конфигурация сохранена: {:?}", path);
        Ok(())
    }

    /// Проверка значений перед запуском движка и сохранением из UI.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !(1..=u16::MAX).contains(&self.queue_num) {
            return Err(ConfigError::Validation(
                "queue_num должен быть 1..=65535".into(),
            ));
        }
        if !(576..=9000).contains(&self.mtu) {
            return Err(ConfigError::Validation("mtu должен быть 576..=9000".into()));
        }
        if !(1024..=65536).contains(&self.buffer_size) {
            return Err(ConfigError::Validation(
                "buffer_size должен быть 1024..=65536".into(),
            ));
        }
        if self.ttl == 0 {
            return Err(ConfigError::Validation(
                "ttl должен быть больше нуля".into(),
            ));
        }
        if !matches!(
            self.log_level.as_str(),
            "error" | "warn" | "info" | "debug" | "trace"
        ) {
            return Err(ConfigError::Validation(
                "log_level должен быть error, warn, info, debug или trace".into(),
            ));
        }
        if !matches!(
            self.desync_mode.as_str(),
            "fake" | "disorder" | "split" | "split2" | "fake+split"
        ) {
            return Err(ConfigError::Validation(format!(
                "неизвестный режим десинхронизации: {}",
                self.desync_mode
            )));
        }
        if self.dns_over_https && !is_valid_dns_server(&self.dns_server) {
            return Err(ConfigError::Validation(
                "DNS-сервер должен быть безопасным HTTPS URL с корректным хостом и путём".into(),
            ));
        }
        if !matches!(self.split_tunnel_mode.as_str(), "include" | "exclude") {
            return Err(ConfigError::Validation(
                "режим split tunneling должен быть include или exclude".into(),
            ));
        }
        if self.split_tunnel {
            if self.split_tunnel_cidrs.is_empty()
                || self.split_tunnel_cidrs.len() > MAX_SPLIT_TUNNEL_CIDRS
            {
                return Err(ConfigError::Validation(format!(
                    "split tunneling требует от 1 до {MAX_SPLIT_TUNNEL_CIDRS} CIDR-сетей"
                )));
            }
            for cidr in &self.split_tunnel_cidrs {
                crate::vpn_singbox::normalize_cidr(cidr).map_err(ConfigError::Validation)?;
            }
        }
        if self.kill_switch {
            return Err(ConfigError::Validation(
                "Kill switch отключён: безопасная очистка firewall после аварийного завершения пока не гарантируется".into(),
            ));
        }
        if self.fake_sni.len() > MAX_FAKE_SNI_LEN || !is_valid_hostname(&self.fake_sni) {
            return Err(ConfigError::Validation(
                "fake_sni должен быть корректным DNS-именем".into(),
            ));
        }
        if self.ports.len() > MAX_PORTS_LEN {
            return Err(ConfigError::Validation(format!(
                "ports длиннее {MAX_PORTS_LEN} символов"
            )));
        }
        if self.ports.split(',').count() > MAX_PORT_RANGES {
            return Err(ConfigError::Validation(format!(
                "ports содержит больше {MAX_PORT_RANGES} диапазонов"
            )));
        }
        if self.get_ports_vec().is_empty() {
            return Err(ConfigError::Validation(
                "ports не содержит корректных портов".into(),
            ));
        }
        for part in self.ports.split(',') {
            let part = part.trim();
            if part.is_empty() {
                return Err(ConfigError::Validation(
                    "ports содержит пустой элемент".into(),
                ));
            }
            let ports: Vec<_> = part.split('-').collect();
            if ports.len() > 2 {
                return Err(ConfigError::Validation(format!(
                    "некорректный диапазон портов: {part}"
                )));
            }
            let parsed: Vec<u16> = ports
                .iter()
                .map(|port| {
                    port.parse::<u16>()
                        .map_err(|_| ConfigError::Validation(format!("некорректный порт: {port}")))
                })
                .collect::<Result<_, _>>()?;
            if parsed.iter().any(|port| *port == 0) {
                return Err(ConfigError::Validation("порт 0 недопустим".into()));
            }
            if parsed.len() == 2 && parsed[1] < parsed[0] {
                return Err(ConfigError::Validation(format!(
                    "некорректный диапазон портов: {part}"
                )));
            }
        }
        if self.custom_domains.len() > MAX_CUSTOM_DOMAINS {
            return Err(ConfigError::Validation(format!(
                "custom_domains содержит больше {MAX_CUSTOM_DOMAINS} записей"
            )));
        }
        for domain in &self.custom_domains {
            let domain = normalize_domain(domain);
            if !is_valid_hostname(&domain) {
                return Err(ConfigError::Validation(format!(
                    "некорректный домен: {}",
                    domain
                )));
            }
        }
        if !crate::vpn_profile::is_supported(&self.vpn_protocol) {
            return Err(ConfigError::Validation(format!(
                "неизвестный VPN-протокол: {}",
                self.vpn_protocol
            )));
        }
        if self.vpn_profile_name.len() > 255
            || self.vpn_profile_name.chars().any(|c| c.is_control())
        {
            return Err(ConfigError::Validation(
                "vpn_profile_name не может быть пустым или слишком длинным".into(),
            ));
        }
        if !self.update_url.is_empty() {
            crate::vpn_import::validate_https_url(&self.update_url)
                .map_err(ConfigError::Validation)?;
        }
        Ok(())
    }

    pub fn add_domain(&mut self, domain: String) {
        let domain = normalize_domain(&domain);
        if self.custom_domains.len() < MAX_CUSTOM_DOMAINS
            && is_valid_hostname(&domain)
            && !self.custom_domains.contains(&domain)
        {
            self.custom_domains.push(domain);
        }
    }

    #[allow(dead_code)]
    pub fn remove_domain(&mut self, domain: &str) {
        self.custom_domains.retain(|item| item != domain);
    }

    pub fn should_process_domain(&self, domain: &str) -> bool {
        if !self.split_tunnel {
            return true;
        }
        let domain = domain.trim().trim_start_matches('.').to_lowercase();
        self.custom_domains.iter().any(|item| {
            let item = item.trim().trim_start_matches('.').to_lowercase();
            !item.is_empty() && (domain == item || domain.ends_with(&format!(".{item}")))
        })
    }

    /// Возвращает отдельные порты из строки вида "443,80,1000-1002".
    #[allow(dead_code)]
    pub fn get_ports_vec(&self) -> Vec<u16> {
        let mut result = Vec::new();
        for part in self.ports.split(',') {
            let part = part.trim();
            let mut bounds = part.split('-');
            let start = match bounds.next().and_then(|value| value.parse::<u16>().ok()) {
                Some(value) if value > 0 => value,
                _ => continue,
            };
            let end = bounds
                .next()
                .and_then(|value| value.parse::<u16>().ok())
                .unwrap_or(start);
            if end < start {
                continue;
            }
            for port in start..=end {
                if !result.contains(&port) {
                    result.push(port);
                }
            }
        }
        result
    }

    pub fn normalize(&mut self) {
        self.log_level = self.log_level.trim().to_lowercase();
        self.desync_mode = self.desync_mode.trim().to_lowercase();
        self.fake_sni = self.fake_sni.trim().trim_end_matches('.').to_lowercase();
        self.dns_server = self.dns_server.trim().to_string();
        self.split_tunnel_mode = self.split_tunnel_mode.trim().to_lowercase();
        let mut cidrs = self
            .split_tunnel_cidrs
            .iter()
            .map(|cidr| {
                crate::vpn_singbox::normalize_cidr(cidr).unwrap_or_else(|_| cidr.trim().to_string())
            })
            .collect::<Vec<_>>();
        cidrs.sort();
        cidrs.dedup();
        self.split_tunnel_cidrs = cidrs;
        self.ports = self
            .ports
            .split(',')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join(",");
        self.update_url = self.update_url.trim().to_string();

        let mut domains = Vec::new();
        for domain in &self.custom_domains {
            let domain = normalize_domain(domain);
            if !domain.is_empty() && !domains.contains(&domain) {
                domains.push(domain);
            }
            if domains.len() >= MAX_CUSTOM_DOMAINS {
                break;
            }
        }
        self.custom_domains = domains;
    }
}

fn write_atomic(path: &Path, contents: &[u8]) -> Result<(), ConfigError> {
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("config.toml");
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    // Уникальное имя исключает гонку между несколькими экземплярами приложения
    // и не позволяет подменить временный файл заранее созданным symlink.
    let temporary = path.with_file_name(format!(".{file_name}.{}.{stamp}.tmp", std::process::id()));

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
            .map_err(|error| ConfigError::WriteError(error.to_string()))?;
        file.write_all(contents)
            .map_err(|error| ConfigError::WriteError(error.to_string()))?;
        file.sync_all()
            .map_err(|error| ConfigError::WriteError(error.to_string()))?;
        drop(file);

        match fs::rename(&temporary, path) {
            Ok(()) => Ok(()),
            Err(error) => {
                // На Windows rename не заменяет существующий файл.
                let _ = fs::remove_file(path);
                fs::rename(&temporary, path).map_err(|_| ConfigError::WriteError(error.to_string()))
            }
        }
    })();

    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> AppConfig {
        let mut config = AppConfig::default();
        config.config_path = std::env::temp_dir().join("anwsc-zpn-test-config.toml");
        config
    }

    #[test]
    fn default_config_is_valid() {
        assert!(test_config().validate().is_ok());
    }

    #[test]
    fn rejects_invalid_numbers() {
        let mut config = test_config();
        config.queue_num = 0;
        assert!(config.validate().is_err());

        let mut config = test_config();
        config.mtu = 100;
        assert!(config.validate().is_err());

        let mut config = test_config();
        config.ttl = 0;
        assert!(config.validate().is_err());
    }

    #[test]
    fn validates_ports_and_ranges() {
        let mut config = test_config();
        config.ports = "443,80-100".to_string();
        assert!(config.validate().is_ok());

        config.ports = "443,".to_string();
        assert!(config.validate().is_err());

        config.ports = "100-80".to_string();
        assert!(config.validate().is_err());

        config.ports = "abc".to_string();
        assert!(config.validate().is_err());
    }

    #[test]
    fn split_tunnel_matches_domains_on_all_platforms() {
        let mut config = test_config();
        config.split_tunnel = true;
        config.custom_domains = vec![".YouTube.COM".to_string()];
        config.normalize();
        assert!(config.should_process_domain("youtube.com"));
        assert!(config.should_process_domain("www.youtube.com"));
        assert!(!config.should_process_domain("example.com"));
    }

    #[test]
    fn rejects_unsafe_strings_and_oversized_inputs() {
        let mut config = test_config();
        config.fake_sni = "bad sni with spaces".to_string();
        assert!(config.validate().is_err());

        let mut config = test_config();
        config.dns_server = "http://1.1.1.1/dns-query".to_string();
        assert!(config.validate().is_err());

        let mut config = test_config();
        config.custom_domains = vec!["evil domain.example".to_string()];
        assert!(config.validate().is_err());

        let mut config = test_config();
        config.log_level = "verbose".to_string();
        assert!(config.validate().is_err());

        let mut config = test_config();
        config.update_url = "http://example.com/release".to_string();
        assert!(config.validate().is_err());

        let mut config = test_config();
        config.update_url = "https://example.com/anwsc-zpn/release".to_string();
        assert!(config.validate().is_ok());

        let mut config = test_config();
        config.ports = (1..=40)
            .map(|port| port.to_string())
            .collect::<Vec<_>>()
            .join(",");
        assert!(config.validate().is_err());
    }

    #[test]
    fn normalizes_domains_and_dns_names() {
        let mut config = test_config();
        config.custom_domains = vec![".YouTube.COM.".to_string(), "youtube.com".to_string()];
        config.fake_sni = "WWW.Microsoft.COM.".to_string();
        config.normalize();

        assert_eq!(config.fake_sni, "www.microsoft.com");
        assert_eq!(config.custom_domains, vec!["youtube.com".to_string()]);
        assert!(config.validate().is_ok());
    }

    #[test]
    fn validates_split_tunnel_cidr_policy_and_kill_switch_stays_disabled() {
        let mut config = test_config();
        config.split_tunnel = true;
        config.split_tunnel_cidrs = vec!["192.0.2.19/24".into(), "2001:db8::1/32".into()];
        config.normalize();
        assert_eq!(
            config.split_tunnel_cidrs,
            vec!["192.0.2.0/24", "2001:db8::/32"]
        );
        assert!(config.validate().is_ok());

        config.split_tunnel_mode = "shell; ip route".into();
        assert!(config.validate().is_err());
        config.split_tunnel_mode = "include".into();
        config.split_tunnel_cidrs = vec!["192.0.2.1/99".into()];
        assert!(config.validate().is_err());

        config.kill_switch = true;
        assert!(config.validate().is_err());
    }

    #[test]
    fn persists_split_policy_and_dns_settings_as_toml_fields() {
        let mut config = test_config();
        config.split_tunnel = true;
        config.split_tunnel_mode = "include".into();
        config.split_tunnel_cidrs = vec!["2001:db8::/32".into(), "192.0.2.0/24".into()];
        config.dns_server = "https://1.1.1.1/dns-query".into();

        let serialized = toml::to_string(&config).unwrap();
        let restored: AppConfig = toml::from_str(&serialized).unwrap();
        assert_eq!(restored.split_tunnel_mode, "include");
        assert_eq!(restored.split_tunnel_cidrs, config.split_tunnel_cidrs);
        assert_eq!(restored.dns_server, config.dns_server);
        assert!(!restored.kill_switch);
    }

    #[test]
    fn validates_https_dns_endpoint_without_echoing_input() {
        let mut config = test_config();
        config.dns_server = "https://1.1.1.1/dns-query".into();
        assert!(config.validate().is_ok());
        config.dns_server = "https://user:secret@dns.example.test/query".into();
        let error = config.validate().unwrap_err().to_string();
        assert!(!error.contains("secret"));
        assert!(error.contains("DNS-сервер"));
    }
}

mod dirs_next {
    use std::path::PathBuf;

    pub fn config_dir() -> Option<PathBuf> {
        #[cfg(target_os = "linux")]
        {
            std::env::var("XDG_CONFIG_HOME")
                .ok()
                .map(PathBuf::from)
                .or_else(|| {
                    std::env::var("HOME")
                        .ok()
                        .map(|home| PathBuf::from(home).join(".config"))
                })
        }
        #[cfg(target_os = "windows")]
        {
            std::env::var("APPDATA").ok().map(PathBuf::from)
        }
        #[cfg(target_os = "macos")]
        {
            std::env::var("HOME")
                .ok()
                .map(|home| PathBuf::from(home).join("Library/Application Support"))
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
        {
            None
        }
    }
}
