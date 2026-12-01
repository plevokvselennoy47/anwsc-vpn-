use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;
use thiserror::Error;

use crate::config::AppConfig;
use crate::platform;

#[derive(Error, Debug)]
pub enum VpnError {
    #[error("Движок уже запущен")]
    AlreadyRunning,
    #[error("Ошибка конфигурации: {0}")]
    Config(String),
    #[error("Ошибка VPN-клиента: {0}")]
    Process(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpnStatus {
    pub connected: bool,
    pub vpn_protocol: String,
    pub vpn_error: String,
    pub tunnel_interface: Option<String>,
    pub uptime_seconds: u64,
    pub packets_processed: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub system_tcp_connections: u32,
    pub dns_protection: DnsProtectionStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsProtectionStatus {
    /// `active`, `inactive`, or `unsupported`; active means the sing-box TUN
    /// and its hijack + HTTPS-over-proxy DNS configuration are currently live.
    pub state: String,
    pub message: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpnStats {
    pub upload_speed_kbps: f64,
    pub download_speed_kbps: f64,
}

/// Координирует запуск установленного системного VPN-клиента.
pub struct VpnEngine {
    /// Конфигурация, которая будет использована при следующем запуске.
    config: AppConfig,
    /// Конфигурация, с которой запущен активный VPN-туннель.
    active_config: Option<AppConfig>,
    running: Arc<AtomicBool>,
    start_time: Option<Instant>,
    packets_processed: Arc<AtomicU64>,
    bytes_sent: Arc<AtomicU64>,
    bytes_received: Arc<AtomicU64>,
    rate_state: Mutex<(Instant, u64, u64)>,
    vpn: Option<crate::vpn_manager::VpnProcess>,
    vpn_error: String,
}

impl VpnEngine {
    pub fn new(config: AppConfig) -> Self {
        Self {
            config,
            active_config: None,
            running: Arc::new(AtomicBool::new(false)),
            start_time: None,
            packets_processed: Arc::new(AtomicU64::new(0)),
            bytes_sent: Arc::new(AtomicU64::new(0)),
            bytes_received: Arc::new(AtomicU64::new(0)),
            rate_state: Mutex::new((Instant::now(), 0, 0)),
            vpn: None,
            vpn_error: String::new(),
        }
    }

    pub fn platform(&self) -> platform::PlatformInfo {
        platform::info()
    }

    /// Обновляет конфигурацию для следующего запуска. Активный туннель
    /// продолжает использовать профиль, с которым он был запущен.
    pub fn update_config(&mut self, config: AppConfig) -> Result<(), VpnError> {
        config
            .validate()
            .map_err(|error| VpnError::Config(error.to_string()))?;
        self.config = config;
        Ok(())
    }

    pub fn start(&mut self, allow_route_changes: bool) -> Result<(), VpnError> {
        if self.running.load(Ordering::SeqCst) {
            return Err(VpnError::AlreadyRunning);
        }

        self.config
            .validate()
            .map_err(|error| VpnError::Config(error.to_string()))?;
        let active_config = self.config.clone();
        log::info!("Запуск VPN-клиента: {}", active_config.vpn_protocol);

        if active_config.vpn_protocol == "none" {
            return Err(VpnError::Config(
                "Сначала выберите VPN-протокол и импортируйте профиль".into(),
            ));
        }

        let selected_profile =
            crate::vpn_subscriptions::selected_profile_path(&active_config.vpn_protocol)
                .map_err(VpnError::Config)?;
        let vpn = match crate::vpn_manager::start(
            &active_config.vpn_protocol,
            selected_profile.as_deref(),
            &active_config,
            allow_route_changes,
        ) {
            Ok(vpn) => vpn,
            Err(error) => {
                self.vpn_error = error.clone();
                return Err(VpnError::Config(error));
            }
        };
        self.packets_processed.store(0, Ordering::SeqCst);
        self.bytes_sent.store(0, Ordering::SeqCst);
        self.bytes_received.store(0, Ordering::SeqCst);
        self.active_config = Some(active_config);
        self.vpn = Some(vpn);
        self.running.store(true, Ordering::SeqCst);
        self.start_time = Some(Instant::now());
        *self.rate_state.lock() = (Instant::now(), 0, 0);
        self.vpn_error = String::new();
        log::info!("VPN-туннель запущен и проверен");
        Ok(())
    }

    pub fn stop(&mut self) -> Result<(), VpnError> {
        if let Some(mut vpn) = self.vpn.take() {
            if let Err(error) = vpn.stop() {
                self.vpn = Some(vpn);
                self.vpn_error = error.clone();
                return Err(VpnError::Process(error));
            }
        }

        log::info!("Остановка VPN-движка");
        self.running.store(false, Ordering::SeqCst);
        self.active_config = None;
        self.start_time = None;
        self.packets_processed.store(0, Ordering::SeqCst);
        self.bytes_sent.store(0, Ordering::SeqCst);
        self.bytes_received.store(0, Ordering::SeqCst);
        log::info!("VPN-движок остановлен");
        Ok(())
    }

    fn refresh_live_state(&mut self) {
        if self.running.load(Ordering::SeqCst) {
            let active = self
                .vpn
                .as_mut()
                .is_some_and(crate::vpn_manager::VpnProcess::is_running);
            if !active {
                self.vpn_error = "VPN-туннель остановился вне приложения".into();
                if let Some(mut vpn) = self.vpn.take() {
                    if let Err(error) = vpn.stop() {
                        log::error!("Ошибка очистки остановленного VPN-туннеля: {error}");
                    }
                }
                self.running.store(false, Ordering::SeqCst);
                self.active_config = None;
                self.start_time = None;
            }
        }

        if let Some(stats) = self.vpn.as_ref().and_then(|vpn| vpn.interface_stats()) {
            self.packets_processed
                .store(stats.tx_packets + stats.rx_packets, Ordering::SeqCst);
            self.bytes_sent.store(stats.tx_bytes, Ordering::SeqCst);
            self.bytes_received.store(stats.rx_bytes, Ordering::SeqCst);
        }
    }

    pub fn get_status(&mut self) -> VpnStatus {
        self.refresh_live_state();
        let dns_protection = if self.running.load(Ordering::SeqCst) {
            match self.active_config.as_ref().map(|config| config.vpn_protocol.as_str()) {
                Some("vless-reality" | "trojan" | "shadowsocks" | "hysteria2") => {
                    DnsProtectionStatus {
                        state: "active".into(),
                        message: "DNS перехватывается sing-box; HTTPS DNS-сервер направлен через proxy outbound. Доступность внешнего DNS отдельно не проверялась.".into(),
                        error: None,
                    }
                }
                Some(_) => DnsProtectionStatus {
                    state: "unsupported".into(),
                    message: "Для этого системного VPN-клиента приложение не может подтвердить маршрут DNS; защита от DNS-утечек не заявляется.".into(),
                    error: None,
                },
                None => DnsProtectionStatus {
                    state: "inactive".into(),
                    message: "VPN отключён; защита DNS не активна.".into(),
                    error: None,
                },
            }
        } else if crate::vpn_manager::requires_route_consent(&self.config.vpn_protocol)
            && !self.vpn_error.is_empty()
        {
            DnsProtectionStatus {
                state: "error".into(),
                message: "Запуск sing-box не подтверждён; DNS-защита не активна.".into(),
                error: Some(self.vpn_error.clone()),
            }
        } else {
            DnsProtectionStatus {
                state: "inactive".into(),
                message: "VPN отключён; защита DNS не активна.".into(),
                error: None,
            }
        };
        VpnStatus {
            connected: self.running.load(Ordering::SeqCst),
            vpn_protocol: self
                .active_config
                .as_ref()
                .unwrap_or(&self.config)
                .vpn_protocol
                .clone(),
            vpn_error: self.vpn_error.clone(),
            tunnel_interface: self
                .vpn
                .as_ref()
                .and_then(|vpn| vpn.interface())
                .map(str::to_string),
            uptime_seconds: self
                .start_time
                .map(|start| start.elapsed().as_secs())
                .unwrap_or(0),
            packets_processed: self.packets_processed.load(Ordering::SeqCst),
            bytes_sent: self.bytes_sent.load(Ordering::SeqCst),
            bytes_received: self.bytes_received.load(Ordering::SeqCst),
            system_tcp_connections: Self::count_system_tcp_connections(),
            dns_protection,
        }
    }

    pub fn get_stats(&mut self) -> VpnStats {
        self.refresh_live_state();
        let (upload, download) = self.calculate_speeds();
        VpnStats {
            upload_speed_kbps: upload,
            download_speed_kbps: download,
        }
    }

    // ============ Приватные методы ============
    fn calculate_speeds(&self) -> (f64, f64) {
        let mut state = self.rate_state.lock();
        let now = Instant::now();
        let elapsed = now.duration_since(state.0).as_secs_f64();
        let sent = self.bytes_sent.load(Ordering::SeqCst);
        let received = self.bytes_received.load(Ordering::SeqCst);

        if elapsed < 0.2 || sent < state.1 || received < state.2 {
            return (0.0, 0.0);
        }

        let upload = (sent - state.1) as f64 / elapsed / 1024.0;
        let download = (received - state.2) as f64 / elapsed / 1024.0;
        *state = (now, sent, received);
        (upload, download)
    }

    fn count_system_tcp_connections() -> u32 {
        #[cfg(target_os = "linux")]
        {
            let mut total = 0;
            for file in ["/proc/net/tcp", "/proc/net/tcp6"] {
                if let Ok(contents) = std::fs::read_to_string(file) {
                    total += count_established_tcp(&contents);
                }
            }
            total
        }
        #[cfg(not(target_os = "linux"))]
        {
            0
        }
    }
}

/// Считает только ESTABLISHED-соединения (state `01` в /proc/net/tcp),
/// а не все строки, включая LISTEN/TIME_WAIT.
#[cfg(any(target_os = "linux", test))]
fn count_established_tcp(contents: &str) -> u32 {
    contents
        .lines()
        .skip(1)
        .filter(|line| line.split_whitespace().nth(3) == Some("01"))
        .count() as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_only_established_tcp_connections() {
        let table = "  sl  local_address rem_address   st\n\
                     0: 0100007F:1F90 00000000:0000 0A\n\
                     1: 0100007F:1F90 0100007F:C350 01\n\
                     2: 0100007F:1F90 0100007F:C351 06\n";
        assert_eq!(count_established_tcp(table), 1);
    }

    #[test]
    fn engine_updates_next_config_without_touching_active_tunnel() {
        let mut engine = VpnEngine::new(AppConfig::default());
        let mut next = AppConfig::default();
        next.mtu = 1400;
        engine.update_config(next).unwrap();
        assert_eq!(engine.get_status().vpn_protocol, "none");
        assert!(engine.active_config.is_none());
    }

    #[test]
    fn refuses_to_report_connected_without_a_vpn_protocol() {
        let mut engine = VpnEngine::new(AppConfig::default());

        assert!(matches!(engine.start(false), Err(VpnError::Config(_))));
        assert!(!engine.get_status().connected);
    }
}

impl Drop for VpnEngine {
    fn drop(&mut self) {
        if let Err(error) = self.stop() {
            log::error!("Не удалось отключить VPN при завершении: {error}");
        }
    }
}
