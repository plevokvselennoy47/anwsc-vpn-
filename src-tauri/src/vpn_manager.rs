//! Linux tunnel lifecycle for VPN profiles.
//!
//! System tunnel lifecycle for installed VPN clients and sing-box.

use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};

const COMMAND_TIMEOUT: Duration = Duration::from_secs(120);
const OPENVPN_START_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_COMMAND_OUTPUT: usize = 64 * 1024;
const SINGBOX_START_TIMEOUT: Duration = Duration::from_secs(15);
const LINUX_TUNNEL_PROTOCOLS: &[&str] = &["wireguard", "amneziawg", "openvpn"];
const SINGBOX_PROTOCOLS: &[&str] = &["vless-reality", "trojan", "shadowsocks", "hysteria2"];

enum Tunnel {
    Quick {
        binary: PathBuf,
        profile: PathBuf,
        interface: String,
    },
    OpenVpn {
        child: Child,
        process_group: i32,
        interface: Option<String>,
        events: Receiver<OpenVpnEvent>,
    },
    SingBox {
        child: Child,
        process_group: i32,
        interface: String,
        _config_cleanup: RuntimeConfigCleanup,
        _stdout: Option<thread::JoinHandle<()>>,
        _stderr: Option<thread::JoinHandle<()>>,
    },
}

fn wait_for_interface_absent(interface: &str, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while interface_exists(interface) && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(100));
    }
    !interface_exists(interface)
}

struct RuntimeConfigCleanup(Option<Box<dyn FnOnce() + Send>>);

impl RuntimeConfigCleanup {
    fn for_path(path: PathBuf) -> Self {
        Self::with_action(move || {
            let _ = std::fs::remove_file(path);
        })
    }

    fn with_action(action: impl FnOnce() + Send + 'static) -> Self {
        Self(Some(Box::new(action)))
    }
}

impl Drop for RuntimeConfigCleanup {
    fn drop(&mut self) {
        if let Some(cleanup) = self.0.take() {
            cleanup();
        }
    }
}

#[derive(Debug)]
enum OpenVpnEvent {
    Ready,
    Failed,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct InterfaceStats {
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub tx_packets: u64,
    pub rx_packets: u64,
}

pub struct VpnProcess {
    protocol: String,
    tunnel: Tunnel,
}

impl VpnProcess {
    pub fn protocol(&self) -> &str {
        &self.protocol
    }

    pub fn interface(&self) -> Option<&str> {
        match &self.tunnel {
            Tunnel::Quick { interface, .. } => Some(interface),
            Tunnel::OpenVpn { interface, .. } => interface.as_deref(),
            Tunnel::SingBox { interface, .. } => Some(interface),
        }
    }

    pub fn interface_stats(&self) -> Option<InterfaceStats> {
        let interface = self.interface()?;
        if !is_safe_interface_name(interface) {
            return None;
        }

        let root = Path::new("/sys/class/net")
            .join(interface)
            .join("statistics");
        Some(InterfaceStats {
            tx_bytes: read_counter(&root.join("tx_bytes"))?,
            rx_bytes: read_counter(&root.join("rx_bytes"))?,
            tx_packets: read_counter(&root.join("tx_packets"))?,
            rx_packets: read_counter(&root.join("rx_packets"))?,
        })
    }

    /// Returns true only while the real interface or foreground VPN client exists.
    pub fn is_running(&mut self) -> bool {
        match &mut self.tunnel {
            Tunnel::Quick { interface, .. } => interface_exists(interface),
            Tunnel::OpenVpn {
                child,
                process_group,
                events,
                ..
            } => {
                let mut failed = false;
                while let Ok(event) = events.try_recv() {
                    if matches!(event, OpenVpnEvent::Failed) {
                        failed = true;
                    }
                }
                if failed {
                    terminate_process_group(child, *process_group);
                    return false;
                }
                matches!(child.try_wait(), Ok(None))
            }
            Tunnel::SingBox {
                child, interface, ..
            } => matches!(child.try_wait(), Ok(None)) && interface_exists(interface),
        }
    }

    pub fn stop(&mut self) -> Result<(), String> {
        match &mut self.tunnel {
            Tunnel::Quick {
                binary,
                profile,
                interface,
            } => {
                if !interface_exists(interface) {
                    return Ok(());
                }
                let result = run_privileged(
                    binary,
                    &[std::ffi::OsStr::new("down"), profile.as_os_str()],
                    COMMAND_TIMEOUT,
                );
                if interface_exists(interface) {
                    return Err(result
                        .err()
                        .unwrap_or_else(|| format!("интерфейс {interface} остался активен")));
                }
                Ok(())
            }
            Tunnel::OpenVpn {
                child,
                process_group,
                ..
            } => {
                terminate_process_group(child, *process_group);
                match child.try_wait() {
                    Ok(Some(_)) => Ok(()),
                    Ok(None) => Err("процесс OpenVPN не завершился после сигнала остановки".into()),
                    Err(error) => Err(format!("не удалось проверить завершение OpenVPN: {error}")),
                }
            }
            Tunnel::SingBox {
                child,
                process_group,
                interface,
                ..
            } => {
                terminate_process_group(child, *process_group);
                let deadline = Instant::now() + Duration::from_secs(3);
                while interface_exists(interface) && Instant::now() < deadline {
                    thread::sleep(Duration::from_millis(100));
                }
                if interface_exists(interface) {
                    return Err(format!(
                        "sing-box остановлен, но TUN-интерфейс {interface} остался активен"
                    ));
                }
                Ok(())
            }
        }
    }
}

impl Drop for VpnProcess {
    fn drop(&mut self) {
        if let Err(error) = self.stop() {
            log::error!("Не удалось корректно остановить VPN: {error}");
        }
    }
}

#[derive(Debug, serde::Serialize, serde::Deserialize, Clone)]
pub struct ProtocolInfo {
    pub protocol: String,
    pub profile_present: bool,
    pub binary_installed: bool,
    pub privilege_helper_installed: bool,
    pub supported: bool,
    pub runtime_version: Option<String>,
    pub tun_device_available: bool,
}

pub fn list_vpn_protocols() -> Vec<ProtocolInfo> {
    let singbox_version = singbox_version();
    crate::vpn_profile::PROTOCOLS
        .iter()
        .filter(|protocol| **protocol != "none")
        .map(|protocol| {
            let runtime_version = if SINGBOX_PROTOCOLS.contains(protocol) {
                singbox_version
            } else {
                None
            };
            let supported = if SINGBOX_PROTOCOLS.contains(protocol) {
                cfg!(target_os = "linux") && crate::vpn_singbox::supported_protocol(protocol)
            } else {
                is_supported_on_this_platform(protocol)
            };
            ProtocolInfo {
                protocol: protocol.to_string(),
                profile_present: crate::vpn_profile::path(protocol)
                    .map(|path| path.exists())
                    .unwrap_or(false),
                binary_installed: if SINGBOX_PROTOCOLS.contains(protocol) {
                    runtime_version.is_some_and(crate::vpn_singbox::meets_minimum_version)
                } else {
                    binary_installed(protocol)
                },
                privilege_helper_installed: privilege_helper_installed(),
                supported,
                runtime_version: runtime_version
                    .map(|version| format!("{}.{}.{}", version.0, version.1, version.2)),
                tun_device_available: tun_device_available(),
            }
        })
        .collect()
}

pub fn start(
    protocol: &str,
    profile_path: Option<&Path>,
    app_config: &crate::config::AppConfig,
    allow_route_changes: bool,
) -> Result<VpnProcess, String> {
    if !cfg!(target_os = "linux") {
        return Err("Полноценное VPN-подключение сейчас поддерживается только в Linux".into());
    }
    if requires_route_consent(protocol) && !allow_route_changes {
        return Err(
            "Подключение sing-box меняет системный маршрут по умолчанию и направляет DNS-трафик через TUN. Подтвердите это в приложении перед подключением."
                .into(),
        );
    }
    if SINGBOX_PROTOCOLS.contains(&protocol) {
        if !app_config.dns_over_https {
            return Err("sing-box требует включённый HTTPS DNS с маршрутизацией через VPN".into());
        }
        if app_config.kill_switch {
            return Err(
                "Kill switch отключён: безопасная очистка firewall после аварийного завершения пока не гарантируется".into(),
            );
        }
        let profile = profile_path
            .map(PathBuf::from)
            .or_else(|| crate::vpn_profile::path(protocol))
            .filter(|path| path.is_file())
            .ok_or_else(|| format!("Профиль {protocol} не найден"))?;
        let content = std::fs::read_to_string(&profile)
            .map_err(|error| format!("не удалось прочитать профиль VPN: {error}"))?;
        return start_singbox(protocol, &content, app_config);
    }
    if app_config.split_tunnel {
        return Err(
            "CIDR split tunneling пока поддерживается только адаптером sing-box TUN".into(),
        );
    }
    if !is_supported_on_this_platform(protocol) {
        return Err(format!(
            "Протокол {protocol} пока не поддерживается как системный VPN-туннель в Linux"
        ));
    }

    let profile = profile_path
        .map(PathBuf::from)
        .or_else(|| crate::vpn_profile::path(protocol))
        .filter(|path| path.is_file())
        .ok_or_else(|| format!("Профиль {protocol} не найден"))?;
    let content = std::fs::read_to_string(&profile)
        .map_err(|error| format!("не удалось прочитать профиль VPN: {error}"))?;

    match protocol {
        "wireguard" | "amneziawg" => start_quick(protocol, profile, &content),
        "openvpn" => start_openvpn(profile, &content),
        _ => Err(format!("Неподдерживаемый VPN-протокол: {protocol}")),
    }
}

pub fn requires_route_consent(protocol: &str) -> bool {
    SINGBOX_PROTOCOLS.contains(&protocol)
}

pub fn tun_device_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::FileTypeExt;
        std::fs::metadata("/dev/net/tun")
            .map(|metadata| metadata.file_type().is_char_device())
            .unwrap_or(false)
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

pub fn is_supported_on_this_platform(protocol: &str) -> bool {
    cfg!(target_os = "linux")
        && (LINUX_TUNNEL_PROTOCOLS.contains(&protocol)
            || (SINGBOX_PROTOCOLS.contains(&protocol)
                && crate::vpn_singbox::supported_protocol(protocol)))
}

fn start_singbox(
    protocol: &str,
    profile: &str,
    app_config: &crate::config::AppConfig,
) -> Result<VpnProcess, String> {
    let version = singbox_version()
        .ok_or_else(|| "Нужен sing-box версии 1.12.0 или новее в системном PATH".to_string())?;
    if !crate::vpn_singbox::meets_minimum_version(version) {
        return Err("нужен sing-box версии 1.12.0 или новее".into());
    }
    let config_value = crate::vpn_singbox::generate_config_with_policy(
        protocol,
        profile,
        &app_config.dns_server,
        app_config.split_tunnel,
        &app_config.split_tunnel_mode,
        &app_config.split_tunnel_cidrs,
    )?;
    let config = crate::config::config_dir()
        .join("vpn")
        .join("runtime")
        .join("sing-box-active.json");
    if interface_exists(crate::vpn_singbox::TUN_INTERFACE) {
        return Err(format!(
            "интерфейс {} уже существует; отключите его перед подключением",
            crate::vpn_singbox::TUN_INTERFACE
        ));
    }
    let config_text = serde_json::to_vec(&config_value)
        .map_err(|_| "не удалось сформировать конфигурацию туннеля".to_string())?;
    crate::vpn_profile::write_private(&config, &config_text)?;
    let config_cleanup = RuntimeConfigCleanup::for_path(config.clone());
    let binary = match binary_path(protocol) {
        Ok(binary) => binary,
        Err(error) => return Err(error),
    };
    let check = Command::new(&binary)
        .arg("check")
        .arg("-c")
        .arg(&config)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    if !matches!(check, Ok(status) if status.success()) {
        return Err("sing-box отклонил сгенерированную конфигурацию туннеля".into());
    }
    let mut command = match privileged_command(
        &binary,
        &[
            std::ffi::OsStr::new("run"),
            std::ffi::OsStr::new("-c"),
            config.as_os_str(),
        ],
    ) {
        Ok(command) => command,
        Err(error) => return Err(error),
    };
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = match spawn_foreground(&mut command) {
        Ok(child) => child,
        Err(error) => return Err(format!("не удалось запустить sing-box: {error}")),
    };
    let process_group = match i32::try_from(child.id()) {
        Ok(process_group) => process_group,
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err("не удалось определить группу процесса sing-box".into());
        }
    };
    let stdout = child.stdout.take().map(discard_pipe);
    let stderr = child.stderr.take().map(discard_pipe);
    let interface = crate::vpn_singbox::TUN_INTERFACE.to_string();
    let deadline = Instant::now() + SINGBOX_START_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                terminate_process_group(&mut child, process_group);
                let tun_remains = !wait_for_interface_absent(&interface, Duration::from_secs(2));
                return Err(if tun_remains {
                    format!("sing-box завершился, но TUN-интерфейс {interface} остался активен")
                } else {
                    "sing-box завершился до создания TUN; проверьте профиль и права доступа".into()
                });
            }
            Err(error) => {
                terminate_process_group(&mut child, process_group);
                let tun_remains = !wait_for_interface_absent(&interface, Duration::from_secs(2));
                return Err(if tun_remains {
                    format!("ошибка sing-box ({error}); TUN-интерфейс {interface} остался активен")
                } else {
                    format!("не удалось проверить состояние sing-box: {error}")
                });
            }
            Ok(None) if interface_exists(&interface) => {
                return Ok(VpnProcess {
                    protocol: protocol.to_string(),
                    tunnel: Tunnel::SingBox {
                        child,
                        process_group,
                        interface,
                        _config_cleanup: config_cleanup,
                        _stdout: stdout,
                        _stderr: stderr,
                    },
                });
            }
            Ok(None) if Instant::now() >= deadline => {
                terminate_process_group(&mut child, process_group);
                let tun_remains = !wait_for_interface_absent(&interface, Duration::from_secs(2));
                return Err(if tun_remains {
                    format!(
                        "sing-box не создал туннель, и TUN-интерфейс {interface} остался активен"
                    )
                } else {
                    "sing-box не создал TUN-интерфейс за 15 секунд".into()
                });
            }
            Ok(None) => thread::sleep(Duration::from_millis(100)),
        }
    }
}

fn discard_pipe<R: Read + Send + 'static>(mut reader: R) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let _ = std::io::copy(&mut reader, &mut std::io::sink());
    })
}

fn spawn_foreground(command: &mut Command) -> std::io::Result<Child> {
    set_new_process_group(command);
    command.spawn()
}

fn start_quick(protocol: &str, profile: PathBuf, content: &str) -> Result<VpnProcess, String> {
    validate_wireguard_profile(protocol, content)?;
    let binary = binary_path(protocol)?;
    let interface = profile
        .file_stem()
        .and_then(|value| value.to_str())
        .ok_or_else(|| "не удалось определить имя VPN-интерфейса".to_string())?
        .to_string();
    if !is_safe_interface_name(&interface) {
        return Err("некорректное имя VPN-интерфейса в профиле".into());
    }

    if interface_exists(&interface) {
        return Err(format!(
            "интерфейс {interface} уже существует; отключите его перед подключением"
        ));
    }

    if let Err(error) = run_privileged(
        &binary,
        &[std::ffi::OsStr::new("up"), profile.as_os_str()],
        COMMAND_TIMEOUT,
    ) {
        if !interface_exists(&interface) {
            return Err(error);
        }
        let cleanup = run_privileged(
            &binary,
            &[std::ffi::OsStr::new("down"), profile.as_os_str()],
            COMMAND_TIMEOUT,
        );
        return Err(match cleanup {
            Ok(_) => error,
            Err(cleanup_error) => {
                format!("{error}; очистка после сбоя тоже завершилась ошибкой: {cleanup_error}")
            }
        });
    }

    if !interface_exists(&interface) {
        let cleanup = run_privileged(
            &binary,
            &[std::ffi::OsStr::new("down"), profile.as_os_str()],
            COMMAND_TIMEOUT,
        );
        return Err(match cleanup {
            Ok(_) => format!("клиент завершился успешно, но интерфейс {interface} не появился"),
            Err(error) => format!(
                "клиент не создал интерфейс {interface}, а очистка завершилась ошибкой: {error}"
            ),
        });
    }

    Ok(VpnProcess {
        protocol: protocol.to_string(),
        tunnel: Tunnel::Quick {
            binary,
            profile,
            interface,
        },
    })
}

fn start_openvpn(profile: PathBuf, content: &str) -> Result<VpnProcess, String> {
    validate_openvpn_profile(content)?;
    let binary = binary_path("openvpn")?;
    let interface_before = tunnel_interfaces();
    let mut command = privileged_command(&binary, &[])?;
    command
        .arg("--config")
        .arg(&profile)
        .args([
            "--verb",
            "3",
            "--log",
            "/dev/stdout",
            "--script-security",
            "0",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    set_new_process_group(&mut command);

    let mut child = command
        .spawn()
        .map_err(|error| format!("не удалось запустить OpenVPN: {error}"))?;
    let process_group = i32::try_from(child.id())
        .map_err(|_| "не удалось определить группу процесса OpenVPN".to_string())?;
    let (sender, events) = mpsc::channel();
    if let Some(stdout) = child.stdout.take() {
        observe_openvpn_log(stdout, sender.clone());
    }
    if let Some(stderr) = child.stderr.take() {
        observe_openvpn_log(stderr, sender);
    }

    let deadline = Instant::now() + OPENVPN_START_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                terminate_process_group(&mut child, process_group);
                return Err(
                    "OpenVPN завершился до готовности туннеля; проверьте профиль и права доступа"
                        .into(),
                );
            }
            Err(error) => {
                terminate_process_group(&mut child, process_group);
                return Err(format!("не удалось проверить состояние OpenVPN: {error}"));
            }
            Ok(None) => {}
        }

        if Instant::now() >= deadline {
            terminate_process_group(&mut child, process_group);
            return Err("OpenVPN не сообщил о готовности туннеля за 60 секунд".into());
        }

        match events.recv_timeout(Duration::from_millis(100)) {
            Ok(OpenVpnEvent::Ready) => {
                if matches!(child.try_wait(), Ok(None)) {
                    let interface = wait_for_openvpn_interface(&interface_before);
                    return Ok(VpnProcess {
                        protocol: "openvpn".to_string(),
                        tunnel: Tunnel::OpenVpn {
                            child,
                            process_group,
                            interface,
                            events,
                        },
                    });
                }
            }
            Ok(OpenVpnEvent::Failed) => {
                terminate_process_group(&mut child, process_group);
                return Err("OpenVPN отклонил профиль или не смог установить туннель".into());
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                if child.try_wait().ok().flatten().is_some() {
                    return Err("OpenVPN завершился до готовности туннеля".into());
                }
            }
        }
    }
}

fn validate_wireguard_profile(protocol: &str, content: &str) -> Result<(), String> {
    let forbidden = ["preup", "postup", "predown", "postdown"];
    for (index, line) in content.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        let Some((key, _)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        if forbidden.contains(&key.as_str()) {
            return Err(format!(
                "профиль содержит запрещённый root-хук «{}» в строке {}",
                key,
                index + 1
            ));
        }
    }
    crate::vpn_profile::validate(protocol, content)?;
    Ok(())
}

fn validate_openvpn_profile(content: &str) -> Result<(), String> {
    const FORBIDDEN: &[&str] = &[
        "auth-user-pass-verify",
        "client-connect",
        "client-disconnect",
        "config",
        "daemon",
        "ipchange",
        "learn-address",
        "log",
        "log-append",
        "management",
        "management-client",
        "plugin",
        "route-pre-down",
        "route-up",
        "script-security",
        "status",
        "status-version",
        "tls-verify",
        "tls-crypt-v2-verify",
        "tls-export-cert",
        "tmp-dir",
        "writepid",
        "ifconfig-pool-persist",
        "up",
        "down",
    ];

    let mut has_remote = false;
    for (index, line) in content.lines().enumerate() {
        let line = line.trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with(';')
            || line.starts_with('<')
        {
            continue;
        }
        let mut parts = line.split_whitespace();
        let directive = parts
            .next()
            .unwrap_or_default()
            .trim_start_matches("--")
            .to_ascii_lowercase();

        if FORBIDDEN.contains(&directive.as_str()) {
            return Err(format!(
                "профиль содержит запрещённую root-директиву «{}» в строке {}",
                directive,
                index + 1
            ));
        }
        if directive == "remote" {
            has_remote = true;
        }
        if directive == "auth-user-pass" && parts.next().is_none() {
            return Err(
                "OpenVPN-профиль требует интерактивный ввод пароля; добавьте защищённый файл учётных данных"
                    .into(),
            );
        }
    }

    if !has_remote {
        return Err("в OpenVPN-профиле отсутствует директива remote".into());
    }
    crate::vpn_profile::validate("openvpn", content)?;
    Ok(())
}

fn observe_openvpn_log<R: Read + Send + 'static>(reader: R, sender: Sender<OpenVpnEvent>) {
    thread::spawn(move || {
        for line in BufReader::new(reader).lines().flatten() {
            if line.contains("Initialization Sequence Completed") {
                let _ = sender.send(OpenVpnEvent::Ready);
            } else if line.contains("AUTH_FAILED")
                || line.contains("Exiting due to fatal error")
                || line.contains("Options error")
            {
                let _ = sender.send(OpenVpnEvent::Failed);
            }
        }
    });
}

fn wait_for_openvpn_interface(before: &[String]) -> Option<String> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(interface) = tunnel_interfaces()
            .into_iter()
            .find(|interface| !before.contains(interface))
        {
            return Some(interface);
        }
        if Instant::now() >= deadline {
            return None;
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn tunnel_interfaces() -> Vec<String> {
    std::fs::read_dir("/sys/class/net")
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| name.starts_with("tun") || name.starts_with("tap"))
        .collect()
}

fn interface_exists(interface: &str) -> bool {
    is_safe_interface_name(interface) && Path::new("/sys/class/net").join(interface).exists()
}

fn is_safe_interface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

fn read_counter(path: &Path) -> Option<u64> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

fn binary_path(protocol: &str) -> Result<PathBuf, String> {
    let binary = binary_name(protocol);
    find_system_binary(binary).ok_or_else(|| {
        format!("Не найден `{binary}`. Установите соответствующий VPN-клиент и повторите попытку.")
    })
}

fn privileged_command(binary: &Path, args: &[&std::ffi::OsStr]) -> Result<Command, String> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;
        let mut command = if unsafe { libc::geteuid() } == 0 {
            Command::new(binary)
        } else {
            let pkexec = find_system_binary("pkexec").ok_or_else(|| {
                "Для системного VPN-туннеля требуется pkexec и настроенный Polkit-агент".to_string()
            })?;
            let mut command = Command::new(pkexec);
            command.arg(binary);
            command
        };
        command.args(args);
        command.process_group(0);
        Ok(command)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (binary, args);
        Err("Полноценное VPN-подключение сейчас поддерживается только в Linux".into())
    }
}

fn set_new_process_group(command: &mut Command) {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
}

fn run_privileged(
    binary: &Path,
    args: &[&std::ffi::OsStr],
    timeout: Duration,
) -> Result<Output, String> {
    let mut command = privileged_command(binary, args)?;
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|error| format!("не удалось запустить {}: {error}", binary.display()))?;
    let stdout = child.stdout.take().map(read_pipe);
    let stderr = child.stderr.take().map(read_pipe);
    let deadline = Instant::now() + timeout;
    let process_group = child.id() as i32;

    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(50)),
            Ok(None) => {
                terminate_process_group(&mut child, process_group);
                return Err(format!(
                    "команда {} превысила лимит ожидания",
                    binary.display()
                ));
            }
            Err(error) => {
                terminate_process_group(&mut child, process_group);
                return Err(format!(
                    "не удалось проверить команду {}: {error}",
                    binary.display()
                ));
            }
        }
    };

    let stdout = stdout
        .and_then(|reader| reader.join().ok())
        .unwrap_or_default();
    let stderr = stderr
        .and_then(|reader| reader.join().ok())
        .unwrap_or_default();
    let output = Output {
        status,
        stdout,
        stderr,
    };
    if output.status.success() {
        return Ok(output);
    }

    let detail = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let detail = if detail.is_empty() {
        format!("команда завершилась с кодом {}", output.status)
    } else {
        detail.chars().take(1000).collect()
    };
    Err(
        if detail.contains("authorization") || detail.contains("Authentication") {
            "авторизация Polkit отменена или недоступна".into()
        } else {
            detail
        },
    )
}

fn read_pipe<R: Read + Send + 'static>(mut reader: R) -> thread::JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut output = Vec::new();
        let mut buffer = [0u8; 4096];
        loop {
            match reader.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(size) => {
                    let available = MAX_COMMAND_OUTPUT.saturating_sub(output.len());
                    output.extend_from_slice(&buffer[..size.min(available)]);
                }
            }
        }
        output
    })
}

fn terminate_process_group(child: &mut Child, process_group: i32) {
    #[cfg(target_os = "linux")]
    unsafe {
        libc::kill(-process_group, libc::SIGTERM);
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if child.try_wait().ok().flatten().is_some() {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }

    #[cfg(target_os = "linux")]
    unsafe {
        libc::kill(-process_group, libc::SIGKILL);
    }
    let _ = child.wait();
}

pub fn binary_name(protocol: &str) -> &'static str {
    match protocol {
        "wireguard" => "wg-quick",
        "amneziawg" => "awg-quick",
        "openvpn" => "openvpn",
        "ikev2" => "ipsec",
        "softether" => "vpncmd",
        "vless-reality" | "trojan" | "shadowsocks" | "hysteria2" => "sing-box",
        "xray" => "xray",
        _ => "unknown",
    }
}

pub fn binary_installed(protocol: &str) -> bool {
    if SINGBOX_PROTOCOLS.contains(&protocol) {
        singbox_version().is_some()
    } else {
        find_system_binary(binary_name(protocol)).is_some()
    }
}

fn singbox_version() -> Option<(u64, u64, u64)> {
    static VERSION: std::sync::OnceLock<
        std::sync::Mutex<Option<(Instant, Option<(u64, u64, u64)>)>>,
    > = std::sync::OnceLock::new();
    let cache = VERSION.get_or_init(|| std::sync::Mutex::new(None));
    let Ok(mut cached) = cache.lock() else {
        return detect_singbox_version();
    };
    if let Some((checked_at, version)) = *cached {
        if checked_at.elapsed() < Duration::from_secs(30) {
            return version;
        }
    }
    let version = detect_singbox_version();
    *cached = Some((Instant::now(), version));
    version
}

fn detect_singbox_version() -> Option<(u64, u64, u64)> {
    let binary = find_system_binary("sing-box")?;
    let output = Command::new(binary).arg("version").output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    crate::vpn_singbox::parse_version(&text)
}

fn privilege_helper_installed() -> bool {
    #[cfg(target_os = "linux")]
    {
        (unsafe { libc::geteuid() }) == 0 || find_system_binary("pkexec").is_some()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// На Linux ищет только root-owned системные бинарники, чтобы не запускать
/// пользовательскую подмену с привилегиями. На других ОС использует PATH.
fn find_system_binary(binary: &str) -> Option<PathBuf> {
    #[cfg(target_os = "linux")]
    let directories = [
        "/usr/local/sbin",
        "/usr/local/bin",
        "/usr/sbin",
        "/usr/bin",
        "/sbin",
        "/bin",
    ]
    .into_iter()
    .map(PathBuf::from)
    .collect::<Vec<_>>();
    #[cfg(not(target_os = "linux"))]
    let directories = std::env::split_paths(&std::env::var_os("PATH")?).collect::<Vec<_>>();

    #[cfg(windows)]
    let names = [binary.to_string(), format!("{binary}.exe")];
    #[cfg(not(windows))]
    let names = [binary.to_string()];

    for directory in directories {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let Ok(metadata) = std::fs::metadata(&directory) else {
                continue;
            };
            if metadata.uid() != 0 || metadata.permissions().mode() & 0o022 != 0 {
                continue;
            }
        }

        for name in &names {
            let candidate = directory.join(name);
            if candidate.is_file() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let Ok(metadata) = std::fs::metadata(&candidate) else {
                        continue;
                    };
                    if metadata.permissions().mode() & 0o111 == 0 {
                        continue;
                    }
                    #[cfg(target_os = "linux")]
                    {
                        use std::os::unix::fs::MetadataExt;
                        if metadata.uid() != 0 || metadata.permissions().mode() & 0o022 != 0 {
                            continue;
                        }
                    }
                }
                return Some(candidate);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const WG_PROFILE: &str = "[Interface]\nPrivateKey = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\nAddress = 10.99.0.2\n\n[Peer]\nPublicKey = ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.1:51820\n";
    const OPENVPN_PROFILE: &str = "client\ndev tun\nproto udp\nremote 192.0.2.1 1194\n";

    #[test]
    fn accepts_supported_tunnel_profiles() {
        assert!(validate_wireguard_profile("wireguard", WG_PROFILE).is_ok());
        assert!(validate_openvpn_profile(OPENVPN_PROFILE).is_ok());
    }

    #[test]
    fn rejects_wireguard_root_hooks() {
        let profile = format!("{WG_PROFILE}PostUp = touch /tmp/unexpected\n");
        assert!(validate_wireguard_profile("wireguard", &profile)
            .unwrap_err()
            .contains("root-хук"));
    }

    #[test]
    fn rejects_openvpn_root_hooks_and_daemon_mode() {
        for directive in [
            "up /tmp/script",
            "plugin /tmp/plugin.so",
            "daemon",
            "config other.ovpn",
            "status /etc/important-file",
            "writepid /etc/important-file",
            "tls-crypt-v2-verify /tmp/script",
        ] {
            let profile = format!("{OPENVPN_PROFILE}{directive}\n");
            assert!(validate_openvpn_profile(&profile).is_err(), "{directive}");
        }
    }

    #[test]
    fn rejects_interactive_openvpn_credentials() {
        let profile = format!("{OPENVPN_PROFILE}auth-user-pass\n");
        assert!(validate_openvpn_profile(&profile)
            .unwrap_err()
            .contains("интерактивный ввод"));
    }

    #[test]
    fn validates_linux_tunnel_interface_names() {
        assert!(is_safe_interface_name("wg0"));
        assert!(is_safe_interface_name("tun-001"));
        assert!(!is_safe_interface_name("../wg0"));
        assert!(!is_safe_interface_name("interface-name-too-long"));
    }

    #[test]
    fn spawned_runner_can_be_stopped_without_a_shell() {
        let mut command = Command::new("/bin/sleep");
        command.arg("30");
        let mut child = spawn_foreground(&mut command).unwrap();
        let process_group = i32::try_from(child.id()).unwrap();

        terminate_process_group(&mut child, process_group);

        assert!(matches!(child.try_wait(), Ok(Some(_))));
    }

    #[test]
    fn singbox_protocols_require_explicit_route_consent() {
        assert!(requires_route_consent("vless-reality"));
        assert!(requires_route_consent("trojan"));
        assert!(requires_route_consent("shadowsocks"));
        assert!(requires_route_consent("hysteria2"));
        assert!(!requires_route_consent("wireguard"));
    }

    #[test]
    fn singbox_start_refuses_without_route_consent_before_reading_a_profile() {
        if cfg!(target_os = "linux") {
            let error = start(
                "hysteria2",
                None,
                &crate::config::AppConfig::default(),
                false,
            )
            .err()
            .unwrap();
            assert!(error.contains("системный маршрут по умолчанию"));
        }
    }

    #[test]
    fn runtime_config_cleanup_rolls_back_after_failed_start_without_network_tools() {
        let rolled_back = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let fake_cleanup_flag = std::sync::Arc::clone(&rolled_back);
        let result: Result<(), &str> = (|| {
            let _cleanup = RuntimeConfigCleanup::with_action(move || {
                fake_cleanup_flag.store(true, std::sync::atomic::Ordering::SeqCst)
            });
            Err("simulated runtime start failure")
        })();

        assert!(result.is_err());
        assert!(rolled_back.load(std::sync::atomic::Ordering::SeqCst));
    }
}
