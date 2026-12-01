//! Платформенная информация и системные настройки.

use serde::Serialize;
#[cfg(any(target_os = "macos", target_os = "windows"))]
use std::process::Command;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PlatformError {
    #[error("не удалось запустить {command}: {message}")]
    Spawn { command: String, message: String },
    #[error("{command}: {message}")]
    Failed { command: String, message: String },
}

#[derive(Debug, Clone, Serialize)]
pub struct PlatformInfo {
    /// Короткое имя ОС: linux / windows / macos / other.
    pub os: String,
    /// Архитектура процессора, на которой собрано приложение.
    pub arch: String,
    /// VPN-клиенты/туннели, доступные на этой платформе.
    pub vpn_support: String,
    /// Для Linux-туннелей нужна авторизация через Polkit.
    pub needs_admin: bool,
    /// Нет поддерживаемого системного VPN-туннеля на этой платформе.
    pub demo_mode: bool,
    /// Пояснение для пользователя.
    pub note: String,
}

pub fn info() -> PlatformInfo {
    let os = if cfg!(target_os = "linux") {
        "linux"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "other"
    };

    let (vpn_support, needs_admin, note) = match os {
        "linux" => (
            "WireGuard / AmneziaWG / OpenVPN",
            true,
            "Для подключения нужны соответствующий VPN-клиент и авторизация через Polkit.",
        ),
        "windows" => (
            "VPN-туннель пока не поддерживается",
            false,
            "Выбор протокола и импорт профиля доступны, но подключение отключено.",
        ),
        "macos" => (
            "VPN-туннель пока не поддерживается",
            false,
            "Выбор протокола и импорт профиля доступны, но подключение отключено.",
        ),
        _ => (
            "нет",
            false,
            "Платформа не поддерживается; подключение отключено.",
        ),
    };

    PlatformInfo {
        os: os.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        vpn_support: vpn_support.to_string(),
        needs_admin,
        demo_mode: os != "linux",
        note: note.to_string(),
    }
}

#[cfg(target_os = "windows")]
fn run_command(binary: &str, args: &[&str]) -> Result<(), PlatformError> {
    let output =
        Command::new(binary)
            .args(args)
            .output()
            .map_err(|error| PlatformError::Spawn {
                command: binary.to_string(),
                message: error.to_string(),
            })?;

    if output.status.success() {
        Ok(())
    } else {
        let message = String::from_utf8_lossy(&output.stderr).trim().to_string();
        Err(PlatformError::Failed {
            command: binary.to_string(),
            message: if message.is_empty() {
                format!("команда завершилась с кодом {}", output.status)
            } else {
                message
            },
        })
    }
}

// ----------------------- Автозапуск -----------------------

/// Включает/выключает запуск приложения при входе в систему.
/// Ошибки считаются несущественными: настройка сохраняется, даже если ОС отказала в регистрации.
pub fn set_autostart(enabled: bool) -> Result<(), PlatformError> {
    #[cfg(target_os = "linux")]
    {
        set_autostart_linux(enabled)
    }
    #[cfg(target_os = "windows")]
    {
        set_autostart_windows(enabled)
    }
    #[cfg(target_os = "macos")]
    {
        set_autostart_macos(enabled)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        let _ = enabled;
        log::warn!("Автозапуск не поддерживается на этой платформе");
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn set_autostart_linux(enabled: bool) -> Result<(), PlatformError> {
    use std::fs;
    use std::path::Path;

    let base = crate::config::config_dir();
    let directory = base
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("autostart");
    let entry = directory.join("ANWSC™(ZPN).desktop");

    if !enabled {
        if entry.exists() {
            fs::remove_file(&entry).map_err(|error| PlatformError::Failed {
                command: format!("remove {:?}", entry),
                message: error.to_string(),
            })?;
        }
        return Ok(());
    }

    let executable = current_executable()?;
    fs::create_dir_all(&directory).map_err(|error| PlatformError::Failed {
        command: format!("mkdir {:?}", directory),
        message: error.to_string(),
    })?;
    let content = format!(
        "[Desktop Entry]\nType=Application\nName=ANWSC™(ZPN)\nExec={}\nHidden=false\nNoDisplay=false\nX-GNOME-Autostart-enabled=true\n",
        desktop_exec_quote(&executable)
    );
    fs::write(&entry, content).map_err(|error| PlatformError::Failed {
        command: format!("write {:?}", entry),
        message: error.to_string(),
    })
}

#[cfg(target_os = "windows")]
fn set_autostart_windows(enabled: bool) -> Result<(), PlatformError> {
    const KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
    let executable = current_executable()?.to_string_lossy().into_owned();

    if enabled {
        run_command(
            "reg",
            &[
                "add",
                KEY,
                "/v",
                "ANWSC™(ZPN)",
                "/t",
                "REG_SZ",
                "/d",
                &executable,
                "/f",
            ],
        )
    } else {
        // Записи может не быть — это нормальная ситуация.
        let _ = run_command("reg", &["delete", KEY, "/v", "ANWSC™(ZPN)", "/f"]);
        Ok(())
    }
}

#[cfg(target_os = "macos")]
fn set_autostart_macos(enabled: bool) -> Result<(), PlatformError> {
    use std::fs;
    use std::path::PathBuf;

    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    let plist: PathBuf = PathBuf::from(home)
        .join("Library")
        .join("LaunchAgents")
        .join("com.anwsc.zpn.plist");

    if !enabled {
        let _ = Command::new("launchctl")
            .args(["unload", &plist.to_string_lossy()])
            .output();
        if plist.exists() {
            let _ = fs::remove_file(&plist);
        }
        return Ok(());
    }

    let executable = current_executable()?;
    let escaped = executable
        .to_string_lossy()
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;");
    let content = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict><key>Label</key><string>com.anwsc.zpn</string><key>ProgramArguments</key><array><string>{}</string></array><key>RunAtLoad</key><true/></dict></plist>\n",
        escaped
    );
    if let Some(parent) = plist.parent() {
        fs::create_dir_all(parent).map_err(|error| PlatformError::Failed {
            command: format!("mkdir {:?}", parent),
            message: error.to_string(),
        })?;
    }
    fs::write(&plist, content).map_err(|error| PlatformError::Failed {
        command: format!("write {:?}", plist),
        message: error.to_string(),
    })?;
    let _ = Command::new("launchctl")
        .args(["load", &plist.to_string_lossy()])
        .output();
    Ok(())
}

fn current_executable() -> Result<std::path::PathBuf, PlatformError> {
    std::env::current_exe().map_err(|error| PlatformError::Failed {
        command: "current_exe".to_string(),
        message: error.to_string(),
    })
}

/// Экранирование пути для `Exec=` в .desktop-файле.
/// Спецификация требует экранировать обратный слэш, кавычки, `$` и backtick.
#[cfg(target_os = "linux")]
fn desktop_exec_quote(path: &std::path::Path) -> String {
    let value = path.to_string_lossy();
    let escaped = value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('$', "\\$")
        .replace('`', "\\`");
    format!("\"{escaped}\"")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platform_info_is_consistent() {
        let info = info();
        assert_eq!(info.demo_mode, info.os != "linux");
        assert!(!info.os.is_empty());
        assert!(!info.vpn_support.is_empty());
        assert!(!info.arch.is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn escapes_desktop_exec_path() {
        assert_eq!(
            desktop_exec_quote(std::path::Path::new("/tmp/a b/$x`y\"z")),
            "\"/tmp/a b/\\$x\\`y\\\"z\""
        );
    }
}
