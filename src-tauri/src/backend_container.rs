//! Жизненный цикл контейнерного бэкенда.
//!
//! Контейнер не является отдельным сервисом: приложение само находит Docker
//! или Podman, записывает встроенные исходники бэкенда во временный каталог,
//! поднимает контейнер с уникальным токеном и останавливает его при выходе.
//! Токен, session id, привязка порта к loopback и TTL не позволяют использовать
//! бэкенд отдельно от приложения.

use crate::updater::APP_VERSION;
use serde::Serialize;
use serde_json::Value;
use std::collections::hash_map::DefaultHasher;
use std::fs::{self, OpenOptions};
use std::hash::{Hash, Hasher};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

const EMBEDDED_FILES: &[(&str, &str)] = &[
    (
        "backend/Cargo.toml",
        include_str!("../../backend/Cargo.toml"),
    ),
    (
        "backend/Cargo.lock",
        include_str!("../../backend/Cargo.lock"),
    ),
    (
        "backend/Dockerfile",
        include_str!("../../backend/Dockerfile"),
    ),
    (
        "backend/docker-compose.yml",
        include_str!("../../backend/docker-compose.yml"),
    ),
    (
        "backend/src/main.rs",
        include_str!("../../backend/src/main.rs"),
    ),
    ("src-tauri/src/vpn_import.rs", include_str!("vpn_import.rs")),
    (
        "src-tauri/src/vpn_profile.rs",
        include_str!("vpn_profile.rs"),
    ),
    ("src-tauri/src/updater.rs", include_str!("updater.rs")),
    ("src-tauri/src/network.rs", include_str!("network.rs")),
];

#[derive(Debug, Clone, Serialize)]
pub struct BackendStatus {
    /// Включён ли контейнерный режим в настройках.
    pub enabled: bool,
    /// Найден ли Docker/Podman с поддержкой Compose.
    pub runtime_available: bool,
    /// Команда, через которую управляется контейнер.
    pub runtime: String,
    /// Контейнер запущен.
    pub running: bool,
    /// `/health` отвечает валидным токеном.
    pub healthy: bool,
    /// Адрес, доступный только локальному приложению.
    pub url: String,
    /// Человекочитаемое состояние или причина недоступности.
    pub message: String,
}

pub struct BackendContainer {
    enabled: bool,
    runtime_dir: PathBuf,
    runtime: Option<String>,
    compose_args: Vec<String>,
    runtime_label: String,
    project: String,
    token: String,
    session_id: String,
    port: u16,
    running: bool,
    healthy: bool,
    message: String,
}

impl BackendContainer {
    pub fn new(enabled: bool) -> Self {
        let pid = std::process::id();
        let stamp = now_nanos();
        let (runtime, compose_args, runtime_label) = detect_runtime();
        let mut container = Self {
            enabled,
            runtime_dir: crate::config::config_dir().join("backend-runtime"),
            runtime,
            compose_args,
            runtime_label,
            project: format!("anwsc-zpn-{pid}-{stamp}"),
            token: random_hex(32),
            session_id: format!("anwsc-{pid}-{stamp}"),
            port: 8700 + (pid % 500) as u16,
            running: false,
            healthy: false,
            message: String::new(),
        };

        if !container.enabled {
            container.message = "Контейнерный бэкенд отключён в настройках".into();
        } else if container.runtime.is_none() {
            container.message =
                "Docker/Podman с Compose не найден — используется встроенный бэкенд".into();
        } else {
            container.message = "Контейнерный бэкенд готов к запуску".into();
        }
        container
    }

    /// Поднять контейнер. Никогда не прерывает запуск приложения: при ошибке
    /// остаётся встроенный бэкенд, а причина попадает в логи и UI.
    pub fn start(&mut self) -> BackendStatus {
        if !self.enabled || self.runtime.is_none() {
            return self.status();
        }

        if let Err(error) = self.write_runtime_files() {
            self.message = format!("Не удалось подготовить файлы бэкенда: {error}");
            return self.status();
        }
        if self.needs_build() {
            if let Err(error) = self.build_image() {
                self.message = format!("Не удалось собрать образ бэкенда: {error}");
                return self.status();
            }
        }
        if let Err(error) = self.compose(&["up", "-d", "--no-build", "--remove-orphans"]) {
            self.message = format!("Не удалось запустить контейнер: {error}");
            return self.status();
        }

        self.running = true;
        if self.wait_healthy() {
            self.healthy = true;
            self.message = format!("Контейнерный бэкенд активен ({})", self.runtime_label);
        } else {
            self.healthy = false;
            self.message = "Контейнер запущен, но /health не отвечает".into();
        }
        self.status()
    }

    /// Применить изменение настройки без перезапуска приложения.
    pub fn set_enabled(&mut self, enabled: bool) -> BackendStatus {
        if self.enabled == enabled {
            return self.status();
        }
        self.enabled = enabled;
        if !enabled {
            self.stop();
            self.message = "Контейнерный бэкенд отключён в настройках".into();
            return self.status();
        }
        self.start()
    }

    /// Остановить контейнер. Идемпотентно: безопасно вызывать и из трея,
    /// и из обработчика Destroyed. Очистка запускается даже если `up` прервался
    /// на проверке здоровья — так контейнер не останется сиротой.
    pub fn stop(&mut self) -> BackendStatus {
        let compose_file = self.runtime_dir.join("backend/docker-compose.yml");
        if self.runtime.is_some() && compose_file.is_file() {
            match self.compose(&["down", "--remove-orphans", "--volumes"]) {
                Ok(()) => {
                    self.message = "Контейнерный бэкенд остановлен".into();
                }
                Err(error) => {
                    self.message = format!("Не удалось остановить контейнер: {error}");
                }
            }
        } else {
            self.message = "Контейнерный бэкенд остановлен".into();
        }
        self.running = false;
        self.healthy = false;
        self.status()
    }

    pub fn status(&self) -> BackendStatus {
        BackendStatus {
            enabled: self.enabled,
            runtime_available: self.runtime.is_some(),
            runtime: self.runtime_label.clone(),
            running: self.running,
            healthy: self.healthy,
            url: format!("http://127.0.0.1:{}", self.port),
            message: self.message.clone(),
        }
    }

    /// Перепроверить живой контейнер. TTL может истечь, пока приложение
    /// открыто: в этом случае статус должен честно переключиться на встроенный
    /// бэкенд, а не оставаться «здоровым» до следующего запуска.
    pub fn refresh(&mut self) -> BackendStatus {
        if self.running && !self.wait_healthy_once() {
            self.running = false;
            self.healthy = false;
            self.message = "Контейнерный бэкенд перестал отвечать — используется встроенный".into();
        }
        self.status()
    }

    pub fn is_healthy(&self) -> bool {
        self.healthy && self.running
    }

    /// Вызвать endpoint контейнера. Возвращает ошибку, если контейнер не
    /// запущен приложением, поэтому бэкенд нельзя использовать отдельно.
    pub fn request_json(
        &self,
        method: &str,
        path: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<Value, String> {
        if !self.is_healthy() {
            return Err("Контейнерный бэкенд не активен".into());
        }
        self.raw_request(method, path, body)
    }

    fn raw_request(
        &self,
        method: &str,
        path: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<Value, String> {
        let address: SocketAddr = format!("127.0.0.1:{}", self.port)
            .parse::<SocketAddr>()
            .map_err(|error| error.to_string())?;
        let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(2))
            .map_err(|error| format!("бэкенд недоступен: {error}"))?;
        stream.set_read_timeout(Some(Duration::from_secs(15))).ok();
        stream.set_write_timeout(Some(Duration::from_secs(5))).ok();

        let payload = body.map(Value::to_string).unwrap_or_default();
        let request = format!(
            "{method} {path} HTTP/1.1\r\n\
             Host: 127.0.0.1\r\n\
             X-ANWSC-TOKEN: {}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n\
             {}",
            self.token,
            payload.len(),
            payload
        );
        stream
            .write_all(request.as_bytes())
            .map_err(|error| error.to_string())?;

        let mut response = Vec::new();
        stream
            .read_to_end(&mut response)
            .map_err(|error| error.to_string())?;
        let response = String::from_utf8_lossy(&response);
        let (head, body) = response
            .split_once("\r\n\r\n")
            .ok_or_else(|| "Некорректный ответ бэкенда".to_string())?;
        let code = head
            .split_whitespace()
            .nth(1)
            .and_then(|value| value.parse::<u16>().ok())
            .unwrap_or(0);
        if code != 200 {
            let detail = serde_json::from_str::<Value>(body)
                .ok()
                .and_then(|value| value.get("error")?.as_str().map(str::to_string))
                .unwrap_or_else(|| body.trim().to_string());
            return Err(if detail.is_empty() {
                format!("Бэкенд вернул HTTP {code}")
            } else {
                detail
            });
        }
        serde_json::from_str(body).map_err(|error| error.to_string())
    }

    fn wait_healthy_once(&self) -> bool {
        matches!(
            self.raw_request("GET", "/health", None),
            Ok(value) if value.get("ok").and_then(Value::as_bool) == Some(true)
        )
    }

    fn wait_healthy(&self) -> bool {
        for _ in 0..40 {
            if self.wait_healthy_once() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        false
    }

    fn write_runtime_files(&self) -> Result<(), String> {
        create_private_dir(&self.runtime_dir)?;
        for (relative, content) in EMBEDDED_FILES {
            let target = self.runtime_dir.join(relative);
            let mut parent = target.parent();
            while let Some(directory) = parent {
                if !directory.starts_with(&self.runtime_dir) {
                    break;
                }
                create_private_dir(directory)?;
                parent = directory.parent();
            }
            if fs::read_to_string(&target).ok().as_deref() == Some(*content) {
                continue;
            }
            let mut options = OpenOptions::new();
            options.write(true).create(true).truncate(true);
            #[cfg(unix)]
            options.mode(0o600);
            let mut file = options
                .open(&target)
                .map_err(|error| format!("{}: {error}", target.display()))?;
            file.write_all(content.as_bytes())
                .map_err(|error| format!("{}: {error}", target.display()))?;
            restrict_file(&target);
        }
        Ok(())
    }

    fn source_hash(&self) -> String {
        let mut hasher = DefaultHasher::new();
        for (relative, content) in EMBEDDED_FILES {
            relative.hash(&mut hasher);
            content.hash(&mut hasher);
        }
        format!("{:016x}", hasher.finish())
    }

    fn needs_build(&self) -> bool {
        let hash_file = self.runtime_dir.join("backend/.build-hash");
        if fs::read_to_string(&hash_file).ok().as_deref() != Some(self.source_hash().as_str()) {
            return true;
        }
        !self.image_exists()
    }

    fn image_exists(&self) -> bool {
        let runtime = match self.runtime.as_deref() {
            Some(runtime) => runtime,
            None => return false,
        };
        Command::new(runtime)
            .arg("image")
            .arg("inspect")
            .arg(self.image_name())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|status| status.success())
            .unwrap_or(false)
    }

    fn build_image(&self) -> Result<(), String> {
        let runtime = self
            .runtime
            .as_deref()
            .ok_or_else(|| "Docker/Podman не найден".to_string())?;
        let dockerfile = self.runtime_dir.join("backend/Dockerfile");
        let output = Command::new(runtime)
            .arg("build")
            .arg("-t")
            .arg(self.image_name())
            .arg("-f")
            .arg(&dockerfile)
            .arg(&self.runtime_dir)
            .output()
            .map_err(|error| error.to_string())?;
        if !output.status.success() {
            return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
        }
        let hash_file = self.runtime_dir.join("backend/.build-hash");
        fs::write(&hash_file, self.source_hash()).map_err(|error| error.to_string())?;
        restrict_file(&hash_file);
        Ok(())
    }

    fn compose(&self, arguments: &[&str]) -> Result<(), String> {
        let runtime = self
            .runtime
            .as_deref()
            .ok_or_else(|| "Docker/Podman не найден".to_string())?;
        let compose_file = self.runtime_dir.join("backend/docker-compose.yml");
        let output = Command::new(runtime)
            .args(&self.compose_args)
            .arg("-p")
            .arg(&self.project)
            .arg("-f")
            .arg(&compose_file)
            .args(arguments)
            .env("ANWSC_BACKEND_TOKEN", &self.token)
            .env("ANWSC_SESSION_ID", &self.session_id)
            .env("ANWSC_BACKEND_PORT", self.port.to_string())
            .env("ANWSC_BACKEND_BIND", "0.0.0.0:8787")
            .env("ANWSC_CONTAINER_MODE", "1")
            .env("ANWSC_SESSION_TTL_SECONDS", "3600")
            .output()
            .map_err(|error| error.to_string())?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(if stderr.is_empty() {
                format!("команда завершилась с кодом {}", output.status)
            } else {
                stderr
            });
        }
        Ok(())
    }

    fn image_name(&self) -> String {
        format!("anwsc-zpn-backend:{APP_VERSION}")
    }
}

fn detect_runtime() -> (Option<String>, Vec<String>, String) {
    if command_succeeds("docker", &["compose", "version"]) {
        return (
            Some("docker".into()),
            vec!["compose".into()],
            "docker compose".into(),
        );
    }
    if command_succeeds("docker-compose", &["version"]) {
        return (
            Some("docker-compose".into()),
            Vec::new(),
            "docker-compose".into(),
        );
    }
    if command_succeeds("podman", &["compose", "version"]) {
        return (
            Some("podman".into()),
            vec!["compose".into()],
            "podman compose".into(),
        );
    }
    (None, Vec::new(), "не найден".into())
}

fn command_succeeds(program: &str, arguments: &[&str]) -> bool {
    Command::new(program)
        .args(arguments)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

fn random_hex(bytes: usize) -> String {
    #[cfg(unix)]
    {
        if let Ok(mut source) = fs::File::open("/dev/urandom") {
            let mut buffer = vec![0u8; bytes];
            if source.read_exact(&mut buffer).is_ok() {
                return buffer
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>();
            }
        }
    }

    let mut hasher = DefaultHasher::new();
    now_nanos().hash(&mut hasher);
    std::process::id().hash(&mut hasher);
    let mut result = String::new();
    while result.len() < bytes * 2 {
        hasher.write_u8(result.len() as u8);
        result.push_str(&format!("{:016x}", hasher.finish()));
    }
    result.truncate(bytes * 2);
    result
}

fn now_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0)
}

fn create_private_dir(path: &Path) -> Result<(), String> {
    fs::create_dir_all(path).map_err(|error| format!("{}: {error}", path.display()))?;
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .map_err(|error| format!("{}: {error}", path.display()))?;
    Ok(())
}

fn restrict_file(path: &Path) {
    #[cfg(unix)]
    {
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = path;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_complete_backend_sources() {
        let runtime_dir = std::env::temp_dir().join(format!(
            "anwsc-backend-test-{}-{}",
            std::process::id(),
            now_nanos()
        ));
        let container = BackendContainer {
            enabled: true,
            runtime_dir: runtime_dir.clone(),
            runtime: Some("docker".into()),
            compose_args: Vec::new(),
            runtime_label: "docker".into(),
            project: "anwsc-test".into(),
            token: "testtoken1234567890".into(),
            session_id: "anwsc-test".into(),
            port: 18787,
            running: false,
            healthy: false,
            message: String::new(),
        };

        container.write_runtime_files().expect("runtime files");
        for (relative, _) in EMBEDDED_FILES {
            assert!(runtime_dir.join(relative).is_file(), "{relative}");
        }
        assert!(runtime_dir.join("backend/Cargo.lock").is_file());
        assert!(runtime_dir.join("backend/Dockerfile").is_file());

        let _ = fs::remove_dir_all(runtime_dir);
    }
}
