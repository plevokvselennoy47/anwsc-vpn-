#![cfg_attr(
    all(not(debug_assertions), target_os = "windows"),
    windows_subsystem = "windows"
)]

use std::sync::{Arc, Mutex};
use tauri::{
    menu::{Menu, MenuItem, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    Manager,
};

mod backend_container;
mod config;
mod settings;
mod logger;
mod network;
mod platform;
mod updater;
mod vpn_engine;
mod vpn_import;
mod vpn_manager;
mod vpn_profile;
mod vpn_singbox;
mod vpn_subscriptions;

use backend_container::{BackendContainer, BackendStatus};
use config::AppConfig;
use logger::AppLogger;
use vpn_engine::VpnEngine;

pub struct AppState {
    pub vpn_engine: Arc<Mutex<VpnEngine>>,
    pub config: Arc<Mutex<AppConfig>>,
    pub logger: Arc<Mutex<AppLogger>>,
    pub backend: Arc<Mutex<BackendContainer>>,
}

fn main() {
    env_logger::init();
    log::info!("Запуск ANWSC™(ZPN) v{}", updater::APP_VERSION);

    let config = AppConfig::load().unwrap_or_default();
    let logger = AppLogger::new(config.log_level.clone());
    let vpn_engine = VpnEngine::new(config.clone());
    let backend = BackendContainer::new(config.container_backend);

    let app_state = AppState {
        vpn_engine: Arc::new(Mutex::new(vpn_engine)),
        config: Arc::new(Mutex::new(config)),
        logger: Arc::new(Mutex::new(logger)),
        backend: Arc::new(Mutex::new(backend)),
    };

    tauri::Builder::default()
        .manage(app_state)
        .on_menu_event(handle_tray_menu_event)
        .on_tray_icon_event(|app, event| {
            if matches!(
                event,
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                }
            ) {
                show_window(app);
            }
        })
        .on_window_event(|window, event| {
            if matches!(event, tauri::WindowEvent::Destroyed) && window.label() == "main" {
                let state = window.state::<AppState>();
                stop_backend(&state);
            }
        })
        .invoke_handler(tauri::generate_handler![
            connect_vpn,
            disconnect_vpn,
            get_status,
            get_stats,
            get_snapshot,
            get_logs,
            clear_logs,
            update_config,
            get_config,
            test_connection,
            get_network_info,
            get_platform_info,
            import_vpn_profile,
            get_vpn_profile_meta,
            remove_vpn_profile,
            list_vpn_subscriptions,
            add_vpn_subscription,
            refresh_vpn_subscription,
            remove_vpn_subscription,
            remove_vpn_subscription_node,
            select_vpn_subscription_node,
            list_vpn_protocols,
            analyze_vpn_config,
            fetch_vpn_config,
            check_for_updates,
            get_app_version,
            get_backend_status,
            start_backend,
            stop_backend_command,
        ])
        .setup(|app| {
            let show = MenuItem::with_id(app, "show", "Показать окно", true, None::<&str>)?;
            let connect = MenuItem::with_id(app, "connect", "Подключить", true, None::<&str>)?;
            let disconnect = MenuItem::with_id(app, "disconnect", "Отключить", true, None::<&str>)?;
            let separator = PredefinedMenuItem::separator(app)?;
            let quit = MenuItem::with_id(app, "quit", "Выход", true, None::<&str>)?;
            let tray_menu =
                Menu::with_items(app, &[&show, &connect, &disconnect, &separator, &quit])?;
            let tray_icon = tauri::image::Image::from_bytes(include_bytes!("../icons/icon.png"))?;
            TrayIconBuilder::new()
                .icon(tray_icon)
                .menu(&tray_menu)
                .build(app)?;

            if let Some(window) = app.get_webview_window("main") {
                let state = app.state::<AppState>();
                let start_minimized = state
                    .config
                    .lock()
                    .map(|config| config.start_minimized)
                    .unwrap_or(false);
                if start_minimized {
                    window.hide()?;
                }
            }

            let state = app.state::<AppState>();
            if let Ok(config) = state.config.lock() {
                if config.auto_start {
                    match platform::set_autostart(true) {
                        Ok(()) => log::info!("Автозапуск при входе в систему зарегистрирован"),
                        Err(error) => log::warn!("Не удалось зарегистрировать автозапуск: {error}"),
                    }
                }
            }

            // Docker build может занять минуты. Не блокируем показ окна:
            // приложение сразу работает со встроенным бэкендом, а контейнер
            // поднимается в фоне и переключается, когда /health ответит.
            let backend = Arc::clone(&state.backend);
            std::thread::spawn(move || {
                let status = match backend.lock() {
                    Ok(mut backend) => backend.start(),
                    Err(error) => {
                        log::error!("Не удалось заблокировать контейнерный бэкенд: {error}");
                        return;
                    }
                };
                if status.healthy {
                    log::info!("Контейнерный бэкенд запущен: {}", status.runtime);
                } else {
                    log::warn!("Контейнерный бэкенд недоступен: {}", status.message);
                }
            });
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("Ошибка при запуске ANWSC™(ZPN)");
}

fn show_window(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        if let Err(error) = window.show().and_then(|_| window.set_focus()) {
            log::error!("Не удалось показать окно: {}", error);
        }
    }
}

fn handle_tray_menu_event(app: &tauri::AppHandle, event: tauri::menu::MenuEvent) {
    let state = app.state::<AppState>();
    if event.id() == "show" {
        show_window(app);
    } else if event.id() == "connect" {
        match lock_engine(&state)
            .and_then(|mut engine| engine.start(false).map_err(|e| e.to_string()))
        {
            Ok(()) => add_log(&state, "info", "VPN подключено через системный трей"),
            Err(error) => {
                log::error!("Ошибка подключения: {}", error);
                add_log(&state, "error", format!("Ошибка подключения: {error}"));
            }
        }
    } else if event.id() == "disconnect" {
        match lock_engine(&state) {
            Ok(mut engine) => {
                if let Err(error) = engine.stop() {
                    add_log(&state, "error", format!("Ошибка отключения VPN: {error}"));
                }
            }
            Err(error) => log::error!("Ошибка блокировки движка: {}", error),
        };
    } else if event.id() == "quit" {
        if let Ok(mut engine) = lock_engine(&state) {
            if let Err(error) = engine.stop() {
                add_log(
                    &state,
                    "error",
                    format!("Приложение не закрыто: не удалось отключить VPN: {error}"),
                );
                show_window(app);
                return;
            }
        }
        stop_backend(&state);
        add_log(&state, "info", "Выход из приложения");
        app.exit(0);
    }
}

fn lock_engine<'a>(
    state: &'a tauri::State<'a, AppState>,
) -> Result<std::sync::MutexGuard<'a, VpnEngine>, String> {
    state.vpn_engine.lock().map_err(|error| error.to_string())
}

fn add_log(state: &tauri::State<'_, AppState>, level: &str, message: impl Into<String>) {
    if let Ok(mut logger) = state.logger.lock() {
        logger.add(level, message);
    }
}

fn stop_backend(state: &tauri::State<'_, AppState>) {
    if let Ok(mut backend) = state.backend.lock() {
        let status = backend.stop();
        if status.message.contains("Не удалось") {
            log::warn!("{}", status.message);
        }
    }
}

// ============ Tauri commands ============

#[tauri::command]
fn connect_vpn(state: tauri::State<AppState>, allow_route_changes: bool) -> Result<String, String> {
    lock_engine(&state)?
        .start(allow_route_changes)
        .map_err(|error| error.to_string())?;
    add_log(&state, "info", "VPN подключение установлено");
    Ok("Подключено".to_string())
}

#[tauri::command]
fn disconnect_vpn(state: tauri::State<AppState>) -> Result<String, String> {
    lock_engine(&state)?
        .stop()
        .map_err(|error| error.to_string())?;
    add_log(&state, "info", "VPN отключено");
    Ok("Отключено".to_string())
}

#[tauri::command]
fn get_status(state: tauri::State<AppState>) -> Result<vpn_engine::VpnStatus, String> {
    let mut engine = lock_engine(&state)?;
    Ok(engine.get_status())
}

#[tauri::command]
fn get_stats(state: tauri::State<AppState>) -> Result<vpn_engine::VpnStats, String> {
    let mut engine = lock_engine(&state)?;
    Ok(engine.get_stats())
}

#[tauri::command]
fn get_logs(
    state: tauri::State<AppState>,
    limit: Option<usize>,
) -> Result<Vec<logger::LogEntry>, String> {
    let limit = limit.unwrap_or(100).min(500);
    let logger = state.logger.lock().map_err(|error| error.to_string())?;
    Ok(logger.get_entries(limit))
}

#[tauri::command]
fn clear_logs(state: tauri::State<AppState>) -> Result<(), String> {
    let mut logger = state.logger.lock().map_err(|error| error.to_string())?;
    logger.clear();
    Ok(())
}

/// Один IPC-вызов вместо трёх (status + stats + logs) на каждый тик.
#[derive(serde::Serialize)]
struct VpnSnapshot {
    status: vpn_engine::VpnStatus,
    stats: vpn_engine::VpnStats,
    logs: Vec<logger::LogEntry>,
}

#[tauri::command]
fn get_snapshot(
    state: tauri::State<AppState>,
    limit: Option<usize>,
) -> Result<VpnSnapshot, String> {
    let limit = limit.unwrap_or(100).min(500);
    let (status, stats) = {
        let mut engine = lock_engine(&state)?;
        (engine.get_status(), engine.get_stats())
    };
    let logs = {
        let logger = state.logger.lock().map_err(|error| error.to_string())?;
        logger.get_entries(limit)
    };
    Ok(VpnSnapshot {
        status,
        stats,
        logs,
    })
}

#[tauri::command]
fn update_config(state: tauri::State<AppState>, mut new_config: AppConfig) -> Result<(), String> {
    // config_path помечен serde(skip), поэтому из фронтенда он не приходит.
    // Берём путь из уже загруженной конфигурации, иначе save() запишет в пустой путь.
    let (config_path, previous_container_backend) = {
        let config = state.config.lock().map_err(|error| error.to_string())?;
        (config.config_path.clone(), config.container_backend)
    };
    new_config.config_path = config_path;
    new_config.normalize();
    new_config.validate().map_err(|error| error.to_string())?;
    new_config.save().map_err(|error| error.to_string())?;

    let autostart_enabled = new_config.auto_start;
    {
        let mut config = state.config.lock().map_err(|error| error.to_string())?;
        *config = new_config.clone();
    }

    // Настройка контейнера применяется сразу, без перезапуска приложения.
    // Если значение не изменилось, не трогаем мьютекс: фоновой Docker build
    // не должен блокировать сохранение настроек.
    if previous_container_backend != new_config.container_backend {
        let mut backend = state.backend.lock().map_err(|error| error.to_string())?;
        let status = backend.set_enabled(new_config.container_backend);
        add_log(&state, "info", status.message);
    }

    // Не держим мьютекс конфигурации, пока ОС регистрирует автозапуск.
    if let Err(error) = platform::set_autostart(autostart_enabled) {
        log::warn!("Не удалось обновить автозапуск: {error}");
        add_log(
            &state,
            "warn",
            format!("Не удалось обновить автозапуск: {error}"),
        );
    }

    let mut engine = lock_engine(&state)?;
    engine
        .update_config(new_config)
        .map_err(|error| error.to_string())?;
    if engine.get_status().connected {
        add_log(
            &state,
            "warn",
            "Новые настройки применятся после переподключения",
        );
    }
    drop(engine);
    add_log(&state, "info", "Конфигурация обновлена");
    Ok(())
}

#[tauri::command]
fn get_config(state: tauri::State<AppState>) -> Result<AppConfig, String> {
    let config = state.config.lock().map_err(|error| error.to_string())?;
    Ok(config.clone())
}

#[tauri::command]
fn test_connection(state: tauri::State<AppState>) -> Result<network::TestResult, String> {
    // Не ждём окончания Docker build: если бэкенд занят, используем
    // встроенную проверку соединения.
    if let Ok(backend) = state.backend.try_lock() {
        if backend.is_healthy() {
            if let Ok(value) = backend.request_json("GET", "/v1/network-test", None) {
                if let Ok(result) = serde_json::from_value::<network::TestResult>(value) {
                    return Ok(result);
                }
            }
        }
    }
    Ok(network::test_connectivity())
}

#[tauri::command]
fn get_network_info(state: tauri::State<AppState>) -> Result<network::NetworkInfo, String> {
    let dns_server = state
        .config
        .lock()
        .map(|config| config.dns_server.clone())
        .unwrap_or_default();
    Ok(network::gather(&dns_server))
}

/// Информация об ОС и поддержке системных VPN-туннелей.
#[tauri::command]
fn get_platform_info(state: tauri::State<AppState>) -> Result<platform::PlatformInfo, String> {
    Ok(lock_engine(&state)?.platform())
}

#[tauri::command]
fn import_vpn_profile(
    protocol: String,
    profile: String,
) -> Result<vpn_profile::ProfileMeta, String> {
    let meta = vpn_profile::store(&protocol, &profile)?;
    vpn_subscriptions::clear_selection_for_protocol(&protocol)?;
    Ok(meta)
}

#[tauri::command]
fn get_vpn_profile_meta(protocol: String) -> Result<vpn_profile::ProfileMeta, String> {
    if !vpn_profile::is_supported(&protocol) {
        return Err("Неизвестный протокол VPN".into());
    }
    let path = vpn_profile::path(&protocol).ok_or("Профиль не найден")?;
    if !path.exists() {
        return Err("Профиль не найден".into());
    }
    let content = std::fs::read_to_string(&path).map_err(|error| error.to_string())?;
    let endpoint = vpn_profile::validate(&protocol, &content)?;
    Ok(vpn_profile::ProfileMeta {
        protocol: protocol.clone(),
        endpoint,
        valid: true,
        has_secret: vpn_profile::detect_secret(&content),
        bytes: content.len(),
    })
}

#[tauri::command]
fn remove_vpn_profile(protocol: String) -> Result<(), String> {
    vpn_profile::remove(&protocol)
}

#[tauri::command]
fn list_vpn_subscriptions() -> Result<Vec<vpn_subscriptions::Subscription>, String> {
    vpn_subscriptions::list()
}

#[tauri::command]
fn add_vpn_subscription(
    url: String,
    name: String,
) -> Result<Vec<vpn_subscriptions::Subscription>, String> {
    vpn_subscriptions::add(&url, &name)
}

#[tauri::command]
fn refresh_vpn_subscription(id: String) -> Result<Vec<vpn_subscriptions::Subscription>, String> {
    vpn_subscriptions::refresh(&id)
}

#[tauri::command]
fn remove_vpn_subscription(id: String) -> Result<Vec<vpn_subscriptions::Subscription>, String> {
    vpn_subscriptions::remove(&id)
}

#[tauri::command]
fn remove_vpn_subscription_node(
    subscription_id: String,
    node_id: String,
) -> Result<Vec<vpn_subscriptions::Subscription>, String> {
    vpn_subscriptions::remove_node(&subscription_id, &node_id)
}

#[tauri::command]
fn select_vpn_subscription_node(
    state: tauri::State<AppState>,
    subscription_id: String,
    node_id: String,
) -> Result<vpn_subscriptions::SubscriptionNode, String> {
    let selected = vpn_subscriptions::select_node(&subscription_id, &node_id)?;
    let mut config = state
        .config
        .lock()
        .map_err(|_| "Не удалось обновить настройки VPN.".to_string())?;
    config.vpn_protocol = selected.protocol.clone();
    config.vpn_profile_name = selected.name.clone();
    config
        .save()
        .map_err(|_| "Не удалось сохранить выбранный узел.".to_string())?;
    let mut engine = lock_engine(&state)?;
    engine
        .update_config(config.clone())
        .map_err(|error| error.to_string())?;
    Ok(selected)
}

#[tauri::command]
fn list_vpn_protocols() -> Result<Vec<vpn_manager::ProtocolInfo>, String> {
    Ok(vpn_manager::list_vpn_protocols())
}

#[tauri::command]
fn analyze_vpn_config(
    state: tauri::State<AppState>,
    input: String,
) -> Result<vpn_import::DetectedProfile, String> {
    let trimmed = input.trim_start();
    if ["vless://", "trojan://", "ss://", "hysteria2://", "hy2://"]
        .iter()
        .any(|prefix| trimmed.starts_with(prefix))
    {
        return vpn_import::analyze(&input);
    }
    if let Ok(backend) = state.backend.try_lock() {
        if backend.is_healthy() {
            if let Ok(value) = backend.request_json(
                "POST",
                "/v1/analyze",
                Some(&serde_json::json!({ "input": input })),
            ) {
                if let Ok(profile) = serde_json::from_value::<vpn_import::DetectedProfile>(value) {
                    return Ok(profile);
                }
            }
        }
    }
    vpn_import::analyze(&input)
}

#[tauri::command]
fn fetch_vpn_config(state: tauri::State<AppState>, url: String) -> Result<String, String> {
    if let Ok(backend) = state.backend.try_lock() {
        if backend.is_healthy() {
            if let Ok(value) = backend.request_json(
                "POST",
                "/v1/fetch",
                Some(&serde_json::json!({ "url": url })),
            ) {
                if let Some(content) = value.get("content").and_then(|item| item.as_str()) {
                    return Ok(content.to_string());
                }
            }
        }
    }
    vpn_import::fetch(&url)
}

/// Проверить доступное обновление по release-манифесту.
#[tauri::command]
fn check_for_updates(
    state: tauri::State<AppState>,
    current: String,
    url: String,
) -> Result<updater::UpdateInfo, String> {
    if let Ok(backend) = state.backend.try_lock() {
        if backend.is_healthy() {
            if let Ok(value) = backend.request_json(
                "POST",
                "/v1/updates",
                Some(&serde_json::json!({ "current": current, "url": url })),
            ) {
                if let Ok(info) = serde_json::from_value::<updater::UpdateInfo>(value) {
                    return Ok(info);
                }
            }
        }
    }
    updater::check(&current, &url)
}

#[tauri::command]
fn get_app_version() -> String {
    updater::APP_VERSION.to_string()
}

#[tauri::command]
fn get_backend_status(state: tauri::State<AppState>) -> Result<BackendStatus, String> {
    if let Ok(mut backend) = state.backend.try_lock() {
        return Ok(backend.refresh());
    }
    // Фоновый запуск контейнера может быть долгим (Docker build). Не блокируем
    // UI: показываем промежуточное состояние, а команда продолжит работать со
    // встроенным бэкендом.
    let enabled = state
        .config
        .lock()
        .map(|config| config.container_backend)
        .unwrap_or(false);
    Ok(BackendStatus {
        enabled,
        runtime_available: true,
        runtime: "запускается".into(),
        running: enabled,
        healthy: false,
        url: String::new(),
        message: "Контейнерный бэкенд запускается...".into(),
    })
}

#[tauri::command]
fn start_backend(state: tauri::State<AppState>) -> Result<BackendStatus, String> {
    let mut backend = state.backend.lock().map_err(|error| error.to_string())?;
    let status = backend.start();
    add_log(&state, "info", status.message.clone());
    Ok(status)
}

#[tauri::command]
fn stop_backend_command(state: tauri::State<AppState>) -> Result<BackendStatus, String> {
    let mut backend = state.backend.lock().map_err(|error| error.to_string())?;
    let status = backend.stop();
    add_log(&state, "info", status.message.clone());
    Ok(status)
}
