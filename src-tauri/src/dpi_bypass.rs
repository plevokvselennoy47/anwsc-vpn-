use thiserror::Error;

use crate::config::AppConfig;

#[derive(Debug, Error)]
pub enum DpiError {
    #[error("Некорректная конфигурация DPI: {0}")]
    Config(String),
    #[error("DPI-движок уже инициализирован")]
    AlreadyInitialized,
}

/// Логическая часть обхода DPI.
///
/// Важно: реальная модификация пакетов требует привилегированного доступа
/// к NFQUEUE/WinDivert и отдельного драйвера. Здесь реализована проверка
/// конфигурации и lifecycle, но не сама обработка пакетов; сетевой поток
/// в `vpn_engine` работает в демонстрационном режиме.
pub struct DpiBypassEngine {
    mode: String,
    queue_num: u16,
    ports: String,
    fake_sni: String,
    ttl: u8,
    buffer_size: u32,
    initialized: bool,
}

impl DpiBypassEngine {
    pub fn new(config: &AppConfig) -> Result<Self, DpiError> {
        config
            .validate()
            .map_err(|error| DpiError::Config(error.to_string()))?;

        Ok(Self {
            mode: config.desync_mode.clone(),
            queue_num: config.queue_num,
            ports: config.ports.clone(),
            fake_sni: config.fake_sni.clone(),
            ttl: config.ttl,
            buffer_size: config.buffer_size,
            initialized: false,
        })
    }

    pub fn initialize(&mut self) -> Result<(), DpiError> {
        if self.initialized {
            return Err(DpiError::AlreadyInitialized);
        }

        log::warn!(
            "DPI-движок: режим={}, очередь={}, порты={}, SNI={}, TTL={}, буфер={} (демо-режим, пакеты не изменяются)",
            self.mode,
            self.queue_num,
            self.ports,
            self.fake_sni,
            self.ttl,
            self.buffer_size
        );
        self.initialized = true;
        Ok(())
    }

    pub fn shutdown(&mut self) {
        if self.initialized {
            log::info!("DPI-движок остановлен");
            self.initialized = false;
        }
    }

    #[allow(dead_code)]
    pub fn is_initialized(&self) -> bool {
        self.initialized
    }
}
