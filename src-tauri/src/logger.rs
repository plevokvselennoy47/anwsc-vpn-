use chrono::Local;
use serde::Serialize;
use std::collections::VecDeque;

const DEFAULT_MAX_ENTRIES: usize = 500;

#[derive(Debug, Clone, Serialize)]
pub struct LogEntry {
    pub id: u64,
    pub time: String,
    pub level: String,
    pub message: String,
}

pub struct AppLogger {
    entries: VecDeque<LogEntry>,
    max_entries: usize,
    next_id: u64,
    min_level: String,
}

impl AppLogger {
    pub fn new(log_level: String) -> Self {
        Self {
            entries: VecDeque::with_capacity(DEFAULT_MAX_ENTRIES),
            max_entries: DEFAULT_MAX_ENTRIES,
            next_id: 1,
            min_level: log_level,
        }
    }

    pub fn add_info(&mut self, message: impl Into<String>) {
        self.add("info", message);
    }

    #[allow(dead_code)]
    pub fn add_warn(&mut self, message: impl Into<String>) {
        self.add("warn", message);
    }

    #[allow(dead_code)]
    pub fn add_error(&mut self, message: impl Into<String>) {
        self.add("error", message);
    }

    pub fn add_debug(&mut self, message: impl Into<String>) {
        self.add("debug", message);
    }

    fn enabled(&self, level: &str) -> bool {
        match (self.min_level.as_str(), level) {
            ("error", "error") => true,
            ("warn", "error" | "warn") => true,
            ("info", "error" | "warn" | "info") => true,
            ("debug" | "trace", _) => true,
            _ => false,
        }
    }

    pub fn add(&mut self, level: &str, message: impl Into<String>) {
        if !self.enabled(level) {
            return;
        }

        self.entries.push_back(LogEntry {
            id: self.next_id,
            time: Local::now().format("%H:%M:%S").to_string(),
            level: level.to_string(),
            message: message.into(),
        });
        self.next_id = self.next_id.wrapping_add(1);

        while self.entries.len() > self.max_entries {
            self.entries.pop_front();
        }
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Возвращает последние `limit` записей в хронологическом порядке.
    pub fn get_entries(&self, limit: usize) -> Vec<LogEntry> {
        self.entries
            .iter()
            .rev()
            .take(limit)
            .rev()
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn returns_last_entries_in_order() {
        let mut logger = AppLogger::new("info".to_string());
        logger.add_info("first");
        logger.add_info("second");
        let entries = logger.get_entries(1);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].message, "second");
    }

    #[test]
    fn clears_entries() {
        let mut logger = AppLogger::new("info".to_string());
        logger.add_info("first");
        logger.clear();
        assert!(logger.get_entries(10).is_empty());
    }
}
