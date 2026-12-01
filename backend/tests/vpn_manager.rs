#![cfg(target_os = "linux")]
#![allow(dead_code)]

#[path = "../../src-tauri/src/config.rs"]
mod config;
#[path = "../../src-tauri/src/platform/mod.rs"]
mod platform;
#[path = "../../src-tauri/src/vpn_engine.rs"]
mod vpn_engine;
#[path = "../../src-tauri/src/vpn_import.rs"]
mod vpn_import;
#[path = "../../src-tauri/src/vpn_manager.rs"]
mod vpn_manager;
#[path = "../../src-tauri/src/vpn_profile.rs"]
mod vpn_profile;
#[path = "../../src-tauri/src/vpn_subscriptions.rs"]
mod vpn_subscriptions;
