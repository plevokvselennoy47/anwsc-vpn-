//! Private storage and lifecycle for manually refreshed VPN subscriptions.

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

const STATE_FILE: &str = "subscriptions.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Store {
    subscriptions: Vec<StoredSubscription>,
    selected_node_id: Option<String>,
    #[serde(default)]
    selected_node_protocol: Option<String>,
}

impl Default for Store {
    fn default() -> Self {
        Self {
            subscriptions: Vec::new(),
            selected_node_id: None,
            selected_node_protocol: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredSubscription {
    id: String,
    name: String,
    source_url: String,
    fetched_at: u64,
    rejected_entries: usize,
    status: String,
    last_error: Option<String>,
    nodes: Vec<StoredNode>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredNode {
    id: String,
    name: String,
    protocol: String,
    endpoint: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SubscriptionNode {
    pub id: String,
    pub name: String,
    pub protocol: String,
    pub endpoint: String,
    pub connectable: bool,
    pub selected: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Subscription {
    pub id: String,
    pub name: String,
    pub fetched_at: u64,
    pub rejected_entries: usize,
    pub status: String,
    pub last_error: Option<String>,
    pub selection_missing: bool,
    pub nodes: Vec<SubscriptionNode>,
}

fn root() -> PathBuf {
    crate::config::config_dir()
        .join("vpn")
        .join("subscriptions")
}

fn state_path() -> PathBuf {
    root().join(STATE_FILE)
}

fn node_path(id: &str) -> PathBuf {
    // wg-quick derives the interface from the filename, so keep its basename short and valid.
    root().join("nodes").join(id).join("wg.conf")
}

fn remove_node_files(id: &str) -> Result<(), String> {
    if valid_node_id(id) {
        match fs::remove_dir_all(root().join("nodes").join(id)) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err("Не удалось удалить локальные данные узла.".into()),
        }
    }
    Ok(())
}

fn valid_node_id(id: &str) -> bool {
    id.strip_prefix("node-").is_some_and(|suffix| {
        suffix.len() == 32 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
    })
}

fn valid_subscription_id(id: &str) -> bool {
    id.strip_prefix("sub-").is_some_and(|suffix| {
        suffix.len() == 32 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
    })
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

fn stable_id(value: &str) -> String {
    // Two independent FNV-1a lanes provide deterministic, filesystem-safe IDs.
    let bytes = value.as_bytes();
    let mut left = 0xcbf29ce484222325u64;
    let mut right = 0x84222325cbf29ce4u64;
    for byte in bytes {
        left = (left ^ u64::from(*byte)).wrapping_mul(0x100000001b3);
        right = (right ^ u64::from(*byte)).wrapping_mul(0x100000001b3);
        right ^= left.rotate_left(17);
    }
    format!("{left:016x}{right:016x}")
}

fn load_store() -> Result<Store, String> {
    let path = state_path();
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {
            let contents = fs::read_to_string(path)
                .map_err(|_| "Не удалось прочитать список подписок.".to_string())?;
            let store: Store = serde_json::from_str(&contents).map_err(|_| {
                "Список подписок повреждён; сохранённые профили не удалены.".to_string()
            })?;
            if store.subscriptions.iter().any(|subscription| {
                !valid_subscription_id(&subscription.id)
                    || subscription
                        .nodes
                        .iter()
                        .any(|node| !valid_node_id(&node.id))
            }) {
                return Err("Список подписок содержит некорректные идентификаторы.".into());
            }
            Ok(store)
        }
        Ok(_) => Err("Файл списка подписок должен быть обычным файлом.".into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Store::default()),
        Err(_) => Err("Не удалось прочитать список подписок.".into()),
    }
}

fn mark_refresh_error(store: &mut Store, index: usize, error: String) {
    store.subscriptions[index].status = if error.contains("истекла") {
        "expired".into()
    } else {
        "error".into()
    };
    store.subscriptions[index].last_error = Some(error);
}

fn save_store(store: &Store) -> Result<(), String> {
    let contents = serde_json::to_vec(store)
        .map_err(|_| "Не удалось подготовить список подписок к сохранению.".to_string())?;
    crate::vpn_profile::write_private(&state_path(), &contents)
}

fn safe_name(value: &str) -> String {
    let value = value
        .chars()
        .filter(|character| !character.is_control())
        .take(64)
        .collect::<String>()
        .trim()
        .to_string();
    if value.is_empty() {
        "VPN-подписка".into()
    } else {
        value
    }
}

fn public_subscription(item: &StoredSubscription, store: &Store) -> Subscription {
    Subscription {
        id: item.id.clone(),
        name: item.name.clone(),
        fetched_at: item.fetched_at,
        rejected_entries: item.rejected_entries,
        status: item.status.clone(),
        last_error: item.last_error.clone(),
        selection_missing: store.selected_node_id.as_ref().is_some_and(|selected_id| {
            !store.subscriptions.iter().any(|subscription| {
                subscription
                    .nodes
                    .iter()
                    .any(|node| node.id == *selected_id)
            })
        }),
        nodes: item
            .nodes
            .iter()
            .map(|node| SubscriptionNode {
                id: node.id.clone(),
                name: node.name.clone(),
                protocol: node.protocol.clone(),
                endpoint: node.endpoint.clone(),
                connectable: runtime_can_connect(&node.protocol),
                selected: store.selected_node_id.as_deref() == Some(node.id.as_str()),
            })
            .collect(),
    }
}

fn runtime_can_connect(protocol: &str) -> bool {
    crate::vpn_manager::list_vpn_protocols()
        .into_iter()
        .any(|item| {
            item.protocol == protocol
                && item.supported
                && item.binary_installed
                && item.privilege_helper_installed
                && (!crate::vpn_manager::requires_route_consent(protocol)
                    || item.tun_device_available)
        })
}

fn unique_nodes(
    subscription_id: &str,
    profiles: Vec<crate::vpn_import::DetectedProfile>,
) -> (Vec<StoredNode>, Vec<(String, String)>) {
    let mut nodes = Vec::new();
    let mut contents = Vec::new();
    for profile in profiles {
        let id = format!(
            "node-{}",
            stable_id(&format!(
                "{subscription_id}\0{}\0{}",
                profile.protocol, profile.content
            ))
        );
        if nodes.iter().any(|node: &StoredNode| node.id == id) {
            continue;
        }
        nodes.push(StoredNode {
            id: id.clone(),
            name: safe_name(&profile.name),
            protocol: profile.protocol,
            endpoint: profile.endpoint,
        });
        contents.push((id, profile.content));
    }
    (nodes, contents)
}

pub fn list() -> Result<Vec<Subscription>, String> {
    let store = load_store()?;
    Ok(store
        .subscriptions
        .iter()
        .map(|item| public_subscription(item, &store))
        .collect())
}

pub fn add(url: &str, name: &str) -> Result<Vec<Subscription>, String> {
    let parsed = crate::vpn_import::analyze_subscription(url)?;
    replace_subscription(url, name, parsed)
}

pub fn refresh(id: &str) -> Result<Vec<Subscription>, String> {
    let mut store = load_store()?;
    let Some(index) = store.subscriptions.iter().position(|item| item.id == id) else {
        return Err("Подписка не найдена.".into());
    };
    let source_url = store.subscriptions[index].source_url.clone();
    match crate::vpn_import::analyze_subscription(&source_url) {
        Ok(parsed) => {
            let name = store.subscriptions[index].name.clone();
            replace_subscription(&source_url, &name, parsed)
        }
        Err(error) => {
            mark_refresh_error(&mut store, index, error.clone());
            save_store(&store)?;
            Err(error)
        }
    }
}

fn replace_subscription(
    url: &str,
    name: &str,
    parsed: crate::vpn_import::ParsedSubscription,
) -> Result<Vec<Subscription>, String> {
    let mut store = load_store()?;
    let subscription_id = format!("sub-{}", stable_id(url));
    let existing = store
        .subscriptions
        .iter()
        .position(|item| item.id == subscription_id);
    let previous_nodes = existing
        .map(|index| store.subscriptions[index].nodes.clone())
        .unwrap_or_default();

    let (nodes, contents) = unique_nodes(&subscription_id, parsed.nodes);
    if nodes.is_empty() {
        return Err("Подписка не содержит уникальных корректных узлов.".into());
    }

    for (id, content) in &contents {
        crate::vpn_profile::write_private(&node_path(id), content.as_bytes())
            .map_err(|_| "Не удалось сохранить узлы подписки в приватном хранилище.".to_string())?;
    }

    let item = StoredSubscription {
        id: subscription_id.clone(),
        name: safe_name(name),
        source_url: url.to_string(),
        fetched_at: now(),
        rejected_entries: parsed.rejected_entries,
        status: "available".into(),
        last_error: None,
        nodes,
    };
    let retained = item
        .nodes
        .iter()
        .map(|node| node.id.as_str())
        .collect::<Vec<_>>();
    let removed_ids = previous_nodes
        .iter()
        .filter(|node| !retained.contains(&node.id.as_str()))
        .map(|node| node.id.as_str())
        .collect::<Vec<_>>();
    if let Some(index) = existing {
        store.subscriptions[index] = item;
    } else {
        store.subscriptions.push(item);
    }
    save_store(&store)?;
    for id in removed_ids {
        remove_node_files(id)?;
    }
    list()
}

pub fn select_node(subscription_id: &str, node_id: &str) -> Result<SubscriptionNode, String> {
    let mut store = load_store()?;
    let node = store
        .subscriptions
        .iter()
        .find(|subscription| subscription.id == subscription_id)
        .and_then(|subscription| subscription.nodes.iter().find(|node| node.id == node_id))
        .ok_or_else(|| "Узел подписки не найден.".to_string())?;
    store.selected_node_id = Some(node.id.clone());
    store.selected_node_protocol = Some(node.protocol.clone());
    save_store(&store)?;
    Ok(SubscriptionNode {
        id: node.id.clone(),
        name: node.name.clone(),
        protocol: node.protocol.clone(),
        endpoint: node.endpoint.clone(),
        connectable: runtime_can_connect(&node.protocol),
        selected: true,
    })
}

pub fn remove_node(subscription_id: &str, node_id: &str) -> Result<Vec<Subscription>, String> {
    if !valid_node_id(node_id) {
        return Err("Идентификатор узла некорректен.".into());
    }
    let mut store = load_store()?;
    let subscription = store
        .subscriptions
        .iter_mut()
        .find(|subscription| subscription.id == subscription_id)
        .ok_or_else(|| "Подписка не найдена.".to_string())?;
    let before = subscription.nodes.len();
    subscription.nodes.retain(|node| node.id != node_id);
    if before == subscription.nodes.len() {
        return Err("Узел подписки не найден.".into());
    }
    if subscription.nodes.is_empty() {
        store
            .subscriptions
            .retain(|item| item.id != subscription_id);
    }
    save_store(&store)?;
    remove_node_files(node_id)?;
    list()
}

pub fn remove(subscription_id: &str) -> Result<Vec<Subscription>, String> {
    let mut store = load_store()?;
    let Some(index) = store
        .subscriptions
        .iter()
        .position(|item| item.id == subscription_id)
    else {
        return Err("Подписка не найдена.".into());
    };
    let removed = store.subscriptions.remove(index);
    save_store(&store)?;
    for node in removed.nodes {
        remove_node_files(&node.id)?;
    }
    list()
}

pub fn selected_profile_path(protocol: &str) -> Result<Option<PathBuf>, String> {
    let store = load_store()?;
    let Some(id) = store.selected_node_id else {
        return Ok(None);
    };
    let selected_protocol = store.selected_node_protocol.as_deref().ok_or_else(|| {
        "Выбранный узел подписки недоступен. Выберите другой узел или импортируйте профиль заново."
            .to_string()
    })?;
    if selected_protocol != protocol {
        return Ok(None);
    }
    if !valid_node_id(&id) {
        return Err("Идентификатор выбранного узла некорректен.".into());
    }
    let node = store
        .subscriptions
        .iter()
        .flat_map(|subscription| subscription.nodes.iter())
        .find(|node| node.id == id && node.protocol == protocol)
        .ok_or_else(|| {
            "Выбранный узел удалён из подписки. Выберите другой узел или импортируйте профиль заново."
                .to_string()
        })?;
    let path = node_path(&node.id);
    let path = fs::symlink_metadata(&path)
        .ok()
        .filter(|metadata| metadata.is_file() && !metadata.file_type().is_symlink())
        .map(|_| path)
        .ok_or_else(|| {
            "Файл выбранного узла недоступен. Обновите подписку или выберите другой узел."
                .to_string()
        })?;
    Ok(Some(path))
}

pub fn clear_selection_for_protocol(protocol: &str) -> Result<(), String> {
    let mut store = load_store()?;
    let selected_matches = store.selected_node_protocol.as_deref() == Some(protocol);
    if selected_matches {
        store.selected_node_id = None;
        store.selected_node_protocol = None;
        store.selected_node_protocol = None;
        save_store(&store)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_ids_are_stable_and_content_sensitive() {
        assert_eq!(
            stable_id("wireguard\0profile"),
            stable_id("wireguard\0profile")
        );
        assert_ne!(stable_id("wireguard\0profile"), stable_id("xray\0profile"));
        assert_eq!(
            node_path("node-0123456789abcdef0123456789abcdef")
                .file_stem()
                .and_then(|stem| stem.to_str()),
            Some("wg")
        );
    }

    #[test]
    fn duplicate_nodes_in_a_subscription_are_deduplicated_with_stable_ids() {
        let profile =
            crate::vpn_import::analyze(
                "vless://0544a49d-54cf-e5de-0875-1f51e3bdbcc0@198.51.100.4:443?security=reality&type=tcp&pbk=wcOBPSgoOKptWa9ZHpFpmbrPfLqobBNpCgLH88Ptjhk&sni=example.com#Node",
            )
                .unwrap();
        let (first, _) = unique_nodes("sub-one", vec![profile.clone(), profile.clone()]);
        let (second, _) = unique_nodes("sub-one", vec![profile.clone()]);
        let (other_subscription, _) = unique_nodes("sub-two", vec![profile]);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].id, second[0].id);
        assert_ne!(first[0].id, other_subscription[0].id);
    }

    #[test]
    fn refresh_failure_does_not_replace_existing_nodes() {
        let old_nodes = vec![StoredNode {
            id: "node-existing".into(),
            name: "Existing".into(),
            protocol: "wireguard".into(),
            endpoint: "vpn.example:51820".into(),
        }];
        let subscription = StoredSubscription {
            id: "sub-existing".into(),
            name: "Test".into(),
            source_url: "https://example.invalid/sub".into(),
            fetched_at: 1,
            rejected_entries: 0,
            status: "available".into(),
            last_error: None,
            nodes: old_nodes.clone(),
        };
        let mut store = Store {
            subscriptions: vec![subscription],
            selected_node_id: Some(old_nodes[0].id.clone()),
            selected_node_protocol: Some("wireguard".into()),
        };
        mark_refresh_error(&mut store, 0, "Подписка истекла (HTTP 410).".into());
        let subscription = &store.subscriptions[0];
        assert_eq!(subscription.nodes[0].id, old_nodes[0].id);
        assert_eq!(subscription.status, "expired");
        assert_eq!(
            subscription.last_error.as_deref(),
            Some("Подписка истекла (HTTP 410).")
        );
        assert_eq!(store.selected_node_id.as_deref(), Some("node-existing"));
    }

    #[test]
    fn public_metadata_does_not_expose_source_url_or_profile_content() {
        let item = StoredSubscription {
            id: "sub-id".into(),
            name: "Private".into(),
            source_url: "https://example.invalid/private-token".into(),
            fetched_at: 1,
            rejected_entries: 0,
            status: "available".into(),
            last_error: None,
            nodes: vec![StoredNode {
                id: "node-id".into(),
                name: "WG".into(),
                protocol: "wireguard".into(),
                endpoint: "vpn.example:51820".into(),
            }],
        };
        let store = Store {
            subscriptions: vec![item.clone()],
            ..Store::default()
        };
        let json = serde_json::to_string(&public_subscription(&item, &store)).unwrap();
        assert!(!json.contains("private-token"));
        assert!(!json.contains("source_url"));
        assert!(!json.contains("PrivateKey"));
    }
}
