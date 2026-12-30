use std::collections::VecDeque;
use std::sync::Arc;

use chrono::{SecondsFormat, Utc};
use serde_json::json;
use tokio::sync::{RwLock, broadcast};

#[derive(Clone, serde::Serialize)]
pub struct TerminalEntry {
    pub script_id: String,
    pub worker: Option<String>,
    pub level: String,
    pub message: String,
    pub timestamp: chrono::DateTime<Utc>,
}

const MAX_ENTRIES: usize = 2000;
const MAX_AGE_SECS: i64 = 3600; // 1 hour

/// RAM-only terminal logger: instant WS broadcast, in-memory VecDeque store.
#[derive(Clone)]
pub struct Logger {
    hub_dash: broadcast::Sender<String>,
    store: Arc<RwLock<VecDeque<TerminalEntry>>>,
}

pub const LEVELS: [&str; 4] = ["info", "warn", "error", "success"];

impl Logger {
    pub fn new(hub_dash: broadcast::Sender<String>) -> Self {
        Self {
            hub_dash,
            store: Arc::new(RwLock::new(VecDeque::new())),
        }
    }

    pub async fn log(
        &self,
        script_id: &str,
        worker: Option<&str>,
        level: &str,
        message: &str,
    ) {
        let level = if LEVELS.contains(&level) {
            level.to_string()
        } else {
            "info".to_string()
        };
        for line in message.split('\n') {
            let line = line.trim_end_matches('\r');
            let line: String = line.chars().take(2048).collect();
            if line.is_empty() {
                continue;
            }
            let ts = Utc::now();
            let entry_json = json!({
                "script_id": script_id,
                "worker": worker,
                "level": level,
                "message": line,
                "timestamp": ts.to_rfc3339_opts(SecondsFormat::Millis, true),
            });
            let _ = self
                .hub_dash
                .send(format!("{{\"type\":\"terminal\",\"entry\":{}}}", entry_json));
            let entry = TerminalEntry {
                script_id: script_id.to_string(),
                worker: worker.map(|s| s.to_string()),
                level: level.clone(),
                message: line,
                timestamp: ts,
            };
            let mut store = self.store.write().await;
            store.push_back(entry);
            // Evict entries older than 1 hour
            let cutoff = Utc::now() - chrono::Duration::seconds(MAX_AGE_SECS);
            while store.front().map_or(false, |e| e.timestamp < cutoff) {
                store.pop_front();
            }
            // Trim to at most 2000 entries (keep newest)
            while store.len() > MAX_ENTRIES {
                store.pop_front();
            }
        }
    }

    /// Return up to `limit` entries, optionally filtered by script_id.
    /// Stale entries (older than 1h) are evicted during this read.
    pub async fn get_entries(&self, script_id: Option<&str>, limit: usize) -> Vec<TerminalEntry> {
        let mut store = self.store.write().await;
        let cutoff = Utc::now() - chrono::Duration::seconds(MAX_AGE_SECS);
        while store.front().map_or(false, |e| e.timestamp < cutoff) {
            store.pop_front();
        }
        let iter = store.iter();
        let filtered: Vec<&TerminalEntry> = match script_id {
            Some(sid) => iter.filter(|e| e.script_id == sid).collect(),
            None => iter.collect(),
        };
        let start = filtered.len().saturating_sub(limit);
        filtered[start..].iter().map(|e| (*e).clone()).collect()
    }

    /// Remove entries matching script_id (or all if None).
    pub async fn clear(&self, script_id: Option<&str>) {
        let mut store = self.store.write().await;
        match script_id {
            Some(sid) => store.retain(|e| e.script_id != sid),
            None => store.clear(),
        }
    }
}

pub fn entry_json_from(e: &TerminalEntry) -> serde_json::Value {
    json!({
        "script_id": e.script_id,
        "worker": e.worker,
        "level": e.level,
        "message": e.message,
        "timestamp": e.timestamp.to_rfc3339_opts(SecondsFormat::Millis, true),
    })
}
