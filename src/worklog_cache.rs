use std::collections::VecDeque;

use serde_json::Value;

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct WorklogTask {
    pub id: String,
    pub script_id: String,
    pub status: String,
    pub worker: Option<String>,
    pub indata: Option<Value>,
    pub outdata: Option<Value>,
    pub error_msg: Option<String>,
    pub retry_count: i16,
    pub claimed_at: Option<String>,
    pub completed_at: Option<String>,
    pub created_at: Option<String>,
    pub idempotency_key: Option<String>,
}

pub struct WorklogCache {
    pub pending: VecDeque<WorklogTask>,
    pub working: VecDeque<WorklogTask>,
    pub success: VecDeque<WorklogTask>,
    pub failed: VecDeque<WorklogTask>,
}

pub const CACHE_CAP: usize = 1000;

impl WorklogCache {
    pub fn new() -> Self {
        Self {
            pending: VecDeque::new(),
            working: VecDeque::new(),
            success: VecDeque::new(),
            failed: VecDeque::new(),
        }
    }

    pub fn upsert(&mut self, task: WorklogTask) {
        // Remove old version from all queues
        for q in [&mut self.pending, &mut self.working, &mut self.success, &mut self.failed] {
            q.retain(|t| t.id != task.id);
        }
        // Add to appropriate queue
        let queue = match task.status.as_str() {
            "pending" => &mut self.pending,
            "working" => &mut self.working,
            "success" => &mut self.success,
            "failed" => &mut self.failed,
            _ => &mut self.pending,
        };
        queue.push_back(task);
        // Trim oldest completed/failed if over cap
        let total = self.pending.len() + self.working.len() + self.success.len() + self.failed.len();
        if total > CACHE_CAP {
            if !self.failed.is_empty() {
                self.failed.pop_front();
            } else if !self.success.is_empty() {
                self.success.pop_front();
            }
        }
    }

    pub fn remove_all(&mut self) {
        self.pending.clear();
        self.working.clear();
        self.success.clear();
        self.failed.clear();
    }

    pub fn find_by_id(&self, id: &str) -> Option<&WorklogTask> {
        for q in [&self.pending, &self.working, &self.success, &self.failed] {
            if let Some(t) = q.iter().find(|t| t.id == id) {
                return Some(t);
            }
        }
        None
    }

    pub fn find_by_idempotency_key(&self, key: &str) -> Option<&WorklogTask> {
        for q in [&self.pending, &self.working, &self.success, &self.failed] {
            if let Some(t) = q.iter().find(|t| t.idempotency_key.as_deref() == Some(key)) {
                return Some(t);
            }
        }
        None
    }

    pub fn snapshot(&self, script_id: Option<&str>, limit: usize) -> serde_json::Value {
        let mut out = serde_json::json!({"pending": [], "working": [], "success": [], "failed": []});
        for (status, q) in [
            ("pending", &self.pending),
            ("working", &self.working),
            ("success", &self.success),
            ("failed", &self.failed),
        ] {
            let arr: Vec<&WorklogTask> = q
                .iter()
                .filter(|t| script_id.map_or(true, |sid| t.script_id == sid))
                .rev()
                .take(limit)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            out[status] = serde_json::json!(arr);
        }
        out
    }
}
