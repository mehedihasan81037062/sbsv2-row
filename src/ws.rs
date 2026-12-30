use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::ws::{CloseFrame, Message, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use chrono::{SecondsFormat, Utc};
use futures_util::{SinkExt, StreamExt};
use serde_json::json;
use tokio::sync::{Mutex, broadcast};

use crate::{Ctx, auth, routes};

#[derive(Clone)]
pub struct LiveNode {
    pub conn_id: u64,
    pub full_script_id: String,
    pub script_id: String,
    pub connected_at: String,
}

/// Simplex WebSocket hub:
/// - `worklog`: open to all valid scripts/workers & admin dashboard (server → client)
/// - `terminal`: dashboard / admin only (server → client)
/// - `revoked`: internal signal to close active `/ws/worklog` sockets on token revoke
/// - `live_worklog`: in-memory map of active worker `/ws/worklog` connections keyed by `conn_id`
pub struct Hub {
    pub worklog: broadcast::Sender<String>,
    pub terminal: broadcast::Sender<String>,
    pub revoked: broadcast::Sender<String>,
    next_conn_id: AtomicU64,
    pub live_worklog: Mutex<HashMap<u64, LiveNode>>,
}

impl Hub {
    pub fn new() -> Self {
        let (worklog, _) = broadcast::channel(256);
        let (terminal, _) = broadcast::channel(256);
        let (revoked, _) = broadcast::channel(64);
        Self {
            worklog,
            terminal,
            revoked,
            next_conn_id: AtomicU64::new(1),
            live_worklog: Mutex::new(HashMap::new()),
        }
    }

    pub fn broadcast_worklog(&self, json: &str) {
        let _ = self.worklog.send(json.to_string());
    }

    pub fn broadcast_terminal(&self, json: &str) {
        let _ = self.terminal.send(json.to_string());
    }

    pub fn signal_revoked(&self, token_hash: &str) {
        let _ = self.revoked.send(token_hash.to_string());
    }

    pub async fn add_live(&self, full_script_id: String, script_id: String) -> u64 {
        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let connected_at = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
        self.live_worklog.lock().await.insert(
            conn_id,
            LiveNode {
                conn_id,
                full_script_id,
                script_id,
                connected_at,
            },
        );
        conn_id
    }

    pub async fn remove_live(&self, conn_id: u64) {
        self.live_worklog.lock().await.remove(&conn_id);
    }

    pub async fn live_list(&self) -> Vec<LiveNode> {
        let mut v: Vec<LiveNode> = self.live_worklog.lock().await.values().cloned().collect();
        v.sort_by_key(|n| n.conn_id);
        v
    }
}

/// GET /ws/worklog — simplex server→client stream for all scripts & dashboard.
/// Auth: `Authorization: Bearer <token>`, `?token=<worker_or_admin_token>`,
/// or `?ticket=<one_time_admin_ticket>` (for browsers).
/// Worker connections are tracked in `hub.live_worklog` by unique `conn_id`.
pub async fn worklog_socket(
    State(ctx): State<Arc<Ctx>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
    ws: WebSocketUpgrade,
) -> Result<axum::response::Response, StatusCode> {
    let mut worker_info: Option<auth::AuthInfo> = None;

    let authorized = if let Some(ticket) = q.get("ticket").filter(|s| !s.is_empty()) {
        auth::consume_ws_ticket(&ctx, ticket).await
    } else if auth::admin_ok(&ctx, &headers, None).await {
        true
    } else if let Some(info) = auth::worker_auth(&ctx, &headers, None).await {
        worker_info = Some(info);
        true
    } else if let Some(tok) = q.get("token").filter(|s| !s.is_empty()) {
        let body = json!({ "token": tok });
        if let Some(info) = auth::worker_auth(&ctx, &HeaderMap::new(), Some(&body)).await {
            worker_info = Some(info);
            true
        } else {
            false
        }
    } else {
        false
    };

    if !authorized {
        return Err(StatusCode::UNAUTHORIZED);
    }

    let script_filter = q.get("script_id").filter(|s| !s.is_empty()).cloned();
    let limit = q
        .get("limit")
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(100)
        .clamp(1, 500);

    Ok(ws.on_upgrade(move |sock| async move {
        let revoke_hash = worker_info.as_ref().map(|i| i.token_hash.clone());
        let conn_id = match worker_info {
            Some(info) => Some(ctx.hub.add_live(info.full_script_id, info.script_id).await),
            None => None,
        };

        let ctx_run = ctx.clone();
        async move {
            let (mut sender, mut receiver) = sock.split();
            let mut rx = ctx_run.hub.worklog.subscribe();
            let mut rev_rx = ctx_run.hub.revoked.subscribe();

            // Send initial worklog snapshot immediately on connect
            let mut snap =
                routes::worklog::fetch_snapshot_json(&ctx_run, script_filter.as_deref(), limit)
                    .await;
            if let Some(obj) = snap.as_object_mut() {
                obj.insert("type".into(), json!("worklog_snapshot"));
                if let Some(cid) = conn_id {
                    obj.insert("conn_id".into(), json!(cid));
                }
            }
            if sender.send(Message::Text(snap.to_string().into())).await.is_err() {
                return;
            }

            let mut ping = tokio::time::interval(Duration::from_secs(30));
            ping.tick().await;
            loop {
                tokio::select! {
                    ev = rx.recv() => match ev {
                        Ok(msg) => {
                            if let Some(ref filter_sid) = script_filter {
                                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&msg) {
                                    let event = v.get("event").and_then(|e| e.as_str());
                                    let task_sid = v.get("task").and_then(|t| t.get("script_id")).and_then(|s| s.as_str());
                                    if event != Some("reset") && task_sid != Some(filter_sid.as_str()) {
                                        continue;
                                    }
                                }
                            }
                            if sender.send(Message::Text(msg.into())).await.is_err() {
                                return;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(_) => return,
                    },
                    rev = rev_rx.recv() => {
                        if let (Some(my_hash), Ok(revoked_hash)) = (&revoke_hash, rev) {
                            if *my_hash == revoked_hash {
                                let _ = sender.send(Message::Close(Some(CloseFrame {
                                    code: 4001,
                                    reason: "token revoked".into(),
                                }))).await;
                                return;
                            }
                        }
                    },
                    incoming = receiver.next() => match incoming {
                        Some(Ok(Message::Close(_))) | Some(Err(_)) | None => return,
                        Some(Ok(_)) => {} // simplex: ignore client data frames
                    },
                    _ = ping.tick() => {
                        if sender.send(Message::Ping(Vec::new().into())).await.is_err() {
                            return;
                        }
                    }
                }
            }
        }
        .await;

        if let Some(cid) = conn_id {
            ctx.hub.remove_live(cid).await;
        }
    }))
}

/// GET /ws/terminal — simplex server→client stream, dashboard/admin ONLY.
/// Auth: one-time ticket `?ticket=<ticket>` from `POST /api/ws/ticket`.
pub async fn terminal_socket(
    State(ctx): State<Arc<Ctx>>,
    Query(q): Query<HashMap<String, String>>,
    ws: WebSocketUpgrade,
) -> Result<axum::response::Response, StatusCode> {
    let Some(ticket) = q.get("ticket").filter(|s| !s.is_empty()) else {
        return Err(StatusCode::UNAUTHORIZED);
    };
    if !auth::consume_ws_ticket(&ctx, ticket).await {
        return Err(StatusCode::UNAUTHORIZED);
    }

    Ok(ws.on_upgrade(move |sock| async move {
        let (mut sender, mut receiver) = sock.split();
        let mut rx = ctx.hub.terminal.subscribe();
        let mut ping = tokio::time::interval(Duration::from_secs(30));
        ping.tick().await;
        loop {
            tokio::select! {
                ev = rx.recv() => match ev {
                    Ok(msg) => {
                        if sender.send(Message::Text(msg.into())).await.is_err() {
                            return;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(_) => return,
                },
                incoming = receiver.next() => match incoming {
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => return,
                    Some(Ok(_)) => {} // simplex: ignore client data frames
                },
                _ = ping.tick() => {
                    if sender.send(Message::Ping(Vec::new().into())).await.is_err() {
                        return;
                    }
                }
            }
        }
    }))
}
