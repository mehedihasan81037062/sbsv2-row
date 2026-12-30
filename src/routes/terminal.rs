use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json as Body;
use serde_json::{Value, json};

use crate::{Ctx, logger};
use super::{OptBody, body_value, caller, ok, unauthorized};

/// GET /api/terminal/all — last hour of logs (RAM-only, 0 DB queries).
pub async fn all(
    State(ctx): State<Arc<Ctx>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> (StatusCode, Body<Value>) {
    if caller(&ctx, &headers, None).await.is_none() {
        return unauthorized();
    }
    let script = q.get("script_id").filter(|s| !s.is_empty()).map(|s| s.as_str());
    let limit: usize = q
        .get("limit")
        .and_then(|s| s.parse().ok())
        .unwrap_or(500usize)
        .clamp(1, 1000);
    let entries = ctx.logger.get_entries(script, limit).await;
    let arr: Vec<Value> = entries.iter().map(logger::entry_json_from).collect();
    ok(json!({ "ok": true, "entries": arr }))
}

/// POST /api/terminal/new — single/multi-line, instant broadcast + RAM store.
pub async fn new(
    State(ctx): State<Arc<Ctx>>,
    headers: HeaderMap,
    body: OptBody,
) -> (StatusCode, Body<Value>) {
    let b = body.map(|Body(v)| v);
    let Some(c) = caller(&ctx, &headers, b.as_ref()).await else {
        return unauthorized();
    };
    let (default_sid, worker_label): (String, Option<String>) = match &c {
        super::Caller::Worker(w) => (w.script_id.clone(), Some(w.full_script_id.clone())),
        super::Caller::Admin => (
            "system".into(),
            super::body_str(b.as_ref(), "worker").filter(|s| !s.is_empty()),
        ),
    };
    let script_id = super::body_str(b.as_ref(), "script_id")
        .filter(|s| !s.is_empty())
        .unwrap_or(default_sid);
    let level = super::body_str(b.as_ref(), "level").unwrap_or_else(|| "info".into());
    let mut lines: Vec<String> = Vec::new();
    if let Some(arr) = body_value(b.as_ref(), "lines").and_then(|v| {
        v.as_array().map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect::<Vec<_>>()
        })
    }) {
        lines.extend(arr);
    } else if let Some(msg) = super::body_str(b.as_ref(), "message") {
        lines.push(msg);
    }
    if lines.is_empty() {
        return super::bad("message or lines required");
    }
    let joined = lines.join("\n");
    ctx.logger
        .log(&script_id, worker_label.as_deref(), &level, &joined)
        .await;
    ok(json!({"ok": true, "count": lines.len()}))
}

/// DELETE /api/terminal/clear — admin only, RAM-only clear.
pub async fn clear(
    State(ctx): State<Arc<Ctx>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
    body: OptBody,
) -> (StatusCode, Body<Value>) {
    let b = body.map(|Body(v)| v);
    if !crate::auth::admin_ok(&ctx, &headers, b.as_ref()).await {
        return unauthorized();
    }
    let sid = q
        .get("script_id")
        .cloned()
        .or_else(|| super::body_str(b.as_ref(), "script_id"))
        .filter(|s| !s.is_empty());
    ctx.logger.clear(sid.as_deref()).await;
    ctx.hub.broadcast_terminal(
        &json!({"type": "terminal_clear", "script_id": sid}).to_string(),
    );
    ok(json!({"ok": true}))
}
