use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json as Body;
use serde_json::{Value, json};
use sqlx::postgres::PgRow;
use sqlx::Row;

use crate::Ctx;
use crate::worklog_cache::WorklogTask;
use super::{B, OptBody, Sql, body_value, caller, created, iso_opt, json_col, not_found, ok, server_err, unauthorized};

pub const WORKLOG_KEEP_LAST: i64 = 1000;

/// Keep only the latest `WORKLOG_KEEP_LAST` (1000) rows in `worklog`.
pub async fn trim_worklog(pool: &sqlx::PgPool) -> u64 {
    sqlx::query(
        "DELETE FROM worklog WHERE id IN (\
         SELECT id FROM worklog ORDER BY created_at DESC, id DESC OFFSET $1\
         )",
    )
    .bind(WORKLOG_KEEP_LAST)
    .execute(pool)
    .await
    .map(|r| r.rows_affected())
    .unwrap_or(0)
}

fn task_cols() -> String {
    task_cols_str().to_string()
}

pub fn task_cols_str() -> &'static str {
    "id, script_id, status, worker, \
     CAST(indata AS TEXT) AS indata, CAST(outdata AS TEXT) AS outdata, \
     error_msg, retry_count, \
     CAST(claimed_at AS TEXT) AS claimed_at, CAST(completed_at AS TEXT) AS completed_at, \
     CAST(created_at AS TEXT) AS created_at, idempotency_key"
}

fn task_json(r: &PgRow) -> Value {
    json!({
        "id": r.try_get::<String,_>("id").unwrap_or_default(),
        "script_id": r.try_get::<String,_>("script_id").unwrap_or_default(),
        "status": r.try_get::<String,_>("status").unwrap_or_default(),
        "worker": r.try_get::<Option<String>,_>("worker").ok().flatten(),
        "indata": json_col(r.try_get::<Option<String>,_>("indata").ok().flatten()),
        "outdata": json_col(r.try_get::<Option<String>,_>("outdata").ok().flatten()),
        "error_msg": r.try_get::<Option<String>,_>("error_msg").ok().flatten(),
        "retry_count": r.try_get::<i16,_>("retry_count").unwrap_or(0),
        "claimed_at": iso_opt(r.try_get::<Option<String>,_>("claimed_at").ok().flatten()),
        "completed_at": iso_opt(r.try_get::<Option<String>,_>("completed_at").ok().flatten()),
        "created_at": iso_opt(r.try_get::<Option<String>,_>("created_at").unwrap_or_default()),
        "idempotency_key": r.try_get::<Option<String>,_>("idempotency_key").ok().flatten(),
    })
}

fn cache_task_to_json(t: &WorklogTask) -> Value {
    json!({
        "id": t.id,
        "script_id": t.script_id,
        "status": t.status,
        "worker": t.worker,
        "indata": t.indata,
        "outdata": t.outdata,
        "error_msg": t.error_msg,
        "retry_count": t.retry_count,
        "claimed_at": t.claimed_at,
        "completed_at": t.completed_at,
        "created_at": t.created_at,
        "idempotency_key": t.idempotency_key,
    })
}

pub fn row_to_cache_task_pub(r: &PgRow) -> WorklogTask {
    row_to_cache_task(r)
}

fn row_to_cache_task(r: &PgRow) -> WorklogTask {
    WorklogTask {
        id: r.try_get("id").unwrap_or_default(),
        script_id: r.try_get("script_id").unwrap_or_default(),
        status: r.try_get("status").unwrap_or_default(),
        worker: r.try_get("worker").ok().flatten(),
        indata: r
            .try_get::<Option<String>, _>("indata")
            .ok()
            .flatten()
            .and_then(|s| serde_json::from_str(&s).ok()),
        outdata: r
            .try_get::<Option<String>, _>("outdata")
            .ok()
            .flatten()
            .and_then(|s| serde_json::from_str(&s).ok()),
        error_msg: r.try_get("error_msg").ok().flatten(),
        retry_count: r.try_get("retry_count").unwrap_or(0),
        claimed_at: r.try_get::<Option<String>, _>("claimed_at").ok().flatten(),
        completed_at: r.try_get::<Option<String>, _>("completed_at").ok().flatten(),
        created_at: r
            .try_get::<Option<String>, _>("created_at")
            .ok()
            .flatten(),
        idempotency_key: r.try_get("idempotency_key").ok().flatten(),
    }
}

fn broadcast_task(ctx: &Ctx, event: &str, task: Value) {
    ctx.hub.broadcast_worklog(
        &json!({"type": "worklog_update", "event": event, "task": task}).to_string(),
    );
}

async fn fetch_task(ctx: &Ctx, id: &str) -> Option<PgRow> {
    let sql = format!("SELECT {} FROM worklog WHERE id = $1", task_cols());
    sqlx::query(&sql)
        .bind(id)
        .fetch_optional(&ctx.pool)
        .await
        .ok()
        .flatten()
}

async fn claim(ctx: &Ctx, id: &str, worker: Option<&str>) -> bool {
    let mut q = Sql::new("UPDATE worklog SET status = 'working', worker = ");
    q.bind(B::S(worker.map(|s| s.to_string())))
        .frag(", claimed_at = NOW() WHERE id = ")
        .bind(B::S(Some(id.to_string())))
        .frag(" AND status = 'pending'");
    matches!(q.exec(&ctx.pool).await, Ok(r) if r.rows_affected() == 1)
}

/// Read worklog snapshot from RAM cache (0 DB queries).
pub async fn fetch_snapshot_json(ctx: &Arc<Ctx>, script: Option<&str>, limit: i64) -> Value {
    ctx.worklog_cache
        .read()
        .await
        .snapshot(script, limit as usize)
}

/// GET /api/worklog — JSON snapshot from RAM cache.
pub async fn list(
    State(ctx): State<Arc<Ctx>>,
    headers: HeaderMap,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> (StatusCode, Body<Value>) {
    if caller(&ctx, &headers, None).await.is_none() {
        return unauthorized();
    }
    let script = q.get("script_id").filter(|s| !s.is_empty()).map(|s| s.as_str());
    let limit: i64 = q
        .get("limit")
        .and_then(|s| s.parse().ok())
        .unwrap_or(100)
        .clamp(1, 500);
    ok(fetch_snapshot_json(&ctx, script, limit).await)
}

async fn enqueue_task(
    ctx: &Arc<Ctx>,
    script_id: String,
    indata: Value,
    idempotency_key: Option<String>,
) -> Result<Value, (StatusCode, Body<Value>)> {
    // Check idempotency in RAM cache first
    if let Some(ref key) = idempotency_key {
        if let Some(existing) = ctx.worklog_cache.read().await.find_by_idempotency_key(key) {
            let task = cache_task_to_json(existing);
            return Ok(task);
        }
        // Fall back to DB check
        let row = sqlx::query(&format!(
            "SELECT {} FROM worklog WHERE idempotency_key = $1",
            task_cols()
        ))
        .bind(key)
        .fetch_optional(&ctx.pool)
        .await
        .ok()
        .flatten();
        if let Some(r) = row {
            let ct = row_to_cache_task(&r);
            ctx.worklog_cache.write().await.upsert(ct);
            return Ok(task_json(&r));
        }
    }

    let exists = sqlx::query("SELECT 1 AS x FROM scripts WHERE script_id = $1")
        .bind(&script_id)
        .fetch_optional(&ctx.pool)
        .await;
    if !matches!(exists, Ok(Some(_))) {
        return Err(super::bad("unknown script_id"));
    }
    let id = super::short_id();
    let indata_sql: Option<String> = match &indata {
        Value::Null => None,
        v => Some(v.to_string()),
    };
    let mut q = Sql::new(
        "INSERT INTO worklog (id, script_id, status, indata, idempotency_key) VALUES (",
    );
    q.bind(B::S(Some(id.clone())))
        .frag(", ")
        .bind(B::S(Some(script_id.clone())))
        .frag(", 'pending', ")
        .bind(B::Json(indata_sql))
        .frag(", ")
        .bind(B::S(idempotency_key.clone()))
        .frag(")");
    if let Err(e) = q.exec(&ctx.pool).await {
        return Err(server_err(e));
    }
    ctx.has_pending.store(true, Ordering::Relaxed);
    let n = ctx.worklog_inserts.fetch_add(1, Ordering::Relaxed) + 1;
    if n % 50 == 0 {
        let pool = ctx.pool.clone();
        tokio::spawn(async move {
            let _ = trim_worklog(&pool).await;
        });
    }
    let Some(row) = fetch_task(ctx, &id).await else {
        return Err(server_err("task vanished after insert"));
    };
    let ct = row_to_cache_task(&row);
    ctx.worklog_cache.write().await.upsert(ct);
    ctx.task_notify.notify_waiters();
    let task = task_json(&row);
    broadcast_task(ctx, "created", task.clone());
    Ok(task)
}

/// POST /api/worklog — enqueue a task.
pub async fn create(
    State(ctx): State<Arc<Ctx>>,
    headers: HeaderMap,
    body: OptBody,
) -> (StatusCode, Body<Value>) {
    let b = body.map(|Body(v)| v);
    if caller(&ctx, &headers, b.as_ref()).await.is_none() {
        return unauthorized();
    }
    let Some(script_id) = super::body_str(b.as_ref(), "script_id")
        .or_else(|| super::body_str(b.as_ref(), "scriptid"))
        .or_else(|| super::body_str(b.as_ref(), "script-id"))
        .filter(|s| !s.is_empty())
    else {
        return super::bad("script_id is required");
    };
    let indata = body_value(b.as_ref(), "indata")
        .or_else(|| body_value(b.as_ref(), "json-data"))
        .or_else(|| body_value(b.as_ref(), "json_data"))
        .unwrap_or(Value::Null);
    let idempotency_key = super::body_str(b.as_ref(), "idempotency_key")
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(64).collect::<String>());
    match enqueue_task(&ctx, script_id, indata, idempotency_key).await {
        Ok(task) => created(json!({"ok": true, "task_id": task["id"], "task": task})),
        Err(err) => err,
    }
}

/// POST /api/task/new — enqueue a task with `{ token?, scriptid | script_id, json-data | indata }`.
pub async fn task_new(
    State(ctx): State<Arc<Ctx>>,
    headers: HeaderMap,
    body: OptBody,
) -> (StatusCode, Body<Value>) {
    let b = body.map(|Body(v)| v);
    if caller(&ctx, &headers, b.as_ref()).await.is_none() {
        return unauthorized();
    }
    let Some(script_id) = super::body_str(b.as_ref(), "script_id")
        .or_else(|| super::body_str(b.as_ref(), "scriptid"))
        .or_else(|| super::body_str(b.as_ref(), "script-id"))
        .filter(|s| !s.is_empty())
    else {
        return super::bad("scriptid (or script_id) is required");
    };
    let indata = body_value(b.as_ref(), "json-data")
        .or_else(|| body_value(b.as_ref(), "json_data"))
        .or_else(|| body_value(b.as_ref(), "indata"))
        .unwrap_or(Value::Null);
    let idempotency_key = super::body_str(b.as_ref(), "idempotency_key")
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(64).collect::<String>());
    match enqueue_task(&ctx, script_id, indata, idempotency_key).await {
        Ok(task) => created(json!({"ok": true, "task_id": task["id"], "task": task})),
        Err(err) => err,
    }
}

/// GET|POST /api/task/{task_id} — check status & result of a task by task_id.
pub async fn task_status(
    State(ctx): State<Arc<Ctx>>,
    headers: HeaderMap,
    Path(task_id): Path<String>,
    body: OptBody,
) -> (StatusCode, Body<Value>) {
    let b = body.map(|Body(v)| v);
    if caller(&ctx, &headers, b.as_ref()).await.is_none() {
        return unauthorized();
    }
    // Check RAM cache first
    if let Some(ct) = ctx.worklog_cache.read().await.find_by_id(&task_id).cloned() {
        let task = cache_task_to_json(&ct);
        return ok(json!({
            "ok": true,
            "task_id": task["id"],
            "status": task["status"],
            "task": task,
        }));
    }
    // Fall back to DB
    let Some(row) = fetch_task(&ctx, &task_id).await else {
        return not_found("task not found");
    };
    let ct = row_to_cache_task(&row);
    ctx.worklog_cache.write().await.upsert(ct);
    let task = task_json(&row);
    ok(json!({
        "ok": true,
        "task_id": task["id"],
        "status": task["status"],
        "task": task,
    }))
}

/// POST /api/get-task — atomic conditional claim by task_id.
pub async fn get_task(
    State(ctx): State<Arc<Ctx>>,
    headers: HeaderMap,
    body: OptBody,
) -> (StatusCode, Body<Value>) {
    let b = body.map(|Body(v)| v);
    let Some(c) = caller(&ctx, &headers, b.as_ref()).await else {
        return unauthorized();
    };
    let worker = match &c {
        super::Caller::Worker(w) => Some(w.full_script_id.clone()),
        super::Caller::Admin => None,
    };
    let Some(task_id) = super::body_str(b.as_ref(), "task_id") else {
        return super::bad("task_id is required");
    };
    if let super::Caller::Worker(w) = &c {
        if w.script_id == "demo" {
            return super::forbidden();
        }
        if let Some(row) = fetch_task(&ctx, &task_id).await {
            let t_sid: String = row.try_get("script_id").unwrap_or_default();
            if t_sid != w.script_id {
                return super::forbidden();
            }
        }
    }
    if claim(&ctx, &task_id, worker.as_deref()).await {
        let Some(row) = fetch_task(&ctx, &task_id).await else {
            return ok(json!({"access": 0}));
        };
        let ct = row_to_cache_task(&row);
        ctx.worklog_cache.write().await.upsert(ct);
        let task = task_json(&row);
        broadcast_task(&ctx, "claimed", task.clone());
        return ok(json!({"access": 1, "task": task}));
    }
    ok(json!({"access": 0}))
}

/// POST /api/get-next-task — atomically claim oldest pending task for a script,
/// with optional long-polling via `wait` param (0–30 seconds).
pub async fn get_next_task(
    State(ctx): State<Arc<Ctx>>,
    headers: HeaderMap,
    Query(qp): Query<std::collections::HashMap<String, String>>,
    body: OptBody,
) -> (StatusCode, Body<Value>) {
    let b = body.map(|Body(v)| v);
    let Some(c) = caller(&ctx, &headers, b.as_ref()).await else {
        return unauthorized();
    };
    let (default_sid, worker) = match &c {
        super::Caller::Worker(w) => (w.script_id.clone(), Some(w.full_script_id.clone())),
        super::Caller::Admin => (String::new(), None),
    };
    let script_id = super::body_str(b.as_ref(), "script_id")
        .filter(|s| !s.is_empty())
        .unwrap_or(default_sid);
    if script_id.is_empty() {
        return super::bad("script_id is required");
    }
    if let super::Caller::Worker(w) = &c {
        if w.script_id == "demo" || script_id != w.script_id {
            return super::forbidden();
        }
    }
    // `wait` can come from query string or body
    let wait: u64 = qp
        .get("wait")
        .and_then(|s| s.parse().ok())
        .or_else(|| {
            body_value(b.as_ref(), "wait").and_then(|v| {
                v.as_u64().or_else(|| v.as_f64().map(|f| f as u64))
            })
        })
        .unwrap_or(0)
        .min(30);

    // Try to find and claim a task
    if let Some(task) = try_claim_next(&ctx, &script_id, worker.as_deref()).await {
        return ok(json!({"access": 1, "task": task}));
    }

    // Long-poll if wait > 0
    if wait > 0 {
        let _ = tokio::time::timeout(
            Duration::from_secs(wait),
            ctx.task_notify.notified(),
        )
        .await;
        // Retry once after notification or timeout
        if let Some(task) = try_claim_next(&ctx, &script_id, worker.as_deref()).await {
            return ok(json!({"access": 1, "task": task}));
        }
    }

    ok(json!({"access": 0}))
}

/// Try to find the oldest pending task for script_id in RAM cache, then claim it in DB.
async fn try_claim_next(ctx: &Arc<Ctx>, script_id: &str, worker: Option<&str>) -> Option<Value> {
    // Find oldest pending task id from cache
    let candidate_id = ctx
        .worklog_cache
        .read()
        .await
        .pending
        .iter()
        .find(|t| t.script_id == script_id)
        .map(|t| t.id.clone());

    if let Some(id) = candidate_id {
        if claim(ctx, &id, worker).await {
            if let Some(row) = fetch_task(ctx, &id).await {
                let ct = row_to_cache_task(&row);
                ctx.worklog_cache.write().await.upsert(ct);
                let task = task_json(&row);
                broadcast_task(ctx, "claimed", task.clone());
                return Some(task);
            }
        }
    }

    // Fall back to DB in case cache is stale
    let rows = sqlx::query(
        "SELECT id FROM worklog WHERE script_id = $1 AND status = 'pending' \
         ORDER BY created_at ASC, id ASC LIMIT 5",
    )
    .bind(script_id)
    .fetch_all(&ctx.pool)
    .await;
    if let Ok(rows) = rows {
        for r in rows {
            let id: String = r.try_get("id").unwrap_or_default();
            if claim(ctx, &id, worker).await {
                if let Some(row) = fetch_task(ctx, &id).await {
                    let ct = row_to_cache_task(&row);
                    ctx.worklog_cache.write().await.upsert(ct);
                    let task = task_json(&row);
                    broadcast_task(ctx, "claimed", task.clone());
                    return Some(task);
                }
            }
        }
    }
    None
}

/// POST /api/task-complete
pub async fn complete(
    State(ctx): State<Arc<Ctx>>,
    headers: HeaderMap,
    body: OptBody,
) -> (StatusCode, Body<Value>) {
    let b = body.map(|Body(v)| v);
    let Some(c) = caller(&ctx, &headers, b.as_ref()).await else {
        return unauthorized();
    };
    let Some(task_id) = super::body_str(b.as_ref(), "task_id") else {
        return super::bad("task_id is required");
    };
    if let super::Caller::Worker(w) = &c {
        if w.script_id == "demo" {
            return super::forbidden();
        }
        if let Some(row) = fetch_task(&ctx, &task_id).await {
            let t_sid: String = row.try_get("script_id").unwrap_or_default();
            if t_sid != w.script_id {
                return super::forbidden();
            }
        }
    }
    let Some(row) = fetch_task(&ctx, &task_id).await else {
        return super::bad("task not found");
    };
    if let super::Caller::Worker(w) = &c {
        let owner = row.try_get::<Option<String>, _>("worker").ok().flatten();
        if owner.as_deref() != Some(w.full_script_id.as_str()) {
            return super::forbidden();
        }
    }
    let outdata = body_value(b.as_ref(), "outdata").unwrap_or(Value::Null);
    let out_sql: Option<String> = match &outdata {
        Value::Null => None,
        v => Some(v.to_string()),
    };
    let mut q = Sql::new("UPDATE worklog SET status = 'success', outdata = ");
    q.bind(B::Json(out_sql))
        .frag(", completed_at = NOW() WHERE id = ")
        .bind(B::S(Some(task_id.clone())))
        .frag(" AND status = 'working'");
    match q.exec(&ctx.pool).await {
        Ok(r) if r.rows_affected() == 1 => {
            let sid: String = row.try_get("script_id").unwrap_or_default();
            let wid: String = row
                .try_get::<Option<String>, _>("worker")
                .ok()
                .flatten()
                .unwrap_or_default();
            ctx.logger
                .log(&sid, Some(&wid), "success", &format!("task complete: {task_id}"))
                .await;
            if let Some(row) = fetch_task(&ctx, &task_id).await {
                let ct = row_to_cache_task(&row);
                ctx.worklog_cache.write().await.upsert(ct);
                broadcast_task(&ctx, "completed", task_json(&row));
            }
            ok(json!({"ok": true}))
        }
        Ok(_) => super::bad("task is not in working state"),
        Err(e) => server_err(e),
    }
}

/// POST /api/task-fail
pub async fn fail(
    State(ctx): State<Arc<Ctx>>,
    headers: HeaderMap,
    body: OptBody,
) -> (StatusCode, Body<Value>) {
    let b = body.map(|Body(v)| v);
    let Some(c) = caller(&ctx, &headers, b.as_ref()).await else {
        return unauthorized();
    };
    let Some(task_id) = super::body_str(b.as_ref(), "task_id") else {
        return super::bad("task_id is required");
    };
    if let super::Caller::Worker(w) = &c {
        if w.script_id == "demo" {
            return super::forbidden();
        }
        if let Some(row) = fetch_task(&ctx, &task_id).await {
            let t_sid: String = row.try_get("script_id").unwrap_or_default();
            if t_sid != w.script_id {
                return super::forbidden();
            }
        }
    }
    let Some(row) = fetch_task(&ctx, &task_id).await else {
        return super::bad("task not found");
    };
    if let super::Caller::Worker(w) = &c {
        let owner = row.try_get::<Option<String>, _>("worker").ok().flatten();
        if owner.as_deref() != Some(w.full_script_id.as_str()) {
            return super::forbidden();
        }
    }
    let error_msg =
        super::body_str(b.as_ref(), "error_msg").unwrap_or_else(|| "unknown error".into());
    let retryable = body_value(b.as_ref(), "retryable")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let retry_count: i16 = row.try_get("retry_count").unwrap_or(0);
    let sid: String = row.try_get("script_id").unwrap_or_default();
    let wid: String = row
        .try_get::<Option<String>, _>("worker")
        .ok()
        .flatten()
        .unwrap_or_default();
    let is_retry = retryable && retry_count < 3;
    let res = if is_retry {
        let mut q = Sql::new(
            "UPDATE worklog SET status = 'pending', worker = NULL, claimed_at = NULL, retry_count = retry_count + 1 WHERE id = ",
        );
        q.bind(B::S(Some(task_id.clone())))
            .frag(" AND status = 'working'");
        q.exec(&ctx.pool).await
    } else {
        let mut q = Sql::new("UPDATE worklog SET status = 'failed', error_msg = ");
        q.bind(B::S(Some(error_msg.clone())))
            .frag(", completed_at = NOW() WHERE id = ")
            .bind(B::S(Some(task_id.clone())))
            .frag(" AND status = 'working'");
        q.exec(&ctx.pool).await
    };
    match res {
        Ok(r) if r.rows_affected() == 1 => {
            if is_retry {
                ctx.has_pending
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                ctx.task_notify.notify_waiters();
            }
            ctx.logger
                .log(
                    &sid,
                    Some(&wid),
                    "error",
                    &format!("task failed: {task_id}: {error_msg}"),
                )
                .await;
            if let Some(row) = fetch_task(&ctx, &task_id).await {
                let ct = row_to_cache_task(&row);
                ctx.worklog_cache.write().await.upsert(ct);
                broadcast_task(&ctx, "failed", task_json(&row));
            }
            ok(json!({"ok": true}))
        }
        Ok(_) => super::bad("task is not in working state"),
        Err(e) => server_err(e),
    }
}

/// DELETE /api/worklog — admin reset.
pub async fn reset(
    State(ctx): State<Arc<Ctx>>,
    headers: HeaderMap,
    body: OptBody,
) -> (StatusCode, Body<Value>) {
    let b = body.map(|Body(v)| v);
    if !crate::auth::admin_ok(&ctx, &headers, b.as_ref()).await {
        return unauthorized();
    }
    let res = sqlx::query("DELETE FROM worklog").execute(&ctx.pool).await;
    ctx.worklog_cache.write().await.remove_all();
    ctx.has_pending
        .store(false, std::sync::atomic::Ordering::Relaxed);
    ctx.ready_map.lock().await.clear();
    ctx.hub.broadcast_worklog(
        &json!({"type": "worklog_update", "event": "reset", "task": null}).to_string(),
    );
    ctx.logger
        .log("system", None, "warn", "worklog reset by admin")
        .await;
    match res {
        Ok(_) => ok(json!({"ok": true})),
        Err(e) => server_err(e),
    }
}
