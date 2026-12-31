pub mod auth;
pub mod data;
pub mod scripts;
pub mod terminal;
pub mod worklog;

use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::Json as Body;
use serde_json::{Value, json};

use crate::Ctx;

pub type OptBody = Option<Body<Value>>;

/// Bind value for the Sql builder below (native Postgres types).
#[derive(Clone)]
pub enum B {
    S(Option<String>),
    I(i64),
    I32(Option<i32>),
    I64Opt(Option<i64>),
    F64(Option<f64>),
    Bool(bool),
    BoolOpt(Option<bool>),
    Ts(Option<chrono::DateTime<chrono::Utc>>),
    Json(Option<String>),
}

/// Incremental Postgres query builder: appends `$n` placeholders (with `::jsonb`
/// for JSONB binds) while collecting typed binds in the same order.
pub struct Sql {
    pub sql: String,
    pub binds: Vec<B>,
    pub i: usize,
}

impl Sql {
    pub fn new(prefix: &str) -> Self {
        Self { sql: prefix.to_string(), binds: Vec::new(), i: 0 }
    }
    pub fn frag(&mut self, s: &str) -> &mut Self {
        self.sql.push_str(s);
        self
    }
    pub fn bind(&mut self, b: B) -> &mut Self {
        self.i += 1;
        match &b {
            B::Json(_) => self.sql.push_str(&format!("${}::jsonb", self.i)),
            _ => self.sql.push_str(&format!("${}", self.i)),
        }
        self.binds.push(b);
        self
    }
    pub async fn exec(&self, pool: &sqlx::PgPool) -> Result<sqlx::postgres::PgQueryResult, sqlx::Error> {
        apply_binds(sqlx::query(&self.sql), &self.binds)
            .execute(pool)
            .await
    }
    pub async fn fetch_all(&self, pool: &sqlx::PgPool) -> Result<Vec<sqlx::postgres::PgRow>, sqlx::Error> {
        apply_binds(sqlx::query(&self.sql), &self.binds)
            .fetch_all(pool)
            .await
    }
    pub async fn fetch_one(&self, pool: &sqlx::PgPool) -> Result<sqlx::postgres::PgRow, sqlx::Error> {
        apply_binds(sqlx::query(&self.sql), &self.binds)
            .fetch_one(pool)
            .await
    }
}

fn apply_binds<'q>(
    mut q: sqlx::query::Query<'q, sqlx::Postgres, sqlx::postgres::PgArguments>,
    binds: &'q [B],
) -> sqlx::query::Query<'q, sqlx::Postgres, sqlx::postgres::PgArguments> {
    for b in binds {
        q = match b {
            B::S(v) => q.bind(v.as_deref()),
            B::I(v) => q.bind(*v),
            B::I32(v) => q.bind(*v),
            B::I64Opt(v) => q.bind(*v),
            B::F64(v) => q.bind(*v),
            B::Bool(v) => q.bind(*v),
            B::BoolOpt(v) => q.bind(*v),
            B::Ts(v) => q.bind(*v),
            B::Json(v) => q.bind(v.as_deref()),
        };
    }
    q
}

pub enum Caller {
    Admin,
    Worker(crate::auth::AuthInfo),
}

/// Gate shared by admin-or-worker endpoints.
pub async fn caller(ctx: &Ctx, h: &HeaderMap, b: Option<&Value>) -> Option<Caller> {
    if crate::auth::admin_ok(ctx, h, b).await {
        return Some(Caller::Admin);
    }
    crate::auth::worker_auth(ctx, h, b).await.map(Caller::Worker)
}

pub fn body_value(b: Option<&Value>, key: &str) -> Option<Value> {
    b.and_then(|v| v.get(key).cloned())
}

pub fn body_str(b: Option<&Value>, key: &str) -> Option<String> {
    b.and_then(|v| v.get(key).and_then(|x| x.as_str()).map(|s| s.to_string()))
}

pub fn short_id() -> String {
    use rand::Rng;
    const CS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::thread_rng();
    (0..16).map(|_| CS[rng.gen_range(0..36)] as char).collect()
}

pub fn ok(v: Value) -> (StatusCode, Body<Value>) {
    (StatusCode::OK, Body(v))
}
pub fn created(v: Value) -> (StatusCode, Body<Value>) {
    (StatusCode::CREATED, Body(v))
}
pub fn bad(msg: &str) -> (StatusCode, Body<Value>) {
    (StatusCode::BAD_REQUEST, Body(json!({"error": msg})))
}
pub fn unauthorized() -> (StatusCode, Body<Value>) {
    (StatusCode::UNAUTHORIZED, Body(json!({"error": "unauthorized"})))
}
pub fn forbidden() -> (StatusCode, Body<Value>) {
    (StatusCode::FORBIDDEN, Body(json!({"error": "forbidden"})))
}
pub fn not_found(msg: &str) -> (StatusCode, Body<Value>) {
    (StatusCode::NOT_FOUND, Body(json!({"error": msg})))
}
pub fn conflict(msg: &str) -> (StatusCode, Body<Value>) {
    (StatusCode::CONFLICT, Body(json!({"error": msg})))
}
pub fn server_err<E: std::fmt::Display>(e: E) -> (StatusCode, Body<Value>) {
    (StatusCode::INTERNAL_SERVER_ERROR, Body(json!({"error": e.to_string()})))
}

/// Normalize a DB timestamp text into ISO-8601 UTC.
/// Accepts "YYYY-MM-DD HH:MM:SS[.fff][+00|+00:00]" (Postgres CAST output)
/// and already-ISO strings.
pub fn iso(s: String) -> String {
    let mut t = s;
    if !t.contains('T') {
        if let Some(pos) = t.find(' ') {
            t.replace_range(pos..pos + 1, "T");
        }
    }
    if t.ends_with("+00:00") {
        t.truncate(t.len() - 6);
    }
    if t.ends_with("+00") {
        t.truncate(t.len() - 3);
    }
    if !t.contains('+') && !t.ends_with('Z') {
        t.push('Z');
    }
    t
}
pub fn iso_opt(s: Option<String>) -> Value {
    match s {
        Some(x) => Value::String(iso(x)),
        None => Value::Null,
    }
}
pub fn json_col(s: Option<String>) -> Value {
    match s {
        Some(x) => serde_json::from_str::<Value>(&x).unwrap_or(Value::Null),
        None => Value::Null,
    }
}

/// GET /api/health (public)
pub async fn health(State(ctx): State<Arc<Ctx>>) -> (StatusCode, Body<Value>) {
    ok(json!({
        "ok": true,
        "ws_worklog": ctx.hub.worklog.receiver_count(),
        "ws_running": ctx.hub.live_worklog.lock().await.len(),
        "ws_terminal": ctx.hub.terminal.receiver_count(),
    }))
}

/// GET /api/live (admin / worker) — running `/ws/worklog` connections (by conn_id) + active last 1h worklog.
pub async fn live(
    State(ctx): State<Arc<Ctx>>,
    headers: HeaderMap,
    body: OptBody,
) -> (StatusCode, Body<Value>) {
    let b = body.map(|Body(v)| v);
    if caller(&ctx, &headers, b.as_ref()).await.is_none() {
        return unauthorized();
    }
    let running: Vec<Value> = ctx
        .hub
        .live_list()
        .await
        .into_iter()
        .map(|n| {
            json!({
                "conn_id": n.conn_id,
                "full_script_id": n.full_script_id,
                "script_id": n.script_id,
                "connected_at": n.connected_at,
            })
        })
        .collect();
    let rows = sqlx::query(
        "SELECT worker, script_id, \
         CAST(MAX(COALESCE(completed_at, claimed_at, created_at)) AS TEXT) AS last_task_at \
         FROM worklog \
         WHERE worker IS NOT NULL \
         AND COALESCE(completed_at, claimed_at, created_at) >= NOW() - INTERVAL '1 HOUR' \
         AND status IN ('working','success','failed') \
         GROUP BY worker, script_id",
    )
    .fetch_all(&ctx.pool)
    .await;
    let mut recent = Vec::new();
    if let Ok(rows) = rows {
        for r in rows {
            recent.push(json!({
                "full_script_id": r.try_get::<String,_>("worker").unwrap_or_default(),
                "script_id": r.try_get::<String,_>("script_id").unwrap_or_default(),
                "last_task_at": iso_opt(r.try_get::<Option<String>,_>("last_task_at").ok().flatten()),
            }));
        }
    }
    ok(json!({"running": running, "recent_1h_worklog": recent}))
}

use sqlx::Row;
