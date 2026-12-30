use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json as Body;
use serde_json::{Value, json};
use sqlx::postgres::PgRow;
use sqlx::Row;

use crate::{Ctx, auth, schema};
use super::{
    B, OptBody, Sql, bad, body_value, caller, conflict, created, iso_opt, json_col, not_found, ok,
    server_err, unauthorized,
};

fn script_cols() -> String {
    "id, script_id, script_name, page_url, icon_url, \
     CAST(wake_up_urls AS TEXT) AS wake_up_urls, \
     CAST(be_ready_urls AS TEXT) AS be_ready_urls, \
     CAST(table_schema AS TEXT) AS table_schema, \
     is_active, CAST(created_at AS TEXT) AS created_at, \
     CAST(updated_at AS TEXT) AS updated_at"
        .to_string()
}

fn script_json(r: &PgRow) -> Value {
    json!({
        "id": r.try_get::<String,_>("id").unwrap_or_default(),
        "script_id": r.try_get::<String,_>("script_id").unwrap_or_default(),
        "script_name": r.try_get::<String,_>("script_name").unwrap_or_default(),
        "page_url": r.try_get::<Option<String>,_>("page_url").ok().flatten(),
        "icon_url": r.try_get::<Option<String>,_>("icon_url").ok().flatten(),
        "wake_up_urls": json_col(r.try_get::<Option<String>,_>("wake_up_urls").ok().flatten()),
        "be_ready_urls": json_col(r.try_get::<Option<String>,_>("be_ready_urls").ok().flatten()),
        "table_schema": json_col(r.try_get::<Option<String>,_>("table_schema").ok().flatten()),
        "is_active": r.try_get::<bool,_>("is_active").unwrap_or(false),
        "created_at": iso_opt(r.try_get::<Option<String>,_>("created_at").ok().flatten()),
        "updated_at": iso_opt(r.try_get::<Option<String>,_>("updated_at").ok().flatten()),
    })
}

fn parse_url_array(v: Option<Value>) -> Result<Vec<String>, String> {
    match v {
        None => Ok(Vec::new()),
        Some(Value::Array(a)) => {
            let mut out = Vec::new();
            for x in a {
                match x {
                    Value::String(s) if !s.is_empty() => out.push(s),
                    Value::Null => {}
                    _ => return Err("url arrays must contain strings".into()),
                }
            }
            Ok(out)
        }
        Some(_) => Err("url fields must be arrays of strings".into()),
    }
}

fn urls_json(urls: &[String]) -> Option<String> {
    Some(Value::Array(urls.iter().map(|u| Value::String(u.clone())).collect()).to_string())
}

/// GET /api/scripts — active first.
pub async fn list(
    State(ctx): State<Arc<Ctx>>,
    headers: HeaderMap,
) -> (StatusCode, Body<Value>) {
    if caller(&ctx, &headers, None).await.is_none() {
        return unauthorized();
    }
    let sql = format!(
        "SELECT {} FROM scripts ORDER BY is_active DESC, script_name ASC",
        script_cols()
    );
    match sqlx::query(&sql).fetch_all(&ctx.pool).await {
        Ok(rows) => {
            let arr: Vec<Value> = rows.iter().map(script_json).collect();
            ok(json!({"ok": true, "scripts": arr}))
        }
        Err(e) => server_err(e),
    }
}

/// GET /api/scripts/{script_id}
pub async fn get_one(
    State(ctx): State<Arc<Ctx>>,
    headers: HeaderMap,
    Path(sid): Path<String>,
) -> (StatusCode, Body<Value>) {
    if caller(&ctx, &headers, None).await.is_none() {
        return unauthorized();
    }
    let sql = format!("SELECT {} FROM scripts WHERE script_id = $1", script_cols());
    match sqlx::query(&sql)
        .bind(&sid)
        .fetch_optional(&ctx.pool)
        .await
    {
        Ok(Some(r)) => ok(json!({"ok": true, "script": script_json(&r)})),
        Ok(None) => not_found("script not found"),
        Err(e) => server_err(e),
    }
}

/// POST /api/scripts — create registry row + dynamic sd_<script_id> table.
pub async fn create(
    State(ctx): State<Arc<Ctx>>,
    headers: HeaderMap,
    body: OptBody,
) -> (StatusCode, Body<Value>) {
    let b = body.map(|Body(v)| v);
    if !auth::admin_ok(&ctx, &headers, b.as_ref()).await {
        return unauthorized();
    }
    let Some(sid) = super::body_str(b.as_ref(), "script_id") else {
        return bad("script_id is required");
    };
    if !schema::valid_script_id(&sid) {
        return bad("invalid script_id (must match ^[a-z][a-z0-9_]{0,31}$)");
    }
    let Some(name) = super::body_str(b.as_ref(), "script_name").filter(|s| !s.is_empty()) else {
        return bad("script_name is required");
    };
    let table_schema = body_value(b.as_ref(), "table_schema").unwrap_or(Value::Array(Vec::new()));
    let cols = match schema::validate_schema(&table_schema) {
        Ok(c) => c,
        Err(e) => return bad(&e),
    };
    let wake = match parse_url_array(body_value(b.as_ref(), "wake_up_urls")) {
        Ok(u) => u,
        Err(e) => return bad(&e),
    };
    let ready = match parse_url_array(body_value(b.as_ref(), "be_ready_urls")) {
        Ok(u) => u,
        Err(e) => return bad(&e),
    };
    let page_url = super::body_str(b.as_ref(), "page_url").filter(|s| !s.is_empty());
    let icon_url = super::body_str(b.as_ref(), "icon_url").filter(|s| !s.is_empty());
    let exists = sqlx::query("SELECT 1 AS x FROM scripts WHERE script_id = $1")
        .bind(&sid)
        .fetch_optional(&ctx.pool)
        .await;
    if matches!(exists, Ok(Some(_))) {
        return conflict("script_id already exists");
    }
    let row_id = uuid::Uuid::new_v4().to_string();
    let ts = table_schema.to_string();
    let mut q = Sql::new(
        "INSERT INTO scripts (id, script_id, script_name, page_url, icon_url, wake_up_urls, be_ready_urls, table_schema, is_active) VALUES (",
    );
    q.bind(B::S(Some(row_id)))
        .frag(", ")
        .bind(B::S(Some(sid.clone())))
        .frag(", ")
        .bind(B::S(Some(name)))
        .frag(", ")
        .bind(B::S(page_url))
        .frag(", ")
        .bind(B::S(icon_url))
        .frag(", ")
        .bind(B::Json(urls_json(&wake)))
        .frag(", ")
        .bind(B::Json(urls_json(&ready)))
        .frag(", ")
        .bind(B::Json(Some(ts)))
        .frag(", TRUE)");
    if let Err(e) = q.exec(&ctx.pool).await {
        return server_err(e);
    }
    let mut ddl_ok = true;
    let mut ddl_err = String::new();
    for stmt in schema::build_create_table(&sid, &cols) {
        if let Err(e) = sqlx::query(&stmt).execute(&ctx.pool).await {
            ddl_ok = false;
            ddl_err = e.to_string();
            break;
        }
    }
    if !ddl_ok {
        let _ = sqlx::query("DELETE FROM scripts WHERE script_id = $1")
            .bind(&sid)
            .execute(&ctx.pool)
            .await;
        return server_err(format!("create table failed: {ddl_err}"));
    }
    ctx.logger
        .log(&sid, None, "success", &format!("script created: {sid} ({} cols)", cols.len()))
        .await;
    let sql = format!("SELECT {} FROM scripts WHERE script_id = $1", script_cols());
    match sqlx::query(&sql).bind(&sid).fetch_optional(&ctx.pool).await {
        Ok(Some(r)) => created(json!({"ok": true, "script": script_json(&r)})),
        Ok(None) => server_err("script vanished"),
        Err(e) => server_err(e),
    }
}

/// PATCH /api/scripts/{script_id} — metadata only; schema immutable.
pub async fn patch(
    State(ctx): State<Arc<Ctx>>,
    headers: HeaderMap,
    Path(sid): Path<String>,
    body: OptBody,
) -> (StatusCode, Body<Value>) {
    let b = body.map(|Body(v)| v);
    if !auth::admin_ok(&ctx, &headers, b.as_ref()).await {
        return unauthorized();
    }
    if !schema::valid_script_id(&sid) {
        return bad("invalid script_id");
    }
    let mut q = Sql::new("UPDATE scripts SET updated_at = NOW()");
    if let Some(v) = super::body_str(b.as_ref(), "script_name").filter(|s| !s.is_empty()) {
        q.frag(", script_name = ").bind(B::S(Some(v)));
    }
    if let Some(v) = super::body_str(b.as_ref(), "page_url") {
        q.frag(", page_url = ").bind(B::S(if v.is_empty() { None } else { Some(v) }));
    }
    if let Some(v) = super::body_str(b.as_ref(), "icon_url") {
        q.frag(", icon_url = ").bind(B::S(if v.is_empty() { None } else { Some(v) }));
    }
    if let Some(v) = body_value(b.as_ref(), "wake_up_urls") {
        match parse_url_array(Some(v)) {
            Ok(urls) => {
                q.frag(", wake_up_urls = ").bind(B::Json(urls_json(&urls)));
            }
            Err(e) => return bad(&e),
        }
    }
    if let Some(v) = body_value(b.as_ref(), "be_ready_urls") {
        match parse_url_array(Some(v)) {
            Ok(urls) => {
                q.frag(", be_ready_urls = ").bind(B::Json(urls_json(&urls)));
            }
            Err(e) => return bad(&e),
        }
    }
    if let Some(v) = body_value(b.as_ref(), "is_active").and_then(|x| x.as_bool()) {
        q.frag(", is_active = ").bind(B::Bool(v));
    }
    q.frag(" WHERE script_id = ").bind(B::S(Some(sid.clone())));
    let res = q.exec(&ctx.pool).await;
    match res {
        Ok(r) if r.rows_affected() == 1 => {
            ctx.logger.log(&sid, None, "info", "script metadata updated").await;
            let sql = format!("SELECT {} FROM scripts WHERE script_id = $1", script_cols());
            match sqlx::query(&sql).bind(&sid).fetch_optional(&ctx.pool).await {
                Ok(Some(r)) => ok(json!({"ok": true, "script": script_json(&r)})),
                Ok(None) => not_found("script not found"),
                Err(e) => server_err(e),
            }
        }
        Ok(_) => not_found("script not found"),
        Err(e) => server_err(e),
    }
}

/// DELETE /api/scripts/{script_id}?drop_table=false
pub async fn delete(
    State(ctx): State<Arc<Ctx>>,
    headers: HeaderMap,
    Path(sid): Path<String>,
    Query(q): Query<std::collections::HashMap<String, String>>,
    body: OptBody,
) -> (StatusCode, Body<Value>) {
    let b = body.map(|Body(v)| v);
    if !auth::admin_ok(&ctx, &headers, b.as_ref()).await {
        return unauthorized();
    }
    if !schema::valid_script_id(&sid) {
        return bad("invalid script_id");
    }
    let drop = q
        .get("drop_table")
        .map(|s| s == "true" || s == "1")
        .unwrap_or_else(|| {
            body_value(b.as_ref(), "drop_table")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
        });
    if drop {
        let del = sqlx::query("DELETE FROM scripts WHERE script_id = $1")
            .bind(&sid)
            .execute(&ctx.pool)
            .await;
        let drop_t = sqlx::query(&format!("DROP TABLE IF EXISTS sd_{sid}"))
            .execute(&ctx.pool)
            .await;
        ctx.logger
            .log(&sid, None, "warn", &format!("script deleted (table dropped): {sid}"))
            .await;
        match (del, drop_t) {
            (Ok(_), Ok(_)) => ok(json!({"ok": true, "deleted": sid, "dropped": true})),
            (Err(e), _) | (_, Err(e)) => server_err(e),
        }
    } else {
        let res = sqlx::query("UPDATE scripts SET is_active = FALSE, updated_at = NOW() WHERE script_id = $1")
            .bind(&sid)
            .execute(&ctx.pool)
            .await;
        ctx.logger.log(&sid, None, "warn", &format!("script disabled: {sid}")).await;
        match res {
            Ok(r) if r.rows_affected() == 1 => ok(json!({"ok": true, "disabled": sid})),
            Ok(_) => not_found("script not found"),
            Err(e) => server_err(e),
        }
    }
}

/// POST /api/scripts/poke-all — admin, 15s cooldown, bounded concurrency GETs.
pub async fn poke_all(
    State(ctx): State<Arc<Ctx>>,
    headers: HeaderMap,
    body: OptBody,
) -> (StatusCode, Body<Value>) {
    let b = body.map(|Body(v)| v);
    if !auth::admin_ok(&ctx, &headers, b.as_ref()).await {
        return unauthorized();
    }
    let cd = Duration::from_secs(ctx.cfg.poke_cooldown_secs.max(1));
    {
        let mut p = ctx.poke_cd.lock().await;
        if let Some(t) = *p {
            if t.elapsed() < cd {
                let wait = (cd - t.elapsed()).as_secs();
                return conflict(&format!("poke-all cooldown: {wait}s left"));
            }
        }
        *p = Some(Instant::now());
    }
    let rows = sqlx::query(
        "SELECT script_id, CAST(wake_up_urls AS TEXT) AS wake FROM scripts WHERE is_active = TRUE",
    )
    .fetch_all(&ctx.pool)
    .await;
    let mut urls: Vec<String> = Vec::new();
    if let Ok(rows) = rows {
        for r in rows {
            let parsed: Vec<String> = r
                .try_get::<Option<String>, _>("wake")
                .ok()
                .flatten()
                .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
                .unwrap_or_default();
            urls.extend(parsed);
        }
    }
    let http = ctx.http.clone();
    let results = tokio::task::spawn(async move {
        let sem = Arc::new(tokio::sync::Semaphore::new(8));
        let mut jobs = Vec::new();
        for u in urls {
            let permit = sem.clone().acquire_owned().await;
            let h = http.clone();
            jobs.push(tokio::spawn(async move {
                let _p = permit;
                match tokio::time::timeout(Duration::from_secs(5), h.get(&u).send()).await {
                    Ok(Ok(resp)) => resp.status().as_u16(),
                    _ => 0,
                }
            }));
        }
        let mut codes: Vec<u16> = Vec::new();
        for j in jobs {
            if let Ok(c) = j.await {
                codes.push(c);
            }
        }
        codes
    })
    .await
    .unwrap_or_default();
    let okc = results.iter().filter(|c| **c >= 200 && **c < 400).count();
    let errs = results.len() - okc;
    ctx.logger
        .log("system", None, if errs == 0 { "success" } else { "warn" }, &format!(
            "poke-all: {} urls, {okc} ok, {errs} failed",
            results.len()
        ))
        .await;
    ok(json!({
        "ok": true,
        "poked": results.len(),
        "success": okc,
        "errors": errs,
        "statuses": results,
    }))
}
