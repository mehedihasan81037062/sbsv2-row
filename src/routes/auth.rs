use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json as Body;
use serde_json::{Value, json};
use sqlx::Row;

use crate::{Ctx, auth, schema};
use super::{B, OptBody, Sql, body_value, created, iso_opt, not_found, ok, server_err, unauthorized};

/// POST /api/auth/admin/login
pub async fn login(
    State(ctx): State<Arc<Ctx>>,
    headers: HeaderMap,
    body: OptBody,
) -> (StatusCode, Body<Value>) {
    let b = body.map(|Body(v)| v);
    let key_ok = auth::admin_key_direct(&ctx, &headers)
        || body_value(b.as_ref(), "admin_api_key")
            .and_then(|v| v.as_str().map(|s| s.to_string()))
            .map(|k| k == ctx.cfg.admin_api_key)
            .unwrap_or(false);
    if ctx.cfg.admin_api_key.is_empty() || !key_ok {
        return unauthorized();
    }
    let tok = auth::new_admin_session(&ctx);
    ok(json!({
        "ok": true,
        "admin_token": tok,
        "expires_in": auth::ADMIN_SESSION_SECS,
    }))
}

/// POST /api/auth/reg — admin session or admin_api_key in body.
pub async fn register(
    State(ctx): State<Arc<Ctx>>,
    headers: HeaderMap,
    body: OptBody,
) -> (StatusCode, Body<Value>) {
    let b = body.map(|Body(v)| v);
    if !auth::admin_ok(&ctx, &headers, b.as_ref()).await {
        return unauthorized();
    }
    let Some(script_id) = super::body_str(b.as_ref(), "script_id") else {
        return super::bad("script_id is required");
    };
    if !schema::valid_script_id(&script_id) {
        return super::bad("invalid script_id");
    }
    let label = super::body_str(b.as_ref(), "label").map(|l| l.chars().take(80).collect::<String>());
    let mut last_err = String::from("collision loop exhausted");
    for _ in 0..20 {
        let full = format!("{}-{}", script_id, auth::rand_suffix());
        let exists = sqlx::query("SELECT 1 AS x FROM auth WHERE full_script_id = $1")
            .bind(&full)
            .fetch_optional(&ctx.pool)
            .await;
        if matches!(exists, Ok(Some(_))) {
            continue;
        }
        let row_id = uuid::Uuid::new_v4().to_string();
        let token = auth::random_token();
        let hash = auth::sha256_hex(&token);
        let mut q = Sql::new("INSERT INTO auth (id, full_script_id, script_id, token_hash, label) VALUES (");
        q.bind(B::S(Some(row_id.clone())))
            .frag(", ")
            .bind(B::S(Some(full.clone())))
            .frag(", ")
            .bind(B::S(Some(script_id.clone())))
            .frag(", ")
            .bind(B::S(Some(hash)))
            .frag(", ")
            .bind(B::S(label.clone()))
            .frag(")");
        let res = q.exec(&ctx.pool).await;
        match res {
            Ok(_) => {
                ctx.logger
                    .log(&script_id, None, "info", &format!("worker token registered: {full}"))
                    .await;
                return created(json!({
                    "ok": true,
                    "id": row_id,
                    "script_id": script_id,
                    "full_script_id": full,
                    "token": token,
                }));
            }
            Err(e) => last_err = e.to_string(),
        }
    }
    server_err(last_err)
}

/// GET /api/auth/tokens — admin only.
pub async fn list_tokens(
    State(ctx): State<Arc<Ctx>>,
    headers: HeaderMap,
) -> (StatusCode, Body<Value>) {
    if !auth::admin_ok(&ctx, &headers, None).await {
        return unauthorized();
    }
    let rows = sqlx::query(
        "SELECT id, full_script_id, script_id, label, \
         CAST(last_seen_at AS TEXT) AS last_seen_at, \
         CAST(created_at AS TEXT) AS created_at \
         FROM auth ORDER BY created_at DESC",
    )
    .fetch_all(&ctx.pool)
    .await;
    match rows {
        Ok(rows) => {
            let list: Vec<Value> = rows
                .iter()
                .map(|r| {
                    json!({
                        "id": r.try_get::<String,_>("id").unwrap_or_default(),
                        "full_script_id": r.try_get::<String,_>("full_script_id").unwrap_or_default(),
                        "script_id": r.try_get::<String,_>("script_id").unwrap_or_default(),
                        "label": r.try_get::<Option<String>,_>("label").ok().flatten(),
                        "last_seen_at": iso_opt(r.try_get::<Option<String>,_>("last_seen_at").ok().flatten()),
                        "created_at": iso_opt(r.try_get::<Option<String>,_>("created_at").ok().flatten()),
                    })
                })
                .collect();
            ok(json!({"ok": true, "tokens": list}))
        }
        Err(e) => server_err(e),
    }
}

/// DELETE /api/auth/tokens/{full_script_id} — admin only.
pub async fn delete_token(
    State(ctx): State<Arc<Ctx>>,
    headers: HeaderMap,
    Path(full): Path<String>,
) -> (StatusCode, Body<Value>) {
    if !auth::admin_ok(&ctx, &headers, None).await {
        return unauthorized();
    }
    let row = sqlx::query("SELECT token_hash FROM auth WHERE full_script_id = $1")
        .bind(&full)
        .fetch_optional(&ctx.pool)
        .await;
    let Ok(Some(row)) = row else {
        return not_found("token not found");
    };
    let h: String = row.try_get("token_hash").unwrap_or_default();
    let del = sqlx::query("DELETE FROM auth WHERE full_script_id = $1")
        .bind(&full)
        .execute(&ctx.pool)
        .await;
    match del {
        Ok(_) => {
            auth::evict_auth(&ctx, &h, &full).await;
            ctx.logger
                .log("system", None, "warn", &format!("worker token revoked: {full}"))
                .await;
            ok(json!({"ok": true, "deleted": full}))
        }
        Err(e) => server_err(e),
    }
}

/// POST /api/ws/ticket — admin only, one-time 30s dashboard WS ticket.
pub async fn ws_ticket(
    State(ctx): State<Arc<Ctx>>,
    headers: HeaderMap,
) -> (StatusCode, Body<Value>) {
    if !auth::admin_ok(&ctx, &headers, None).await {
        return unauthorized();
    }
    let t = auth::issue_ws_ticket(&ctx).await;
    ok(json!({"ticket": t}))
}
