use std::time::Instant;
use std::time::Duration;

use axum::http::HeaderMap;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use rand::Rng;
use sha2::{Digest, Sha256};
use sqlx::Row;

use crate::Ctx;

type HmacSha256 = Hmac<Sha256>;

pub const ADMIN_SESSION_SECS: u64 = 86400;

#[derive(Clone)]
pub struct AuthInfo {
    pub full_script_id: String,
    pub script_id: String,
    pub token_hash: String,
    pub last_touched: Instant,
}

pub fn sha256_hex(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

pub fn random_token() -> String {
    let mut b = [0u8; 32];
    rand::thread_rng().fill(&mut b);
    URL_SAFE_NO_PAD.encode(b)
}

pub fn rand_suffix() -> String {
    const CS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::thread_rng();
    (0..4).map(|_| CS[rng.gen_range(0..36)] as char).collect()
}

pub fn bearer(headers: &HeaderMap) -> Option<String> {
    headers
        .get("authorization")?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Issue a stateless HMAC-SHA256 signed admin session token.
/// Format: `<base64url(payload)>.<base64url(hmac_sha256(payload, ADMIN_API_KEY))>`
/// Payload: `exp=<unix_secs>&jti=<random_hex>`
pub fn new_admin_session(ctx: &Ctx) -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let exp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + ADMIN_SESSION_SECS;
    let jti = hex::encode(rand::thread_rng().gen::<[u8; 8]>());
    let payload = format!("exp={}&jti={}", exp, jti);
    let payload_b64 = URL_SAFE_NO_PAD.encode(payload.as_bytes());
    let mut mac = HmacSha256::new_from_slice(ctx.cfg.admin_api_key.as_bytes())
        .expect("HMAC key init");
    mac.update(payload_b64.as_bytes());
    let sig = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    format!("{}.{}", payload_b64, sig)
}

fn verify_admin_token(ctx: &Ctx, token: &str) -> bool {
    use std::time::{SystemTime, UNIX_EPOCH};
    let parts: Vec<&str> = token.splitn(2, '.').collect();
    if parts.len() != 2 {
        return false;
    }
    let (payload_b64, sig_b64) = (parts[0], parts[1]);
    // Verify HMAC
    let mut mac = match HmacSha256::new_from_slice(ctx.cfg.admin_api_key.as_bytes()) {
        Ok(m) => m,
        Err(_) => return false,
    };
    mac.update(payload_b64.as_bytes());
    let expected_sig = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    // Constant-time compare
    if expected_sig.as_bytes().len() != sig_b64.as_bytes().len() {
        return false;
    }
    let eq = expected_sig
        .as_bytes()
        .iter()
        .zip(sig_b64.as_bytes())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0;
    if !eq {
        return false;
    }
    // Decode payload and check exp
    let payload_bytes = URL_SAFE_NO_PAD.decode(payload_b64).unwrap_or_default();
    let payload_str = String::from_utf8(payload_bytes).unwrap_or_default();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    for part in payload_str.split('&') {
        if let Some(exp_str) = part.strip_prefix("exp=") {
            if let Ok(exp) = exp_str.parse::<u64>() {
                return exp > now;
            }
        }
    }
    false
}

pub async fn admin_ok(ctx: &Ctx, headers: &HeaderMap, body: Option<&serde_json::Value>) -> bool {
    if let Some(tok) = bearer(headers) {
        if verify_admin_token(ctx, &tok) {
            return true;
        }
    }
    if let Some(v) = body {
        if let Some(k) = v.get("admin_api_key").and_then(|x| x.as_str()) {
            if k == ctx.cfg.admin_api_key {
                return true;
            }
        }
        // Also accept raw admin token in body for backward compat
        if let Some(tok) = v.get("token").and_then(|x| x.as_str()) {
            if verify_admin_token(ctx, tok) {
                return true;
            }
        }
    }
    false
}

pub fn admin_key_direct(ctx: &Ctx, headers: &HeaderMap) -> bool {
    bearer(headers)
        .map(|t| t == ctx.cfg.admin_api_key)
        .unwrap_or(false)
}

pub async fn worker_auth(
    ctx: &Ctx,
    headers: &HeaderMap,
    body: Option<&serde_json::Value>,
) -> Option<AuthInfo> {
    let tok = bearer(headers).or_else(|| {
        body.and_then(|v| {
            v.get("token").and_then(|t| t.as_str()).map(|s| s.to_string())
        })
    })?;
    let h = sha256_hex(&tok);
    {
        let mut cache = ctx.auth_cache.lock().await;
        if let Some(info) = cache.get_mut(&h) {
            let should_touch = info.last_touched.elapsed() >= Duration::from_secs(60);
            if should_touch {
                info.last_touched = Instant::now();
            }
            let out = info.clone();
            drop(cache);
            if should_touch {
                touch_last_seen(ctx, &h).await;
            }
            return Some(out);
        }
    }
    let row = sqlx::query(
        "SELECT full_script_id, script_id FROM auth WHERE token_hash = $1",
    )
    .bind(&h)
    .fetch_optional(&ctx.pool)
    .await
    .ok()??;
    let info = AuthInfo {
        full_script_id: row.try_get::<String, _>("full_script_id").ok()?,
        script_id: row.try_get::<String, _>("script_id").ok()?,
        token_hash: h.clone(),
        last_touched: Instant::now(),
    };
    ctx.auth_cache.lock().await.insert(h.clone(), info.clone());
    touch_last_seen(ctx, &h).await;
    Some(info)
}

/// Throttled last_seen_at update — at most once per 60 s per token.
async fn touch_last_seen(ctx: &Ctx, hash: &str) {
    let _ = sqlx::query(
        "UPDATE auth SET last_seen_at = NOW() WHERE token_hash = $1 \
         AND (last_seen_at IS NULL OR last_seen_at < NOW() - INTERVAL '60 seconds')",
    )
    .bind(hash)
    .execute(&ctx.pool)
    .await;
}

pub async fn evict_auth(ctx: &Ctx, hash: &str, _full_script_id: &str) {
    ctx.auth_cache.lock().await.remove(hash);
    ctx.hub.signal_revoked(hash);
}

pub async fn issue_ws_ticket(ctx: &Ctx) -> String {
    let t = random_token();
    ctx.tickets
        .lock()
        .await
        .insert(t.clone(), Instant::now() + Duration::from_secs(30));
    t
}

pub async fn consume_ws_ticket(ctx: &Ctx, ticket: &str) -> bool {
    let mut t = ctx.tickets.lock().await;
    let now = Instant::now();
    t.retain(|_, exp| *exp > now);
    match t.remove(ticket) {
        Some(exp) => exp > now,
        None => false,
    }
}
