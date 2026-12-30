use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::json;
use sqlx::Row;

use crate::Ctx;

/// Every 15s (when pending tasks exist; safety check every 5m when idle):
/// fire one GET per be_ready_url of scripts whose oldest pending task is at
/// least BE_READY_AFTER_SECS old, honoring per-script 300s cooldown.
pub async fn run_ready_watcher(ctx: Arc<Ctx>) {
    let after = ctx.cfg.be_ready_after_secs.max(1);
    let cooldown = Duration::from_secs(ctx.cfg.be_ready_cooldown_secs.max(30) as u64);
    let mut iv = tokio::time::interval(Duration::from_secs(15));
    let mut idle_ticks: u32 = 0;
    iv.tick().await;
    loop {
        iv.tick().await;
        if !ctx.has_pending.load(Ordering::Relaxed) {
            idle_ticks += 1;
            if idle_ticks < 20 {
                continue;
            }
        }
        idle_ticks = 0;

        let rows = sqlx::query(
            "SELECT script_id, \
             (MIN(created_at) <= NOW() - ($1 * INTERVAL '1 second')) AS ready \
             FROM worklog WHERE status = 'pending' \
             GROUP BY script_id",
        )
        .bind(after)
        .fetch_all(&ctx.pool)
        .await;
        let Ok(rows) = rows else { continue };

        if rows.is_empty() {
            ctx.has_pending.store(false, Ordering::Relaxed);
            ctx.ready_map.lock().await.clear();
            continue;
        }
        ctx.has_pending.store(true, Ordering::Relaxed);

        let all_pending: Vec<String> = rows
            .iter()
            .filter_map(|r| r.try_get::<String, _>("script_id").ok())
            .collect();
        let ready_ids: Vec<String> = rows
            .iter()
            .filter(|r| r.try_get::<bool, _>("ready").unwrap_or(false))
            .filter_map(|r| r.try_get::<String, _>("script_id").ok())
            .collect();

        ctx.ready_map
            .lock()
            .await
            .retain(|sid, _| all_pending.contains(sid));

        for sid in ready_ids {
            let row = sqlx::query(
                "SELECT CAST(be_ready_urls AS TEXT) AS be, is_active \
                 FROM scripts WHERE script_id = $1",
            )
            .bind(&sid)
            .fetch_optional(&ctx.pool)
            .await;
            let row = match row {
                Ok(Some(r)) => r,
                _ => continue,
            };
            let active: bool = row.try_get("is_active").unwrap_or(false);
            let urls: Vec<String> = row
                .try_get::<Option<String>, _>("be")
                .ok()
                .flatten()
                .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
                .unwrap_or_default();
            if !active || urls.is_empty() {
                continue;
            }
            let now = Instant::now();
            {
                let mut m = ctx.ready_map.lock().await;
                if let Some(t) = m.get(&sid) {
                    if now.duration_since(*t) < cooldown {
                        continue;
                    }
                }
                m.insert(sid.clone(), now);
            }
            let (mut ok_c, mut fail_c) = (0usize, 0usize);
            for u in &urls {
                match tokio::time::timeout(Duration::from_secs(5), ctx.http.get(u).send()).await {
                    Ok(Ok(resp)) if resp.status().is_success() => ok_c += 1,
                    _ => fail_c += 1,
                }
            }
            ctx.logger
                .log(
                    &sid,
                    None,
                    if fail_c == 0 { "success" } else { "warn" },
                    &format!("be_ready fired: {ok_c} ok / {fail_c} failed"),
                )
                .await;
        }
    }
}

/// Every 60s: reclaim `working` tasks whose lease expired.
pub async fn run_lease_reclaimer(ctx: Arc<Ctx>) {
    let lease = ctx.cfg.task_lease_secs.max(30);
    let mut iv = tokio::time::interval(Duration::from_secs(60));
    iv.tick().await;
    loop {
        iv.tick().await;
        // Requeue tasks whose lease expired (up to 3 retries)
        let requeued_rows = sqlx::query(
            &format!(
                "UPDATE worklog SET status = 'pending', worker = NULL, \
                 claimed_at = NULL, retry_count = retry_count + 1 \
                 WHERE status = 'working' \
                 AND claimed_at < NOW() - ($1 * INTERVAL '1 second') \
                 AND retry_count < 3 \
                 RETURNING {}",
                crate::routes::worklog::task_cols_str()
            ),
        )
        .bind(lease)
        .fetch_all(&ctx.pool)
        .await
        .unwrap_or_default();

        let failed_rows = sqlx::query(
            &format!(
                "UPDATE worklog SET status = 'failed', \
                 error_msg = 'worker lease expired', completed_at = NOW() \
                 WHERE status = 'working' \
                 AND claimed_at < NOW() - ($1 * INTERVAL '1 second') \
                 AND retry_count >= 3 \
                 RETURNING {}",
                crate::routes::worklog::task_cols_str()
            ),
        )
        .bind(lease)
        .fetch_all(&ctx.pool)
        .await
        .unwrap_or_default();

        let requeued = requeued_rows.len() as u64;
        let failed = failed_rows.len() as u64;

        // Update cache with reclaimed rows
        if requeued + failed > 0 {
            let mut cache = ctx.worklog_cache.write().await;
            for r in &requeued_rows {
                cache.upsert(crate::routes::worklog::row_to_cache_task_pub(r));
            }
            for r in &failed_rows {
                cache.upsert(crate::routes::worklog::row_to_cache_task_pub(r));
            }
        }

        if requeued > 0 {
            ctx.has_pending.store(true, Ordering::Relaxed);
            ctx.task_notify.notify_waiters();
        }

        if requeued + failed > 0 {
            ctx.hub.broadcast_worklog(
                &json!({"type":"worklog_update","event":"reset","task":null}).to_string(),
            );
            ctx.logger
                .log(
                    "system",
                    None,
                    "warn",
                    &format!("lease reclaim: {requeued} requeued, {failed} failed"),
                )
                .await;
        }
    }
}

/// Every 1h: trim worklog to latest 1000 tasks.
pub async fn run_ttl_sweeper(ctx: Arc<Ctx>) {
    let mut iv = tokio::time::interval(Duration::from_secs(3600)); // hourly
    iv.tick().await;
    loop {
        iv.tick().await;
        let wl = crate::routes::worklog::trim_worklog(&ctx.pool).await;
        if wl > 0 {
            eprintln!("ttl sweep: {wl} worklog rows deleted");
        }
    }
}
