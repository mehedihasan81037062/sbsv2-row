mod auth;
mod config;
mod db;
mod logger;
mod routes;
mod schema;
mod watcher;
mod worklog_cache;
mod ws;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use axum::routing::{delete, get, patch, post};
use axum::Router;
use tokio::sync::Mutex;

pub struct Ctx {
    pub cfg: config::Config,
    pub pool: sqlx::PgPool,
    pub hub: ws::Hub,
    pub logger: logger::Logger,
    pub tickets: Mutex<HashMap<String, Instant>>,
    pub auth_cache: Mutex<HashMap<String, auth::AuthInfo>>,
    pub poke_cd: Mutex<Option<Instant>>,
    pub ready_map: Mutex<HashMap<String, Instant>>,
    pub has_pending: std::sync::atomic::AtomicBool,
    pub worklog_inserts: std::sync::atomic::AtomicUsize,
    pub http: reqwest::Client,
    pub worklog_cache: tokio::sync::RwLock<worklog_cache::WorklogCache>,
    pub task_notify: std::sync::Arc<tokio::sync::Notify>,
}

#[tokio::main]
async fn main() {
    // Load .env if present (local dev); silently ignored in production.
    let _ = dotenvy::dotenv();
    let cfg = config::Config::from_env();
    let pool = match db::connect(&cfg).await {
        Ok(p) => p,
        Err(e) => {
            eprintln!("startup failed: {e}");
            std::process::exit(1);
        }
    };
    let hub = ws::Hub::new();
    let logger = logger::Logger::new(hub.terminal.clone());
    let http = reqwest::Client::builder()
        .pool_max_idle_per_host(4)
        .build()
        .expect("reqwest client");

    // Hydrate worklog cache from Postgres on startup
    let wc = {
        let rows = sqlx::query(
            "SELECT id, script_id, status, worker, \
             CAST(indata AS TEXT) AS indata, CAST(outdata AS TEXT) AS outdata, \
             error_msg, retry_count, \
             CAST(claimed_at AS TEXT) AS claimed_at, CAST(completed_at AS TEXT) AS completed_at, \
             CAST(created_at AS TEXT) AS created_at, idempotency_key \
             FROM worklog ORDER BY created_at DESC LIMIT 1000",
        )
        .fetch_all(&pool)
        .await
        .unwrap_or_default();
        let mut cache = worklog_cache::WorklogCache::new();
        for r in rows.iter().rev() {
            // insert oldest first so newest end up at back
            use sqlx::Row;
            let task = worklog_cache::WorklogTask {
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
                completed_at: r
                    .try_get::<Option<String>, _>("completed_at")
                    .ok()
                    .flatten(),
                created_at: r
                    .try_get::<Option<String>, _>("created_at")
                    .ok()
                    .flatten(),
                idempotency_key: r.try_get("idempotency_key").ok().flatten(),
            };
            cache.upsert(task);
        }
        cache
    };

    let ctx = Arc::new(Ctx {
        cfg: cfg.clone(),
        pool,
        hub,
        logger,
        tickets: Mutex::new(HashMap::new()),
        auth_cache: Mutex::new(HashMap::new()),
        poke_cd: Mutex::new(None),
        ready_map: Mutex::new(HashMap::new()),
        has_pending: std::sync::atomic::AtomicBool::new(true),
        worklog_inserts: std::sync::atomic::AtomicUsize::new(0),
        http,
        worklog_cache: tokio::sync::RwLock::new(wc),
        task_notify: std::sync::Arc::new(tokio::sync::Notify::new()),
    });

    // Background tasks
    let (w1, w2, w3) = (ctx.clone(), ctx.clone(), ctx.clone());
    tokio::spawn(async move { watcher::run_ready_watcher(w1).await });
    tokio::spawn(async move { watcher::run_lease_reclaimer(w2).await });
    tokio::spawn(async move { watcher::run_ttl_sweeper(w3).await });

    let api = Router::new()
        .route("/health", get(routes::health))
        .route("/live", get(routes::live))
        // auth & tokens
        .route("/auth/admin/login", post(routes::auth::login))
        .route("/auth/reg", post(routes::auth::register))
        .route("/auth/tokens", get(routes::auth::list_tokens))
        .route("/auth/tokens/{full_script_id}", delete(routes::auth::delete_token))
        .route("/ws/ticket", post(routes::auth::ws_ticket))
        // worklog
        .route("/worklog", get(routes::worklog::list).post(routes::worklog::create))
        .route("/worklog", delete(routes::worklog::reset))
        .route("/task/new", post(routes::worklog::task_new))
        .route(
            "/task/{task_id}",
            get(routes::worklog::task_status).post(routes::worklog::task_status),
        )
        .route("/get-task", post(routes::worklog::get_task))
        .route("/get-next-task", post(routes::worklog::get_next_task))
        .route("/task-complete", post(routes::worklog::complete))
        .route("/task-fail", post(routes::worklog::fail))
        // terminal
        .route("/terminal/all", get(routes::terminal::all))
        .route("/terminal/new", post(routes::terminal::new))
        .route("/terminal/clear", delete(routes::terminal::clear))
        // scripts registry
        .route("/scripts", get(routes::scripts::list).post(routes::scripts::create))
        .route("/scripts/poke-all", post(routes::scripts::poke_all))
        .route(
            "/scripts/{script_id}",
            get(routes::scripts::get_one)
                .patch(routes::scripts::patch)
                .delete(routes::scripts::delete),
        )
        // dynamic data CRUD
        .route("/data/{script_id}/new", post(routes::data::create_row))
        .route("/data/{script_id}/find", post(routes::data::find))
        .route(
            "/data/{script_id}/{data_id}",
            patch(routes::data::patch_row).delete(routes::data::delete_row),
        )
        .with_state(ctx.clone());

    let cors = tower_http::cors::CorsLayer::permissive();

    let app = Router::new()
        .nest("/api", api)
        .route("/ws/worklog", get(ws::worklog_socket))
        .route("/ws/terminal", get(ws::terminal_socket))
        .layer(cors)
        .with_state(ctx.clone());

    let addr = format!("0.0.0.0:{}", cfg.port);
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .expect("bind failed");
    eprintln!("SBS v2 hub listening on {addr}");
    axum::serve(listener, app).await.expect("server error");
}
