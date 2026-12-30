use std::env;

#[derive(Clone)]
pub struct Config {
    pub database_url: String,
    pub admin_api_key: String,
    pub port: u16,
    pub be_ready_after_secs: i64,
    pub be_ready_cooldown_secs: i64,
    pub poke_cooldown_secs: u64,
    pub task_lease_secs: i64,
    pub log_flush_ms: u64,
    pub log_flush_batch: usize,
}

fn envs(key: &str, default: &str) -> String {
    env::var(key).unwrap_or_else(|_| default.to_string())
}

impl Config {
    pub fn from_env() -> Self {
        Self {
            database_url: env::var("DATABASE_URL").unwrap_or_default(),
            admin_api_key: env::var("ADMIN_API_KEY").unwrap_or_default(),
            port: envs("PORT", "8080").parse().unwrap_or(8080),
            be_ready_after_secs: envs("BE_READY_AFTER_SECS", "60").parse().unwrap_or(60),
            be_ready_cooldown_secs: envs("BE_READY_COOLDOWN_SECS", "300")
                .parse()
                .unwrap_or(300),
            poke_cooldown_secs: envs("POKE_COOLDOWN_SECS", "15").parse().unwrap_or(15),
            task_lease_secs: envs("TASK_LEASE_SECS", "600").parse().unwrap_or(600),
            log_flush_ms: envs("LOG_FLUSH_MS", "1500").parse().unwrap_or(1500),
            log_flush_batch: envs("LOG_FLUSH_BATCH", "20").parse().unwrap_or(20),
        }
    }
}
