use std::time::Duration;

use sqlx::postgres::PgPoolOptions;

use crate::config::Config;

/// Connect a bounded Postgres (TiDB Cloud pg gateway) pool with rustls TLS
/// and apply the core schema.
pub async fn connect(cfg: &Config) -> Result<sqlx::PgPool, String> {
    if cfg.database_url.is_empty() {
        return Err("DATABASE_URL is not set".into());
    }
    let pool = PgPoolOptions::new()
        .max_connections(6)
        .min_connections(1)
        .acquire_timeout(Duration::from_secs(10))
        .max_lifetime(Duration::from_secs(240))
        .connect(&cfg.database_url)
        .await
        .map_err(|e| format!("db connect failed: {e}"))?;
    apply_schema(&pool)
        .await
        .map_err(|e| format!("schema init failed: {e}"))?;
    Ok(pool)
}

/// Execute each statement of migrations/001_init.sql (split on ';').
/// Also upgrades legacy `scripts` / `auth` tables that were created before `id` was added.
async fn apply_schema(pool: &sqlx::PgPool) -> Result<(), sqlx::Error> {
    upgrade_legacy_id(pool, "scripts", "script_id").await?;
    upgrade_legacy_id(pool, "auth", "full_script_id").await?;

    let sql = include_str!("../migrations/001_init.sql");
    for stmt in sql.split(';') {
        let stmt = stmt.trim();
        if stmt.is_empty() {
            continue;
        }
        sqlx::query(stmt).execute(pool).await?;
    }

    // Add idempotency_key column if not present (upgrade existing DBs)
    sqlx::query(
        "ALTER TABLE worklog ADD COLUMN IF NOT EXISTS idempotency_key VARCHAR(64) NULL",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_wl_idempotency \
         ON worklog (idempotency_key) WHERE idempotency_key IS NOT NULL",
    )
    .execute(pool)
    .await?;

    Ok(())
}

/// If `table` exists without an `id` column:
/// - empty table: DROP so 001_init.sql recreates it with `id PRIMARY KEY`.
/// - non-empty table: ADD `id VARCHAR(36)`, backfill UUIDs, enforce NOT NULL + UNIQUE index.
async fn upgrade_legacy_id(
    pool: &sqlx::PgPool,
    table: &str,
    natural_key: &str,
) -> Result<(), sqlx::Error> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (\
            SELECT 1 FROM information_schema.tables \
            WHERE table_schema = current_schema() AND table_name = $1\
        )",
    )
    .bind(table)
    .fetch_one(pool)
    .await?;
    if !exists {
        return Ok(());
    }

    let has_id: bool = sqlx::query_scalar(
        "SELECT EXISTS (\
            SELECT 1 FROM information_schema.columns \
            WHERE table_schema = current_schema() AND table_name = $1 AND column_name = 'id'\
        )",
    )
    .bind(table)
    .fetch_one(pool)
    .await?;
    if has_id {
        return Ok(());
    }

    let count: i64 = sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {table}"))
        .fetch_one(pool)
        .await?;

    if count == 0 {
        eprintln!("schema upgrade: dropping empty legacy table '{table}' to recreate with id PK");
        sqlx::query(&format!("DROP TABLE {table}"))
            .execute(pool)
            .await?;
    } else {
        eprintln!("schema upgrade: adding 'id' column to existing '{table}' ({count} rows)");
        sqlx::query(&format!("ALTER TABLE {table} ADD COLUMN id VARCHAR(36)"))
            .execute(pool)
            .await?;
        let keys: Vec<String> =
            sqlx::query_scalar(&format!("SELECT {natural_key} FROM {table} WHERE id IS NULL"))
                .fetch_all(pool)
                .await?;
        for k in keys {
            let new_id = uuid::Uuid::new_v4().to_string();
            sqlx::query(&format!("UPDATE {table} SET id = $1 WHERE {natural_key} = $2"))
                .bind(&new_id)
                .bind(&k)
                .execute(pool)
                .await?;
        }
        let _ = sqlx::query(&format!("ALTER TABLE {table} ALTER COLUMN id SET NOT NULL"))
            .execute(pool)
            .await;
        sqlx::query(&format!(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_{table}_id_uniq ON {table} (id)"
        ))
        .execute(pool)
        .await?;
    }
    Ok(())
}
