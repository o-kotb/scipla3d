//! Database pool and schema migrations.

use anyhow::{Context, Result};
use sqlx::postgres::{PgConnectOptions, PgPool, PgPoolOptions};
use std::str::FromStr;

use crate::config::DatabaseConfig;

/// Migrations are compiled into the binary, so deploying is copying one
/// file — no `migrations/` directory needs to travel to the Pi, and the
/// schema can never drift from the code that queries it.
static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// Connect, then bring the schema up to date.
pub async fn connect(cfg: &DatabaseConfig) -> Result<PgPool> {
    let options = PgConnectOptions::from_str(&cfg.url).context(
        "database.url is not a valid PostgreSQL connection string \
         (remember to percent-encode '#' as %23 in passwords)",
    )?;

    let pool = PgPoolOptions::new()
        .max_connections(cfg.max_connections)
        .connect_with(options)
        .await
        .context("could not connect to PostgreSQL")?;

    MIGRATOR
        .run(&pool)
        .await
        .context("could not apply database migrations")?;

    Ok(pool)
}
