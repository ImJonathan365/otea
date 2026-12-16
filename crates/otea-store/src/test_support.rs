//! Helpers for tests in other crates; never enabled in release builds.

use std::path::Path;

use sqlx::sqlite::{SqliteConnectOptions, SqlitePool};

use crate::{EVENTS_DB, StoreError};

/// Runs one SQL statement on `otea.db` in `data_dir`, the way an operator
/// with `sqlite3` would tamper with it.
pub async fn tamper(data_dir: &Path, sql: &'static str) -> Result<(), StoreError> {
    let options = SqliteConnectOptions::new().filename(data_dir.join(EVENTS_DB));
    let pool = SqlitePool::connect_with(options).await?;
    sqlx::query(sql).execute(&pool).await?;
    pool.close().await;
    Ok(())
}
