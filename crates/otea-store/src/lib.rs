//! Otea storage: the SQLite `EventStore` with its hash chain (ADR-0005) and,
//! later, the activity log (ADR-0027). The only crate that contains SQL.
#![forbid(unsafe_code)]

mod events;
mod schema;
#[cfg(feature = "test-support")]
pub mod test_support;

pub use events::{EVENTS_DB, SqliteEventStore, verify_path};

/// Error from the storage layer.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// `data_dir` is not a directory owned by this process and closed to others.
    #[error("unsafe data directory {}: {reason}", path.display())]
    UnsafeDataDir {
        /// The configured `data_dir`.
        path: std::path::PathBuf,
        /// Why it was refused.
        reason: String,
    },
    /// The database file could not be created or opened.
    #[error("database file: {0}")]
    Io(#[from] std::io::Error),
    /// SQLite returned an error.
    #[error("database: {0}")]
    Db(#[from] sqlx::Error),
    /// The schema could not be applied.
    #[error("schema migration: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),
    /// The genesis value could not be generated.
    #[error("random genesis: {0}")]
    Random(getrandom::Error),
    /// The event cannot be stored: its canonical encoding does not decode.
    #[error("event rejected: {0}")]
    InvalidEvent(otea_core::canonical::DecodeError),
    /// Stored chain state is invalid; `verify` reports where.
    #[error("stored chain state is invalid: {0}")]
    Corrupt(&'static str),
}
