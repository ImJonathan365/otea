//! Embedded schema migrations of `otea.db`.

use std::borrow::Cow;

use sqlx::SqlSafeStr;
use sqlx::migrate::{Migration, MigrationType, Migrator};

/// Chain format version stored in `chain_meta`.
pub(crate) const CHAIN_FORMAT_VERSION: i64 = 1;

// `body` holds the canonical bytes and is the source of truth; the other
// event columns are indexes that `verify` checks against it.
const V1: &str = "
CREATE TABLE chain_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    format_version INTEGER NOT NULL,
    genesis BLOB NOT NULL CHECK (length(genesis) = 32)
) STRICT;

CREATE TABLE events (
    seq INTEGER PRIMARY KEY CHECK (seq >= 1),
    event_id BLOB NOT NULL UNIQUE CHECK (length(event_id) = 16),
    time_ms INTEGER NOT NULL,
    severity INTEGER NOT NULL,
    class_uid INTEGER NOT NULL,
    body BLOB NOT NULL,
    prev_hash BLOB NOT NULL CHECK (length(prev_hash) = 32),
    hash BLOB NOT NULL CHECK (length(hash) = 32)
) STRICT;

CREATE INDEX events_time ON events (time_ms);
";

/// Migrator with every schema version of `otea.db`.
pub(crate) fn migrator() -> Migrator {
    Migrator::with_migrations(vec![Migration::new(
        1,
        Cow::Borrowed("events and chain metadata"),
        MigrationType::Simple,
        V1.into_sql_str(),
        false,
    )])
}
