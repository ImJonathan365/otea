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
    body BLOB NOT NULL CHECK (length(body) <= 131072),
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

/// SQL a schema object must have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ExpectedSql {
    /// Exactly this text.
    Exact(String),
    /// None: SQLite generated the object.
    Null,
    /// Any text: the object belongs to sqlx and `verify` never reads it.
    Any,
}

/// One schema object `verify` expects in `sqlite_schema`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SchemaObject {
    pub(crate) kind: &'static str,
    pub(crate) name: String,
    pub(crate) table: String,
    pub(crate) sql: ExpectedSql,
}

impl SchemaObject {
    fn new(kind: &'static str, name: &str, table: &str, sql: ExpectedSql) -> Self {
        Self {
            kind,
            name: name.to_owned(),
            table: table.to_owned(),
            sql,
        }
    }

    /// True if a `sqlite_schema` row is this object.
    pub(crate) fn matches(&self, kind: &str, name: &str, table: &str, sql: Option<&str>) -> bool {
        let sql_ok = match &self.sql {
            ExpectedSql::Exact(text) => sql == Some(text.as_str()),
            ExpectedSql::Null => sql.is_none(),
            ExpectedSql::Any => true,
        };
        self.kind == kind && self.name == name && self.table == table && sql_ok
    }
}

/// Objects of `otea.db` v1, sorted by name.
pub(crate) fn expected_objects() -> Vec<SchemaObject> {
    let mut objects: Vec<SchemaObject> = V1
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .filter_map(object_of)
        .collect();
    objects.push(SchemaObject::new(
        "index",
        "sqlite_autoindex_events_1",
        "events",
        ExpectedSql::Null,
    ));
    objects.push(SchemaObject::new(
        "table",
        "_sqlx_migrations",
        "_sqlx_migrations",
        ExpectedSql::Any,
    ));
    objects.push(SchemaObject::new(
        "index",
        "sqlite_autoindex__sqlx_migrations_1",
        "_sqlx_migrations",
        ExpectedSql::Null,
    ));
    objects.sort_by(|a, b| a.name.cmp(&b.name));
    objects
}

fn object_of(sql: &str) -> Option<SchemaObject> {
    let mut words = sql.split_whitespace();
    let (create, kind, name) = (words.next()?, words.next()?, words.next()?);
    if create != "CREATE" {
        return None;
    }
    let (kind, table) = match kind {
        "TABLE" => ("table", name),
        "INDEX" => ("index", words.nth(1)?),
        _ => return None,
    };
    Some(SchemaObject::new(
        kind,
        name,
        table,
        ExpectedSql::Exact(sql.to_owned()),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expected_objects_cover_every_v1_statement() {
        let names: Vec<String> = expected_objects().into_iter().map(|o| o.name).collect();
        assert_eq!(
            names,
            [
                "_sqlx_migrations",
                "chain_meta",
                "events",
                "events_time",
                "sqlite_autoindex__sqlx_migrations_1",
                "sqlite_autoindex_events_1",
            ]
        );
    }
}
