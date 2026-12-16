//! Integration tests of `otea.db` (FR-1.17, FR-1.18, AC-1.13).
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::borrow::Cow;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use otea_core::canonical::DecodeError;
use otea_core::{
    BreakReason, Event, EventKind, EventStore, HostId, Severity, Source, SystemEvent, VerifyReport,
};
use otea_store::{EVENTS_DB, SqliteEventStore, StoreError, verify_path};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePool};
use time::OffsetDateTime;
use uuid::Uuid;

fn data_dir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn event(n: u64) -> Event {
    let time =
        OffsetDateTime::from_unix_timestamp(1_767_225_600 + i64::try_from(n).unwrap()).unwrap();
    let mut e = Event::new(
        time,
        HostId::from_uuid(Uuid::from_u128(7)),
        Severity::Warning,
        Source::System,
        EventKind::System(SystemEvent::ActivityEvicted {
            count: n,
            oldest: time,
            newest: time,
        }),
    );
    e.untrusted
        .insert("command_line", b"curl 192.0.2.1")
        .unwrap();
    e
}

async fn filled(name: &str, count: u64) -> PathBuf {
    let dir = data_dir(name);
    let store = SqliteEventStore::open(&dir).await.unwrap();
    for n in 1..=count {
        assert_eq!(store.append(&event(n)).await.unwrap().seq, n);
    }
    store.close().await;
    dir
}

/// Runs one statement the way an operator with `sqlite3` would.
async fn tamper(dir: &Path, sql: &'static str) {
    let pool = SqlitePool::connect_with(SqliteConnectOptions::new().filename(dir.join(EVENTS_DB)))
        .await
        .unwrap();
    sqlx::query(sql).execute(&pool).await.unwrap();
    pool.close().await;
}

#[tokio::test]
async fn appended_events_verify_and_survive_reopen() {
    let dir = filled("reopen", 3).await;
    let store = SqliteEventStore::open(&dir).await.unwrap();
    let head = store.head().await.unwrap().unwrap();
    assert_eq!(head.seq, 3);
    assert_eq!(store.append(&event(4)).await.unwrap().seq, 4);
    assert_eq!(
        store.verify().await.unwrap(),
        VerifyReport::Intact { events: 4 }
    );
    store.close().await;
    assert_eq!(
        verify_path(&dir).await.unwrap(),
        VerifyReport::Intact { events: 4 }
    );
}

#[tokio::test]
async fn empty_store_has_no_head_and_verifies() {
    let dir = data_dir("empty");
    let store = SqliteEventStore::open(&dir).await.unwrap();
    assert_eq!(store.head().await.unwrap(), None);
    assert_eq!(
        store.verify().await.unwrap(),
        VerifyReport::Intact { events: 0 }
    );
    store.close().await;
}

/// AC-1.13: one edited row is reported at its sequence number.
#[tokio::test]
async fn edited_body_reports_first_broken_seq() {
    let dir = filled("edit_body", 5).await;
    tamper(
        &dir,
        "UPDATE events SET body = CAST(body || x'00' AS BLOB) WHERE seq = 3",
    )
    .await;
    assert_eq!(
        verify_path(&dir).await.unwrap(),
        VerifyReport::Broken {
            seq: 3,
            reason: BreakReason::HashMismatch
        }
    );
}

#[tokio::test]
async fn edited_index_column_is_reported() {
    let dir = filled("edit_index", 3).await;
    tamper(&dir, "UPDATE events SET severity = 1 WHERE seq = 2").await;
    assert_eq!(
        verify_path(&dir).await.unwrap(),
        VerifyReport::Broken {
            seq: 2,
            reason: BreakReason::IndexMismatch("severity")
        }
    );
}

#[tokio::test]
async fn deleted_row_is_reported_as_gap() {
    let dir = filled("delete_row", 4).await;
    tamper(&dir, "DELETE FROM events WHERE seq = 2").await;
    assert_eq!(
        verify_path(&dir).await.unwrap(),
        VerifyReport::Broken {
            seq: 3,
            reason: BreakReason::SeqGap { expected: 2 }
        }
    );
}

#[tokio::test]
async fn replaced_genesis_breaks_the_first_event() {
    let dir = filled("genesis", 2).await;
    tamper(&dir, "UPDATE chain_meta SET genesis = zeroblob(32)").await;
    assert_eq!(
        verify_path(&dir).await.unwrap(),
        VerifyReport::Broken {
            seq: 1,
            reason: BreakReason::PrevHashMismatch
        }
    );
}

#[tokio::test]
async fn missing_metadata_is_reported() {
    let dir = filled("meta", 1).await;
    tamper(&dir, "DELETE FROM chain_meta").await;
    assert_eq!(
        verify_path(&dir).await.unwrap(),
        VerifyReport::Broken {
            seq: 0,
            reason: BreakReason::Meta
        }
    );
}

#[tokio::test]
async fn verify_path_fails_without_database() {
    assert!(verify_path(&data_dir("missing")).await.is_err());
}

/// NFR-1.8: the database and its WAL files are private to the owner.
#[tokio::test]
async fn database_files_are_mode_0600() {
    let dir = data_dir("modes");
    let store = SqliteEventStore::open(&dir).await.unwrap();
    store.append(&event(1)).await.unwrap();
    for name in [EVENTS_DB, "otea.db-wal", "otea.db-shm"] {
        let mode = std::fs::metadata(dir.join(name))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "{name}");
    }
    store.close().await;
}

#[tokio::test]
async fn existing_database_with_loose_mode_is_tightened() {
    let dir = filled("loose", 1).await;
    let db = dir.join(EVENTS_DB);
    std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o644)).unwrap();
    let store = SqliteEventStore::open(&dir).await.unwrap();
    let mode = std::fs::metadata(&db).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    store.close().await;
}

/// A producer bug must fail at append, not look like tampering at verify.
#[tokio::test]
async fn append_rejects_events_the_decoder_rejects() {
    let dir = data_dir("invalid_event");
    let store = SqliteEventStore::open(&dir).await.unwrap();
    let mut bad = event(1);
    bad.kind = EventKind::System(SystemEvent::ProbesActive {
        probes: vec![Cow::Borrowed("Bad Name")],
    });
    assert!(matches!(
        store.append(&bad).await,
        Err(StoreError::InvalidEvent(_))
    ));
    assert_eq!(store.head().await.unwrap(), None);
    assert_eq!(store.append(&event(2)).await.unwrap().seq, 1);
    store.close().await;
}

#[tokio::test]
async fn added_schema_objects_break_the_metadata() {
    for (name, sql) in [
        ("schema_view", "CREATE VIEW v AS SELECT seq FROM events"),
        (
            "schema_trigger",
            "CREATE TRIGGER t AFTER INSERT ON events BEGIN SELECT 1; END",
        ),
        ("schema_index", "CREATE INDEX extra ON events (severity)"),
        ("schema_drop", "DROP TABLE chain_meta"),
    ] {
        let dir = filled(name, 2).await;
        tamper(&dir, sql).await;
        assert_eq!(
            verify_path(&dir).await.unwrap(),
            VerifyReport::Broken {
                seq: 0,
                reason: BreakReason::Meta
            },
            "{name}"
        );
    }
}

#[tokio::test]
async fn oversized_body_is_reported_without_loading_it() {
    let dir = filled("oversized", 3).await;
    tamper(
        &dir,
        "PRAGMA ignore_check_constraints = ON;
         UPDATE events SET body = zeroblob(200000) WHERE seq = 2",
    )
    .await;
    assert_eq!(
        verify_path(&dir).await.unwrap(),
        VerifyReport::Broken {
            seq: 2,
            reason: BreakReason::Undecodable(DecodeError::TooLong)
        }
    );
}
