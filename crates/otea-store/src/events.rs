//! `otea.db`: security events in a BLAKE3 hash chain (ADR-0005, FR-1.17).

use std::io::ErrorKind;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use otea_core::canonical::{DecodeError, MAX_CANONICAL_LEN, decode_canonical};
use otea_core::chain::{ChainHash, ChainVerifier, HASH_LEN, link};
use otea_core::{Appended, BreakReason, Event, EventStore, IndexColumns, VerifyReport};
use sqlx::sqlite::{
    SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions, SqliteRow,
    SqliteSynchronous,
};
use sqlx::{Row, SqliteConnection};
use tokio::sync::Mutex;

use crate::StoreError;
use crate::schema::{CHAIN_FORMAT_VERSION, expected_objects, migrator};

/// File name of the security event database inside `data_dir`.
pub const EVENTS_DB: &str = "otea.db";

const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
const VERIFY_PAGE: i64 = 64;
const PRIVATE_MODE: u32 = 0o600;

/// SQLite implementation of [`EventStore`]; the single writer of `otea.db`.
#[derive(Debug)]
pub struct SqliteEventStore {
    pool: SqlitePool,
    genesis: ChainHash,
    // Serializes appends and caches the head so `seq` never skips or repeats.
    head: Mutex<Option<Appended>>,
}

impl SqliteEventStore {
    /// Opens `otea.db` in `data_dir`, creating it with mode 0600 and a random
    /// genesis value when absent.
    pub async fn open(data_dir: &Path) -> Result<Self, StoreError> {
        check_data_dir(data_dir).await?;
        let path = data_dir.join(EVENTS_DB);
        create_private(&path).await?;
        let options = SqliteConnectOptions::new()
            .filename(&path)
            .create_if_missing(false)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Full)
            .foreign_keys(true)
            .busy_timeout(BUSY_TIMEOUT);
        let pool = SqlitePoolOptions::new()
            .max_connections(2)
            .connect_with(options)
            .await?;
        migrator().run(&pool).await?;
        init_genesis(&pool).await?;
        let mut conn = pool.acquire().await?;
        let genesis = read_genesis(&mut conn)
            .await?
            .ok_or(StoreError::Corrupt("chain metadata"))?;
        let head = read_head(&mut conn).await?;
        drop(conn);
        Ok(Self {
            pool,
            genesis,
            head: Mutex::new(head),
        })
    }

    /// Closes the pool, flushing the WAL.
    pub async fn close(self) {
        self.pool.close().await;
    }
}

impl EventStore for SqliteEventStore {
    type Error = StoreError;

    async fn append(&self, event: &Event) -> Result<Appended, StoreError> {
        let mut head = self.head.lock().await;
        let (prev, seq) = match *head {
            Some(h) => (
                h.hash,
                h.seq
                    .checked_add(1)
                    .ok_or(StoreError::Corrupt("seq overflow"))?,
            ),
            None => (self.genesis, 1),
        };
        let seq_db = i64::try_from(seq).map_err(|_| StoreError::Corrupt("seq overflow"))?;
        let (body, hash) = link(&prev, event);
        // A body the decoder rejects would later look like tampering.
        decode_canonical(&body).map_err(StoreError::InvalidEvent)?;
        let idx = IndexColumns::of(event);
        sqlx::query(
            "INSERT INTO events (seq, event_id, time_ms, severity, class_uid, body, prev_hash, hash)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(seq_db)
        .bind(event.id.as_uuid().as_bytes().as_slice())
        .bind(idx.time_ms)
        .bind(i64::from(idx.severity))
        .bind(i64::from(idx.class_uid))
        .bind(body)
        .bind(prev.as_slice())
        .bind(hash.as_slice())
        .execute(&self.pool)
        .await?;
        let appended = Appended { seq, hash };
        *head = Some(appended);
        Ok(appended)
    }

    async fn head(&self) -> Result<Option<Appended>, StoreError> {
        Ok(*self.head.lock().await)
    }

    async fn verify(&self) -> Result<VerifyReport, StoreError> {
        let mut conn = self.pool.acquire().await?;
        verify_chain(&mut conn).await
    }
}

/// Verifies `otea.db` in `data_dir` read-only, without a running writer.
pub async fn verify_path(data_dir: &Path) -> Result<VerifyReport, StoreError> {
    check_data_dir(data_dir).await?;
    let path: PathBuf = data_dir.join(EVENTS_DB);
    if !tokio::fs::try_exists(&path).await? {
        return Err(StoreError::Io(std::io::Error::new(
            ErrorKind::NotFound,
            format!("{} not found", path.display()),
        )));
    }
    let options = SqliteConnectOptions::new()
        .filename(&path)
        .read_only(true)
        .busy_timeout(BUSY_TIMEOUT)
        // The file may be hostile: never run functions its schema names.
        .pragma("trusted_schema", "OFF")
        .pragma("query_only", "ON");
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await?;
    let mut conn = pool.acquire().await?;
    let report = verify_chain(&mut conn).await;
    drop(conn);
    pool.close().await;
    report
}

/// Creates `path` with mode 0600 if absent; SQLite gives `-wal` and `-shm`
/// the same mode (NFR-1.8). Existing files with a looser mode are tightened.
async fn create_private(path: &Path) -> Result<(), StoreError> {
    let created = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(PRIVATE_MODE)
        .open(path)
        .await;
    match created {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            let mut files = vec![path.to_path_buf()];
            for suffix in ["-wal", "-shm"] {
                let mut name = path.as_os_str().to_owned();
                name.push(suffix);
                files.push(PathBuf::from(name));
            }
            for file in &files {
                tighten_mode(file).await?;
            }
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

/// Refuses a `data_dir` another user owns or others can write: they could
/// plant links or files the store would then trust (T-DAEMON-8, T-DAEMON-9).
async fn check_data_dir(data_dir: &Path) -> Result<(), StoreError> {
    let meta = tokio::fs::metadata(data_dir).await?;
    let mode = meta.permissions().mode() & 0o7777;
    let reason = if !meta.is_dir() {
        Some("not a directory".to_owned())
    } else if meta.uid() != otea_platform::effective_uid() {
        Some(format!("owned by uid {}, not by this process", meta.uid()))
    } else if mode & 0o022 != 0 {
        Some(format!("writable by group or others (mode {mode:o})"))
    } else {
        None
    };
    match reason {
        Some(reason) => Err(StoreError::UnsafeDataDir {
            path: data_dir.to_path_buf(),
            reason,
        }),
        None => Ok(()),
    }
}

/// Tightens a regular file to 0600 through its descriptor, so a link swapped
/// in after the check never redirects the chmod outside `data_dir`.
async fn tighten_mode(path: &Path) -> Result<(), StoreError> {
    let before = match tokio::fs::symlink_metadata(path).await {
        Ok(meta) => meta,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    if !before.file_type().is_file() {
        tracing::warn!(path = %path.display(), "database file is not a regular file, mode left unchanged");
        return Ok(());
    }
    if before.permissions().mode() & 0o777 & !PRIVATE_MODE == 0 {
        return Ok(());
    }
    let file = tokio::fs::OpenOptions::new()
        .read(true)
        .custom_flags(otea_platform::no_follow_open_flags())
        .open(path)
        .await?;
    let opened = file.metadata().await?;
    // A rename can still swap the file: a different inode means the path changed since lstat.
    if opened.dev() != before.dev() || opened.ino() != before.ino() {
        return Err(StoreError::Io(std::io::Error::other(format!(
            "{} changed while its mode was checked",
            path.display()
        ))));
    }
    tracing::warn!(
        path = %path.display(),
        mode = format_args!("{:o}", opened.permissions().mode() & 0o777),
        "database file mode looser than 0600, tightening"
    );
    file.set_permissions(std::fs::Permissions::from_mode(PRIVATE_MODE))
        .await?;
    Ok(())
}

async fn init_genesis(pool: &SqlitePool) -> Result<(), StoreError> {
    let mut genesis = [0u8; HASH_LEN];
    getrandom::fill(&mut genesis).map_err(StoreError::Random)?;
    sqlx::query("INSERT OR IGNORE INTO chain_meta (id, format_version, genesis) VALUES (1, ?, ?)")
        .bind(CHAIN_FORMAT_VERSION)
        .bind(genesis.as_slice())
        .execute(pool)
        .await?;
    Ok(())
}

/// Genesis value, `None` if the metadata row is missing or not version 1.
async fn read_genesis(conn: &mut SqliteConnection) -> Result<Option<ChainHash>, StoreError> {
    let Some(row) = sqlx::query("SELECT format_version, genesis FROM chain_meta WHERE id = 1")
        .fetch_optional(&mut *conn)
        .await?
    else {
        return Ok(None);
    };
    let version: i64 = row.try_get(0)?;
    let genesis: Vec<u8> = row.try_get(1)?;
    if version != CHAIN_FORMAT_VERSION {
        return Ok(None);
    }
    Ok(ChainHash::try_from(genesis.as_slice()).ok())
}

async fn read_head(conn: &mut SqliteConnection) -> Result<Option<Appended>, StoreError> {
    let Some(row) = sqlx::query("SELECT seq, hash FROM events ORDER BY seq DESC LIMIT 1")
        .fetch_optional(&mut *conn)
        .await?
    else {
        return Ok(None);
    };
    let seq: i64 = row.try_get(0)?;
    let hash: Vec<u8> = row.try_get(1)?;
    Ok(Some(Appended {
        seq: u64::try_from(seq).map_err(|_| StoreError::Corrupt("head seq"))?,
        hash: ChainHash::try_from(hash.as_slice()).map_err(|_| StoreError::Corrupt("head hash"))?,
    }))
}

/// Walks the chain in pages inside one read transaction, so the snapshot is
/// consistent and memory stays bounded.
async fn verify_chain(conn: &mut SqliteConnection) -> Result<VerifyReport, StoreError> {
    sqlx::query("BEGIN").execute(&mut *conn).await?;
    let report = walk(conn).await;
    // Ending a read-only transaction cannot lose data; a failure here is moot.
    let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
    report
}

/// True if `sqlite_schema` holds exactly the v1 objects: no views, triggers
/// or altered tables that could change what the chain queries return.
async fn schema_is_v1(conn: &mut SqliteConnection) -> Result<bool, StoreError> {
    let expected = expected_objects();
    // One extra row is enough to tell "too many objects".
    let limit = i64::try_from(expected.len().saturating_add(1)).unwrap_or(i64::MAX);
    let rows =
        sqlx::query("SELECT type, name, tbl_name, sql FROM sqlite_schema ORDER BY name LIMIT ?")
            .bind(limit)
            .fetch_all(&mut *conn)
            .await?;
    if rows.len() != expected.len() {
        return Ok(false);
    }
    for (row, object) in rows.iter().zip(&expected) {
        let kind: String = row.try_get(0)?;
        let name: String = row.try_get(1)?;
        let table: String = row.try_get(2)?;
        let sql: Option<String> = row.try_get(3)?;
        if !object.matches(&kind, &name, &table, sql.as_deref()) {
            return Ok(false);
        }
    }
    Ok(true)
}

async fn walk(conn: &mut SqliteConnection) -> Result<VerifyReport, StoreError> {
    let meta_broken = VerifyReport::Broken {
        seq: 0,
        reason: BreakReason::Meta,
    };
    if !schema_is_v1(conn).await? {
        return Ok(meta_broken);
    }
    let Some(genesis) = read_genesis(conn).await? else {
        return Ok(meta_broken);
    };
    let cap = i64::try_from(MAX_CANONICAL_LEN).unwrap_or(i64::MAX);
    let hash_len = i64::try_from(HASH_LEN).unwrap_or(i64::MAX);
    let mut verifier = ChainVerifier::new(genesis, 1);
    let mut after = i64::MIN;
    loop {
        // Guards keep a hostile file from making verify load large or mistyped values.
        let rows = sqlx::query(
            "SELECT seq,
                    CASE WHEN typeof(event_id) = 'blob' AND length(event_id) = 16 THEN event_id END,
                    time_ms, severity, class_uid,
                    CASE WHEN typeof(body) = 'blob' AND length(body) <= ? THEN body END,
                    CASE WHEN typeof(prev_hash) = 'blob' AND length(prev_hash) = ? THEN prev_hash END,
                    CASE WHEN typeof(hash) = 'blob' AND length(hash) = ? THEN hash END
             FROM events WHERE seq > ? ORDER BY seq LIMIT ?",
        )
        .bind(cap)
        .bind(hash_len)
        .bind(hash_len)
        .bind(after)
        .bind(VERIFY_PAGE)
        .fetch_all(&mut *conn)
        .await?;
        let Some(last) = rows.last() else {
            return Ok(VerifyReport::Intact {
                events: verifier.checked(),
            });
        };
        after = last.try_get(0)?;
        for row in &rows {
            let seq: i64 = row.try_get(0)?;
            if let Err(reason) = check_row(&mut verifier, row) {
                return Ok(VerifyReport::Broken {
                    seq: u64::try_from(seq).unwrap_or(0),
                    reason,
                });
            }
        }
    }
}

fn check_row(verifier: &mut ChainVerifier, row: &SqliteRow) -> Result<(), BreakReason> {
    // STRICT tables guarantee the column types; a failed read means a
    // tampered schema, reported as a mismatch of that column.
    let get_i64 = |i: usize, name| {
        row.try_get::<i64, _>(i)
            .map_err(|_| BreakReason::IndexMismatch(name))
    };
    let get_blob = |i: usize, name| {
        row.try_get::<Vec<u8>, _>(i)
            .map_err(|_| BreakReason::IndexMismatch(name))
    };
    let seq = u64::try_from(get_i64(0, "seq")?).map_err(|_| BreakReason::IndexMismatch("seq"))?;
    // NOT NULL holds on body, so NULL here means the query left out an oversized body.
    let body = row
        .try_get::<Option<Vec<u8>>, _>(5)
        .map_err(|_| BreakReason::IndexMismatch("body"))?
        .ok_or(BreakReason::Undecodable(DecodeError::TooLong))?;
    let event = verifier.check(
        seq,
        &get_blob(6, "prev_hash")?,
        &get_blob(7, "hash")?,
        &body,
    )?;
    if get_blob(1, "event_id")? != event.id.as_uuid().as_bytes() {
        return Err(BreakReason::IndexMismatch("event_id"));
    }
    let expected = IndexColumns::of(&event);
    let stored = IndexColumns {
        time_ms: get_i64(2, "time_ms")?,
        severity: u8::try_from(get_i64(3, "severity")?)
            .map_err(|_| BreakReason::IndexMismatch("severity"))?,
        class_uid: u32::try_from(get_i64(4, "class_uid")?)
            .map_err(|_| BreakReason::IndexMismatch("class_uid"))?,
    };
    match stored.mismatch(&expected) {
        Some(column) => Err(BreakReason::IndexMismatch(column)),
        None => Ok(()),
    }
}
