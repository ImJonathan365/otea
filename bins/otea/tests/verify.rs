//! `otea verify` end to end: output and exit codes (FR-1.18, FR-1.20, AC-1.13).
#![allow(clippy::unwrap_used)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use otea_core::{Event, EventKind, EventStore, HostId, Severity, Source, SystemEvent};
use otea_store::SqliteEventStore;
use otea_store::test_support::tamper;
use time::OffsetDateTime;
use uuid::Uuid;

fn work_dir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("otea-cli")
        .join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("data")).unwrap();
    std::fs::write(
        dir.join("otea.toml"),
        format!("[general]\ndata_dir = \"{}\"\n", dir.join("data").display()),
    )
    .unwrap();
    set_mode(&dir.join("otea.toml"), 0o600);
    dir
}

fn event(n: i64) -> Event {
    let time = OffsetDateTime::from_unix_timestamp(1_767_225_600 + n).unwrap();
    Event::new(
        time,
        HostId::from_uuid(Uuid::from_u128(7)),
        Severity::Warning,
        Source::System,
        EventKind::System(SystemEvent::ActivityEvicted {
            count: 1,
            oldest: time,
            newest: time,
        }),
    )
}

async fn fill(dir: &Path, count: i64) {
    let store = SqliteEventStore::open(&dir.join("data")).await.unwrap();
    for n in 1..=count {
        store.append(&event(n)).await.unwrap();
    }
    store.close().await;
}

fn otea_verify(config: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_otea"))
        .arg("verify")
        .arg("--config")
        .arg(config)
        .output()
        .unwrap()
}

fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

#[tokio::test]
async fn intact_chain_prints_ok_and_exits_zero() {
    let dir = work_dir("intact");
    fill(&dir, 3).await;
    let out = otea_verify(&dir.join("otea.toml"));
    assert_eq!(stdout(&out), "ok: 3 events\n");
    assert_eq!(out.status.code(), Some(0));
}

/// AC-1.13: an edited row is reported with its sequence number.
#[tokio::test]
async fn edited_event_prints_broken_seq_and_exits_one() {
    let dir = work_dir("edited");
    fill(&dir, 3).await;
    tamper(
        &dir.join("data"),
        "UPDATE events SET severity = 1 WHERE seq = 2",
    )
    .await
    .unwrap();
    let out = otea_verify(&dir.join("otea.toml"));
    assert!(
        stdout(&out).starts_with("chain broken at seq 2: "),
        "{}",
        stdout(&out)
    );
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn missing_database_exits_two() {
    let dir = work_dir("missing");
    let out = otea_verify(&dir.join("otea.toml"));
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
}

#[test]
fn invalid_config_exits_two() {
    let dir = work_dir("invalid");
    std::fs::write(dir.join("otea.toml"), "[general]\nunknown_key = 1\n").unwrap();
    let out = otea_verify(&dir.join("otea.toml"));
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown_key"));
}

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// NFR-1.8: a config others can write is refused before it is parsed.
#[tokio::test]
async fn group_writable_config_exits_two() {
    let dir = work_dir("loose_config");
    fill(&dir, 1).await;
    set_mode(&dir.join("otea.toml"), 0o620);
    let out = otea_verify(&dir.join("otea.toml"));
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("writable by group or others"));
}
