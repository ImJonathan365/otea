//! The `EventStore` trait: append-only security event storage with a hash
//! chain (ADR-0005). Implementations live in `otea-store`.

use std::future::Future;

use crate::canonical::DecodeError;
use crate::chain::ChainHash;
use crate::event::Event;

/// Position and hash of an appended event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Appended {
    /// Sequence number, strictly increasing from 1 with no gaps.
    pub seq: u64,
    /// Chain hash of the event.
    pub hash: ChainHash,
}

/// Why the chain is broken at a sequence number.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BreakReason {
    /// The chain metadata (format version, genesis) is missing or invalid.
    #[error("chain metadata missing or invalid")]
    Meta,
    /// The sequence number is not the one expected.
    #[error("expected seq {expected}")]
    SeqGap {
        /// Sequence number the chain expected at this position.
        expected: u64,
    },
    /// The stored previous hash is not the hash of the preceding event.
    #[error("previous hash does not match")]
    PrevHashMismatch,
    /// The stored hash is not the hash of the stored body.
    #[error("hash does not match the stored event")]
    HashMismatch,
    /// The stored body is not a valid canonical encoding.
    #[error("event body is not valid: {0}")]
    Undecodable(DecodeError),
    /// An index column disagrees with the decoded body.
    #[error("column {0} does not match the stored event")]
    IndexMismatch(&'static str),
}

/// Result of a full chain verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyReport {
    /// Every event links correctly.
    Intact {
        /// Number of events checked.
        events: u64,
    },
    /// The first broken event.
    Broken {
        /// Sequence number of the first broken event; 0 when the metadata is.
        seq: u64,
        /// What is wrong.
        reason: BreakReason,
    },
}

/// Append-only storage of security events in a hash chain.
pub trait EventStore: Send + Sync {
    /// Storage error.
    type Error: std::error::Error + Send + Sync + 'static;

    /// Appends `event` at the head of the chain.
    fn append(&self, event: &Event) -> impl Future<Output = Result<Appended, Self::Error>> + Send;

    /// Returns the head of the chain, `None` when it is empty.
    fn head(&self) -> impl Future<Output = Result<Option<Appended>, Self::Error>> + Send;

    /// Recomputes the whole chain and reports the first broken event.
    fn verify(&self) -> impl Future<Output = Result<VerifyReport, Self::Error>> + Send;
}

/// Values a backend stores beside the body to index events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexColumns {
    /// Unix time in milliseconds, floored.
    pub time_ms: i64,
    /// OCSF `severity_id`.
    pub severity: u8,
    /// OCSF `class_uid`.
    pub class_uid: u32,
}

impl IndexColumns {
    /// Index values of `event`.
    pub fn of(event: &Event) -> Self {
        let ms = event.time.unix_timestamp_nanos().div_euclid(1_000_000);
        Self {
            // The `OffsetDateTime` range in milliseconds fits in i64 many times over.
            time_ms: i64::try_from(ms).unwrap_or(if ms < 0 { i64::MIN } else { i64::MAX }),
            severity: event.severity.ocsf_id(),
            class_uid: event.kind.ocsf().class_uid,
        }
    }

    /// Name of the first column that differs from `expected`, if any.
    pub fn mismatch(&self, expected: &Self) -> Option<&'static str> {
        if self.time_ms != expected.time_ms {
            Some("time_ms")
        } else if self.severity != expected.severity {
            Some("severity")
        } else if self.class_uid != expected.class_uid {
            Some("class_uid")
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use time::OffsetDateTime;
    use uuid::Uuid;

    use super::*;
    use crate::event::{EventKind, Source, SystemEvent};
    use crate::ids::HostId;
    use crate::severity::Severity;

    fn event_at(nanos: i128) -> Event {
        Event::new(
            OffsetDateTime::from_unix_timestamp_nanos(nanos).unwrap(),
            HostId::from_uuid(Uuid::from_u128(1)),
            Severity::Critical,
            Source::System,
            EventKind::System(SystemEvent::ActivityEvicted {
                count: 1,
                oldest: OffsetDateTime::UNIX_EPOCH,
                newest: OffsetDateTime::UNIX_EPOCH,
            }),
        )
    }

    #[test]
    fn time_ms_floors_before_epoch() {
        assert_eq!(IndexColumns::of(&event_at(1_500_000)).time_ms, 1);
        assert_eq!(IndexColumns::of(&event_at(-1)).time_ms, -1);
    }

    #[test]
    fn mismatch_names_the_column() {
        let a = IndexColumns::of(&event_at(0));
        assert_eq!(a.mismatch(&a), None);
        let b = IndexColumns { severity: 1, ..a };
        assert_eq!(b.mismatch(&a), Some("severity"));
        assert_eq!(a.severity, 5);
        assert_eq!(a.class_uid, 0);
    }
}
