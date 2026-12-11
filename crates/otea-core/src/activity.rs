//! Aggregated observations stored in the activity log (ADR-0027).

use std::net::SocketAddr;

use time::OffsetDateTime;

use crate::provenance::{TrustedPath, Untrusted};

/// Aggregation key of an activity record (FR-1.26).
///
/// The container part of the key arrives with container awareness (ADR-0025).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ActivityKey {
    /// Process execution.
    Exec {
        /// Executable path.
        exe: TrustedPath,
        /// Parent executable path, when known.
        parent_exe: Option<TrustedPath>,
        /// Real UID.
        uid: u32,
    },
    /// Outbound connection attempt.
    Connect {
        /// Executable path.
        exe: TrustedPath,
        /// Real UID.
        uid: u32,
        /// Destination address and port.
        destination: SocketAddr,
    },
}

/// Observations with the same key within the aggregation window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivityRecord {
    /// Aggregation key.
    pub key: ActivityKey,
    /// Number of observations folded into this record.
    pub count: u64,
    /// Time of the first observation.
    pub first_seen: OffsetDateTime,
    /// Time of the last observation.
    pub last_seen: OffsetDateTime,
    /// Untrusted text of the first observation.
    pub untrusted: Untrusted,
}
