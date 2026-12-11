//! Responses taken by the responder.

use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use time::OffsetDateTime;

use crate::ids::EventId;

/// A response and its current state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Action {
    /// Event of the alert that caused the action.
    pub alert_event: EventId,
    /// What the action does.
    pub kind: ActionKind,
    /// Current state.
    pub status: ActionStatus,
    /// When the action stops having effect, if it was applied.
    pub expires_at: Option<OffsetDateTime>,
}

/// What an action does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ActionKind {
    /// Block an address in both directions for a bounded time.
    BlockIp {
        /// Address to block.
        address: IpAddr,
        /// Block duration, already capped by `max_block_duration`.
        duration: Duration,
    },
}

/// State of an action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ActionStatus {
    /// Persisted, not yet executed.
    Pending,
    /// In effect.
    Applied,
    /// Recorded in dry-run mode; nothing changed.
    DryRun,
    /// Execution failed.
    Failed,
    /// Reached its expiry.
    Expired,
    /// Removed before expiry.
    Reverted,
}

impl ActionStatus {
    /// Lowercase label used in output and storage.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Applied => "applied",
            Self::DryRun => "dry_run",
            Self::Failed => "failed",
            Self::Expired => "expired",
            Self::Reverted => "reverted",
        }
    }
}

impl fmt::Display for ActionStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
