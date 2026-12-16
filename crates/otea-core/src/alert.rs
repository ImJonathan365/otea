//! Alerts raised by the rules engine.

use std::net::IpAddr;

use crate::ids::{AttackTechnique, EventId, RuleId};
use crate::severity::Severity;

/// A rule match: what fired, how severe, and which events contributed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alert {
    /// Rule that fired.
    pub rule_id: RuleId,
    /// Severity declared by the rule.
    pub severity: Severity,
    /// ATT&CK technique declared by the rule.
    pub technique: AttackTechnique,
    /// Rule-authored summary; never contains event text.
    pub summary: String,
    /// Events that satisfied the condition; producers keep at most
    /// [`crate::canonical::MAX_CONTRIBUTING_EVENTS`] or the store rejects the alert.
    pub contributing_events: Vec<EventId>,
    /// Response the rule proposes.
    pub suggested_action: SuggestedAction,
    /// Set when the subject address is allowlisted and no block is attempted.
    pub allowlisted: Option<AllowlistMatch>,
}

/// Response proposed by a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SuggestedAction {
    /// Alert only.
    None,
    /// Block the address in both directions (FR-1.13).
    BlockIp {
        /// Address to block.
        address: IpAddr,
    },
}

/// Why an address was not blocked (FR-1.14).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllowlistMatch {
    /// Listed by the operator in `allowlist.addresses`.
    Operator,
    /// Implicit entry.
    Implicit(ImplicitSource),
}

/// Origin of an implicit allowlist entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImplicitSource {
    /// `127.0.0.0/8` or `::1`.
    Loopback,
    /// DNS server from the resolver configuration.
    Resolver,
}

impl AllowlistMatch {
    /// Label shown in alert lines: `allowlisted` or `allowlisted (implicit)`.
    pub fn label(self) -> &'static str {
        match self {
            Self::Operator => "allowlisted",
            Self::Implicit(_) => "allowlisted (implicit)",
        }
    }
}
