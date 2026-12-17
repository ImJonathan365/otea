//! Otea core types: events aligned with OCSF, field provenance, alerts,
//! actions, activity records and validated configuration. No I/O.
#![forbid(unsafe_code)]

pub mod action;
pub mod activity;
pub mod alert;
pub mod canonical;
pub mod chain;
pub mod config;
pub mod event;
pub mod ids;
pub mod provenance;
pub mod severity;
pub mod store;

pub use action::{Action, ActionKind, ActionStatus};
pub use activity::{ActivityKey, ActivityRecord};
pub use alert::{Alert, AllowlistMatch, ImplicitSource, SuggestedAction};
pub use event::{Event, EventKind, OcsfClass, ProcessInfo, Source, SystemEvent};
pub use ids::{AttackTechnique, EventId, HostId, IdError, RuleId};
pub use provenance::{EnvelopeError, OutputField, TrustedPath, Untrusted, UntrustedText};
pub use severity::Severity;
pub use store::{Appended, BreakReason, EventStore, IndexColumns, VerifyReport};
