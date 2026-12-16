//! The single event type (ADR-0010), aligned with OCSF (ADR-0018).

use std::borrow::Cow;
use std::net::SocketAddr;

use time::OffsetDateTime;

use crate::action::Action;
use crate::alert::Alert;
use crate::ids::{EventId, HostId};
use crate::provenance::{TrustedPath, Untrusted};
use crate::severity::Severity;

/// A normalized observation or record of something Otea did.
///
/// Chain fields (`seq`, `prev_hash`, `hash`) live in the stored record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// Time-ordered identifier.
    pub id: EventId,
    /// Time of the observation, UTC.
    pub time: OffsetDateTime,
    /// Host that produced the event.
    pub host_id: HostId,
    /// Severity.
    pub severity: Severity,
    /// Module that produced the event.
    pub source: Source,
    /// Typed content; trusted values only.
    pub kind: EventKind,
    /// Attacker-controlled text, sanitized (ADR-0021).
    pub untrusted: Untrusted,
}

impl Event {
    /// Creates an event with an id derived from `time` and an empty envelope; `time` is converted to UTC.
    pub fn new(
        time: OffsetDateTime,
        host_id: HostId,
        severity: Severity,
        source: Source,
        kind: EventKind,
    ) -> Self {
        Self {
            id: EventId::from_time(time),
            time: time.to_offset(time::UtcOffset::UTC),
            host_id,
            severity,
            source,
            kind,
            untrusted: Untrusted::new(),
        }
    }
}

/// Module that produced an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Source {
    /// eBPF probes.
    Ebpf,
    /// Rules engine.
    Rules,
    /// Responder.
    Responder,
    /// The daemon itself.
    System,
}

/// Process fields reported by the kernel.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ProcessInfo {
    /// Process id.
    pub pid: u32,
    /// Parent process id.
    pub ppid: u32,
    /// Real UID.
    pub uid: u32,
    /// Effective UID.
    pub euid: u32,
    /// Real path of the executable.
    pub exe: TrustedPath,
}

/// Typed content of an event.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EventKind {
    /// Successful `execve` (FR-1.2).
    ProcessLaunch {
        /// The new process image.
        process: ProcessInfo,
    },
    /// Effective UID change (FR-1.3).
    PrivilegeChange {
        /// The process, with its new credentials.
        process: ProcessInfo,
        /// Effective UID before the change.
        old_euid: u32,
        /// Effective UID after the change.
        new_euid: u32,
    },
    /// Outbound TCP connection attempt (FR-1.4).
    NetworkOpen {
        /// The connecting process.
        process: ProcessInfo,
        /// Destination address and port.
        destination: SocketAddr,
    },
    /// Rule match.
    Alert(Alert),
    /// Response or response state change.
    Action(Action),
    /// Event about Otea itself.
    System(SystemEvent),
}

/// OCSF class and activity of an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OcsfClass {
    /// OCSF `class_uid`.
    pub class_uid: u32,
    /// OCSF `activity_id` within the class.
    pub activity_id: u8,
}

impl EventKind {
    /// OCSF class and activity of this kind.
    pub fn ocsf(&self) -> OcsfClass {
        let (class_uid, activity_id) = match self {
            Self::ProcessLaunch { .. } => (1007, 1),
            Self::PrivilegeChange { .. } => (1007, 5),
            Self::NetworkOpen { .. } => (4001, 1),
            Self::Alert(_) => (2004, 1),
            Self::Action(_) | Self::System(_) => (0, 0),
        };
        OcsfClass {
            class_uid,
            activity_id,
        }
    }

    /// The process involved, for kinds observed from a process.
    pub fn process(&self) -> Option<&ProcessInfo> {
        match self {
            Self::ProcessLaunch { process }
            | Self::PrivilegeChange { process, .. }
            | Self::NetworkOpen { process, .. } => Some(process),
            Self::Alert(_) | Self::Action(_) | Self::System(_) => None,
        }
    }
}

/// Events about Otea itself.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SystemEvent {
    /// Probes attached at startup (FR-1.5).
    ProbesActive {
        /// Names of the active probes, `[a-z0-9_.]`, 1 to 32 bytes each.
        probes: Vec<Cow<'static, str>>,
    },
    /// A closed activity block and its hash (FR-1.28).
    ActivityBlockSealed {
        /// First record id in the block.
        first_record: u64,
        /// Last record id in the block.
        last_record: u64,
        /// Number of records.
        count: u64,
        /// BLAKE3 hash of the block's canonical serialization.
        hash: [u8; 32],
    },
    /// Records deleted by the size cap before their retention (FR-1.27).
    ActivityEvicted {
        /// Number of deleted records.
        count: u64,
        /// Oldest deleted record time.
        oldest: OffsetDateTime,
        /// Newest deleted record time.
        newest: OffsetDateTime,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alert::SuggestedAction;
    use crate::ids::{AttackTechnique, RuleId};

    fn process() -> ProcessInfo {
        ProcessInfo {
            pid: 42,
            ppid: 1,
            uid: 1000,
            euid: 1000,
            exe: TrustedPath::new(b"/usr/bin/curl".to_vec()).unwrap(),
        }
    }

    #[test]
    fn kinds_map_to_ocsf_classes() {
        let launch = EventKind::ProcessLaunch { process: process() };
        assert_eq!(
            launch.ocsf(),
            OcsfClass {
                class_uid: 1007,
                activity_id: 1
            }
        );
        let setuid = EventKind::PrivilegeChange {
            process: process(),
            old_euid: 1000,
            new_euid: 0,
        };
        assert_eq!(
            setuid.ocsf(),
            OcsfClass {
                class_uid: 1007,
                activity_id: 5
            }
        );
        let open = EventKind::NetworkOpen {
            process: process(),
            destination: "192.0.2.7:443".parse().unwrap(),
        };
        assert_eq!(
            open.ocsf(),
            OcsfClass {
                class_uid: 4001,
                activity_id: 1
            }
        );
        let alert = EventKind::Alert(Alert {
            rule_id: RuleId::parse("exec.from_tmp").unwrap(),
            severity: Severity::Warning,
            technique: AttackTechnique::parse("T1059").unwrap(),
            summary: "binary executed from a temporary directory".into(),
            contributing_events: vec![],
            suggested_action: SuggestedAction::None,
            allowlisted: None,
        });
        assert_eq!(
            alert.ocsf(),
            OcsfClass {
                class_uid: 2004,
                activity_id: 1
            }
        );
        let system = EventKind::System(SystemEvent::ProbesActive {
            probes: vec![Cow::Borrowed("exec")],
        });
        assert_eq!(system.ocsf().class_uid, 0);
        assert!(system.process().is_none());
        assert_eq!(open.process().map(|p| p.pid), Some(42));
    }

    #[test]
    fn new_event_time_is_utc() {
        let local =
            OffsetDateTime::UNIX_EPOCH.to_offset(time::UtcOffset::from_hms(2, 0, 0).unwrap());
        let host = HostId::from_uuid(uuid::Uuid::nil());
        let e = Event::new(
            local,
            host,
            Severity::Info,
            Source::Ebpf,
            EventKind::ProcessLaunch { process: process() },
        );
        assert!(e.time.offset().is_utc());
        assert_eq!(e.time, OffsetDateTime::UNIX_EPOCH);
        assert!(e.untrusted.is_empty());
    }
}
