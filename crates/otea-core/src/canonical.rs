//! Canonical binary encoding of events, the input of the hash chain (ADR-0005).
//!
//! Layout v1, a compatibility contract; any change needs a version bump.
//! - Header: version `u8` = 1, event id (16 bytes), time, host id (16 bytes),
//!   severity tag, source tag, kind, envelope.
//! - Integers are big-endian. Times are `i128` Unix nanoseconds, UTC.
//! - Byte strings and lists carry a `u32` length or count, then the items.
//! - Enum variants carry a `u8` tag starting at 1, in declaration order;
//!   optional values use tag 0 for none.
//! - IP: tag 4 + 4 bytes or tag 6 + 16 bytes. Socket: IP, port `u16`, and for
//!   IPv6 flowinfo `u32` and scope id `u32`. Duration: secs `u64`, nanos `u32`.
//! - Envelope field: key, escaped text, truncated `u8` (0 or 1), original
//!   length `u64`.
//!
//! The decoder rejects trailing bytes, out-of-range values, input over
//! [`MAX_CANONICAL_LEN`] and lists over their caps, and revalidates every
//! identifier and text field. Untrusted text is checked for limits and
//! forbidden characters, not for being the exact output of the sanitizer.

use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::time::Duration;

use time::OffsetDateTime;
use uuid::Uuid;

use crate::action::{Action, ActionKind, ActionStatus};
use crate::alert::{Alert, AllowlistMatch, ImplicitSource, SuggestedAction};
use crate::event::{Event, EventKind, ProcessInfo, Source, SystemEvent};
use crate::ids::{AttackTechnique, EventId, HostId, RuleId};
use crate::provenance::{TrustedPath, Untrusted, UntrustedText, is_forbidden, is_valid_key};
use crate::severity::Severity;

/// Version of the canonical encoding produced by [`canonical_bytes`].
pub const CANONICAL_VERSION: u8 = 1;

/// Largest canonical encoding accepted; bounds memory when reading the store.
pub const MAX_CANONICAL_LEN: usize = 128 * 1024;

/// Most contributing event ids an alert may carry.
pub const MAX_CONTRIBUTING_EVENTS: usize = 1024;

/// Most probe names a `ProbesActive` event may carry.
pub const MAX_PROBES: usize = 64;

/// Error returned when bytes are not a valid canonical encoding.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    /// The input ended inside a field.
    #[error("canonical encoding truncated")]
    Truncated,
    /// The version byte is not supported.
    #[error("unsupported canonical encoding version {0}")]
    Version(u8),
    /// A tag byte names no variant.
    #[error("unknown tag {tag} for {field}")]
    Tag {
        /// Field being decoded.
        field: &'static str,
        /// The tag found.
        tag: u8,
    },
    /// A field has a value its type does not allow.
    #[error("invalid value for {0}")]
    Invalid(&'static str),
    /// Bytes remain after the last field.
    #[error("trailing bytes after canonical encoding")]
    Trailing,
    /// The input is longer than [`MAX_CANONICAL_LEN`].
    #[error("canonical encoding longer than {MAX_CANONICAL_LEN} bytes")]
    TooLong,
}

/// Encodes `event` deterministically; equal events give equal bytes.
pub fn canonical_bytes(event: &Event) -> Vec<u8> {
    let mut w = Writer(Vec::with_capacity(256));
    w.u8(CANONICAL_VERSION);
    w.uuid(event.id.as_uuid());
    w.time(event.time);
    w.uuid(event.host_id.as_uuid());
    w.severity(event.severity);
    w.u8(match event.source {
        Source::Ebpf => 1,
        Source::Rules => 2,
        Source::Responder => 3,
        Source::System => 4,
    });
    w.kind(&event.kind);
    w.envelope(&event.untrusted);
    w.0
}

/// Decodes bytes produced by [`canonical_bytes`], revalidating every field.
pub fn decode_canonical(bytes: &[u8]) -> Result<Event, DecodeError> {
    if bytes.len() > MAX_CANONICAL_LEN {
        return Err(DecodeError::TooLong);
    }
    let mut r = Reader(bytes);
    let version = r.u8()?;
    if version != CANONICAL_VERSION {
        return Err(DecodeError::Version(version));
    }
    let id = EventId::from_uuid(r.uuid()?);
    let time = r.time()?;
    let host_id = HostId::from_uuid(r.uuid()?);
    let severity = r.severity()?;
    let source = match r.u8()? {
        1 => Source::Ebpf,
        2 => Source::Rules,
        3 => Source::Responder,
        4 => Source::System,
        tag => {
            return Err(DecodeError::Tag {
                field: "source",
                tag,
            });
        }
    };
    let kind = r.kind()?;
    let untrusted = r.envelope()?;
    if !r.0.is_empty() {
        return Err(DecodeError::Trailing);
    }
    Ok(Event {
        id,
        time,
        host_id,
        severity,
        source,
        kind,
        untrusted,
    })
}

struct Writer(Vec<u8>);

impl Writer {
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }

    fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }

    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }

    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }

    fn bool(&mut self, v: bool) {
        self.u8(u8::from(v));
    }

    // Lengths and counts saturate; values that large cannot exist in memory
    // under the type limits, and the decoder would reject them anyway.
    fn len(&mut self, n: usize) {
        self.u32(u32::try_from(n).unwrap_or(u32::MAX));
    }

    fn bytes(&mut self, b: &[u8]) {
        self.len(b.len());
        self.0.extend_from_slice(b);
    }

    fn uuid(&mut self, u: Uuid) {
        self.0.extend_from_slice(u.as_bytes());
    }

    fn time(&mut self, t: OffsetDateTime) {
        self.0
            .extend_from_slice(&t.unix_timestamp_nanos().to_be_bytes());
    }

    fn severity(&mut self, s: Severity) {
        self.u8(match s {
            Severity::Info => 1,
            Severity::Warning => 2,
            Severity::Critical => 3,
        });
    }

    fn ip(&mut self, ip: IpAddr) {
        match ip {
            IpAddr::V4(a) => {
                self.u8(4);
                self.0.extend_from_slice(&a.octets());
            }
            IpAddr::V6(a) => {
                self.u8(6);
                self.0.extend_from_slice(&a.octets());
            }
        }
    }

    fn socket(&mut self, s: SocketAddr) {
        self.ip(s.ip());
        self.u16(s.port());
        if let SocketAddr::V6(v6) = s {
            self.u32(v6.flowinfo());
            self.u32(v6.scope_id());
        }
    }

    fn process(&mut self, p: &ProcessInfo) {
        self.u32(p.pid);
        self.u32(p.ppid);
        self.u32(p.uid);
        self.u32(p.euid);
        self.bytes(p.exe.as_bytes());
    }

    fn kind(&mut self, kind: &EventKind) {
        match kind {
            EventKind::ProcessLaunch { process } => {
                self.u8(1);
                self.process(process);
            }
            EventKind::PrivilegeChange {
                process,
                old_euid,
                new_euid,
            } => {
                self.u8(2);
                self.process(process);
                self.u32(*old_euid);
                self.u32(*new_euid);
            }
            EventKind::NetworkOpen {
                process,
                destination,
            } => {
                self.u8(3);
                self.process(process);
                self.socket(*destination);
            }
            EventKind::Alert(alert) => {
                self.u8(4);
                self.alert(alert);
            }
            EventKind::Action(action) => {
                self.u8(5);
                self.action(action);
            }
            EventKind::System(system) => {
                self.u8(6);
                self.system(system);
            }
        }
    }

    fn alert(&mut self, a: &Alert) {
        self.bytes(a.rule_id.as_str().as_bytes());
        self.severity(a.severity);
        self.bytes(a.technique.as_str().as_bytes());
        self.bytes(a.summary.as_bytes());
        self.len(a.contributing_events.len());
        for id in &a.contributing_events {
            self.uuid(id.as_uuid());
        }
        match a.suggested_action {
            SuggestedAction::None => self.u8(0),
            SuggestedAction::BlockIp { address } => {
                self.u8(1);
                self.ip(address);
            }
        }
        self.u8(match a.allowlisted {
            None => 0,
            Some(AllowlistMatch::Operator) => 1,
            Some(AllowlistMatch::Implicit(ImplicitSource::Loopback)) => 2,
            Some(AllowlistMatch::Implicit(ImplicitSource::Resolver)) => 3,
        });
    }

    fn action(&mut self, a: &Action) {
        self.uuid(a.alert_event.as_uuid());
        match a.kind {
            ActionKind::BlockIp { address, duration } => {
                self.u8(1);
                self.ip(address);
                self.u64(duration.as_secs());
                self.u32(duration.subsec_nanos());
            }
        }
        self.u8(match a.status {
            ActionStatus::Pending => 1,
            ActionStatus::Applied => 2,
            ActionStatus::DryRun => 3,
            ActionStatus::Failed => 4,
            ActionStatus::Expired => 5,
            ActionStatus::Reverted => 6,
        });
        match a.expires_at {
            None => self.u8(0),
            Some(t) => {
                self.u8(1);
                self.time(t);
            }
        }
    }

    fn system(&mut self, s: &SystemEvent) {
        match s {
            SystemEvent::ProbesActive { probes } => {
                self.u8(1);
                self.len(probes.len());
                for p in probes {
                    self.bytes(p.as_bytes());
                }
            }
            SystemEvent::ActivityBlockSealed {
                first_record,
                last_record,
                count,
                hash,
            } => {
                self.u8(2);
                self.u64(*first_record);
                self.u64(*last_record);
                self.u64(*count);
                self.0.extend_from_slice(hash);
            }
            SystemEvent::ActivityEvicted {
                count,
                oldest,
                newest,
            } => {
                self.u8(3);
                self.u64(*count);
                self.time(*oldest);
                self.time(*newest);
            }
        }
    }

    fn envelope(&mut self, env: &Untrusted) {
        self.len(env.len());
        for (key, value) in env.iter() {
            self.bytes(key.as_bytes());
            self.bytes(value.as_str().as_bytes());
            self.bool(value.truncated());
            self.u64(u64::try_from(value.original_len()).unwrap_or(u64::MAX));
        }
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        let (head, rest) = self
            .0
            .split_first_chunk::<N>()
            .ok_or(DecodeError::Truncated)?;
        self.0 = rest;
        Ok(*head)
    }

    fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(u8::from_be_bytes(self.take()?))
    }

    fn u16(&mut self) -> Result<u16, DecodeError> {
        Ok(u16::from_be_bytes(self.take()?))
    }

    fn u32(&mut self) -> Result<u32, DecodeError> {
        Ok(u32::from_be_bytes(self.take()?))
    }

    fn u64(&mut self) -> Result<u64, DecodeError> {
        Ok(u64::from_be_bytes(self.take()?))
    }

    fn bool(&mut self, field: &'static str) -> Result<bool, DecodeError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            tag => Err(DecodeError::Tag { field, tag }),
        }
    }

    fn len(&mut self) -> Result<usize, DecodeError> {
        usize::try_from(self.u32()?).map_err(|_| DecodeError::Truncated)
    }

    fn bytes(&mut self) -> Result<&'a [u8], DecodeError> {
        let n = self.len()?;
        if n > self.0.len() {
            return Err(DecodeError::Truncated);
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn string(&mut self, field: &'static str) -> Result<&'a str, DecodeError> {
        std::str::from_utf8(self.bytes()?).map_err(|_| DecodeError::Invalid(field))
    }

    // Capacity is bounded by the bytes left, so a forged count cannot force a
    // large allocation.
    fn count(&mut self) -> Result<(usize, usize), DecodeError> {
        let n = self.len()?;
        Ok((n, n.min(self.0.len())))
    }

    fn uuid(&mut self) -> Result<Uuid, DecodeError> {
        Ok(Uuid::from_bytes(self.take()?))
    }

    fn time(&mut self) -> Result<OffsetDateTime, DecodeError> {
        let nanos = i128::from_be_bytes(self.take()?);
        OffsetDateTime::from_unix_timestamp_nanos(nanos).map_err(|_| DecodeError::Invalid("time"))
    }

    fn severity(&mut self) -> Result<Severity, DecodeError> {
        match self.u8()? {
            1 => Ok(Severity::Info),
            2 => Ok(Severity::Warning),
            3 => Ok(Severity::Critical),
            tag => Err(DecodeError::Tag {
                field: "severity",
                tag,
            }),
        }
    }

    fn ip(&mut self) -> Result<IpAddr, DecodeError> {
        match self.u8()? {
            4 => Ok(IpAddr::V4(Ipv4Addr::from(self.take::<4>()?))),
            6 => Ok(IpAddr::V6(Ipv6Addr::from(self.take::<16>()?))),
            tag => Err(DecodeError::Tag {
                field: "ip address",
                tag,
            }),
        }
    }

    fn socket(&mut self) -> Result<SocketAddr, DecodeError> {
        let ip = self.ip()?;
        let port = self.u16()?;
        Ok(match ip {
            IpAddr::V4(a) => SocketAddr::V4(SocketAddrV4::new(a, port)),
            IpAddr::V6(a) => {
                let flowinfo = self.u32()?;
                let scope_id = self.u32()?;
                SocketAddr::V6(SocketAddrV6::new(a, port, flowinfo, scope_id))
            }
        })
    }

    fn process(&mut self) -> Result<ProcessInfo, DecodeError> {
        Ok(ProcessInfo {
            pid: self.u32()?,
            ppid: self.u32()?,
            uid: self.u32()?,
            euid: self.u32()?,
            exe: TrustedPath::new(self.bytes()?.to_vec())
                .map_err(|_| DecodeError::Invalid("executable path"))?,
        })
    }

    fn kind(&mut self) -> Result<EventKind, DecodeError> {
        Ok(match self.u8()? {
            1 => EventKind::ProcessLaunch {
                process: self.process()?,
            },
            2 => EventKind::PrivilegeChange {
                process: self.process()?,
                old_euid: self.u32()?,
                new_euid: self.u32()?,
            },
            3 => EventKind::NetworkOpen {
                process: self.process()?,
                destination: self.socket()?,
            },
            4 => EventKind::Alert(self.alert()?),
            5 => EventKind::Action(self.action()?),
            6 => EventKind::System(self.system()?),
            tag => {
                return Err(DecodeError::Tag {
                    field: "event kind",
                    tag,
                });
            }
        })
    }

    fn alert(&mut self) -> Result<Alert, DecodeError> {
        let rule_id =
            RuleId::parse(self.string("rule id")?).map_err(|_| DecodeError::Invalid("rule id"))?;
        let severity = self.severity()?;
        let technique = AttackTechnique::parse(self.string("technique")?)
            .map_err(|_| DecodeError::Invalid("technique"))?;
        let summary = self.string("summary")?;
        // The summary is printed raw, so stored bytes must not smuggle controls.
        if summary.chars().any(is_forbidden) {
            return Err(DecodeError::Invalid("summary"));
        }
        let (n, cap) = self.count()?;
        if n > MAX_CONTRIBUTING_EVENTS {
            return Err(DecodeError::Invalid("contributing events"));
        }
        let mut contributing_events = Vec::with_capacity(cap);
        for _ in 0..n {
            contributing_events.push(EventId::from_uuid(self.uuid()?));
        }
        let suggested_action = match self.u8()? {
            0 => SuggestedAction::None,
            1 => SuggestedAction::BlockIp {
                address: self.ip()?,
            },
            tag => {
                return Err(DecodeError::Tag {
                    field: "suggested action",
                    tag,
                });
            }
        };
        let allowlisted = match self.u8()? {
            0 => None,
            1 => Some(AllowlistMatch::Operator),
            2 => Some(AllowlistMatch::Implicit(ImplicitSource::Loopback)),
            3 => Some(AllowlistMatch::Implicit(ImplicitSource::Resolver)),
            tag => {
                return Err(DecodeError::Tag {
                    field: "allowlist match",
                    tag,
                });
            }
        };
        Ok(Alert {
            rule_id,
            severity,
            technique,
            summary: summary.to_owned(),
            contributing_events,
            suggested_action,
            allowlisted,
        })
    }

    fn action(&mut self) -> Result<Action, DecodeError> {
        let alert_event = EventId::from_uuid(self.uuid()?);
        let kind = match self.u8()? {
            1 => {
                let address = self.ip()?;
                let secs = self.u64()?;
                let nanos = self.u32()?;
                // Duration::new would carry excess nanos, giving two encodings of one value.
                if nanos >= 1_000_000_000 {
                    return Err(DecodeError::Invalid("duration"));
                }
                ActionKind::BlockIp {
                    address,
                    duration: Duration::new(secs, nanos),
                }
            }
            tag => {
                return Err(DecodeError::Tag {
                    field: "action kind",
                    tag,
                });
            }
        };
        let status = match self.u8()? {
            1 => ActionStatus::Pending,
            2 => ActionStatus::Applied,
            3 => ActionStatus::DryRun,
            4 => ActionStatus::Failed,
            5 => ActionStatus::Expired,
            6 => ActionStatus::Reverted,
            tag => {
                return Err(DecodeError::Tag {
                    field: "action status",
                    tag,
                });
            }
        };
        let expires_at = match self.u8()? {
            0 => None,
            1 => Some(self.time()?),
            tag => {
                return Err(DecodeError::Tag {
                    field: "expires at",
                    tag,
                });
            }
        };
        Ok(Action {
            alert_event,
            kind,
            status,
            expires_at,
        })
    }

    fn system(&mut self) -> Result<SystemEvent, DecodeError> {
        Ok(match self.u8()? {
            1 => {
                let (n, cap) = self.count()?;
                if n > MAX_PROBES {
                    return Err(DecodeError::Invalid("probes"));
                }
                let mut probes = Vec::with_capacity(cap);
                for _ in 0..n {
                    let name = self.string("probe name")?;
                    if !is_valid_key(name) {
                        return Err(DecodeError::Invalid("probe name"));
                    }
                    probes.push(Cow::Owned(name.to_owned()));
                }
                SystemEvent::ProbesActive { probes }
            }
            2 => SystemEvent::ActivityBlockSealed {
                first_record: self.u64()?,
                last_record: self.u64()?,
                count: self.u64()?,
                hash: self.take()?,
            },
            3 => SystemEvent::ActivityEvicted {
                count: self.u64()?,
                oldest: self.time()?,
                newest: self.time()?,
            },
            tag => {
                return Err(DecodeError::Tag {
                    field: "system event",
                    tag,
                });
            }
        })
    }

    fn envelope(&mut self) -> Result<Untrusted, DecodeError> {
        let (n, _) = self.count()?;
        let mut env = Untrusted::new();
        for _ in 0..n {
            let key = self.string("envelope key")?;
            let text = self.string("envelope value")?;
            let truncated = self.bool("envelope truncated flag")?;
            let original_len = usize::try_from(self.u64()?)
                .map_err(|_| DecodeError::Invalid("envelope original length"))?;
            let value = UntrustedText::from_stored(text.to_owned(), truncated, original_len)
                .ok_or(DecodeError::Invalid("envelope value"))?;
            // Rejects bad keys, duplicates and more than ENVELOPE_FIELD_LIMIT fields.
            if !env.push_stored(key.to_owned(), value) {
                return Err(DecodeError::Invalid("envelope key"));
            }
        }
        Ok(env)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn process(exe: &[u8]) -> ProcessInfo {
        ProcessInfo {
            pid: 4242,
            ppid: 1,
            uid: 1000,
            euid: 0,
            exe: TrustedPath::new(exe.to_vec()).unwrap(),
        }
    }

    fn event(kind: EventKind) -> Event {
        let time = OffsetDateTime::from_unix_timestamp_nanos(1_767_225_600_123_456_789).unwrap();
        let mut e = Event::new(
            time,
            HostId::from_uuid(Uuid::from_u128(7)),
            Severity::Warning,
            Source::Rules,
            kind,
        );
        e.untrusted
            .insert("command_line", b"curl \x1b[31m\xff")
            .unwrap();
        e
    }

    fn samples() -> Vec<Event> {
        let t = OffsetDateTime::from_unix_timestamp(1_767_225_600).unwrap();
        vec![
            event(EventKind::ProcessLaunch {
                process: process(b"/tmp/\xffx"),
            }),
            event(EventKind::PrivilegeChange {
                process: process(b"/usr/bin/su"),
                old_euid: 1000,
                new_euid: 0,
            }),
            event(EventKind::NetworkOpen {
                process: process(b"/usr/bin/curl"),
                destination: "[2001:db8::1]:443".parse().unwrap(),
            }),
            event(EventKind::NetworkOpen {
                process: process(b"/usr/bin/curl"),
                destination: "192.0.2.7:80".parse().unwrap(),
            }),
            event(EventKind::Alert(Alert {
                rule_id: RuleId::parse("exec.from_tmp").unwrap(),
                severity: Severity::Critical,
                technique: AttackTechnique::parse("T1505.003").unwrap(),
                summary: "binary executed from a temporary directory".into(),
                contributing_events: vec![EventId::from_uuid(Uuid::from_u128(9))],
                suggested_action: SuggestedAction::BlockIp {
                    address: "198.51.100.4".parse().unwrap(),
                },
                allowlisted: Some(AllowlistMatch::Implicit(ImplicitSource::Resolver)),
            })),
            event(EventKind::Action(Action {
                alert_event: EventId::from_uuid(Uuid::from_u128(9)),
                kind: ActionKind::BlockIp {
                    address: "2001:db8::4".parse().unwrap(),
                    duration: Duration::new(3600, 5),
                },
                status: ActionStatus::Applied,
                expires_at: Some(t),
            })),
            event(EventKind::System(SystemEvent::ProbesActive {
                probes: vec![Cow::Borrowed("exec"), Cow::Borrowed("net.connect")],
            })),
            event(EventKind::System(SystemEvent::ActivityBlockSealed {
                first_record: 1,
                last_record: 10_000,
                count: 10_000,
                hash: [0xAB; 32],
            })),
            event(EventKind::System(SystemEvent::ActivityEvicted {
                count: 3,
                oldest: t,
                newest: t + time::Duration::seconds(60),
            })),
        ]
    }

    #[test]
    fn every_kind_round_trips() {
        for e in samples() {
            let bytes = canonical_bytes(&e);
            assert_eq!(bytes.first(), Some(&CANONICAL_VERSION));
            assert_eq!(decode_canonical(&bytes).as_ref(), Ok(&e), "{e:?}");
        }
    }

    #[test]
    fn encoding_is_stable() {
        let e = event(EventKind::PrivilegeChange {
            process: process(b"/bin/su"),
            old_euid: 1000,
            new_euid: 0,
        });
        let bytes = canonical_bytes(&e);
        // Header: version, id, time (i128 nanos), host, severity, source.
        assert_eq!(
            bytes.get(17..33),
            Some(&1_767_225_600_123_456_789_i128.to_be_bytes()[..])
        );
        assert_eq!(bytes.get(33..49), Some(&7_u128.to_be_bytes()[..]));
        assert_eq!(bytes.get(49..52), Some(&[2, 2, 2][..]));
        assert_eq!(canonical_bytes(&e.clone()), bytes);
    }

    #[test]
    fn rejects_trailing_bytes_and_truncation() {
        let mut bytes = canonical_bytes(&samples()[0]);
        for cut in 0..bytes.len() {
            assert!(decode_canonical(&bytes[..cut]).is_err(), "cut at {cut}");
        }
        bytes.push(0);
        assert_eq!(decode_canonical(&bytes), Err(DecodeError::Trailing));
    }

    #[test]
    fn rejects_input_over_the_length_cap() {
        let bytes = vec![CANONICAL_VERSION; MAX_CANONICAL_LEN + 1];
        assert_eq!(decode_canonical(&bytes), Err(DecodeError::TooLong));
    }

    #[test]
    fn rejects_lists_over_their_caps() {
        let probes = (0..=MAX_PROBES).map(|_| Cow::Borrowed("exec")).collect();
        let bytes = canonical_bytes(&event(EventKind::System(SystemEvent::ProbesActive {
            probes,
        })));
        assert_eq!(
            decode_canonical(&bytes),
            Err(DecodeError::Invalid("probes"))
        );

        let mut alert = samples()
            .into_iter()
            .find_map(|e| match e.kind {
                EventKind::Alert(a) => Some(a),
                _ => None,
            })
            .unwrap();
        alert.contributing_events =
            vec![EventId::from_uuid(Uuid::from_u128(9)); MAX_CONTRIBUTING_EVENTS + 1];
        let bytes = canonical_bytes(&event(EventKind::Alert(alert)));
        assert_eq!(
            decode_canonical(&bytes),
            Err(DecodeError::Invalid("contributing events"))
        );
    }

    /// SA-r2-4: an alert at every cap still fits the stored body limit.
    #[test]
    fn largest_valid_alert_fits_the_body_cap() {
        use crate::provenance::{ENVELOPE_FIELD_LIMIT, ENVELOPE_KEY_LIMIT, UNTRUSTED_FIELD_LIMIT};
        let mut alert = samples()
            .into_iter()
            .find_map(|e| match e.kind {
                EventKind::Alert(a) => Some(a),
                _ => None,
            })
            .unwrap();
        // Summaries become bounded rule text in task 8; 1 KiB is above any rule's.
        alert.summary = "s".repeat(1024);
        alert.contributing_events =
            vec![EventId::from_uuid(Uuid::from_u128(9)); MAX_CONTRIBUTING_EVENTS];
        let mut e = event(EventKind::Alert(alert));
        e.untrusted = Default::default();
        // Bytes that escape to the longest form, so sanitizing grows them most.
        let value = vec![0x1b_u8; UNTRUSTED_FIELD_LIMIT * 2];
        for i in 0..ENVELOPE_FIELD_LIMIT {
            let key = format!("{}{i:02}", "k".repeat(ENVELOPE_KEY_LIMIT - 2));
            e.untrusted.insert(key.leak(), &value).unwrap();
        }
        let bytes = canonical_bytes(&e);
        assert!(bytes.len() <= MAX_CANONICAL_LEN, "{} bytes", bytes.len());
        assert!(decode_canonical(&bytes).is_ok());
    }

    #[test]
    fn rejects_unknown_version() {
        let mut bytes = canonical_bytes(&samples()[0]);
        bytes[0] = 2;
        assert_eq!(decode_canonical(&bytes), Err(DecodeError::Version(2)));
    }

    #[test]
    fn rejects_forbidden_characters_in_stored_text() {
        let mut e = samples().remove(4);
        if let EventKind::Alert(a) = &mut e.kind {
            a.summary = "ok\u{1b}[2J".into();
        }
        assert_eq!(
            decode_canonical(&canonical_bytes(&e)),
            Err(DecodeError::Invalid("summary"))
        );

        // Envelope text replaced in place by a raw ESC of the same length.
        let e = samples().remove(0);
        let mut bytes = canonical_bytes(&e);
        let escaped = b"\\u{001B}";
        let pos = bytes
            .windows(escaped.len())
            .position(|w| w == escaped)
            .unwrap();
        bytes[pos] = 0x1b;
        assert_eq!(
            decode_canonical(&bytes),
            Err(DecodeError::Invalid("envelope value"))
        );
    }

    #[test]
    fn rejects_non_canonical_duration() {
        let mut e = samples().remove(5);
        e.untrusted = Untrusted::new();
        let mut bytes = canonical_bytes(&e);
        // Tail: nanos (4), status (1), expires_at (1 + 16), empty envelope count (4).
        let nanos_at = bytes.len() - 4 - 17 - 1 - 4;
        bytes[nanos_at..nanos_at + 4].copy_from_slice(&1_000_000_000_u32.to_be_bytes());
        assert_eq!(
            decode_canonical(&bytes),
            Err(DecodeError::Invalid("duration"))
        );
    }

    proptest! {
        #[test]
        fn decoder_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = decode_canonical(&bytes);
        }

        #[test]
        fn mutated_encodings_never_panic(idx in any::<usize>(), byte in any::<u8>(), which in 0usize..9) {
            let mut bytes = canonical_bytes(&samples()[which]);
            let i = idx % bytes.len();
            bytes[i] = byte;
            if let Ok(e) = decode_canonical(&bytes) {
                // Anything accepted re-encodes to the same bytes: one value, one encoding.
                prop_assert_eq!(canonical_bytes(&e), bytes);
            }
        }

        #[test]
        fn envelopes_round_trip(raw in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..64), 0..16)) {
            const KEYS: [&str; 16] = ["k0", "k1", "k2", "k3", "k4", "k5", "k6", "k7", "k8", "k9", "k10", "k11", "k12", "k13", "k14", "k15"];
            let mut e = samples().remove(0);
            e.untrusted = Untrusted::new();
            for (k, v) in KEYS.iter().zip(&raw) {
                e.untrusted.insert(k, v).unwrap();
            }
            prop_assert_eq!(decode_canonical(&canonical_bytes(&e)), Ok(e));
        }
    }
}
