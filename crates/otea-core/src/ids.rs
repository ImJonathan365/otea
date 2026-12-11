//! Identifier newtypes.

use std::fmt;

use time::OffsetDateTime;
use uuid::{NoContext, Timestamp, Uuid};

/// Error returned when an identifier does not have the required form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdError {
    /// Rule ids are 1 to 64 bytes of `[a-z0-9._-]`, starting with a letter.
    #[error("invalid rule id: expected 1 to 64 characters of [a-z0-9._-] starting with a letter")]
    RuleId,
    /// ATT&CK technique ids look like `T1059` or `T1505.003`.
    #[error("invalid ATT&CK technique: expected T#### or T####.###")]
    Technique,
}

/// Time-ordered identifier of an event (UUIDv7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EventId(Uuid);

impl EventId {
    /// Creates an identifier ordered by `time`; core reads no clock, so the caller supplies it.
    /// Times before the Unix epoch map to the epoch.
    pub fn from_time(time: OffsetDateTime) -> Self {
        let (seconds, nanos) = match u64::try_from(time.unix_timestamp()) {
            Ok(seconds) => (seconds, time.nanosecond()),
            Err(_) => (0, 0),
        };
        let ts = Timestamp::from_unix(NoContext, seconds, nanos);
        Self(Uuid::new_v7(ts))
    }

    /// Wraps an existing UUID, for example one read back from the store.
    pub fn from_uuid(uuid: Uuid) -> Self {
        Self(uuid)
    }

    /// Returns the underlying UUID.
    pub fn as_uuid(&self) -> Uuid {
        self.0
    }
}

impl fmt::Display for EventId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.hyphenated().fmt(f)
    }
}

/// Identifier of the host that produced an event, supplied by the platform layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HostId(Uuid);

impl HostId {
    /// Wraps a host UUID.
    pub fn from_uuid(uuid: Uuid) -> Self {
        Self(uuid)
    }

    /// Returns the underlying UUID.
    pub fn as_uuid(&self) -> Uuid {
        self.0
    }
}

impl fmt::Display for HostId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.hyphenated().fmt(f)
    }
}

/// Identifier of a detection rule, such as `exec.from_tmp`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RuleId(String);

impl RuleId {
    const MAX_LEN: usize = 64;

    /// Validates and wraps a rule id.
    pub fn parse(s: &str) -> Result<Self, IdError> {
        let mut bytes = s.bytes();
        let starts_with_letter = bytes.next().is_some_and(|b| b.is_ascii_lowercase());
        let rest_ok = bytes.all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        });
        if starts_with_letter && rest_ok && s.len() <= Self::MAX_LEN {
            Ok(Self(s.to_owned()))
        } else {
            Err(IdError::RuleId)
        }
    }

    /// Returns the id as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// MITRE ATT&CK technique id, such as `T1059` or `T1505.003`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AttackTechnique(String);

impl AttackTechnique {
    /// Validates and wraps a technique id.
    pub fn parse(s: &str) -> Result<Self, IdError> {
        let digits = |p: &str, n: usize| p.len() == n && p.bytes().all(|b| b.is_ascii_digit());
        let body = s.strip_prefix('T').ok_or(IdError::Technique)?;
        let ok = match body.split_once('.') {
            Some((main, sub)) => digits(main, 4) && digits(sub, 3),
            None => digits(body, 4),
        };
        if ok {
            Ok(Self(s.to_owned()))
        } else {
            Err(IdError::Technique)
        }
    }

    /// Returns the id as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AttackTechnique {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_ids() {
        for ok in [
            "exec.from_tmp",
            "priv.unexpected_root",
            "test.block-outbound",
            "a",
        ] {
            assert!(RuleId::parse(ok).is_ok(), "{ok}");
        }
        let long = "a".repeat(65);
        for bad in ["", "Exec.x", "1exec", "exec x", "exec/x", long.as_str()] {
            assert_eq!(RuleId::parse(bad), Err(IdError::RuleId), "{bad}");
        }
    }

    #[test]
    fn techniques() {
        for ok in ["T1059", "T1505.003"] {
            assert!(AttackTechnique::parse(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "T105",
            "t1059",
            "T1059.",
            "T1059.03",
            "T1059.0031",
            "TA0001",
        ] {
            assert_eq!(
                AttackTechnique::parse(bad),
                Err(IdError::Technique),
                "{bad}"
            );
        }
    }

    #[test]
    fn event_ids_are_time_ordered() {
        let t = OffsetDateTime::from_unix_timestamp(1_767_225_600).unwrap();
        let a = EventId::from_time(t);
        let b = EventId::from_time(t + time::Duration::milliseconds(1));
        assert!(a < b);
        assert_eq!(a.as_uuid().get_version_num(), 7);
    }
}
