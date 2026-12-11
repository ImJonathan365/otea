//! Alert and event severity.

use std::fmt;

/// Severity of an event or alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Informational.
    Info,
    /// Suspicious, needs attention.
    Warning,
    /// Likely compromise.
    Critical,
}

impl Severity {
    /// OCSF `severity_id` (`architecture.md` section 4).
    pub fn ocsf_id(self) -> u8 {
        match self {
            Self::Info => 1,
            Self::Warning => 3,
            Self::Critical => 5,
        }
    }

    /// Lowercase label used in config, rules and terminal output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }

    /// Parses the lowercase label.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "info" => Some(Self::Info),
            "warning" => Some(Self::Warning),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ocsf_mapping() {
        assert_eq!(Severity::Info.ocsf_id(), 1);
        assert_eq!(Severity::Warning.ocsf_id(), 3);
        assert_eq!(Severity::Critical.ocsf_id(), 5);
    }

    #[test]
    fn label_round_trip() {
        for s in [Severity::Info, Severity::Warning, Severity::Critical] {
            assert_eq!(Severity::parse(s.as_str()), Some(s));
        }
        assert_eq!(Severity::parse("Critical"), None);
    }
}
