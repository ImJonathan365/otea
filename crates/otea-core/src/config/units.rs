//! Duration and size values written in configuration files.

use std::fmt;
use std::time::Duration;

const MAX_DIGITS: usize = 19;

/// Parses a positive integer followed by `s`, `m`, `h` or `d`.
pub(crate) fn parse_duration(s: &str) -> Result<Duration, String> {
    let (n, unit) = split_number(s).ok_or_else(|| duration_hint(s))?;
    let factor = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3_600,
        "d" => 86_400,
        _ => return Err(duration_hint(s)),
    };
    n.checked_mul(factor)
        .map(Duration::from_secs)
        .ok_or_else(|| "duration is too large".to_owned())
}

fn duration_hint(s: &str) -> String {
    let s = super::echo(s);
    format!("`{s}` is not a duration: expected a positive integer and s, m, h or d, such as 90d")
}

/// A size in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ByteSize(u64);

impl ByteSize {
    /// Creates a size from a number of bytes.
    pub const fn from_bytes(bytes: u64) -> Self {
        Self(bytes)
    }

    /// Number of bytes.
    pub const fn bytes(self) -> u64 {
        self.0
    }

    /// Parses a positive integer followed by `B`, `KB`, `MB`, `GB`, `KiB`, `MiB` or `GiB`.
    pub(crate) fn parse(s: &str) -> Result<Self, String> {
        let shown = super::echo(s);
        let hint = || {
            format!(
                "`{shown}` is not a size: expected a positive integer and B, KB, MB, GB, KiB, MiB or GiB, such as 512MB"
            )
        };
        let (n, unit) = split_number(s).ok_or_else(hint)?;
        let factor: u64 = match unit {
            "B" => 1,
            "KB" => 1_000,
            "MB" => 1_000_000,
            "GB" => 1_000_000_000,
            "KiB" => 1 << 10,
            "MiB" => 1 << 20,
            "GiB" => 1 << 30,
            _ => return Err(hint()),
        };
        n.checked_mul(factor)
            .map(Self)
            .ok_or_else(|| "size is too large".to_owned())
    }
}

impl fmt::Display for ByteSize {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} bytes", self.0)
    }
}

fn split_number(s: &str) -> Option<(u64, &str)> {
    let digits = s.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 || digits > MAX_DIGITS {
        return None;
    }
    let (num, unit) = s.split_at_checked(digits)?;
    let n: u64 = num.parse().ok()?;
    (n > 0).then_some((n, unit))
}

/// Shows a duration as its largest exact unit and in seconds, such as `90d (7776000 s)`.
pub(crate) struct ShowDuration(pub(crate) Duration);

impl fmt::Display for ShowDuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let secs = self.0.as_secs();
        let (n, unit) = [(86_400, "d"), (3_600, "h"), (60, "m")]
            .into_iter()
            .find(|(u, _)| secs > 0 && secs.is_multiple_of(*u))
            .map_or((secs, "s"), |(u, name)| (secs / u, name));
        write!(f, "{n}{unit} ({secs} s)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_durations() {
        assert_eq!(parse_duration("30s"), Ok(Duration::from_secs(30)));
        assert_eq!(parse_duration("1m"), Ok(Duration::from_secs(60)));
        assert_eq!(parse_duration("48h"), Ok(Duration::from_secs(172_800)));
        assert_eq!(parse_duration("90d"), Ok(Duration::from_secs(7_776_000)));
    }

    #[test]
    fn rejects_malformed_durations() {
        for bad in [
            "",
            "0s",
            "10",
            "h",
            "1.5h",
            "-1h",
            "1 h",
            "1H",
            "1w",
            "1hh",
            "99999999999999999999d",
        ] {
            assert!(parse_duration(bad).is_err(), "{bad}");
        }
        assert!(parse_duration("9999999999999999999d").is_err());
    }

    #[test]
    fn parses_sizes_in_both_bases() {
        assert_eq!(
            ByteSize::parse("512MB").map(ByteSize::bytes),
            Ok(512_000_000)
        );
        assert_eq!(ByteSize::parse("1KiB").map(ByteSize::bytes), Ok(1024));
        assert_eq!(ByteSize::parse("2GiB").map(ByteSize::bytes), Ok(2 << 30));
        assert_eq!(ByteSize::parse("7B").map(ByteSize::bytes), Ok(7));
        for bad in ["", "0MB", "512", "512mb", "512 MB", "1.5GB", "1TB", "MB"] {
            assert!(ByteSize::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn shows_interpreted_durations() {
        assert_eq!(
            ShowDuration(Duration::from_secs(7_776_000)).to_string(),
            "90d (7776000 s)"
        );
        assert_eq!(
            ShowDuration(Duration::from_secs(5_400)).to_string(),
            "90m (5400 s)"
        );
        assert_eq!(
            ShowDuration(Duration::from_secs(61)).to_string(),
            "61s (61 s)"
        );
    }
}
