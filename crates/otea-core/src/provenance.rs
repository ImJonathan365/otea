//! Field provenance: the untrusted envelope (ADR-0021) and trusted values an
//! attacker can influence (ADR-0031).

use std::borrow::Cow;
use std::fmt;
use std::fmt::Write as _;

/// Maximum size in bytes of one escaped untrusted field.
pub const UNTRUSTED_FIELD_LIMIT: usize = 4096;

/// Maximum number of fields in one envelope.
pub const ENVELOPE_FIELD_LIMIT: usize = 16;

/// Maximum length in bytes of an envelope key.
pub const ENVELOPE_KEY_LIMIT: usize = 32;

/// Maximum length in bytes of a trusted path, as the kernel's `PATH_MAX`.
pub const TRUSTED_PATH_LIMIT: usize = 4096;

// Sorted, non-overlapping inclusive ranges: Cc, Cf, line and paragraph separators,
// bidi controls and every Default_Ignorable_Code_Point (tests check coverage).
const FORBIDDEN: &[(u32, u32)] = &[
    (0x0000, 0x001F),
    (0x007F, 0x009F),
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x0600, 0x0605),
    (0x061C, 0x061C),
    (0x06DD, 0x06DD),
    (0x070F, 0x070F),
    (0x0890, 0x0891),
    (0x08E2, 0x08E2),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x2028, 0x202E),
    (0x2060, 0x206F),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFFB),
    (0x110BD, 0x110BD),
    (0x110CD, 0x110CD),
    (0x13430, 0x1343F),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
];

/// Returns true if `c` never appears raw in output: control, bidi or invisible.
pub fn is_forbidden(c: char) -> bool {
    let cp = u32::from(c);
    FORBIDDEN
        .binary_search_by(|&(lo, hi)| {
            if hi < cp {
                std::cmp::Ordering::Less
            } else if lo > cp {
                std::cmp::Ordering::Greater
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

/// Escaped, bounded text derived from attacker-controlled bytes.
///
/// Forbidden characters become `\u{XXXX}`, invalid UTF-8 bytes `\x{XX}` and a
/// backslash `\\`. The text never exceeds the limit it was built with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UntrustedText {
    text: String,
    truncated: bool,
    original_len: usize,
}

impl UntrustedText {
    /// Sanitizes `raw` with the default limit of [`UNTRUSTED_FIELD_LIMIT`] bytes.
    pub fn sanitize(raw: &[u8]) -> Self {
        Self::sanitize_with_limit(raw, UNTRUSTED_FIELD_LIMIT)
    }

    /// Sanitizes `raw`, stopping before the escaped output would exceed `limit` bytes.
    pub fn sanitize_with_limit(raw: &[u8], limit: usize) -> Self {
        let mut out = String::new();
        let mut truncated = false;
        let mut piece = String::with_capacity(10);
        'scan: for chunk in raw.utf8_chunks() {
            for c in chunk.valid().chars() {
                piece.clear();
                escape_char(c, &mut piece);
                if !push_bounded(&mut out, &piece, limit) {
                    truncated = true;
                    break 'scan;
                }
            }
            for b in chunk.invalid() {
                piece.clear();
                let _ = write!(piece, "\\x{{{b:02X}}}");
                if !push_bounded(&mut out, &piece, limit) {
                    truncated = true;
                    break 'scan;
                }
            }
        }
        Self {
            text: out,
            truncated,
            original_len: raw.len(),
        }
    }

    /// The escaped text; safe to print.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// True if the input did not fit in the limit.
    pub fn truncated(&self) -> bool {
        self.truncated
    }

    /// Length in bytes of the raw input.
    pub fn original_len(&self) -> usize {
        self.original_len
    }

    /// Rebuilds a value read back from storage; `None` if `text` is over the
    /// limit, holds forbidden characters, or is shorter than an untruncated
    /// input. Escape sequences are not re-parsed.
    pub(crate) fn from_stored(text: String, truncated: bool, original_len: usize) -> Option<Self> {
        // Escaping never shrinks its input, so untruncated text is at least as long.
        if text.len() > UNTRUSTED_FIELD_LIMIT
            || text.chars().any(is_forbidden)
            || (!truncated && text.len() < original_len)
        {
            return None;
        }
        Some(Self {
            text,
            truncated,
            original_len,
        })
    }
}

impl fmt::Display for UntrustedText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

fn escape_char(c: char, out: &mut String) {
    if c == '\\' {
        out.push_str("\\\\");
    } else if is_forbidden(c) {
        let _ = write!(out, "\\u{{{:04X}}}", u32::from(c));
    } else {
        out.push(c);
    }
}

fn push_bounded(out: &mut String, piece: &str, limit: usize) -> bool {
    if out.len().saturating_add(piece.len()) > limit {
        return false;
    }
    out.push_str(piece);
    true
}

/// Error returned when a field cannot be added to an envelope.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EnvelopeError {
    /// The envelope already holds [`ENVELOPE_FIELD_LIMIT`] fields.
    #[error("untrusted envelope is full, field `{key}` dropped")]
    Full {
        /// Key of the field that did not fit.
        key: &'static str,
    },
    /// The key is not 1 to [`ENVELOPE_KEY_LIMIT`] bytes of `[a-z0-9_.]`.
    #[error("invalid untrusted envelope key `{key}`")]
    InvalidKey {
        /// The rejected key.
        key: &'static str,
    },
}

/// True if `key` is 1 to [`ENVELOPE_KEY_LIMIT`] bytes of `[a-z0-9_.]`.
pub fn is_valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= ENVELOPE_KEY_LIMIT
        && key
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.'))
}

/// Envelope of attacker-controlled text attached to an event (ADR-0021).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Untrusted {
    fields: Vec<(Cow<'static, str>, UntrustedText)>,
}

impl Untrusted {
    /// Creates an empty envelope.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sanitizes `raw` and stores it under `key`, replacing an earlier value.
    pub fn insert(&mut self, key: &'static str, raw: &[u8]) -> Result<(), EnvelopeError> {
        if !is_valid_key(key) {
            return Err(EnvelopeError::InvalidKey { key });
        }
        let slot = self.fields.iter().position(|(k, _)| k == key);
        if slot.is_none() && self.fields.len() >= ENVELOPE_FIELD_LIMIT {
            return Err(EnvelopeError::Full { key });
        }
        let value = UntrustedText::sanitize(raw);
        match slot.and_then(|i| self.fields.get_mut(i)) {
            Some(entry) => entry.1 = value,
            None => self.fields.push((Cow::Borrowed(key), value)),
        }
        Ok(())
    }

    /// Appends a field read back from storage; `false` if the key is invalid,
    /// already present, or the envelope is full.
    pub(crate) fn push_stored(&mut self, key: String, value: UntrustedText) -> bool {
        if !is_valid_key(&key)
            || self.fields.len() >= ENVELOPE_FIELD_LIMIT
            || self.fields.iter().any(|(k, _)| *k == key)
        {
            return false;
        }
        self.fields.push((Cow::Owned(key), value));
        true
    }

    /// Returns the field stored under `key`.
    pub fn get(&self, key: &str) -> Option<&UntrustedText> {
        self.fields.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    /// Iterates over the fields in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &UntrustedText)> {
        self.fields.iter().map(|(k, v)| (k.as_ref(), v))
    }

    /// Number of fields.
    pub fn len(&self) -> usize {
        self.fields.len()
    }

    /// True if the envelope holds no field.
    pub fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }
}

/// Error returned when a path exceeds [`TRUSTED_PATH_LIMIT`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("trusted path of {len} bytes exceeds the limit")]
pub struct PathTooLong {
    /// Length of the rejected path.
    pub len: usize,
}

/// Exact bytes of a path reported by the kernel (ADR-0031).
///
/// Rules match these bytes. They are never printed directly: `Debug` escapes
/// them and output goes through [`TrustedPath::output`].
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TrustedPath(Vec<u8>);

impl TrustedPath {
    /// Wraps the bytes of a kernel-reported path.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Result<Self, PathTooLong> {
        let bytes = bytes.into();
        if bytes.len() > TRUSTED_PATH_LIMIT {
            return Err(PathTooLong { len: bytes.len() });
        }
        Ok(Self(bytes))
    }

    /// The exact bytes, for rule matching only.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// True if the exact bytes begin with `prefix`.
    pub fn starts_with(&self, prefix: &[u8]) -> bool {
        self.0.starts_with(prefix)
    }

    /// True if the path is not valid UTF-8 or contains a forbidden character.
    pub fn has_unsafe_chars(&self) -> bool {
        match std::str::from_utf8(&self.0) {
            Ok(s) => s.chars().any(is_forbidden),
            Err(_) => true,
        }
    }

    /// Produces the output value of this path, demoting it into `envelope`
    /// under `key` when it has unsafe characters (ADR-0031).
    pub fn output(
        &self,
        key: &'static str,
        envelope: &mut Untrusted,
    ) -> Result<OutputField<'_>, EnvelopeError> {
        match std::str::from_utf8(&self.0) {
            Ok(s) if !s.chars().any(is_forbidden) => Ok(OutputField {
                value: Some(s),
                has_unsafe_chars: false,
            }),
            _ => {
                envelope.insert(key, &self.0)?;
                Ok(OutputField {
                    value: None,
                    has_unsafe_chars: true,
                })
            }
        }
    }
}

impl fmt::Debug for TrustedPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TrustedPath(\"{}\")", UntrustedText::sanitize(&self.0))
    }
}

/// Output form of a trusted text field: the value, or empty plus the flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutputField<'a> {
    /// The value, present only when it is safe to print.
    pub value: Option<&'a str>,
    /// Set when the value was demoted to the envelope (`<field>_has_unsafe_chars`).
    pub has_unsafe_chars: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forbidden_table_is_sorted_and_disjoint() {
        for pair in FORBIDDEN.windows(2) {
            if let [(lo_a, hi_a), (lo_b, _)] = pair {
                assert!(lo_a <= hi_a && hi_a < lo_b, "{pair:x?}");
            }
        }
    }

    #[test]
    fn plain_text_passes_unchanged() {
        let t = UntrustedText::sanitize("curl -s https://example.org/ñ".as_bytes());
        assert_eq!(t.as_str(), "curl -s https://example.org/ñ");
        assert!(!t.truncated());
    }

    #[test]
    fn escapes_ansi_sequences() {
        let t = UntrustedText::sanitize(b"\x1b[31mred\x1b[0m\r\n");
        assert_eq!(t.as_str(), "\\u{001B}[31mred\\u{001B}[0m\\u{000D}\\u{000A}");
    }

    #[test]
    fn escapes_bidi_and_invisible_characters() {
        let raw = "a\u{202E}b\u{2066}c\u{200B}d\u{E0041}e\u{FEFF}";
        let t = UntrustedText::sanitize(raw.as_bytes());
        assert_eq!(
            t.as_str(),
            "a\\u{202E}b\\u{2066}c\\u{200B}d\\u{E0041}e\\u{FEFF}"
        );
    }

    #[test]
    fn escapes_invalid_utf8_and_backslash() {
        let t = UntrustedText::sanitize(b"x\xff\xc3y\\z");
        assert_eq!(t.as_str(), "x\\x{FF}\\x{C3}y\\\\z");
    }

    #[test]
    fn escaped_input_is_not_confused_with_real_escape() {
        let fake = UntrustedText::sanitize(b"\\u{202E}");
        let real = UntrustedText::sanitize("\u{202E}".as_bytes());
        assert_ne!(fake.as_str(), real.as_str());
    }

    #[test]
    fn truncates_on_escaped_length_and_reports_original() {
        let t = UntrustedText::sanitize_with_limit(b"\x1b\x1b\x1b", 20);
        assert_eq!(t.as_str(), "\\u{001B}\\u{001B}");
        assert!(t.truncated());
        assert_eq!(t.original_len(), 3);
    }

    #[test]
    fn never_splits_an_escape_or_character() {
        let t = UntrustedText::sanitize_with_limit("ñ\u{202E}".as_bytes(), 9);
        assert_eq!(t.as_str(), "ñ");
        assert!(t.truncated());
    }

    #[test]
    fn envelope_replaces_duplicate_keys_and_caps_fields() {
        let mut env = Untrusted::new();
        env.insert("command_line", b"a").unwrap();
        env.insert("command_line", b"b").unwrap();
        assert_eq!(env.len(), 1);
        assert_eq!(
            env.get("command_line").map(UntrustedText::as_str),
            Some("b")
        );

        const KEYS: [&str; 16] = [
            "k0", "k1", "k2", "k3", "k4", "k5", "k6", "k7", "k8", "k9", "k10", "k11", "k12", "k13",
            "k14", "k15",
        ];
        let mut env = Untrusted::new();
        for k in KEYS {
            env.insert(k, b"v").unwrap();
        }
        assert_eq!(
            env.insert("extra", b"v"),
            Err(EnvelopeError::Full { key: "extra" })
        );
        assert!(env.insert("k3", b"w").is_ok());
    }

    #[test]
    fn envelope_rejects_invalid_keys() {
        let mut env = Untrusted::new();
        for bad in [
            "",
            "Command",
            "a b",
            "a-b",
            "\u{1b}",
            "abcdefghijklmnopqrstuvwxyz0123456",
        ] {
            assert!(env.insert(bad, b"v").is_err(), "{bad}");
        }
        assert!(env.is_empty());
    }

    #[test]
    fn stored_values_are_revalidated() {
        assert!(UntrustedText::from_stored("ok \\u{001B}".into(), false, 3).is_some());
        assert!(UntrustedText::from_stored("\u{1b}[31m".into(), false, 1).is_none());
        assert!(UntrustedText::from_stored("a\u{202E}".into(), false, 1).is_none());
        let long = "a".repeat(UNTRUSTED_FIELD_LIMIT + 1);
        assert!(UntrustedText::from_stored(long, true, 9000).is_none());
        assert!(UntrustedText::from_stored("ab".into(), false, 3).is_none());
        assert!(UntrustedText::from_stored("ab".into(), true, 3).is_some());

        let mut env = Untrusted::new();
        let v = UntrustedText::sanitize(b"v");
        assert!(env.push_stored("cmd".into(), v.clone()));
        assert!(!env.push_stored("cmd".into(), v.clone()));
        assert!(!env.push_stored("Bad".into(), v));
    }

    #[test]
    fn clean_path_stays_in_its_field() {
        let p = TrustedPath::new(b"/usr/bin/curl".to_vec()).unwrap();
        let mut env = Untrusted::new();
        let out = p.output("executable_path", &mut env).unwrap();
        assert_eq!(out.value, Some("/usr/bin/curl"));
        assert!(!out.has_unsafe_chars);
        assert!(env.is_empty());
    }

    /// AC-1.18, ADR-0031: a bidi control in a /tmp name is demoted on output, while the
    /// exact bytes keep the /tmp/ prefix that rules match.
    #[test]
    fn bidi_path_is_demoted_but_keeps_prefix_for_matching() {
        let p = TrustedPath::new("/tmp/\u{202E}fdp.sh".as_bytes().to_vec()).unwrap();
        assert!(p.starts_with(b"/tmp/"));
        assert!(p.has_unsafe_chars());
        let mut env = Untrusted::new();
        let out = p.output("executable_path", &mut env).unwrap();
        assert_eq!(out.value, None);
        assert!(out.has_unsafe_chars);
        assert_eq!(
            env.get("executable_path").map(UntrustedText::as_str),
            Some("/tmp/\\u{202E}fdp.sh")
        );
    }

    #[test]
    fn non_utf8_path_is_demoted() {
        let p = TrustedPath::new(b"/dev/shm/\xff".to_vec()).unwrap();
        assert!(p.has_unsafe_chars());
        assert_eq!(format!("{p:?}"), "TrustedPath(\"/dev/shm/\\x{FF}\")");
    }

    #[test]
    fn path_over_limit_is_rejected() {
        let long = vec![b'a'; TRUSTED_PATH_LIMIT + 1];
        assert!(TrustedPath::new(long).is_err());
        assert!(TrustedPath::new(vec![b'a'; TRUSTED_PATH_LIMIT]).is_ok());
    }
}
