//! Properties of the untrusted-text sanitizer (ADR-0021, ADR-0031).

use otea_core::provenance::{UNTRUSTED_FIELD_LIMIT, is_forbidden};
use otea_core::{TrustedPath, UntrustedText};
use proptest::prelude::*;

/// Code point ranges of Unicode 16.0 properties that must never appear raw:
/// Cc and Cf (UnicodeData.txt), Bidi_Control (PropList.txt) and
/// Default_Ignorable_Code_Point (DerivedCoreProperties.txt).
const UNICODE_PROPERTY_RANGES: &[(&str, u32, u32)] = &[
    ("Cc", 0x0000, 0x001F),
    ("Cc", 0x007F, 0x009F),
    ("Cf", 0x00AD, 0x00AD),
    ("Cf", 0x0600, 0x0605),
    ("Cf", 0x061C, 0x061C),
    ("Cf", 0x06DD, 0x06DD),
    ("Cf", 0x070F, 0x070F),
    ("Cf", 0x0890, 0x0891),
    ("Cf", 0x08E2, 0x08E2),
    ("Cf", 0x180E, 0x180E),
    ("Cf", 0x200B, 0x200F),
    ("Cf", 0x202A, 0x202E),
    ("Cf", 0x2060, 0x2064),
    ("Cf", 0x2066, 0x206F),
    ("Cf", 0xFEFF, 0xFEFF),
    ("Cf", 0xFFF9, 0xFFFB),
    ("Cf", 0x110BD, 0x110BD),
    ("Cf", 0x110CD, 0x110CD),
    ("Cf", 0x13430, 0x1343F),
    ("Cf", 0x1BCA0, 0x1BCA3),
    ("Cf", 0x1D173, 0x1D17A),
    ("Cf", 0xE0001, 0xE0001),
    ("Cf", 0xE0020, 0xE007F),
    ("Bidi_Control", 0x061C, 0x061C),
    ("Bidi_Control", 0x200E, 0x200F),
    ("Bidi_Control", 0x202A, 0x202E),
    ("Bidi_Control", 0x2066, 0x2069),
    ("Default_Ignorable_Code_Point", 0x00AD, 0x00AD),
    ("Default_Ignorable_Code_Point", 0x034F, 0x034F),
    ("Default_Ignorable_Code_Point", 0x061C, 0x061C),
    ("Default_Ignorable_Code_Point", 0x115F, 0x1160),
    ("Default_Ignorable_Code_Point", 0x17B4, 0x17B5),
    ("Default_Ignorable_Code_Point", 0x180B, 0x180F),
    ("Default_Ignorable_Code_Point", 0x200B, 0x200F),
    ("Default_Ignorable_Code_Point", 0x202A, 0x202E),
    ("Default_Ignorable_Code_Point", 0x2060, 0x206F),
    ("Default_Ignorable_Code_Point", 0x3164, 0x3164),
    ("Default_Ignorable_Code_Point", 0xFE00, 0xFE0F),
    ("Default_Ignorable_Code_Point", 0xFEFF, 0xFEFF),
    ("Default_Ignorable_Code_Point", 0xFFA0, 0xFFA0),
    ("Default_Ignorable_Code_Point", 0xFFF0, 0xFFF8),
    ("Default_Ignorable_Code_Point", 0x1BCA0, 0x1BCA3),
    ("Default_Ignorable_Code_Point", 0x1D173, 0x1D17A),
    ("Default_Ignorable_Code_Point", 0xE0000, 0xE0FFF),
];

#[test]
fn forbidden_set_covers_unicode_properties() {
    for &(property, lo, hi) in UNICODE_PROPERTY_RANGES {
        for c in (lo..=hi).filter_map(char::from_u32) {
            assert!(
                is_forbidden(c),
                "{property} U+{:04X} is not forbidden",
                u32::from(c)
            );
        }
    }
}

#[test]
fn line_and_paragraph_separators_are_forbidden() {
    assert!(is_forbidden('\u{2028}') && is_forbidden('\u{2029}'));
}

#[test]
fn ordinary_text_is_not_forbidden() {
    for c in [
        'a',
        'Z',
        '0',
        ' ',
        '/',
        '\\',
        'ñ',
        'é',
        '中',
        '\u{1F600}',
        '\u{00A0}',
    ] {
        assert!(!is_forbidden(c), "U+{:04X}", u32::from(c));
    }
}

fn hostile_bytes() -> impl Strategy<Value = Vec<u8>> {
    let interesting = prop_oneof![
        any::<u8>().prop_map(|b| vec![b]),
        any::<char>().prop_map(|c| c.to_string().into_bytes()),
        Just("\u{202E}".as_bytes().to_vec()),
        Just("\u{E0041}".as_bytes().to_vec()),
        Just(b"\x1b[2J".to_vec()),
        Just(b"\\".to_vec()),
    ];
    prop::collection::vec(interesting, 0..3000).prop_map(|parts| parts.concat())
}

proptest! {
    #[test]
    fn output_has_no_forbidden_char_and_fits(raw in hostile_bytes(), limit in 0usize..=8192) {
        let t = UntrustedText::sanitize_with_limit(&raw, limit);
        prop_assert!(t.as_str().len() <= limit);
        prop_assert!(!t.as_str().chars().any(is_forbidden));
        prop_assert_eq!(t.original_len(), raw.len());
    }

    #[test]
    fn default_limit_holds(raw in hostile_bytes()) {
        let t = UntrustedText::sanitize(&raw);
        prop_assert!(t.as_str().len() <= UNTRUSTED_FIELD_LIMIT);
    }

    #[test]
    fn clean_text_is_unchanged(s in "[a-zA-Z0-9 /._ñ中-]{0,200}") {
        let t = UntrustedText::sanitize(s.as_bytes());
        prop_assert_eq!(t.as_str(), s.as_str());
        prop_assert!(!t.truncated());
    }

    #[test]
    fn truncated_output_is_a_prefix_of_full_output(raw in hostile_bytes(), limit in 0usize..512) {
        let full = UntrustedText::sanitize_with_limit(&raw, usize::MAX);
        let cut = UntrustedText::sanitize_with_limit(&raw, limit);
        prop_assert!(full.as_str().starts_with(cut.as_str()));
        prop_assert_eq!(cut.truncated(), full.as_str().len() > limit);
    }

    /// ADR-0031: inserting any forbidden character after `/tmp/` never hides
    /// the prefix from matching, and output always demotes it.
    #[test]
    fn tmp_prefix_survives_any_hostile_name(name in hostile_bytes()) {
        let mut bytes = b"/tmp/".to_vec();
        bytes.extend_from_slice(&name);
        if let Ok(path) = TrustedPath::new(bytes) {
            prop_assert!(path.starts_with(b"/tmp/"));
            let mut env = otea_core::Untrusted::new();
            let out = path.output("executable_path", &mut env).unwrap();
            prop_assert_eq!(out.has_unsafe_chars, out.value.is_none());
            if let Some(v) = out.value {
                prop_assert!(!v.chars().any(is_forbidden));
            }
        }
    }
}
