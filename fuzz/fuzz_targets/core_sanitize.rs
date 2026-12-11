#![no_main]

use libfuzzer_sys::fuzz_target;
use otea_core::provenance::{UNTRUSTED_FIELD_LIMIT, is_forbidden};
use otea_core::{TrustedPath, Untrusted, UntrustedText};

fuzz_target!(|data: &[u8]| {
    let text = UntrustedText::sanitize(data);
    assert!(text.as_str().len() <= UNTRUSTED_FIELD_LIMIT);
    assert!(!text.as_str().chars().any(is_forbidden));

    if let Ok(path) = TrustedPath::new(data) {
        let mut envelope = Untrusted::new();
        if let Ok(out) = path.output("executable_path", &mut envelope) {
            assert_eq!(out.has_unsafe_chars, out.value.is_none());
        }
    }
});
