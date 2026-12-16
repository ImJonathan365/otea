#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(event) = otea_core::canonical::decode_canonical(data) {
        // One value, one encoding: an accepted input re-encodes to itself.
        assert_eq!(otea_core::canonical::canonical_bytes(&event), data);
    }
});
