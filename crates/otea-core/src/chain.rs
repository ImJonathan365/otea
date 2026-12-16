//! Hash chain links over canonical event encodings (ADR-0005).

use crate::canonical::canonical_bytes;
use crate::event::Event;

/// Length in bytes of a chain hash and of the genesis value.
pub const HASH_LEN: usize = 32;

/// A BLAKE3 chain hash.
pub type ChainHash = [u8; HASH_LEN];

/// Hash of a link: `BLAKE3(prev_hash || canonical)`.
pub fn link_hash(prev_hash: &ChainHash, canonical: &[u8]) -> ChainHash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(prev_hash);
    hasher.update(canonical);
    *hasher.finalize().as_bytes()
}

/// Encodes `event` and returns its canonical bytes and its link hash.
pub fn link(prev_hash: &ChainHash, event: &Event) -> (Vec<u8>, ChainHash) {
    let bytes = canonical_bytes(event);
    let hash = link_hash(prev_hash, &bytes);
    (bytes, hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_hash_covers_prev_and_payload() {
        let genesis = [1u8; HASH_LEN];
        let h = link_hash(&genesis, b"event");
        assert_eq!(
            h,
            *blake3::hash(&[&genesis[..], b"event"].concat()).as_bytes()
        );
        assert_ne!(h, link_hash(&[2u8; HASH_LEN], b"event"));
        assert_ne!(h, link_hash(&genesis, b"evenT"));
    }
}
