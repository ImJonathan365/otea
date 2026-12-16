//! Hash chain links over canonical event encodings (ADR-0005).

use crate::canonical::{canonical_bytes, decode_canonical};
use crate::event::Event;
use crate::store::BreakReason;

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

/// Walks stored links in `seq` order and finds the first broken one.
#[derive(Debug, Clone)]
pub struct ChainVerifier {
    prev: ChainHash,
    next_seq: u64,
    checked: u64,
}

impl ChainVerifier {
    /// Starts at `first_seq`, which links to `start_hash` (the genesis value
    /// for a full chain).
    pub fn new(start_hash: ChainHash, first_seq: u64) -> Self {
        Self {
            prev: start_hash,
            next_seq: first_seq,
            checked: 0,
        }
    }

    /// Checks the next stored link and returns its decoded event.
    pub fn check(
        &mut self,
        seq: u64,
        prev_hash: &[u8],
        hash: &[u8],
        body: &[u8],
    ) -> Result<Event, BreakReason> {
        if seq != self.next_seq {
            return Err(BreakReason::SeqGap {
                expected: self.next_seq,
            });
        }
        if prev_hash != self.prev {
            return Err(BreakReason::PrevHashMismatch);
        }
        let computed = link_hash(&self.prev, body);
        if hash != computed {
            return Err(BreakReason::HashMismatch);
        }
        let event = decode_canonical(body).map_err(BreakReason::Undecodable)?;
        self.prev = computed;
        self.next_seq = self.next_seq.saturating_add(1);
        self.checked = self.checked.saturating_add(1);
        Ok(event)
    }

    /// Number of links checked so far.
    pub fn checked(&self) -> u64 {
        self.checked
    }
}

#[cfg(test)]
mod tests {
    use time::OffsetDateTime;
    use uuid::Uuid;

    use super::*;
    use crate::event::{EventKind, Source, SystemEvent};
    use crate::ids::HostId;
    use crate::severity::Severity;

    fn event(count: u64) -> Event {
        Event::new(
            OffsetDateTime::UNIX_EPOCH,
            HostId::from_uuid(Uuid::from_u128(1)),
            Severity::Info,
            Source::System,
            EventKind::System(SystemEvent::ActivityEvicted {
                count,
                oldest: OffsetDateTime::UNIX_EPOCH,
                newest: OffsetDateTime::UNIX_EPOCH,
            }),
        )
    }

    /// Three links as stored: (seq, prev_hash, hash, body).
    fn stored(genesis: ChainHash) -> Vec<(u64, ChainHash, ChainHash, Vec<u8>)> {
        let mut prev = genesis;
        (1..=3)
            .map(|seq| {
                let (body, hash) = link(&prev, &event(seq));
                let row = (seq, prev, hash, body);
                prev = hash;
                row
            })
            .collect()
    }

    fn verify(
        genesis: ChainHash,
        rows: &[(u64, ChainHash, ChainHash, Vec<u8>)],
    ) -> Result<u64, (u64, BreakReason)> {
        let mut v = ChainVerifier::new(genesis, 1);
        for (seq, prev, hash, body) in rows {
            v.check(*seq, prev, hash, body).map_err(|r| (*seq, r))?;
        }
        Ok(v.checked())
    }

    #[test]
    fn intact_chain_verifies() {
        let g = [9u8; HASH_LEN];
        assert_eq!(verify(g, &stored(g)), Ok(3));
    }

    #[test]
    fn edited_body_breaks_at_its_seq() {
        let g = [9u8; HASH_LEN];
        let mut rows = stored(g);
        rows[1].3[20] ^= 1;
        assert_eq!(verify(g, &rows), Err((2, BreakReason::HashMismatch)));
    }

    #[test]
    fn rehashed_row_breaks_the_next_link() {
        let g = [9u8; HASH_LEN];
        let mut rows = stored(g);
        let (body, hash) = link(&rows[1].1, &event(99));
        rows[1].2 = hash;
        rows[1].3 = body;
        assert_eq!(verify(g, &rows), Err((3, BreakReason::PrevHashMismatch)));
    }

    #[test]
    fn deleted_row_is_a_gap() {
        let g = [9u8; HASH_LEN];
        let mut rows = stored(g);
        rows.remove(1);
        assert_eq!(
            verify(g, &rows),
            Err((3, BreakReason::SeqGap { expected: 2 }))
        );
    }

    #[test]
    fn wrong_genesis_breaks_the_first_link() {
        let rows = stored([9u8; HASH_LEN]);
        assert_eq!(
            verify([8u8; HASH_LEN], &rows),
            Err((1, BreakReason::PrevHashMismatch))
        );
    }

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
