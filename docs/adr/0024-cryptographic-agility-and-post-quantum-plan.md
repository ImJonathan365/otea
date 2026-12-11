# ADR-0024: Cryptographic agility and post-quantum plan

- Status: Accepted
- Date: 2026-11-15
- Amends: ADR-0002 (key exchange of the agent-central channel), ADR-0008
  (algorithm identifiers in signed artifacts)

## Context

Otea fixes its algorithms per protocol version and does not negotiate them
(`tech-stack.md`): TLS 1.3 with rustls, ed25519 signatures, BLAKE3 hashes.
Traffic recorded today can be decrypted later by an adversary with a quantum
computer, and signed artifacts (remote actions, integrity baselines,
checkpoints) are long-lived formats. Standardized post-quantum algorithms now
exist (ML-KEM, ML-DSA). Changing algorithms later is only cheap if the formats
allow it from the start.

## Decision

- Algorithms stay fixed per protocol version and are never negotiated within a
  version. This ADR does not introduce negotiation.
- Hybrid post-quantum key exchange (X25519 + ML-KEM) is added to TLS wherever
  the rustls cryptographic provider supports it.
- A future protocol version is planned with ML-DSA (or hybrid) signatures for
  remote actions, the integrity baseline and checkpoints. It is not scheduled.
- The formats of signatures and checkpoints include an algorithm identifier
  so that the transition is possible without a format break.

| Use | Now | Planned |
|-----|-----|---------|
| TLS key exchange | X25519; hybrid X25519 + ML-KEM where the provider supports it | Hybrid as the only option in a later protocol version |
| Signatures (remote actions, baseline, checkpoints) | ed25519, with algorithm identifier in the format | ML-DSA or hybrid in a new protocol version |
| Hash chain | BLAKE3 | No change planned |

## Consequences

- Recorded agent-central traffic is protected against later decryption where
  hybrid key exchange is in use.
- The choice of rustls cryptographic provider now matters for more than
  performance: hybrid key exchange depends on it (`tech-stack.md`), and so
  does FIPS mode on the RHEL family (`platform-support.md`).
- Hybrid key shares are larger; middleboxes that mishandle large handshakes
  are a known operational risk, handled per protocol version, not by fallback
  negotiation inside a version.
- Algorithm identifiers add a small, permanent field to every signed
  artifact. An unknown identifier is rejected, never ignored.
- The integrity baseline is signed with the SSH signature format (ADR-0014);
  its post-quantum path depends on OpenSSH support and is part of the planned
  protocol version.
- "Fixed per version" means a transition is a version bump with a documented
  overlap period, not a configuration switch.
