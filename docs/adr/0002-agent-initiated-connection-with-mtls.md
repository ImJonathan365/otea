# ADR-0002: Agents initiate the connection; mTLS per agent; single-use enrollment

- Status: Accepted (amended by ADR-0024)
- Date: 2026-11-13

## Context

Agents run on exposed servers; any listening port is attack surface and often
blocked by firewalls or NAT. The central needs near real-time events and a way to
deliver actions. Each agent needs a strong, individually revocable identity.

## Decision

- The agent always opens the connection to the central and never listens for it.
  Actions travel back on the same long-lived stream.
- Transport: gRPC bidirectional streaming with `tonic` over TLS 1.3 (`rustls`).
  The brief left "gRPC or WebSocket" open; gRPC is chosen for its typed,
  versioned contract (`otea-protocol`).
- Authentication: mutual TLS. One certificate per agent, issued by a CA owned by
  the central. The private key is generated on the agent and never leaves it.
- Enrollment: an administrator creates a single-use, short-lived token on the
  central. The agent presents the token with a certificate signing request over
  server-authenticated TLS, receives its certificate, and pins the central CA and
  the action-signing public key.
- Certificates are short-lived and renewed over the existing mTLS session. The
  central keeps a revocation list that takes effect immediately.

## Consequences

- No inbound ports on agents; works behind NAT and strict egress-only firewalls.
- A stolen token is useless after first use or expiry; a stolen agent key
  affects one agent and can be revoked.
- The central must run a small CA and protect its key.
- gRPC needs HTTP/2 end to end; some corporate proxies interfere. Open point:
  add a WebSocket fallback only if this becomes a real obstacle.
- Reconnection needs backoff with jitter and resumption by cursor so a central
  restart does not cause a reconnect storm or duplicate events.
- First contact relies on the operator supplying the central CA fingerprint with
  the token; the enrollment command must make that step explicit.
