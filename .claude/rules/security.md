---
paths:
  - "crates/otea-ebpf-monitor/**"
  - "crates/otea-ebpf-programs/**"
  - "crates/otea-rules/**"
  - "crates/otea-responder/**"
  - "crates/otea-platform/**"
  - "crates/otea-store/**"
  - "crates/otea-notify/**"
  - "crates/otea-mcp/**"
  - "crates/otea-logwatch/**"
  - "crates/otea-core/src/chain*"
  - "crates/otea-core/src/provenance*"
  - "bins/**"
  - "packaging/**"
---

# Security rules

These files are on a trust boundary (`docs/security-model.md` section 2). Read
the threats that apply before changing them, and request the
`security-auditor` review afterwards.

## Untrusted input
- eBPF records, rule files, config, file contents and network data are hostile.
- Bound every length before processing (command lines: 4 KiB). Count what is
  discarded.
- Untrusted text is escaped, truncated and stripped of control and invisible
  Unicode characters, and stored only in the envelope (ADR-0021).
- Use the `regex` crate only (linear time). No backtracking engines.

## Subprocesses and firewall
- `std::process::Command` with an absolute path from `otea-platform` and an
  argument vector. Never `sh -c`, never string interpolation into commands.
- nftables changes go through `nft --json` with input on stdin, built from
  typed values, applied as one atomic transaction.
- Only table `inet otea`, chain layout per ADR-0026. Allowlist (explicit and
  implicit) checked before any block, in the policy and in every chain. Every
  block has a timeout capped by `max_block_duration`.
- Persist the action as `pending` before executing it.

## Storage
- Hash chain encoding and activity block seals are compatibility contracts:
  changes need a version bump and an ADR.
- Database files are created 0600. Cap-forced eviction emits an event.

## Files and privileges
- Reject config or rule files writable by group or others, or rule files not
  owned by root.
- Write only to the config path, `data_dir` and `/run/otea` (ADR-0013).
- No `CAP_SYS_ADMIN` (ADR-0028). A change that adds a capability, a listening
  socket, a subprocess, an eBPF program, an outbound destination, an MCP tool,
  a remote action or a file location updates `docs/security-model.md` in the
  same pull request.

## Secrets and crypto
- No custom cryptography. BLAKE3, ed25519 and rustls only, as in
  `tech-stack.md`. Signed formats carry an algorithm identifier (ADR-0024).
- Wrap key material in `zeroize` types. Never log or persist secrets.
