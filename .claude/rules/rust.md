---
paths:
  - "**/*.rs"
  - "**/Cargo.toml"
---

# Rust rules

## Errors and panics
- Library crates expose `thiserror` enums; binaries use `anyhow` with context.
- `?` over `match` chains. Error messages are lowercase, no trailing period.
- No `unwrap`, `expect`, `panic!`, `unreachable!` or indexing that can panic in
  non-test code unless a comment states why it cannot fail.
- Parsers and decoders return `Result`/`Option`; they never panic on any input.

## Types
- Newtypes for domain values (`HostId`, `EventId`, `RuleId`). Addresses use
  `std::net::IpAddr` or `ipnet` types, never strings.
- Durations and sizes in config are parsed into typed values at load time;
  invalid values are errors that name the key.
- Every event field has a provenance (`trusted` or `untrusted`). A new field is
  `untrusted` until its source is reviewed (ADR-0021).
- `#[non_exhaustive]` on public enums that will grow (`EventKind`, `Source`).
- Keep public APIs small; `pub(crate)` by default.

## Async and concurrency
- One tokio runtime. Channels are bounded (`mpsc::channel(n)`), never unbounded.
- No blocking calls in async tasks; use `spawn_blocking` for CPU or sync I/O.
- No `std::sync::Mutex` held across `.await`.
- Every task has a shutdown path through a cancellation token.
- Rule state, process tables and caches have a capacity cap with eviction.

## Unsafe and dependencies
- Every crate starts with `#![forbid(unsafe_code)]`, except
  `otea-ebpf-monitor` and `otea-ebpf-programs` (see `ebpf.md`).
- New crates require a line in `docs/tech-stack.md`. Prefer crates already in
  the workspace. Disable default features you do not need.
- Shared versions go in `[workspace.dependencies]`.
- Each crate's `Cargo.toml` sets `license` per ADR-0015.

## Logging
- `tracing` macros with structured fields: `info!(rule = %id, pid, "alert raised")`.
- Never log secrets, tokens or keys. Untrusted text only at `debug`, sanitized.

## Comments
- Doc comment: one line per public item; more only when the contract is not
  obvious. Each crate has a one or two line crate-level doc.
- Inline comments: one or two lines, explain why. No commented-out code, no
  banners, no comments that repeat the code.
