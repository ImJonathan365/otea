# Tech stack

One line of justification per choice. Versions are pinned in `Cargo.lock` and
`rust-toolchain.toml` at implementation time, not here. Adding a dependency that is
not in this file requires updating this file in the same pull request.

## Language and toolchain

| Choice | Why |
|--------|-----|
| Rust, stable channel, edition 2024 | Memory safety without a GC for a privileged long-running daemon |
| `rust-toolchain.toml` pin | Same compiler for every contributor, CI and release build |
| Nightly only for `otea-ebpf-programs` | Kernel-side eBPF with aya needs it; isolated from the rest of the workspace |
| Cargo workspace | Small crates with enforced dependency direction |

## Workspace crates

Same list as `architecture.md` (section 3) and the commit scopes in
`workflow.md`. Licenses per ADR-0015.

| Crate | Phase | License | Main external dependencies |
|-------|-------|---------|----------------------------|
| `otea-core` | 1 | Apache-2.0 | `serde`, `toml`, `time`, `uuid`, `ipnet`, `blake3`, `thiserror` |
| `otea-platform` | 1 | Apache-2.0 | `rustix` |
| `otea-store` | 1 | Apache-2.0 | `sqlx`, `tokio`, `getrandom`, `tracing` |
| `otea-ebpf-monitor` | 1 | Apache-2.0 | `aya` |
| `otea-ebpf-programs` | 1 | Apache-2.0 | `aya-ebpf` (nightly, kernel target) |
| `otea-rules` | 1 | Apache-2.0 | YAML library (open decision), `regex` |
| `otea-responder` | 1 | Apache-2.0 | `nft --json` subprocess, `ipnet` |
| `otea-notify` | 1.5 | Apache-2.0 | `reqwest`, `lettre` |
| `otea-baseline` | 2 | Apache-2.0 | `serde` |
| `otea-mcp` | 3 (candidate adapter, ADR-0029) | Apache-2.0 | `rmcp` (conditional on the evaluation) |
| `otea-integrity` | 4 | Apache-2.0 | `blake3`, `notify`, `ssh-key` |
| `otea-api-types` | 1.5 | Apache-2.0 | `serde` |
| `otea-protocol` | 6 | Apache-2.0 | `prost`, `tonic` |
| `otea-logwatch` | future | Apache-2.0 | `regex`, `notify` |

Binaries: `otead` and `otea` (Apache-2.0), `otea-server` (AGPL-3.0). The
dashboard is AGPL-3.0.

## Core libraries

| Crate | Used for | Why |
|-------|----------|-----|
| `tokio` | Async runtime | De facto standard; required by axum, tonic, sqlx |
| `serde` | Serialization | Standard; derives keep DTOs declarative |
| `toml` | Configuration | Human-editable, typed, no surprising syntax |
| `clap` (derive) | CLI parsing | Typed arguments, generated help and completions. Default features off; `std`, `derive`, `help`, `usage`, `error-context` only |
| `thiserror` | Error types in libraries | Explicit, typed errors per crate |
| `anyhow` | Error context in binaries only | Readable top-level error reports |
| `tracing` + `tracing-subscriber` | Structured logs of Otea itself | Spans, levels, journald-friendly output |
| `time` | Timestamps | Explicit UTC handling, supported by sqlx |
| `uuid` (v7) | Event identifiers | Time-ordered, index friendly |
| `ipnet` | Addresses and CIDR ranges | Typed network math for allowlist and sets |
| `regex` | Matching in rule conditions; log lines in the future | Linear-time engine: no catastrophic backtracking on hostile input |

## Rules

| Choice | Used for | Why |
|--------|----------|-----|
| YAML rule files (ADR-0017) | Bundled and operator rules | Familiar to people who write Sigma rules; data only, no code |
| YAML library | Parsing rule files | Open decision, see below |

`serde_yaml` and `serde_yml` are both deprecated by their authors and must not
be used. The library is not chosen here because its maturity could not be
verified to the standard this file requires (see "Open decisions").

## Storage

| Crate | Used for | Why |
|-------|----------|-----|
| `sqlx` (sqlite, postgres) | `EventStore` implementations | One async API for both backends, parameterized queries with static SQL text, embedded migrations. Features: `runtime-tokio`, `sqlite-bundled`, `migrate`; no `macros` (queries are checked by tests, not at compile time, so CI needs no database or offline cache) and no SQLite extension loading |
| SQLite, WAL mode | Agent storage, two files (ADR-0027): `otea.db` for security events and `activity.db` for the activity log, both through the same `sqlx` in `otea-store` | No port, no server, protected by file permissions, works offline; no new dependency for the second tier |
| PostgreSQL | Central storage | Concurrency, Row-Level Security for multi-tenancy |

## Cryptography

| Crate | Used for | Why |
|-------|----------|-----|
| `blake3` | Event hash chain, file integrity hashes | Fast, modern, simple API |
| `getrandom` | Random genesis value of the event chain (ADR-0005) | Direct OS randomness, no userspace RNG to seed; already in the graph through `uuid` |
| `ed25519-dalek` | Signatures: remote actions, checkpoints | Small keys, deterministic signatures, widely reviewed |
| `rustls` | TLS for uplink, HTTPS, notifications and the external anchor | Memory-safe TLS, no OpenSSL dependency |
| `rcgen` | Certificate signing requests during enrollment | Pure Rust, pairs with rustls |
| `zeroize` | Wiping key material | Avoid secrets lingering in memory |
| `ssh-key` | Verifying SSH signatures on the integrity baseline (Phase 4) | Operators sign with standard `ssh-keygen`, including hardware keys (ADR-0014) |

No custom cryptography. Algorithms are fixed per protocol version and never
negotiated within a version.

Cryptographic agility (ADR-0024):

- Hybrid post-quantum key exchange (X25519 + ML-KEM) is used in TLS wherever
  the rustls cryptographic provider supports it. In rustls this is the
  `X25519MLKEM768` group of the `aws-lc-rs` provider; the `prefer-post-quantum`
  feature makes it the first choice. The provider is therefore part of the
  security design, not only a build detail; it is confirmed in the Phase 6 file
  together with the RHEL crypto policy question in `platform-support.md`.
- A future protocol version is planned with ML-DSA (or hybrid) signatures for
  remote actions, the integrity baseline and checkpoints.
- Signature and checkpoint formats carry an algorithm identifier from their
  first version.

## Host integration

| Choice | Used for | Why |
|--------|----------|-----|
| `aya` | eBPF monitor (Phase 1) | Pure Rust eBPF with BTF/CO-RE support, no libbpf or C toolchain at runtime |
| `nft --json` subprocess, input on stdin | nftables backend | Official stable interface, atomic transactions, no shell, no string interpolation |
| `notify` (inotify backend) | Integrity watches (Phase 4); following log files in the future | Change events without polling |
| `nix` / `rustix` | `SO_PEERCRED`, signals, permissions | Safe wrappers over syscalls instead of raw `libc` |
| `sd-notify` | systemd readiness and watchdog | Tiny, lets systemd supervise correctly |
| `journalctl --output=json` subprocess | Reading journald (future log sources) | Stable format, cursors, no FFI or `unsafe` in our tree |

## APIs and networking

| Crate | Used for | Why |
|-------|----------|-----|
| `rmcp` | MCP server in `otea-mcp` (Phase 3). Conditional dependency: kept only if the evaluation of ADR-0029 chooses proposal A or D | Official Rust SDK of the Model Context Protocol, tokio-based; runs over any `AsyncRead`/`AsyncWrite` pair, which fits a Unix socket. Its API has moved through several major versions quickly, so the version is pinned and wrapped behind `otea-mcp`; maturity is re-checked when the Phase 3 file is written |
| `reqwest` (rustls) | Notifications: webhook and ntfy (Phase 1.5); external anchor over HTTP (Phase 4); optional OpenAI-compatible model endpoint, off by default (ADR-0020) | Only outbound HTTP client; redirects disabled, timeouts and size limits set |
| `lettre` (rustls) | Email notifications (Phase 1.5) | Maintained SMTP client; rustls backend keeps OpenSSL out |
| `axum` | Local and central HTTP API, SSE (Phase 6) | Tower ecosystem, typed extractors, same stack as tonic |
| `tower` / `tower-http` | Timeouts, limits, security headers | Reusable middleware instead of hand-written checks |
| `tonic` + `prost` | Agent-central protocol (Phase 6) | Typed contract, bidirectional streaming, mTLS through rustls |
| `rust-embed` | Embedding the built dashboard (Phase 6) | Single binary, no web root on disk to tamper with |

## Frontend (Phase 6)

| Choice | Why |
|--------|-----|
| TypeScript | Type safety shared with API DTOs |
| Svelte + Vite | Small static bundle suited to embedding; low conceptual load |
| Plain CSS with custom properties | Design tokens in one file, no styling framework lock-in |
| `ratatui` (TUI extra) | Mature terminal UI crate; shares the token names with the dashboard |

Svelte confirmed by the author (see ADR-0011).

## Quality and supply chain

| Tool | Used for | Why |
|------|----------|-----|
| `cargo fmt`, `clippy -D warnings` | Style and lints | Uniform code, lint debt never accumulates |
| `cargo test` (+ `cargo-nextest` optional) | Unit and integration tests | Standard |
| `otea rules test` | Detection tests of the bundled rules | Every rule carries cases that must and must not trigger (ADR-0017) |
| `proptest` | Property tests for decoders, parsers and the hash chain | Finds edge cases examples miss |
| `cargo-fuzz` (`libfuzzer-sys` in `fuzz/`) | Fuzzing every decoder and parser of untrusted input | Parsers are the main attack surface |
| `cargo-deny` | Licenses (ADR-0015), banned crates, duplicate versions, advisories | One policy file enforced in CI |
| `cargo-audit` | RustSec advisories | Second, independent advisory check |
| `cargo-deb`, `cargo-generate-rpm` | Packages | Native packages from Cargo metadata |
| `cargo-cyclonedx` | SBOM | Standard CycloneDX output per release |
| GitHub Actions | CI | Free for public repositories, easy required checks |

## Rejected alternatives

| Alternative | Reason |
|-------------|--------|
| Shelling out through `sh -c` | Injection risk; subprocesses always get an argument vector and stdin data |
| `iptables` | Legacy; nftables sets with timeouts fit the use case natively |
| libsystemd FFI bindings for the journal | Adds `unsafe` and a C dependency for little gain |
| An ORM | Hides queries; `sqlx` keeps SQL explicit and parameterized |
| OpenSSL | Large C attack surface; rustls covers the needs |
| Electron or server-side rendering for the dashboard | Not embeddable in a single static binary |
| `serde_yaml`, `serde_yml` | Deprecated and unmaintained |
| Rules as embedded scripts (Lua, WASM, Rhai) | Rules must not execute code (ADR-0017) |
| Running a model inside Otea | Otea exposes tools; the model lives in the client (ADR-0020) |
| A hand-written MCP implementation | The protocol is still evolving; the official SDK tracks it |

## Open decisions

| # | Decision | Candidates and notes |
|---|----------|----------------------|
| 1 | YAML library for rule files (needed in Phase 1) | `serde-saphyr` (pure Rust, no `unsafe` in the crate, serde-based; preferred if a review confirms active maintenance and more than one maintainer) or `yaml_serde` (the fork of `serde_yaml` published by the YAML organization; built on the C-derived `unsafe-libyaml`). Decide in the first `rules` task, with a fuzz target either way |
| 2 | rustls cryptographic provider | `aws-lc-rs` gives hybrid post-quantum key exchange (ADR-0024) but adds a C library to the build; `ring` does not provide it. Decide in the Phase 6 file |
| 3 | `rmcp` maturity | Chosen as the official SDK if an MCP adapter is kept (ADR-0029); re-check API stability and conformance when Phase 3 starts |
