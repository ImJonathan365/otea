---
name: new-crate
description: Create a new crate in the Otea Cargo workspace following the project's naming, license, dependency and lint conventions. Use when a task needs a crate listed in docs/architecture.md that does not exist yet, such as otea-rules or otea-ebpf-monitor.
---

# Create a workspace crate

1. Confirm the crate is listed in `docs/architecture.md` section 3. If it is
   not, stop: a new crate needs the author's approval and a docs update in
   `architecture.md`, `tech-stack.md` and `workflow.md` (commit scopes).
2. Create `crates/otea-<name>/` with `cargo new --lib --vcs none`.
   `otea-ebpf-programs` is the exception: it targets the kernel, is built
   separately and follows the aya template; ask before creating it.
3. `Cargo.toml`:
   - `name = "otea-<name>"`, `version.workspace = true`,
     `edition.workspace = true`, `rust-version.workspace = true`,
     `publish = false` until release.
   - `license` per ADR-0015: `Apache-2.0` for crates and `otea`/`otead`,
     `AGPL-3.0-only` for `otea-server`. Update `LICENSES.md`.
   - `[lints] workspace = true`.
   - Dependencies from `[workspace.dependencies]` with `.workspace = true`.
     Feature crates depend only on `otea-core` and, if needed,
     `otea-platform` (`otea-mcp` also on `otea-api-types`).
4. `src/lib.rs` starts with a one or two line crate-level doc comment and
   `#![forbid(unsafe_code)]` (not in the two eBPF crates).
5. Add the crate to `members` in the root `Cargo.toml` if no glob covers it.
6. Add one smoke test so CI exercises the crate.
7. Run `cargo build --workspace` and
   `cargo clippy --workspace --all-targets -- -D warnings`.
8. New external dependencies get a one-line justification in
   `docs/tech-stack.md`.
