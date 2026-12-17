# Progress

Memory between sessions. Read it at the start of every session; update it at the
end of every task. Keep entries factual and short. Newest log entry first.

## Current state

| Field | Value |
|-------|-------|
| Current phase | 1 - Standalone behavior core |
| Phase status | In progress |
| Last released tag | none |
| Active branch | feat/event-store |
| Next step | Task 3b (`store`: retention, size cap, vacuum, checkpoints) after the task 3 PR merges |
| Blockers | Pending decisions needed before their Phase 1 task (see below) |

## Phase status

| Phase | Name | Status | Tag | Closed on |
|-------|------|--------|-----|-----------|
| 1 | Standalone behavior core | In progress | - | - |
| 1.5 | Hardened daemon | Not started | - | - |
| 2 | Baseline and high-value signals | Not started | - | - |
| 3 | AI interface | Not started | - | - |
| 4 | Integrity | Not started | - | - |
| 5 | Containers | Not started | - | - |
| 6 | Self-hosted central and dashboard | Not started | - | - |
| 7 | Hosted central | Conditional | - | - |

## Phase 1 task board

Suggested breakdown; adjust when planning. One task equals one session and one
pull request. Status: `todo`, `in progress`, `done`.

| # | Task | Covers | Status |
|---|------|--------|--------|
| 1 | Workspace skeleton, toolchain pin, CI, `deny.toml` with license policy, `SECURITY.md`, license files | NFR-1.10, NFR-1.16 | done |
| 2 | `core`: Event aligned with OCSF, field provenance and untrusted envelope, Alert, Action, ActivityRecord, Severity, config types and validation | FR-1.1, FR-1.6, FR-1.30 | done |
| 3 | `core` + `store`: EventStore trait, SQLite implementation, hash chain, `verify` (FR-1.18 partial: activity blocks in task 12) | FR-1.17, FR-1.18 | done |
| 3b | `store`: retention, size cap, incremental vacuum, checkpoints | FR-1.22, NFR-1.13 | todo |
| 4 | `platform`: trait, Debian implementation (service accounts), RHEL stub; extends the minimal crate from task 3 (Debian `PlatformDefaults` only) | NFR-1.11 | todo |
| 5 | `ebpf`: build pipeline for `ebpf-programs`, loading, capability probing; attach the three probes of ADR-0028 and run the lockdown check with Secure Boot enabled and disabled, result recorded here | FR-1.5, NFR-1.3, NFR-1.14 | todo |
| 6 | `ebpf`: process execution probe (tracepoint) and decoder, fuzz target | FR-1.2, NFR-1.4 | todo |
| 7 | `ebpf`: privilege change (fentry, kprobe fallback) and outbound connection (tracepoint) probes and decoders, fuzz targets | FR-1.3, FR-1.4, NFR-1.4 | todo |
| 8 | `rules`: versioned rule format (`version: 1`, `sequence` reserved), YAML loading and validation, `rules check`, fuzz target; `Alert::summary` becomes a newtype built only from rule static text, forbidden characters rejected at load (author decision 2026-12-10) | FR-1.7, FR-1.8, FR-1.24, NFR-1.8 | todo |
| 9 | `rules`: evaluation engine with single-event matches and sliding-window thresholds, bounded state, `rules test`; cap `Alert::contributing_events` at construction (`MAX_CONTRIBUTING_EVENTS`; a dropped count changes the event schema: tier 3) | FR-1.7, FR-1.8, NFR-1.5 | todo |
| 10 | `rules/`: bundled rules with ATT&CK mapping and test cases; CI job | FR-1.9 to FR-1.11, NFR-1.15 | todo |
| 11 | `store`: activity log table in `activity.db`, writing, aggregation, retention, size cap, `ActivityEvicted` | FR-1.25 to FR-1.27, NFR-1.5, NFR-1.8 | todo |
| 12 | `store`: block sealing, `ActivityBlockSealed` in the chain, `verify` over retained blocks | FR-1.28, FR-1.18 | todo |
| 13 | Context copy from activity into alert events | FR-1.29 | todo |
| 14 | `responder`: policy, allowlist with implicit entries, modes, limits, fake backend | FR-1.14 to FR-1.16 | todo |
| 15 | `responder`: nftables backend with `input` and `output` chains and shared sets (ADR-0026), reconcile, teardown | FR-1.13, FR-1.19, NFR-1.1, NFR-1.2 | todo |
| 16 | `otea` binary: pipeline wiring, terminal alerts, signals, `on_stop`; count `append` failures (`InvalidEvent`); a new system event type for them is tier 3 | FR-1.12, FR-1.21, FR-1.23 | todo |
| 17 | CLI subcommands, including `teardown --purge` (purge deletes only what Otea created: known names or marker, owned by Otea, never a mount point) | FR-1.20 | todo |
| 18 | Laptop acceptance run, measurements, phase close | AC-1.1 to AC-1.37 | todo |

## Acceptance criteria tracker (current phase)

| Criterion | Status | Evidence |
|-----------|--------|----------|
| AC-1.30 | Met | `SECURITY.md` names GitHub private vulnerability reporting, enabled in repo settings |
| AC-1.28 | Partial | CI jobs of NFR-1.10 exist; `rules test` job added in task 10 |
| AC-1.9 | Partial | `otea-core` envelope escapes forbidden chars and demotes unsafe trusted paths (`tests/sanitize.rs`); end-to-end check needs the decoder |
| AC-1.15 | Partial | Config validation names the full dotted key for unknown and invalid values (`config/tests.rs`); `check-config` command pending |
| AC-1.18 | Partial | `enforce` without an operator allowlist entry is rejected (`config/tests.rs`); daemon start check pending |
| AC-1.13 | Met | Edited, deleted and index-tampered rows and broken metadata are reported (`otea-store/tests/events.rs`); CLI output and exit codes (`bins/otea/tests/verify.rs`) |
| Other AC-1.x | Not verified | - |

Split this row into one row per criterion when verification starts.

## Decisions pending from the author

Each is recorded under "Open decisions" in the file named.

| # | Question | Needed | Recorded in |
|---|----------|--------|-------------|
| 1 | YAML library for rule files | Before task 8 of Phase 1 | `tech-stack.md` |
| 2 | Exact rule syntax (conditions, thresholds, platform values, high-signal mark) | Before task 8 of Phase 1 | `architecture.md` |
| 3 | Whether a bundled rule with `block_ip` ships in Phase 1 | Before task 10 of Phase 1 | `phases/phase-1.md` |
| 4 | Final ATT&CK ids of bundled rules; default privilege broker list | During Phase 1 | `phases/phase-1.md` |
| 7 | Lockdown check: do the three probes work with Secure Boot enabled (verification, not a design choice) | Task 5 of Phase 1 | `platform-support.md`, `security-model.md` |
| 8 | Upstream DNS servers for the implicit allowlist under `systemd-resolved` | Before task 14 of Phase 1 | `architecture.md`, `platform-support.md`, `phases/phase-1.md` |
| 9 | Per-PID context for alerts when activity records are aggregated without every PID | Before task 13 of Phase 1 | `architecture.md`, `phases/phase-1.md` |
| 27 | OCSF class of `Action` and `System` events (provisionally Base Event 0) | Before task 17 of Phase 1 | `architecture.md` |
| 26 | CI check that no Apache-2.0 crate has an AGPL-3.0 crate in its dependency graph (implementation item, not a choice) | Before the first AGPL-3.0 component (Phase 6) | `workflow.md` section 4 |
| 10 | Licensing and packaging of the AGPL-3.0 dashboard embedded in the Apache-2.0 `otead` (ADR-0011 with ADR-0015) | Before Phase 6 | ADR-0015 |
| 11 | Process-level actions (suspend or kill): whether ever allowed, and under which safeguards | Unscheduled | `architecture.md` |
| 12 | Systemd hardening values compatible with eBPF under `CAP_BPF` and `CAP_PERFMON` only | Phase 1.5 | `security-model.md` |
| 13 | Storage tier of baseline deviation events that raise no alert | Phase 2 | `architecture.md` |
| 14 | Privileges for evidence capture; hunting query syntax; `rmcp` maturity re-check | Phase 3 | `security-model.md`, `architecture.md`, `tech-stack.md` |
| 15 | Checkpoint signing key location without a TPM | Phase 4 | `security-model.md` |
| 16 | Least-privilege access to container runtime metadata | Phase 5 | `security-model.md`, `platform-support.md` |
| 17 | rustls cryptographic provider (hybrid post-quantum key exchange versus an added C library) | Phase 6 | `tech-stack.md` |
| 18 | Adapter chosen for the AI interface (A minimal MCP, B compact CLI with skill, C client-side orchestration, or D hybrid), by the measured protocol of ADR-0029 | Before the close of Phase 3 | ADR-0029, `architecture.md` |
| 19 | AI interface details: list of five to seven operations, compact output format, client library for proposal C, location of the investigation skill; exact OpenSSH options for the forwarding key | Start of Phase 3 | `architecture.md`, `security-model.md` |

## Resolved decisions

| # | Question | Decision | Recorded in |
|---|----------|----------|-------------|
| 1 | Agent-central transport | gRPC (tonic); WebSocket fallback only if proxies become a real obstacle | ADR-0002 |
| 2 | Frontend framework | Svelte + Vite + TypeScript (author) | ADR-0011, `ui-design.md` |
| 3 | Where the integrity baseline signing key lives | Operator's workstation, SSH signature format, never on the host | ADR-0014 |
| 4 | Version tags per phase | Superseded by decision 8 | `roadmap.md` |
| 5 | Lifecycle, retention, clean removal | Defined | ADR-0013 |
| 6 | Project name | Otea (*Observe, Trace, Explain, Act*) | ADR-0015 |
| 7 | Licenses | Apache-2.0 for `otead`, `otea` and library crates; AGPL-3.0 for `otea-server` and the dashboard | ADR-0015 |
| 8 | Roadmap order and tags | Runtime behavior first: phases 1, 1.5, 2 to 7 with tags `v0.1.0` to `v0.8.0` | ADR-0016, `roadmap.md` |
| 9 | SSH brute force and HTTP path scanning | Deferred; later as declarative rules over log sources | ADR-0016, `roadmap.md` ("Future") |
| 10 | Detection format | Declarative rules with ATT&CK mapping and tests; `analyst` crate removed | ADR-0017 |
| 11 | Event schema | One `Event` type aligned with OCSF | ADR-0018 |
| 12 | Business model | "Open core" replaced by the central principles | ADR-0019 |
| 13 | AI | MCP interface with bounded capabilities; Otea runs no model | ADR-0020, ADR-0021 |
| 14 | Services published from containers | `forward` hook in Otea's own table, Phase 5 | ADR-0025 |
| 15 | nftables chains for output and `forward` | One table, shared sets, three chains with policy `accept`, allowlist in both directions with implicit entries; host footprint extended | ADR-0026 |
| 16 | What is stored when no rule matches | Two tiers: chained security events (90 days) and an activity log sealed by blocks (48 h or 256 MB), local only | ADR-0027 |
| 17 | eBPF privileges and attach points | `otead` never has `CAP_SYS_ADMIN`; tracepoints and observation fentry or kprobe only; no LSM; separate loader only under a future ADR | ADR-0028 |
| 18 | Phase 1 rule scope | Single-event rules and sliding-window thresholds; sequences move to Phase 3; rule format versioned (`version: 1`) | `phases/phase-1.md`, `architecture.md` |
| 19 | Structure of the AI interface | Transport-independent capability layer in `otead`; MCP, compact CLI and client-side orchestration as candidate adapters under eight invariants; choice by measurement in Phase 3 | ADR-0029 |
| 20 | How the layer tells an AI caller from an operator | Two roles from two sockets and groups (`otea`, `otea-ai`), checked with `SO_PEERCRED` on every request; AI role limited to Read, Hunt and Propose | ADR-0030 |
| 21 | Off-host AI clients before Phase 6 | SSH local socket forwarding to `otead-ai.sock` with a dedicated account and restricted key; no new listener | ADR-0030 |
| 22 | Evaluation metric | All tokens of all runs divided by correct runs; proposals below 80 % success with any model are discarded | ADR-0030 |
| 23 | `SECURITY.md` reporting channel and deadlines | GitHub private vulnerability reporting; acknowledgment within 7 days; fix or mitigation within 90 days (30 for critical); only the latest release supported | `SECURITY.md`, `workflow.md` |
| 24 | License of `rules/`, `packaging/` and `fuzz/` | Apache-2.0, as they ship with `otea` and `otead` | `LICENSES.md`, `architecture.md` |
| 25 | Updates of pinned CI actions and crates | Dependabot weekly pull requests to `dev`; the author merges | `workflow.md` |
| 26 | Mapping of the three severities to OCSF `severity_id` | Info = 1 (Informational), Warning = 3 (Medium), Critical = 5 (Critical) | `architecture.md` |

## Session log

Template (copy, fill, place at the top of the log):

```
### YYYY-MM-DD - <task title>
- Branch / PR: feat/<slug> / #<n>
- Covers: FR-x.y, AC-x.y
- Done: <what was completed, one to three bullets>
- Evidence: <tests, commands, measurements>
- Reviews: tech-lead <pass|n/a>, security-auditor <pass|n/a>
- Decisions: <decisions taken, new ADRs, or "none">
- Deviations: <differences from the docs and where they were recorded, or "none">
- Next: <the single next step>
```

### 2026-12-16 - EventStore, SQLite event store, hash chain, `otea verify`
- Branch / PR: feat/event-store / PR to dev
- Covers: FR-1.17, FR-1.18 (partial), FR-1.20 (verify), AC-1.13, NFR-1.8
- Done: `EventStore` trait and canonical encoding in `otea-core`; SQLite
  store with BLAKE3 hash chain, hostile-db-safe verifier, 0600 files and
  refusal of unsafe `data_dir`; minimal `otea-platform`; `otea verify`.
- Evidence: fmt ok, clippy -D warnings ok, cargo test --workspace 95
  passed, cargo deny ok, cargo audit clean
- Reviews: tech-lead pass (3 rounds), security-auditor pass (3 rounds)
- Decisions: author 1-8 (tier 3), tier 2 in the PR; follow-ups on tasks 9
  and 16 of the board
- Deviations: Phase 1 `otea verify` runs as root (T-DAEMON-12, FR-1.18)
- Next: task 3b

### 2026-12-10 - `core` types, provenance envelope, config validation
- Branch / PR: feat/core-types / PR to dev
- Covers: FR-1.1, FR-1.6, FR-1.30; bases of AC-1.9, AC-1.15, AC-1.18
- Done: `otea-core` Event (OCSF class mapping), Alert, Action,
  ActivityRecord, Severity, ids; untrusted envelope and `TrustedPath`
  demotion (ADR-0031); config walker with bounded durations and sizes.
- Evidence: fmt ok, clippy -D warnings ok, 49 tests passed, deny ok; fuzz
  smoke 60 s: core_config 484k runs, core_sanitize 508k runs, 0 crashes
- Reviews: tech-lead pass (2 rounds), security-auditor pass (2 rounds)
- Decisions: ADR-0031 (with point 6, detector scans attacker-influenced
  trusted text); resolved 26; pending 27; tier 2 a-n in the PR
- Deviations: none
- Next: task 3 of the Phase 1 board

### 2026-12-10 - Workspace skeleton, CI, license policy, SECURITY.md
- Branch / PR: feat/workspace-skeleton / PR to dev
- Covers: NFR-1.10, NFR-1.16, AC-1.30, AC-1.28 (partial)
- Done: Cargo workspace with shared lints (`unsafe_code = "deny"`, crates
  forbid), toolchain pin 1.100.1, `bins/otea`; CI workflow, dependabot,
  `deny.toml`; `SECURITY.md`, license files and `LICENSES.md`.
- Evidence: fmt ok, clippy -D warnings ok, test 1 passed, cargo deny ok,
  cargo audit clean
- Reviews: tech-lead pass (2 rounds), security-auditor pass (2 rounds)
- Decisions: resolved decisions 23 to 25; pending 26 added
- Deviations: none
- Next: task 2 of the Phase 1 board

### 2026-12-08 - AI caller identity, off-host transport and metric (ADR-0030)
- Branch / PR: n/a
- Covers: n/a
- Done: created ADR-0030 (operator and AI roles from two sockets and groups,
  SSH socket forwarding for off-host AI clients, definition of tokens per
  correct investigation and an 80 % quality floor); marked ADR-0012, ADR-0013
  and ADR-0029 as amended; updated architecture (interfaces, roles, socket,
  footprint, open decisions), security model (actor `otea-ai`, T-AI-6, T-AI-9,
  open decisions), roadmap (FR-3.7, AC-3.8, AC-3.9) and this file.
- Evidence: review of the ADR-0029 revision
- Reviews: author approval of the three proposals
- Decisions: see "Resolved decisions" 20 to 22
- Deviations: none
- Next: task 1 of the Phase 1 board

### 2026-12-08 - AI interface: capability layer and evaluated adapters (ADR-0029)
- Branch / PR: n/a
- Covers: n/a
- Done: created ADR-0029 (capability layer, eight invariants, design
  principles, deployment recommendation, four candidate adapters, evaluation
  protocol) and marked ADR-0020 as amended; updated architecture (capability
  layer diagram, adapters, interfaces, open decisions), security model (all
  T-AI and T-LLM controls apply to every adapter; T-AI-9 to T-AI-11),
  roadmap (Phase 3 evaluation as FR-3.1 to FR-3.8 and AC-3.1 to AC-3.7),
  tech stack (`rmcp` conditional), vision, docs README glossary, workflow
  (`detection-engineer` reviewer), Phase 1 out-of-scope wording and this file.
  Corrected ADR-0028: evidence capture is Phase 3, not Phase 5.
- Evidence: checklist of the third revision brief verified.
- Reviews: author approval pending
- Decisions: see "Resolved decisions" 19
- Deviations: ADR-0028 correction worded as "evidence capture, Phase 3;
  container metadata, Phase 5" to keep the sentence accurate
- Pending: "Decisions pending from the author" 18 to 21 (20 and 21 resolved by ADR-0030)
- Next: author reviews; then task 1 of the Phase 1 board

### 2026-11-15 - Decisions: two-tier storage, nftables chain layout, eBPF privilege boundary, Phase 1 scope
- Branch / PR: n/a
- Covers: n/a
- Done: created ADR-0026 (chain layout, footprint), ADR-0027 (two-tier
  storage) and ADR-0028 (attach points, no `CAP_SYS_ADMIN`); marked ADR-0001,
  0006, 0007 and 0013 as amended; updated `phases/phase-1.md` (FR-1.24 to
  FR-1.30, AC-1.31 to AC-1.37, versioned rule format, sequences moved to
  Phase 3, implicit allowlist, activity log), architecture, security model
  (T-ACT-1 to T-ACT-4, T-EBPF-1, T-DAEMON-3, privilege budget), platform
  support, roadmap, tech stack, vision and this file.
- Evidence: checklist of the second revision brief verified.
- Reviews: author approval pending
- Decisions: see "Resolved decisions" 15 to 18
- Deviations: none; two new open points found while applying the decisions
  (pending items 9 and 13)
- Pending: lockdown check on the test laptop (task 5); upstream resolvers
  with `systemd-resolved`; remaining items in "Decisions pending from the
  author"
- Next: author reviews; then task 1 of the Phase 1 board

### 2026-11-15 - Documentation revision: rename to Otea, runtime-first roadmap, AI interface
- Branch / PR: n/a
- Covers: n/a
- Done: renamed the project to Otea in every file; created ADR-0015 to
  ADR-0025 and marked ADR-0002, 0003, 0005, 0008 and 0010 as amended;
  rewrote `roadmap.md` (phases 1, 1.5, 2 to 7, cross-cutting track, "Future")
  and `phases/phase-1.md` (standalone behavior core: FR-1.1 to FR-1.23,
  NFR-1.1 to NFR-1.16, AC-1.1 to AC-1.30); updated vision, architecture,
  security model (AI interface, T-AI, T-RULE, T-EBPF, T-BASE, T-NOTIFY,
  T-EVID, T-ANCHOR, T-CONT, privilege budget), tech stack, platform support,
  UI design, workflow and this file.
- Evidence: `grep -ri` for the old name returns nothing; checklist of the
  revision brief verified.
- Reviews: author approval pending
- Decisions: see "Resolved decisions" 6 to 14
- Deviations: conflicts the brief did not resolve are listed in "Decisions
  pending from the author" at that time (chain layout and persistence, since
  resolved by ADR-0026 and ADR-0027; dashboard licensing) and in `adr/README.md` (old phase
  numbers in ADRs 0001 to 0014)
- Pending: all items in "Decisions pending from the author"; phase files for
  1.5 onwards are written before each phase starts
- Next: author reviews the revision; then task 1 of the Phase 1 board

### 2026-11-13 - Documentation review
- Branch / PR: n/a
- Covers: n/a
- Done: added ADR-0013 (lifecycle, retention, clean removal) and ADR-0014
  (offline baseline signing); removed `/var/log/otea/`; added FR-1.17,
  FR-1.18, NFR-1.13, AC-1.21 to AC-1.24; resolved all pending decisions.
- Evidence: n/a
- Reviews: second review by another model; author approval pending
- Decisions: see "Resolved decisions"
- Deviations: none
- Next: author approves the docs; then task 1 of the Phase 1 board

### 2026-11-13 - Documentation baseline
- Branch / PR: n/a
- Covers: n/a
- Done: created `docs/` (vision, architecture, security model, platform support,
  UI design, roadmap, Phase 1 requirements, ADRs 0001 to 0012, workflow).
- Evidence: n/a
- Reviews: pending author review
- Decisions: see "Decisions pending from the author"
- Deviations: none
- Next: author reviews the docs; then task 1 of the Phase 1 board
