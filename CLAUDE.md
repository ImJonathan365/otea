# Otea

Runtime detection and response for Linux servers, written in Rust. Observes
processes, privileges, files and network through eBPF, evaluates declarative
rules mapped to MITRE ATT&CK, and responds with bounded, expiring nftables
blocks. Humans and AI agents operate it through the same bounded interface.
Target: Debian 13 first; other distributions behind `otea-platform`.

`docs/` is the source of truth. If code and docs disagree, fix one of them in
the same pull request. Index: `docs/README.md`.

## Communication

- Talk to the author in Spanish. Everything written to the repository is in
  English: code, identifiers, comments, commits, pull requests, docs.
- No emojis anywhere: replies, code, commits, docs.
- Be brief. Lead with the result or the question. No filler, no praise, no
  recap of what the author already saw.
  - Plans: at most 15 lines. Status updates: at most 5 lines.
  - Do not paste whole files or long diffs into replies; cite `path:line`.
- When unsure, ask one concrete question instead of guessing. When a task
  conflicts with the docs, stop and report the conflict.
- Every question or approval request carries your recommendation and the
  reason in one or two lines, so the author can answer "ok". With several
  options, list them briefly and mark the recommended one. Put the question
  last, on its own line.

## Start of every session

1. Read `docs/progress.md`: current state, task board, last log entry.
2. Read the current phase file in `docs/phases/`.
3. Read only the sections of `docs/architecture.md`, `docs/security-model.md`
   and the ADRs the task touches. Other docs on demand.

One session works on one task. Use the `start-task` skill to begin and the
`close-task` skill to finish. If `.otea-work/handoff.md` exists, continue from
it.

## Decision tiers

Classify every decision before acting. When unsure, use the higher tier.

| Tier | Examples | Who decides | Record |
|------|----------|-------------|--------|
| 1. Local | Private names, function and module layout inside a crate, test structure, internal error wording, refactors that keep behavior | Implementer | Nothing beyond the commit |
| 2. Within the design | Choices the docs leave open at implementation level: data structures, algorithms, internal formats, defaults inside documented limits, wording of CLI help, ATT&CK ids and test cases of a rule, pending decisions in `progress.md` marked as implementation detail | `decision-maker` subagent | `.otea-work/decisions/<branch>.md`, then the PR "Decisions" section |
| 3. Direction | Anything in an ADR or `security-model.md`; privileges, capabilities, trust boundaries; public interfaces (CLI commands, config keys, event schema, rule format, API); host footprint; new dependencies; licenses; scope or phase changes; deleting outside the repository; anything hard to undo | Author | ADR or `progress.md` |

- Tier 2: ask the `decision-maker` with the options and your recommendation,
  apply its decision without asking the author, and log it. If it answers
  `ESCALATE`, the question is tier 3.
- Tier 3: ask the author with your recommendation (see Communication). Group
  several tier 3 questions into one message when possible.
- The author can reverse any tier 2 decision from the PR; treat a reversal as a
  new task item, not a failure.

## Context budget

- Keep the main session light: send wide searches and file sweeps to a
  subagent (Explore) and keep only its conclusion. Read file sections, not
  whole files, when you know what you need.
- Do not paste long command output into the conversation; filter it (`tail`,
  `grep`) to what matters.
- The context-check hook warns when the session is heavy. At the warning, plan
  a stop; at the second warning, run the `handoff` skill and tell the author to
  start a new session. Always hand off between tasks instead of continuing in
  the same session.

## Temporary files

- Scratch files (experiments, outputs, notes) go in `.otea-work/tmp/`, which
  git ignores. Do not create them elsewhere in the repository, in the home
  directory or in `/tmp` unless a tool requires it.
- The track-files hook records files created outside git tracking in
  `.otea-work/created-files.log`. The `clean-workspace` skill reviews and
  deletes leftovers at the end of every task.

## Roles

| Role | Who | Writes code | Responsibility |
|------|-----|-------------|----------------|
| Implementer | Main session | Yes, on its task branch | Plans, implements with tests, applies review fixes, updates `progress.md` |
| `tech-lead` | Subagent | No | Every task: acceptance criteria, architecture, conventions, docs |
| `security-auditor` | Subagent | No | Trust-boundary changes (`docs/workflow.md` section 5) |
| `detection-engineer` | Subagent | No | Changes to `rules/` or the rule format: ATT&CK mapping, test cases, false positives |
| `decision-maker` | Subagent | No | Tier 2 decisions and delegated plan approvals; escalates anything bigger |
| Author | Human | Yes | Decides tier 3 questions and approves ADRs; runs privileged tests on the test laptop; merges pull requests on GitHub |

Reviewers return `VERDICT: PASS` or findings. A reviewer never edits files.

### Review loop

- Launch every applicable reviewer at the same time, in one message, each
  with the task, requirement ids, branch and list of changed files, so they do
  not rediscover context.
- Save each verdict and its findings in `.otea-work/reviews/<branch>.md`, so a
  new session or another reviewer can read them.
- Re-review is a delta: continue the same reviewer if the client allows it;
  otherwise give a new one its previous findings and the diff since then, and
  ask it to check only the fixes and anything they touched.
- A finding from one reviewer that concerns another reviewer's area is passed
  to that reviewer in the same round.

## Skills

Use the matching skill instead of improvising its procedure.

| Skill | When |
|-------|------|
| `start-task` | Beginning of a session on a task |
| `close-task` | End of the task: checks, cleanup, progress, commit, push, pull request |
| `handoff` | The session is heavy, or work pauses mid-task |
| `clean-workspace` | End of a task, or leftover files are reported |
| `close-phase` | Author asks to close a phase |
| `new-crate` | A task needs a crate listed in `architecture.md` that does not exist |
| `new-rule` | Adding or changing a bundled detection rule |
| `fuzz-target` | Creating or changing a decoder or parser of untrusted input |
| `write-adr` | A new decision, or a change to an accepted one |

## Commands

```bash
cargo build --workspace
cargo test --workspace
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo deny check
cargo audit
cargo run -p otea -- rules test rules/                     # detection tests
cargo +nightly fuzz run <target> -- -max_total_time=60     # from fuzz/
```

Run fmt, clippy and test before asking for a review. Never mark work done
without showing their output.

## Non-negotiable rules

- Never run `sudo`, `nft`, `bpftool` (except read-only listing), `setcap`,
  `systemctl` or anything that changes firewall, kernel state, services or
  users on this machine. Tests that load eBPF programs or change nftables run
  on the test laptop and are executed by the author.
- `flush ruleset` never appears in the code. Otea touches only table
  `inet otea` (ADR-0006, ADR-0026).
- `otead` never holds `CAP_SYS_ADMIN`; eBPF programs observe only (ADR-0028).
- Subprocesses: absolute path plus argument vector, never a shell (NFR-1.2).
- `#![forbid(unsafe_code)]` in every crate except `otea-ebpf-monitor` and
  `otea-ebpf-programs`; there `unsafe` only where aya requires it, with a
  `SAFETY:` comment and security-auditor review.
- No `unwrap`, `expect` or `panic!` outside tests unless the invariant is
  commented. Parsers never panic.
- No SQL or `sqlx` outside `otea-store`. No distro names, account names or
  system paths outside `otea-platform`.
- Text from events (command lines, file names, user names, DNS names) is
  `untrusted`: it travels only in the sanitized envelope (ADR-0021).
- The AI interface never gains a capability from the "Never" row of ADR-0020.
- Otea writes only to its config, `data_dir` and its nftables table; its own
  logs go to stderr or journald (ADR-0013).
- A new dependency is justified in `docs/tech-stack.md` in the same change. No
  Apache-2.0 crate depends on AGPL-3.0 code (ADR-0015).
- Never change a decision silently. Disagreement with an ADR goes to the
  author; if accepted, it becomes a new ADR.

## Git

- `main`: protected, only merges from `dev` at phase close, tagged.
- `dev`: integration, receives squash-merged pull requests.
- Never commit or push to `main` or `dev`. Task branches from `dev`:
  `feat/<slug>`, `fix/<slug>`, `docs/<slug>`.
- On the task branch, commit, push and open the pull request to `dev` without
  asking (`close-task`). Stage only the task's files. The pull request body is
  short: what, how it was tested, review verdicts, ids. The author merges.
- Conventional Commits, imperative, summary at most 72 characters, `Refs:`
  footer with requirement ids (`FR-1.5`, `AC-1.1`). Scopes: `docs/workflow.md`
  section 2.
- Never force-push or rewrite published history. Never merge your own pull
  request.

## Code style

- Comments are one or two lines and explain why, not what. No commented-out
  code, no banner comments, no restating the function name.
- Every public item has a one-line doc comment; add detail only when the
  contract is not obvious.
- Errors: `thiserror` in libraries, `anyhow` only in binaries.
- Logging: `tracing` with structured fields; never secrets, never untrusted
  text above `debug`.
- Small functions, explicit types at crate boundaries, `pub(crate)` by default.
- Path-specific rules load from `.claude/rules/` when matching files are read.

## Workspace map

| Path | Content |
|------|---------|
| `crates/otea-core` | Event (OCSF-aligned), Alert, Action, ActivityRecord, provenance, config, EventStore trait, hash chain. No I/O |
| `crates/otea-platform` | Platform traits, Debian implementation |
| `crates/otea-store` | SQLite security events and activity log |
| `crates/otea-ebpf-monitor` | eBPF loader, capability probing, record decoding |
| `crates/otea-ebpf-programs` | Kernel-side eBPF programs, built separately |
| `crates/otea-rules` | Declarative rules engine |
| `crates/otea-responder` | Policy, allowlist, nftables backend |
| `crates/otea-{baseline,notify,integrity,mcp,api-types,protocol,logwatch}` | Later phases (see `docs/roadmap.md`) |
| `bins/` | `otea`, `otead`, `otea-server` |
| `rules/` | Bundled rules with their test cases |
| `dashboard/`, `packaging/`, `fuzz/` | Frontend (Phase 6), packaging, fuzz targets |

Feature crates never depend on each other; only binaries wire them together.
