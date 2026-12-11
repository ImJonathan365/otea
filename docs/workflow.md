# Workflow

## 1. Branches

| Branch | Purpose | Rules |
|--------|---------|-------|
| `main` | Released state | Protected. Receives only merges from `dev` when a phase closes. Every merge is tagged with a semver tag. No direct commits. |
| `dev` | Integration | Protected. Receives pull requests from task branches. CI must pass. |
| `feat/<slug>` | New functionality | One task per branch, branched from `dev` |
| `fix/<slug>` | Bug fix | Same |
| `docs/<slug>` | Documentation only | Same |

- Task branches are short-lived and deleted after merge.
- Merge to `dev` by squash, so one task equals one commit on `dev`.
- Merge `dev` to `main` with a merge commit, then tag (`v0.1.0` for Phase 1; see
  `roadmap.md`). Pre-1.0: a phase bumps the minor version, fixes bump the patch.

## 2. Commits

Conventional Commits, in English, imperative mood, no emojis.

```
<type>(<scope>): <summary, max 72 chars>

<body: what and why, optional>

Refs: FR-1.9, AC-1.1
```

The crate scopes mirror the workspace list in `architecture.md` (section 3)
and `tech-stack.md`; a new crate updates all three.

| Field | Allowed values |
|-------|----------------|
| Type | `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `build`, `ci`, `chore` |
| Scope | crate name without prefix (`core`, `platform`, `store`, `ebpf-monitor`, `ebpf-programs`, `rules`, `baseline`, `responder`, `notify`, `integrity`, `mcp`, `api-types`, `protocol`, `logwatch`), the short forms `ebpf` (both eBPF crates) and `rules` (also the `rules/` directory), `cli`, `daemon`, `server`, `dashboard`, `packaging`, `docs`, `ci` |

Breaking changes use `!` and a `BREAKING CHANGE:` footer.

## 3. Pull requests

- One task, one pull request, targeted at `dev`.
- Description lists the requirement and acceptance criterion identifiers covered,
  how it was tested, and any security-relevant change.
- Required before merge: green CI, tech-lead review passed, detection-engineer
  review passed when `rules/` or the rule format changed, security-auditor
  review passed when applicable (section 5), docs updated in the same change.

## 4. CI (every pull request)

| Job | Command | Fails on |
|-----|---------|----------|
| Format | `cargo fmt --all --check` | Any diff |
| Lint | `cargo clippy --workspace --all-targets -- -D warnings` | Any warning |
| Test | `cargo test --workspace` | Any failure |
| Policy | `cargo deny check` | License (ADR-0015), ban, source or advisory violation |
| Advisories | `cargo audit` | Known vulnerability |
| Detection tests | `otea rules test rules/` | Any bundled rule with a failing test case, or without an ATT&CK technique |

License verification: `deny.toml` allows only licenses compatible with the
crate that uses the dependency, and CI fails if a crate's `Cargo.toml`
has no `license` field.

`cargo deny` judges each dependency's license on its own; before the first
AGPL-3.0 component is added, CI gains a check that no Apache-2.0 crate has an
AGPL-3.0 crate in its dependency graph.

Dependabot (`.github/dependabot.yml`) proposes weekly pull requests to `dev`
for pinned actions and crates; the author reviews and merges them. The
`cargo-deny` and `cargo-audit` versions pinned in `ci.yml` are bumped by hand
in the same review.

Added as their phases arrive: short fuzz smoke run per decoder and parser,
replayed detection scenarios, frontend lint and type check, package build,
SBOM generation on release tags.

## 5. Working with AI

One new session per task. A session never continues into a second task.

| Role | Access | Responsibility |
|------|--------|----------------|
| Main session | Read and write | Implements the task with tests on its task branch |
| `tech-lead` subagent | Read only | Reviews the diff against the acceptance criteria, the architecture rules and this file; returns pass or a list of findings |
| `security-auditor` subagent | Read only | Reviews sensitive changes against `security-model.md`; returns pass or findings with threat identifiers |
| `detection-engineer` subagent | Read only | Reviews changes in `rules/` or in the rule format: ATT&CK mapping, positive and negative test cases, noise and evaluation cost; returns pass or a list of findings |

Session steps:

1. Read `progress.md`, the current phase file and the docs the task touches.
2. State the task, its requirement identifiers and the planned approach before
   writing code. If the task conflicts with the docs, stop and report.
3. Implement with tests. Run the CI commands locally.
4. Request the `tech-lead` review. Fix findings and repeat until pass.
5. Request the `security-auditor` review when the change touches any item below,
   and the `detection-engineer` review when it touches `rules/` or the rule
   format.
6. Update `progress.md` (section 8), commit, open the pull request.

Changes that require the security-auditor:

- Decoders and parsers of untrusted input; anything in `responder` or the
  nftables backend.
- eBPF programs and their loader; any new probe.
- The rules engine and the rule format; bundled rules that suggest an action.
- The AI interface: the capability layer, any adapter, any new operation, any
  change to the untrusted data envelope.
- Notifiers and any other outbound destination.
- Privileges: capabilities, systemd unit, AppArmor profile, file permissions.
- Subprocess execution; any `unsafe` block.
- Cryptography, the hash chain, key handling.
- Authentication, the socket, HTTP APIs, the agent-central protocol.
- New or updated dependencies; build and release pipeline.

Limits for AI sessions:

- Reviewers do not edit code; the main session applies fixes.
- No decision is changed silently. A disagreement with an ADR is raised to the
  author and, if accepted, becomes a new ADR.
- Nothing is marked done without evidence (test output, command result).
- Tests on the laptop that change firewall state or load eBPF programs are run
  by the author, not by an unattended session.

## 6. Conventions

| Topic | Rule |
|-------|------|
| Language | English everywhere: code, identifiers, comments, commits, docs |
| Emojis | None in code, commits or docs |
| Comments | Short, only where the code cannot explain itself; explain why, not what |
| `unsafe` | Avoided; each block has a `SAFETY:` comment and auditor review |
| Errors | `thiserror` types in libraries, `anyhow` only in binaries; no `unwrap` or `expect` outside tests unless the invariant is commented |
| Logging | `tracing`; never log secrets, tokens or full raw log lines at info level |
| Tests | Unit tests next to the code, integration tests in `tests/`, fixtures in `tests/fixtures/` |
| Naming | Crates `otea-<name>`; binaries `otead`, `otea`, `otea-server`; rule ids `<area>.<name>` |
| Licenses | Apache-2.0 for `otead`, `otea` and library crates; AGPL-3.0 for `otea-server` and the dashboard (ADR-0015) |
| Dependencies | Justified in `tech-stack.md` in the same pull request |
| Terminology | "allowlist" and "blocklist"; "agent" and "central" |

## 7. Repository files required from the first commit

| File | Content |
|------|---------|
| `SECURITY.md` | Disclosure policy: private reporting channel, acknowledgment and fix deadlines, supported versions |
| `LICENSE-APACHE` | Apache-2.0 text, for `otead`, `otea` and all library crates |
| `LICENSE-AGPL` | AGPL-3.0 text, for `otea-server` and `dashboard/` |
| `LICENSES.md` | Table of every crate and component with its license |
| `Cargo.toml` of each crate | `license` field set per ADR-0015 |

The first task of Phase 1 creates these files together with the workspace
skeleton. The reporting channel is GitHub private vulnerability reporting;
acknowledgment within 7 days, fix or mitigation within 90 days (30 for
critical); only the latest release is supported (author decision, recorded in
`progress.md`).

## 8. Definition of done (per task)

- [ ] Acceptance criteria for the task pass, with evidence.
- [ ] Tests added or updated; CI commands pass locally and in CI.
- [ ] Reviews passed (tech-lead always, detection-engineer and security-auditor
  when applicable).
- [ ] Docs updated if behavior, interfaces, dependencies or threats changed.
- [ ] `progress.md` updated: task entry, state table, next step.

## 9. Closing a phase

1. All acceptance criteria of the phase file verified on the test laptop and
   recorded in `progress.md`.
2. Open decisions of the phase resolved or moved explicitly to a later phase.
3. `dev` merged to `main`, tag created, roadmap status updated.
4. Next phase file written and reviewed before any implementation.
