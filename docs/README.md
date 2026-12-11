# Otea documentation

This folder is the source of truth for Otea. Every person and every AI session
reads from here before changing code. If code and docs disagree, fix one of them in
the same pull request; never leave them diverged.

## Reading order

| # | File | Answers | Read when |
|---|------|---------|-----------|
| 1 | [vision.md](vision.md) | Why the project exists, for whom, what it is not, licensing and central principles | First contact |
| 2 | [architecture.md](architecture.md) | Deployment modes, components, crates, data model, event flow, interfaces (including the AI capability layer and its adapters) | Before any design or code task |
| 3 | [security-model.md](security-model.md) | Threats against Otea itself and their controls, including eBPF, rules and the AI interface | Before touching anything privileged, networked, parsed or exposed to an AI client |
| 4 | [tech-stack.md](tech-stack.md) | Which crates and tools, and why | Before adding a dependency |
| 5 | [platform-support.md](platform-support.md) | Multi-distro and multi-architecture strategy, abstraction layer, eBPF capability probing | Before touching eBPF, firewall, paths, packaging |
| 6 | [ui-design.md](ui-design.md) | Visual principles and design tokens | Before any dashboard or TUI work |
| 7 | [roadmap.md](roadmap.md) | Phases, goals, deliverables, future work | Planning |
| 8 | [phases/phase-1.md](phases/phase-1.md) | Requirements and acceptance criteria of the current phase | Every task in that phase |
| 9 | [adr/](adr/README.md) | Decisions already taken, with rationale | Before proposing to change a decision |
| 10 | [workflow.md](workflow.md) | Branching, CI, AI-assisted workflow, conventions | Before the first commit |
| 11 | [progress.md](progress.md) | Current state and session log | Start and end of every session |

Minimum reading for an implementation session: `progress.md`, the current phase
file, and the sections of `architecture.md` and `security-model.md` that the task
touches.

## Precedence

When two documents conflict, the higher one wins and the conflict is reported:

1. ADRs (`adr/`)
2. `security-model.md`
3. `architecture.md`, `platform-support.md`
4. Phase files (`phases/`)
5. Everything else

## Identifiers

| Prefix | Meaning | Example |
|--------|---------|---------|
| `FR-<phase>.<n>` | Functional requirement | `FR-1.4` |
| `NFR-<phase>.<n>` | Non-functional requirement | `NFR-1.2` |
| `AC-<phase>.<n>` | Acceptance criterion | `AC-1.7` |
| `ADR-<nnnn>` | Architecture decision record | `ADR-0006` |
| `T-<area>-<n>` | Threat in the security model | `T-DAEMON-2`, `T-AI-4`, `T-RULE-1` |

Commits, pull requests and `progress.md` entries reference these identifiers.

## Glossary

| Term | Meaning |
|------|---------|
| Agent | A host running `otead` that reports to a central server |
| Central | An `otea-server` instance (self-hosted or hosted) |
| Event | A normalized, security-relevant observation. All modules emit this one type |
| Alert | A conclusion drawn by a rule from one or more events |
| Rule | A declarative detection in a data file: id, severity, ATT&CK technique, condition, suggested action and test cases. Evaluated by the rules engine; cannot execute code (ADR-0017) |
| Baseline | The learned and operator-approved normal behavior of one host (ADR-0022). Distinct from the integrity baseline of ADR-0014 |
| Deviation | An observation that departs from the active baseline; emitted as an event that rules can use |
| Incident | A group of related alerts and events produced by a correlation rule, or proposed with cited event ids |
| Evidence snapshot | A read-only, size-bounded capture taken on a critical alert (process tree, connections, binary hash, user, container), stored as an event in the chain |
| AI client | A program that uses a model and calls Otea's AI interface through an adapter. The model lives in the client, never in Otea |
| Capability layer | The single implementation, inside the local API of `otead`, of what an AI client may do (Read, Hunt, Propose; never the Never row), with authorization, limits, audit and the untrusted envelope (ADR-0029) |
| Adapter | A thin translator that exposes the capability layer to AI clients in one form (MCP, compact CLI, typed API); it has no security logic of its own (ADR-0029) |
| MCP interface | The candidate adapter (A) that exposes the capability layer over the Model Context Protocol (ADR-0020, ADR-0029); not the only AI interface |
| Field provenance | Mark on every event field: `trusted` (from the kernel or eBPF) or `untrusted` (text an attacker can choose) (ADR-0021) |
| Action | A response executed (or simulated) by the responder, for example an IP block |
| Allowlist | Addresses that Otea must never block |
| Dry-run | Mode in which actions are recorded but never applied |
| Enforce | Mode in which actions are applied |
| Uplink | The outbound connection from an agent to a central |

## Rules for editing these docs

- English only. No emojis. Tables and lists before long paragraphs.
- A decision change requires a new ADR that supersedes or amends the old one; ADRs are not rewritten.
- Every new attack surface updates `security-model.md` in the same change.
- A new phase gets its own `phases/phase-<n>.md` before implementation starts.
- Open questions live in a section named "Open decisions" in the relevant file, not in code comments.
