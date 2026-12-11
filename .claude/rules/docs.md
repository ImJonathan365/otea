---
paths:
  - "docs/**"
---

# Documentation rules

- English only, no emojis. Tables and lists before paragraphs. Most files stay
  between 40 and 150 lines.
- Accepted ADRs are immutable. A new decision is a new ADR that supersedes or
  amends the old one; only the old ADR's status line may change, and only with
  the author's approval.
- Precedence when documents conflict: ADRs, `security-model.md`,
  `architecture.md` and `platform-support.md`, phase files, everything else.
  Report conflicts; do not resolve them silently.
- Requirement ids (`FR-`, `NFR-`, `AC-`, `T-`) are never renumbered or reused.
  New ones take the next free number.
- Open questions go in an "Open decisions" section, not in code comments.
- `progress.md`: newest log entry first, factual and short.
- The crate list stays identical in `architecture.md`, `tech-stack.md` and
  `workflow.md`.
