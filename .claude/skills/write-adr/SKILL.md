---
name: write-adr
description: Draft a new Architecture Decision Record for Otea. Use when a task requires a new technical decision, a change to an accepted ADR, or when the author approves a change that contradicts the docs.
---

# Write an ADR

1. Read `docs/adr/README.md` (index, template, amendment rule) and every ADR the
   decision touches.
2. Take the next free number `NNNN`. File:
   `docs/adr/NNNN-short-title-in-kebab-case.md`.
3. Use the template exactly. Keep it between 25 and 60 lines:
   - Context: facts and constraints only.
   - Decision: stated so it can be verified in code or by a test.
   - Consequences: positive, negative, follow-up work, open points.
4. Set `Status: Proposed`. Only the author changes it to `Accepted`.
5. If it supersedes or amends an older ADR, prepare the one-line status change
   for the old ADR and show it to the author; do not apply it without approval.
6. Update the index table and the relations table in `docs/adr/README.md`,
   and any docs that reference the old decision (`architecture.md`, phase
   files, `security-model.md`, `progress.md` resolved decisions).
7. Present the draft to the author in Spanish with a two-line summary of what
   changes and why, the alternatives you rejected, and your recommendation.
