---
name: start-task
description: Begin an Otea development task. Use at the start of a session when the author asks to work on the next task, a task number from the phase board, or a new feature or fix. Loads the right context, creates the task branch from dev and presents a plan before any code is written.
---

# Start a task

1. If `.otea-work/handoff.md` exists, read it first and continue that task
   from its next step instead of starting a new one.
2. Read `docs/progress.md`: current state, task board, last log entry and
   "Decisions pending from the author".
   - If the author did not name a task, propose the first `todo` task whose
     dependencies are `done`.
   - If a pending decision is needed before this task, ask for it with your
     recommendation.
3. Read the rows of the current `docs/phases/phase-*.md` for the task's
   requirement and acceptance ids, plus "Out of scope".
4. Read only the sections of `docs/architecture.md`, `docs/security-model.md`
   and the ADRs that the task touches.
5. Check the working tree: `git status` must be clean and the branch must be
   `dev` (or the task branch if resuming). If not, stop and report.
6. Create the branch: `git switch -c feat/<short-slug> dev` (`fix/` or `docs/`
   as appropriate).
7. Present the plan to the author, in Spanish, in at most 15 lines:
   - Task and ids covered.
   - Files and crates to create or change.
   - Tests that prove each acceptance criterion; which ones only the author can
     run on the test laptop.
   - Reviews that will apply (`tech-lead` always; `security-auditor` and
     `detection-engineer` when their paths are touched) and why.
   - Risks, open questions, or conflicts with the docs, each with your
     recommendation.
   - Whether you will close the task (commit, push, PR) at the end without
     asking again.
   End with the approval question on its own line.
8. Plan approval:
   - **Delegated** (default): if the plan has no tier 3 item and the task does
     not need the `security-auditor`, ask the `decision-maker` to approve it.
     On `PLAN: APPROVED`, show the author the plan in at most 8 lines as
     information and start working; do not wait.
   - **Author**: if the plan has a tier 3 item, the task needs the
     `security-auditor`, it is the first task of a phase, or the
     `decision-maker` escalates, wait for the author's approval.
   - If the task conflicts with the docs, do not start: explain the conflict
     and recommend a way out.
9. Mark the task `in progress` in `docs/progress.md` and set "Active branch".
