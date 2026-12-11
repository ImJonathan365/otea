---
name: close-task
description: Finish an Otea task - definition of done, cleanup, progress update, commit, push and pull request to dev.
---

# Close a task

Run when the author invokes it, or when the plan they approved says to close
the task at the end. Stop at the first failing step and report.

1. Verify, showing the output:
   - `cargo fmt --all --check`
   - `cargo clippy --workspace --all-targets -- -D warnings`
   - `cargo test --workspace`
   - `cargo run -p otea -- rules test rules/` if rules or the engine changed.
   - `cargo deny check` and `cargo audit` if dependencies changed.
2. Confirm the last `tech-lead` verdict was PASS after the final changes, and
   the `security-auditor` and `detection-engineer` verdicts when they applied.
   If not, run them again.
3. Check docs (`docs/workflow.md` section 8): behavior, interfaces,
   dependencies (`tech-stack.md`) or threats (`security-model.md`) changed in
   this task are reflected in `docs/`.
4. Run the `clean-workspace` skill.
5. Update `docs/progress.md`:
   - Task status `done` on the board; "Current state" table (next step, active
     branch, blockers); acceptance criteria tracker.
   - New session log entry at the top, using the template in that file, with
     evidence (test counts, commands) and any deviation from the docs.
   - Criteria that need the test laptop stay `pending author` with the exact
     commands to run.
6. Commit on the task branch without asking: stage only the task's files
   (never `git add -A`), one commit or a few logical ones:

   ```
   <type>(<scope>): <summary, imperative, max 72 chars>

   <what and why, wrapped at 72, at most 5 lines>

   Refs: FR-x.y, AC-x.y
   ```

7. Push the task branch (`git push -u origin <branch>`) and open the pull
   request with `gh pr create --base dev`. Keep the body short:

   ```
   ## What
   <2 to 4 bullets>

   ## How it was tested
   <commands and counts; privileged tests pending for the author, if any>

   ## Reviews
   tech-lead: PASS; security-auditor: PASS | n/a; detection-engineer: PASS | n/a

   ## Decisions (tier 2, delegated)
   <one line each from .otea-work/decisions/<branch>.md, or "none">

   Refs: FR-x.y, AC-x.y
   ```

8. Delete `.otea-work/handoff.md` if it belongs to this task.
9. Tell the author in at most 4 lines: the PR link, the number of delegated
   decisions (they are in the PR), anything they must test or decide, and your
   recommendation for the next task.
10. Never push to `main` or `dev`, never force-push, never merge the pull
    request. The author merges on GitHub.
