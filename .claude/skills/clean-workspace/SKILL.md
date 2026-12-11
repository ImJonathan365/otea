---
name: clean-workspace
description: Review and remove temporary files and leftovers created during Otea work. Use at the end of every task (close-task calls it), or when the session context reports files created outside git tracking.
---

# Clean the workspace

1. List candidates:
   - `.otea-work/created-files.log` (written by the track-files hook).
   - `git status --porcelain --untracked-files=all`.
   - Everything under `.otea-work/tmp/`.
2. Classify each path:
   - **Keep:** part of the task (it will be committed), or a cache the build
     needs (`target/`, `fuzz/corpus/`).
   - **Delete:** scratch scripts, test outputs, copies, logs and anything else
     this session or a previous agent session created that the task does not
     need.
   - **Ask:** anything not in the log and not obviously scratch, anything
     outside the repository, anything the author may have created.
3. Delete only paths classified as Delete that are inside the repository.
   Never delete outside the repository, never use `rm -rf` on a directory you
   did not create, never touch `docs/`, `.claude/` or tracked files.
4. Remove the deleted entries from `created-files.log`; keep entries for files
   that are kept or waiting on the author.
5. Report to the author in at most 5 lines: deleted, kept and why, and the
   paths to decide, each with your recommendation.
