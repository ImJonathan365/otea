#!/usr/bin/env bash
# SessionStart: adds the current branch, working tree state and the
# "Current state" table of docs/progress.md to the session context.
set -u
root="${CLAUDE_PROJECT_DIR:-$(pwd)}"
cd "$root" || exit 0

branch="$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo 'no git')"
changes="$(git status --porcelain 2>/dev/null | wc -l | tr -d ' ')"

echo "Otea session context"
echo "- Branch: $branch"
echo "- Uncommitted changes: $changes file(s)"
case "$branch" in
  main|dev) echo "- Warning: on '$branch'. Use the start-task skill to create a task branch before editing." ;;
esac

if [ -f docs/progress.md ]; then
  echo
  awk '/^## Current state/{f=1; print; next} f && /^## /{exit} f' docs/progress.md
  pending="$(awk '/^## Decisions pending/{f=1; next} f && /^## /{exit} f && /^\| [0-9]+ \|/{n++} END{print n+0}' docs/progress.md)"
  echo "- Pending author decisions: $pending (see docs/progress.md)"
fi

if [ -f .otea-work/handoff.md ]; then
  echo
  echo "Handoff from the previous session (.otea-work/handoff.md):"
  cat .otea-work/handoff.md
fi

if [ -s .otea-work/created-files.log ]; then
  n="$(wc -l < .otea-work/created-files.log | tr -d ' ')"
  echo
  echo "- Files created outside git tracking and not yet reviewed: $n (clean-workspace skill)"
fi

echo
echo "Reminders: reply to the author in Spanish, briefly, no emojis, with a recommendation on every question. One task per session; begin with the start-task skill, or continue from the handoff."

exit 0
