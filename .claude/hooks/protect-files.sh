#!/usr/bin/env bash
# PreToolUse (Edit|Write): protects files that only the author or tools may
# change. Exit 2 blocks the edit and shows the reason to Claude.
set -u
source "$(dirname "$0")/lib.sh"

input="$(cat)"
path="$(json_field "$input" '.tool_input.file_path')"
[ -z "$path" ] && exit 0

root="${CLAUDE_PROJECT_DIR:-$(pwd)}"
rel="${path#"$root"/}"

case "$rel" in
  .git/*|*/.git/*)
    block "files inside .git are managed by git." ;;
  Cargo.lock|*/Cargo.lock)
    block "Cargo.lock is updated by cargo, not by hand." ;;
  .env|.env.*|*/.env|*/.env.*|*.pem|*.key|*secret*|*credentials*)
    block "secret material must not be created or edited by the assistant." ;;
  .claude/settings.json|.claude/hooks/*)
    block "hooks and project settings are changed by the author only." ;;
  LICENSE-APACHE|LICENSE-AGPL)
    block "license texts are added by the author from the official sources." ;;
  docs/adr/[0-9][0-9][0-9][0-9]-*.md)
    if [ -e "$root/$rel" ]; then
      block "accepted ADRs are immutable. Create a new ADR (write-adr skill) or ask the author to amend the status line."
    fi ;;
esac

exit 0
