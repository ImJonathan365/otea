#!/usr/bin/env bash
# PostToolUse (Edit|Write): records files created outside git tracking, so the
# clean-workspace skill can review and remove leftovers.
set -u
source "$(dirname "$0")/lib.sh"

input="$(cat)"
file="$(json_field "$input" '.tool_input.file_path')"
[ -z "$file" ] && exit 0

root="${CLAUDE_PROJECT_DIR:-$(pwd)}"
log="$root/.otea-work/created-files.log"
mkdir -p "$root/.otea-work"

case "$file" in
  "$root"/*)
    rel="${file#"$root"/}"
    case "$rel" in .otea-work/*) exit 0 ;; esac
    git -C "$root" ls-files --error-unmatch -- "$rel" >/dev/null 2>&1 && exit 0
    git -C "$root" check-ignore -q -- "$rel" 2>/dev/null && where="ignored" || where="untracked"
    ;;
  *) rel="$file"; where="outside-repo" ;;
esac

grep -Fq -- "	$rel" "$log" 2>/dev/null && exit 0
printf '%s\t%s\t%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$where" "$rel" >> "$log"
exit 0
