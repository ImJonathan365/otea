#!/usr/bin/env bash
# PreToolUse (Bash): blocks commands that change the system, the firewall or
# protected branches. Exit 2 blocks the call and shows the reason to Claude.
set -u
source "$(dirname "$0")/lib.sh"

input="$(cat)"
cmd="$(json_field "$input" '.tool_input.command')"
[ -z "$cmd" ] && exit 0

# Start of a command: line start or after ; & | ( or a space-separated `&&`.
s='(^|[;&|(`]|\$\()[[:space:]]*'

# Arguments of one command only: stop at separators so later commands
# (for example `gh pr create --base dev`) do not match.
a='[^;&|`)]*'

matches() { printf '%s' "$cmd" | grep -Eq -- "$1"; }

matches "${s}sudo([[:space:]]|$)" \
  && block "sudo is not allowed. Privileged tests run on the test laptop by the author."

matches "${s}(nft|iptables|ip6tables|iptables-nft|ufw|firewall-cmd)([[:space:]]|$)" \
  && block "firewall commands are not allowed on this machine. Use the fake backend in tests."

matches "flush[[:space:]]+ruleset" \
  && block "'flush ruleset' is forbidden in Otea (ADR-0006)."

# eBPF and kernel state: only read-only listing is allowed.
if matches "${s}bpftool([[:space:]]|$)"; then
  matches "${s}bpftool[[:space:]]+(-[a-zA-Z]+[[:space:]]+)*(prog|map|link|net|cgroup|btf|feature)[[:space:]]+(show|list|dump|probe)([[:space:]]|$)" \
    || block "bpftool may only list or show here. Loading or attaching programs is done by the author on the test laptop (ADR-0028)."
fi

matches "${s}(setcap|capsh|modprobe|insmod|rmmod)([[:space:]]|$)" \
  && block "capability and kernel module changes are not allowed on this machine."

matches "${s}sysctl[[:space:]]+(.*[[:space:]])?(-w|--write|-p|--load)([[:space:]]|$)" \
  && block "changing kernel parameters is not allowed on this machine."

matches "(/sys/fs/bpf|/sys/kernel/(debug|tracing))" \
  && block "touching bpffs or kernel tracing interfaces is not allowed. Use captured fixtures."

matches "${s}systemctl[[:space:]]+(.*[[:space:]])?(start|stop|restart|reload|enable|disable|mask|unmask|daemon-reload|kill|isolate)([[:space:]]|$)" \
  && block "changing services is not allowed. Ask the author."

matches "${s}(useradd|userdel|usermod|groupadd|groupdel|passwd|chown[[:space:]]+-R[[:space:]]+/)" \
  && block "user and system ownership changes are not allowed."

matches "rm[[:space:]]+(-[a-zA-Z]*[rR][a-zA-Z]*[[:space:]]+)+(/|~|\\\$HOME|\.\.)([[:space:]/]|$)" \
  && block "recursive delete outside the project is not allowed."

matches "(curl|wget)[^|]*\|[[:space:]]*(sudo[[:space:]]+)?(ba|z)?sh" \
  && block "piping downloads into a shell is not allowed."

matches "${s}git[[:space:]]+push${a}(--force|--force-with-lease|[[:space:]]-f([[:space:]]|$)|[[:space:]]\+)" \
  && block "force-push is not allowed."

matches "${s}git[[:space:]]+push${a}[[:space:]:+](main|dev)([[:space:]]|$)" \
  && block "pushing to main or dev is not allowed. Push the task branch and open a pull request."

matches "${s}git[[:space:]]+(reset[[:space:]]+--hard|clean[[:space:]]+-[a-zA-Z]*f|checkout[[:space:]]+--[[:space:]]+\.)" \
  && block "destructive git command. Ask the author first."

if matches "${s}git[[:space:]]+(commit|merge|rebase|push)([[:space:]]|$)"; then
  branch="$(git -C "${CLAUDE_PROJECT_DIR:-.}" rev-parse --abbrev-ref HEAD 2>/dev/null || true)"
  case "$branch" in
    main|dev) block "the current branch is '$branch'. Work on a task branch (start-task skill)." ;;
  esac
fi

exit 0
