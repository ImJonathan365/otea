# ADR-0003: The central can only request predefined, signed, expiring actions

- Status: Accepted (amended by ADR-0019)
- Date: 2026-11-13

## Context

A central that can run commands on agents turns one compromise into a compromise
of the whole fleet. Fleet-wide response is still valuable: blocking an address
everywhere, lifting a block, reloading rules.

## Decision

- The protocol contains no command execution of any kind. Remote actions are a
  closed enum: `block_ip`, `unblock_ip`, `reload_rules`. Adding a variant requires
  a new ADR and a protocol version bump.
- Every action is an envelope with: action id, target agent id, type, typed
  parameters, issue time, expiry time. The envelope is signed with a dedicated
  ed25519 key of the central, separate from its TLS key.
- The agent verifies, in order: signature against the key pinned at enrollment,
  agent id, expiry, that the action id was not seen before, and that the action
  type is enabled in its local configuration.

```toml
[remote_actions]
accept = ["block_ip", "unblock_ip"]   # default: empty, nothing accepted
```

- An accepted action enters the normal responder policy: the allowlist, dry-run
  mode and duration and entry caps apply exactly as for local alerts.
- Every received action, accepted or rejected, is recorded as an event.

## Consequences

- A compromised central can at worst block non-allowlisted addresses for a
  bounded time, or lift Otea's own blocks. It cannot execute code, read
  files or change configuration.
- Each host owner keeps the final say, which matters most in SaaS mode.
- Signing on top of mTLS protects actions even if TLS is terminated by a proxy
  in front of the central, and gives a verifiable audit trail.
- Agents need reasonably correct clocks for expiry checks; a tolerance window
  is defined in the protocol.
- New fleet features are deliberately slower to add.
