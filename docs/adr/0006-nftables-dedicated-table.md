# ADR-0006: Dedicated nftables table, timeout sets, allowlist, dry-run

- Status: Accepted (amended by ADR-0026)
- Date: 2026-11-13

## Context

Automatic blocking is the most dangerous thing Otea does: a mistake can lock
the operator out or break rules managed by someone else (the operator, `ufw`,
`firewalld`, Docker). Blocks must also disappear on their own.

## Decision

- Otea owns exactly one table, `inet otea`, and never touches any other.
  `flush ruleset` is forbidden in the codebase.
- Blocked addresses live in sets with per-element timeouts, so the kernel
  expires them even if Otea is not running.
- The allowlist is mandatory and enforced twice: in the responder policy and as
  an early rule in the chain.
- Otea only issues `drop` for listed sources. It never accepts traffic on
  behalf of other rules.
- Dry-run is the default mode: actions are recorded, nothing is applied.
- Changes are applied as atomic `nft` transactions, with typed addresses
  serialized to JSON on stdin; no shell, no string interpolation.

```
table inet otea {
    set allow_v4   { type ipv4_addr; flags interval; }
    set allow_v6   { type ipv6_addr; flags interval; }
    set blocked_v4 { type ipv4_addr; flags timeout; }
    set blocked_v6 { type ipv6_addr; flags timeout; }

    chain input {
        type filter hook input priority -10; policy accept;
        ip  saddr @allow_v4 accept
        ip6 saddr @allow_v6 accept
        ip  saddr @blocked_v4 counter drop
        ip6 saddr @blocked_v6 counter drop
    }
}
```

`accept` here only ends Otea's own chain; other tables still filter the packet.

## Consequences

- Coexists with `ufw`, `firewalld` and manual rules without reading or editing them.
- Removal is one command: `nft delete table inet otea`.
- The table is not persistent across reboots by design; the daemon rebuilds it
  from the store at startup and at periodic reconcile.
- Only the `input` hook is covered: services published from containers pass
  through `forward` and are not protected yet (open point for a later phase).
- Requires `CAP_NET_ADMIN` and the `nft` binary; the backend sits behind a
  `FirewallBackend` trait so tests use a fake and a netlink backend can replace
  the subprocess later.
- Blocking by source address affects everyone behind a shared address; default
  durations stay short.
