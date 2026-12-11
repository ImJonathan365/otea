# ADR-0026: nftables chain layout for inbound, outbound and forwarded traffic

- Status: Accepted
- Date: 2026-11-15
- Amends: ADR-0006 (chain layout), ADR-0013 (host footprint)

## Context

ADR-0006 defines one table with a single `input` chain that drops listed
source addresses. Runtime detection (ADR-0016) needs to cut outbound
communication too, for example with a command and control server, and
ADR-0025 adds the `forward` hook for services published from containers.
Neither had a defined chain layout, set model or allowlist semantics. An
outbound block also creates a new way to hurt the host: blocking its DNS
resolver or its central. Finally, ADR-0013 lists the complete host footprint
and later decisions added items to it.

## Decision

1. **One table**, `inet otea`, as before.
2. **Sets shared by all directions:** `blocked_v4` and `blocked_v6`, with
   `flags timeout`. A block is a single element: unblocking removes it from
   every direction, and the cap (`max_blocked_entries`) counts it once.
3. **Allowlist sets:** `allow_v4` and `allow_v6` (CIDR ranges), loaded from
   configuration plus the implicit entries of point 6.
4. **Base chains**, all with priority `filter - 10` and **policy `accept`**
   (Otea never drops by default):

| Chain | Hook | Phase | Allowlist rule (first) | Block rule |
|-------|------|-------|------------------------|------------|
| `input` | input | 1 | source in `allow_*` -> `return` | source in `blocked_*` -> `drop` |
| `output` | output | 1 | destination in `allow_*` -> `return` | destination in `blocked_*` -> `drop` |
| `forward` | forward | 5 | source or destination in `allow_*` -> `return` | source or destination in `blocked_*` -> `drop` |

5. **No connection-state filter:** blocks also apply to established
   connections, so that communication with a command and control server is cut
   immediately.
6. **Implicit allowlist entries:** loopback (`127.0.0.0/8`, `::1`), the DNS
   servers read from `/etc/resolv.conf` at startup and at every reconcile, and
   the address of the configured central (Phase 6). Purpose: an outbound block
   must never leave the server without name resolution or without its central.
   `otea check-config` shows them with their origin. Each can be disabled
   individually with an explicit option (for example
   `allowlist.implicit_resolvers = false`); loopback cannot be disabled.
7. **Coexistence principles are unchanged** (`platform-support.md`, section 5):
   a `return` only makes Otea ignore that address and never opens anything;
   `drop` verdicts are final across tables; tables of ufw, firewalld, Docker or
   Podman are never read or modified.
8. **Operations:** atomic transactions with `nft -f` and JSON on stdin
   (unchanged); reconcile restores the table, the sets and every chain of the
   active phase; `teardown` deletes only `inet otea`.

Sketch (the `forward` chain exists from Phase 5):

```
table inet otea {
    set allow_v4   { type ipv4_addr; flags interval; }
    set allow_v6   { type ipv6_addr; flags interval; }
    set blocked_v4 { type ipv4_addr; flags timeout; }
    set blocked_v6 { type ipv6_addr; flags timeout; }

    chain input {
        type filter hook input priority filter - 10; policy accept;
        ip  saddr @allow_v4 return
        ip6 saddr @allow_v6 return
        ip  saddr @blocked_v4 counter drop
        ip6 saddr @blocked_v6 counter drop
    }

    chain output {
        type filter hook output priority filter - 10; policy accept;
        ip  daddr @allow_v4 return
        ip6 daddr @allow_v6 return
        ip  daddr @blocked_v4 counter drop
        ip6 daddr @blocked_v6 counter drop
    }

    chain forward {
        type filter hook forward priority filter - 10; policy accept;
        ip  saddr @allow_v4 return
        ip  daddr @allow_v4 return
        ip6 saddr @allow_v6 return
        ip6 daddr @allow_v6 return
        ip  saddr @blocked_v4 counter drop
        ip  daddr @blocked_v4 counter drop
        ip6 saddr @blocked_v6 counter drop
        ip6 daddr @blocked_v6 counter drop
    }
}
```

### Host footprint (amendment of ADR-0013, section 1)

These items are added to the footprint table of ADR-0013:

| Item | Created by | Removed by |
|------|------------|------------|
| `/var/lib/otea/activity.db` and its WAL files (ADR-0027) | daemon | purge (inside `/var/lib/otea/`); `teardown --purge` |
| `/var/lib/otea/baseline/` (ADR-0022) | daemon | purge (inside `/var/lib/otea/`) |
| `/etc/otea/rules.d/` (ADR-0017) | package (empty directory); content by the operator | purge |

`/etc/otea/rules.d/` is operator configuration: `remove` keeps it and `purge`
deletes it, exactly like the configuration file.

## Consequences

- One block cuts both directions with one element, one expiry and one entry
  against the cap. A direction-specific block does not exist.
- Implicit DNS entries trust `/etc/resolv.conf`, which is root-owned. An
  attacker with root who changes it is already outside the model (residual
  risk of local root in `security-model.md`).
- With `systemd-resolved` the real resolver can sit behind `127.0.0.53`, which
  loopback already covers, while the upstream servers are not in
  `/etc/resolv.conf`. How the upstream servers are obtained in that case is an
  open decision (`architecture.md`, `platform-support.md`).
- Blocking outbound traffic can break legitimate services when a shared
  address (CDN, NAT) is blocked. It is mitigated with short default durations,
  as for inbound.
- Because there is no connection-state filter, a block also interrupts
  sessions that were already open with that address, including the operator's
  own if the address is not allowlisted. The mandatory allowlist is the
  control.
- The allowlist is still enforced twice: in the responder policy and in the
  chains. An alert whose address matches an implicit entry is marked
  `allowlisted (implicit)`.
- Implicit entries do not satisfy the requirement of an operator-provided
  allowlist entry for enforce mode.
- The `accept` verdicts shown in the sketch of ADR-0006 become `return`; with
  policy `accept` the effect on Otea's own chain is the same.
- The clean-removal test of ADR-0013 covers the added footprint items.
