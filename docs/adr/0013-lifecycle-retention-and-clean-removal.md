# ADR-0013: Lifecycle, retention and clean removal

- Status: Accepted (amended by ADR-0026, ADR-0027, ADR-0030)
- Date: 2026-11-13
- Amends: ADR-0001 (retention), ADR-0005 (retention), ADR-0008 (paths, uninstall)

## Context

Otea runs for months on production servers. Operators expect to stop, pause
and remove it easily, and expect its footprint to stay constant over time.
Earlier ADRs required a retention policy without defining it, and ADR-0008
reserved `/var/log/otea/` and described uninstall in one line.

## Decision

### 1. Complete host footprint

Otea creates only the items below. Anything else is a bug.

| Item | Created by | Removed by |
|------|------------|------------|
| Binaries in `/usr/bin` | package | remove |
| systemd unit, AppArmor profile | package | remove |
| nftables table `inet otea` | daemon at start | `on_stop = "remove"`, teardown, remove |
| `/run/otea/` | systemd `RuntimeDirectory` | systemd on stop |
| `/etc/otea/` | package | purge |
| `/var/lib/otea/` | systemd `StateDirectory` | purge |
| User and group `otea` | package | purge |

- No `/var/log/otea/`. Otea's own logs go to journald only (stderr under
  systemd), so the system rotates them. This replaces the path in ADR-0008.
- No cron jobs, timers, files in home directories, or temporary files outside
  `PrivateTmp`. Otea never edits `/etc/nftables.conf` or any rule outside its
  table, so nothing it does survives a reboot unless the service starts again.

### 2. Bounded storage

```toml
[storage]
retention = "90d"        # minimum 7d, must exceed responder.max_block_duration
max_db_size = "512MB"
```

- A maintenance step runs in the single writer at startup and every hour.
- It deletes events older than `retention`, always as a whole prefix of the
  chain with a signed checkpoint (ADR-0005), so `verify` still passes.
- If the database exceeds `max_db_size`, it deletes further old prefixes until
  the size is below 90% of the cap and emits a `StorageCapReached` warning event.
- SQLite settings: `auto_vacuum = INCREMENTAL` at creation and
  `PRAGMA incremental_vacuum` after each deletion, so the file actually shrinks;
  `journal_size_limit = 64MiB` so the WAL file stays bounded; `PRAGMA optimize`
  daily.
- Cursors and file offsets are single rows overwritten in place. The uplink queue
  (Phase 5) counts against `max_db_size`; delivered rows are deleted.

### 3. Stop

- SIGTERM or `systemctl stop`: stop sources, drain, flush, exit within 5 s.
- `[general] on_stop = "keep" | "remove"`, default `keep`. With `keep`, active
  blocks stay in the kernel until they expire, so protection survives restarts and
  upgrades. With `remove`, the table is deleted on stop.
- `systemctl disable --now otead` stops it permanently. After a reboot no
  Otea state is active, because nftables state is not persisted by Otea.

### 4. Pause (Phase 1.5, needs the socket)

- `otea pause [--for <duration>] [--release-blocks]` switches the running
  daemon to dry-run; detection and alerts continue. `--release-blocks` also
  removes active blocks. `otea resume` returns to the configured mode.
- A pause with a duration resumes automatically. Pause and resume are recorded as
  events and shown in `otea status`.

### 5. Removal

| Command | Effect |
|---------|--------|
| `otea teardown` (Phase 1) | Deletes table `inet otea` only |
| `otea teardown --purge` (Phase 1) | Also deletes `data_dir` after confirmation; the config file is left to the operator |
| `apt remove otea` | Stops and disables the service; deletes the table, unit, AppArmor profile and binaries; keeps `/etc/otea/` and `/var/lib/otea/` (Debian convention) |
| `apt purge otea` | Everything above plus `/etc/otea/`, `/var/lib/otea/` and the `otea` user and group |
| `dnf remove otea` (future) | Equivalent to purge; a modified config is kept as `.rpmsave` (RPM convention) |

### 6. Verification

- Clean-removal test (Phase 1.5): snapshot `nft list ruleset`, `/etc/passwd`,
  `/etc/group`, the file lists of `/etc`, `/usr`, `/var`, and
  `systemctl list-unit-files`; install, run, purge; snapshot again. The diff must
  be empty.
- Long-run test (Phase 1): synthetic events equivalent to six months of activity
  in dry-run; the database stays under `max_db_size`, shrinks after retention, and
  passes `verify`.

## Consequences

- Disk use is bounded and predictable; memory was already bounded (NFR-1.5).
- Local history older than `retention` is lost. Operators who need longer history
  use a central (Phase 5) or raise the value; an export command can be added later.
- Default `keep` means blocks outlive a stop. This is documented, visible in
  `otea status`, and reversible with `teardown`.
- Incremental vacuum and checkpoints cost a little I/O once per hour.
- Packaging scripts (`postinst`, `prerm`, `postrm`) carry real logic and need
  tests; the clean-removal test is part of the Phase 1.5 acceptance criteria.
