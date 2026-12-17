# Phase 1 - Standalone behavior core

Goal: one `otea` binary, run in the foreground on Debian 13, that observes
process execution, privilege changes and outbound connections through eBPF,
evaluates declarative rules mapped to MITRE ATT&CK, keeps a short sealed
activity log for context, alerts in the terminal, and blocks addresses through
nftables safely, inbound and outbound.
Tag on completion: `v0.1.0`.

Crates in scope: `otea-core`, `otea-platform` (Debian), `otea-store` (sqlite),
`otea-ebpf-monitor`, `otea-ebpf-programs`, `otea-rules`, `otea-responder`,
binary `otea`. Repository directory `rules/` with the bundled rules.

Decisions this phase implements: ADR-0005, ADR-0006, ADR-0013, ADR-0016,
ADR-0017 (single-event rules and thresholds; sequences arrive in Phase 3),
ADR-0018, ADR-0021 (field provenance only), ADR-0026 (`input` and `output`
chains), ADR-0027, ADR-0028.

## 1. Functional requirements

| ID | Requirement |
|----|-------------|
| FR-1.1 | Load configuration from a TOML file (`--config`, default `/etc/otea/otea.toml`). Unknown keys and invalid values are errors that name the key. `otea check-config` validates without running. |
| FR-1.2 | eBPF source for process execution (tracepoint `sched/sched_process_exec`, ADR-0028): every successful `execve` produces a draft with PID, parent PID, UIDs, the real path of the executable (trusted) and the command line (untrusted). |
| FR-1.3 | eBPF source for privilege changes (fentry on `commit_creds`, kprobe as fallback, ADR-0028): a process whose effective UID changes from non-zero to 0 produces a draft with PID, old and new UIDs and the real path of the executable. |
| FR-1.4 | eBPF source for outbound connections (tracepoint `sock/inet_sock_set_state`, transition to `TCP_SYN_SENT`, ADR-0028): every outbound TCP connection attempt over IPv4 or IPv6 produces a draft with PID, UID, executable path, destination address and port. |
| FR-1.5 | At startup, probe the kernel for the required eBPF capabilities (BTF/CO-RE, the chosen tracepoints, fentry with kprobe fallback, lockdown mode), never by version check. Only observation programs are loaded; no LSM programs (ADR-0028). Record the set of active probes as a `System` event. In enforce mode, refuse to start if a required probe is unavailable; the message names it. |
| FR-1.6 | Normalize observations into `Event` values aligned with OCSF (Process Activity, Network Activity; ADR-0018). Every field carries provenance `trusted` or `untrusted`; untrusted text is stored only in the envelope: escaped, truncated, without control or invisible Unicode characters (ADR-0021). `events list --json` prints OCSF JSON with the Otea extension. |
| FR-1.7 | Rules engine (ADR-0017): load bundled rules and operator rules from `/etc/otea/rules.d/`. A rule declares id, description, severity, ATT&CK technique, condition (single-event matches and sliding-window thresholds per subject), suggested action and test cases. Rules cannot execute code or commands. |
| FR-1.8 | `otea rules check [path]` validates rule files and names the file, rule id and field of each error. `otea rules test [path]` runs the test cases of each rule and exits non-zero if any case fails. `otea run` refuses to start with an invalid rule. |
| FR-1.9 | Bundled rule `exec.from_tmp`: a binary executed from `/tmp` or `/dev/shm` raises an alert. |
| FR-1.10 | Bundled rule `exec.webserver_shell`: a process running as a web server account (provided by the platform layer, `www-data` on Debian) executes a shell, and an alert is raised. |
| FR-1.11 | Bundled rule `priv.unexpected_root`: a transition to UID 0 by an executable that is not in the rule's list of expected privilege brokers raises an alert. The list is extendable in config. |
| FR-1.12 | Print each alert to the terminal on one line: UTC time, severity label, rule id, ATT&CK technique, subject (process or address), summary, action taken. Untrusted text is printed sanitized. Honor `NO_COLOR`. `--json` prints one JSON object per line. |
| FR-1.13 | When a rule's suggested action is `block_ip`, block the address in both directions (inbound from it and outbound to it) by adding it as one element to a timeout set in table `inet otea` (IPv4 and IPv6). Chain layout per ADR-0026: chains `input` and `output` in this phase, sets `blocked_v4` and `blocked_v6` shared by both directions, priority `filter - 10`, policy `accept`, no connection-state filter. The table, sets and chains are created if missing. |
| FR-1.14 | Allowlist of addresses and CIDR ranges, enforced in the responder policy and in both chains (ADR-0026). Implicit entries: loopback (`127.0.0.0/8`, `::1`, cannot be disabled) and the DNS servers read from `/etc/resolv.conf` at startup and at every reconcile (can be disabled with `allowlist.implicit_resolvers = false`). `otea check-config` shows the implicit entries with their origin. An allowlisted address is never blocked in either direction; the alert is still raised and marked `allowlisted`, or `allowlisted (implicit)` for an implicit entry. Enforce mode refuses to start with no operator-provided entry; implicit entries do not count. |
| FR-1.15 | Modes `dry-run` (default) and `enforce`. In dry-run, actions are recorded with status `dry_run` and nftables is not modified. `--dry-run` overrides the config. |
| FR-1.16 | Every block has a duration, capped by `max_block_duration`. The total number of active blocks is capped by `max_blocked_entries`. |
| FR-1.17 | Persist security events (alerts, actions, system events, activity seals) in `otea.db`, SQLite (WAL), through the `EventStore` trait. No SQL outside `otea-store`. |
| FR-1.18 | Security events form a BLAKE3 hash chain. `otea verify --config <path>` checks it and reports the first broken sequence number; it also checks the sealed activity blocks (FR-1.28). Output: `ok: N events` or `chain broken at seq N: <reason>`. Exit codes: 0 intact, 1 broken chain, 2 I/O or configuration error. In Phase 1 it runs as root, since `otea.db` is root-owned 0600; from the Phase 1.5 unit it runs as user `otea` (T-DAEMON-12). A configuration writable by group or others, or a `data_dir` not owned by the effective uid or writable by group or others, is refused (exit 2). |
| FR-1.19 | On startup, reconcile: re-add unexpired blocks from the store with their remaining time; mark expired ones `expired`. |
| FR-1.20 | CLI subcommands: `run`, `check-config`, `rules check`, `rules test`, `events list`, `blocks list`, `unblock <addr>`, `verify`, `teardown` (deletes only table `inet otea`; `--purge` also deletes `data_dir` after confirmation). |
| FR-1.21 | On SIGINT or SIGTERM, stop cleanly: detach probes, drain, flush. With `on_stop = "keep"` (default) active blocks expire in the kernel; with `"remove"` the table is deleted. No eBPF program or map stays loaded after exit. |
| FR-1.22 | Bound storage per ADR-0013: delete events older than `retention` as whole chain prefixes with a checkpoint; enforce `max_db_size`; incremental vacuum after deletions; WAL limited by `journal_size_limit`. Runs at startup and hourly. |
| FR-1.23 | Otea writes only to its config path, `data_dir` and the nftables table. Its own logs go to stderr only; no log files. |
| FR-1.24 | Rule format version: every rule file declares `version: 1`. A file without a version or with an unknown version is rejected. The field `sequence` is reserved: `otea rules check` and `otea run` reject it with a message saying that it is available from Phase 3. |
| FR-1.25 | Activity log (ADR-0027): observations from the probes that raise no alert are written as activity records to `activity.db` (SQLite, WAL) in `data_dir`, through `otea-store`. Field provenance, the untrusted envelope and masking apply before storage, as for security events. |
| FR-1.26 | Aggregation: repeated observations with the same key within a 60-second window are stored as one record with a counter and first and last time. Keys: execution = (executable path, parent path, UID, container); connection = (executable path, UID, destination address and port). Values are configurable within limits. |
| FR-1.27 | Activity retention and cap: records older than `activity.retention` (default 48 h) are deleted; the file is kept under `activity.max_size` (default 256 MB). If the cap forces deletion of records before their retention is reached, an `ActivityEvicted` event records the count and the time range. |
| FR-1.28 | Block sealing: every 5 minutes, or every 10,000 records if that comes first, the writer closes a block, computes a BLAKE3 hash over the canonical serialization of its records and appends an `ActivityBlockSealed` event (id range, record count, hash) to the security chain. `otea verify` checks every block still within retention and reports an altered block; blocks deleted by retention are reported as `expired`, not as an error. |
| FR-1.29 | Context copy: when a rule raises an alert, the related activity is copied, bounded in size, into the security event: ancestors of the process (up to 8 levels) and recent connections and executions of the same PID and its children within the rule's window. |
| FR-1.30 | Activity configuration: `[activity] enabled` (default `true`), `retention` (minimum 1 hour, maximum 30 days) and `max_size`. When disabled, `check-config` warns that hunting and alert context are limited. The activity log never leaves the host. |

Bundled rules and their ATT&CK mapping (proposed; confirmed when each rule is
written):

| Rule id | Detects | Severity | ATT&CK technique | Suggested action |
|---------|---------|----------|------------------|------------------|
| `exec.from_tmp` | Execution of a binary located in `/tmp` or `/dev/shm` | Warning | T1059 Command and Scripting Interpreter | none (alert only) |
| `exec.webserver_shell` | A web server account spawns a shell | Critical | T1505.003 Server Software Component: Web Shell | none (alert only) |
| `priv.unexpected_root` | Unexpected transition to UID 0 | Critical | T1068 Exploitation for Privilege Escalation | none (alert only) |

No bundled rule in this phase suggests `block_ip` (see open decisions). The
responder is exercised with the acceptance fixture rule `test.block_outbound`,
installed in `rules.d` for the test run only: an outbound connection to the
test address `A` raises an alert with suggested action `block_ip`.

Example configuration (defaults shown):

```toml
[general]
mode = "dry-run"                 # "dry-run" | "enforce"
data_dir = "/var/lib/otea"
on_stop = "keep"                 # "keep" | "remove"

[storage]
retention = "90d"                # 7d to 3650d, greater than max_block_duration
max_db_size = "512MB"

[allowlist]
addresses = ["192.168.1.10"]     # loopback is implicit and cannot be disabled
implicit_resolvers = true        # DNS servers from /etc/resolv.conf

[activity]
enabled = true
retention = "48h"                # minimum 1h, maximum 30d
max_size = "256MB"

[sources.ebpf]
process_exec = true
privilege_change = true
outbound_connect = true

[rules]
bundled = true
dir = "/etc/otea/rules.d"

[rules.params."priv.unexpected_root"]
extra_expected = []              # added to the built-in list of privilege brokers

[responder]
default_block_duration = "1h"      # 1m to 30d, at most max_block_duration
max_block_duration = "24h"         # 1m to 30d
max_blocked_entries = 10000
```

## 2. Non-functional requirements

| ID | Requirement |
|----|-------------|
| NFR-1.1 | Only table `inet otea` is ever created, changed or deleted. `flush ruleset` appears nowhere in the code. |
| NFR-1.2 | Subprocesses (`nft`) are started with absolute paths and argument vectors, never through a shell. Addresses reach `nft` as typed values serialized to JSON on stdin. |
| NFR-1.3 | All Phase 1 crates declare `#![forbid(unsafe_code)]`, except `otea-ebpf-monitor` and `otea-ebpf-programs`, which may use `unsafe` only where aya requires it. Each such block has a `SAFETY:` comment and security-auditor review. |
| NFR-1.4 | Decoders and parsers (eBPF records, rule files, config) never panic on any input, bound field length (command lines truncated at 4 KiB and counted), and each has a fuzz target and property tests. |
| NFR-1.5 | Rule state, the in-memory process table, the activity aggregation table and channels are bounded; memory does not grow with the number of processes, destinations or subjects beyond the configured caps. Rule evaluation has limits on state per rule, window length and number of rules. When the aggregation table is full, records are flushed early or dropped and counted, and the count is reported as an event. |
| NFR-1.6 | Initial performance targets on the test laptop: 1,000 process executions per second and 2,000 outbound connections per second sustained without loss of events that match a rule; resident memory under 60 MB; idle CPU under 1%; added latency per `execve` under 50 microseconds on average. Activity log writes, aggregation and sealing run under the same load and must not cause loss of events that match a rule. Targets are revised after first measurement. |
| NFR-1.7 | Time from the triggering kernel event to the terminal alert, and to the nftables element when a block applies: under 2 seconds. |
| NFR-1.8 | `otea.db` and `activity.db` are created with mode 0600; config with group or world write permission is rejected; rule files with group or world write permission, or not owned by root, are rejected. |
| NFR-1.9 | A failure of `nft`, of the store or of a probe never crashes the process silently: the action is marked `failed`, an error is printed, detection continues with the remaining probes. |
| NFR-1.10 | CI is green: `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test`, `cargo deny check` (including licenses, ADR-0015), `cargo audit`, and `otea rules test` on the bundled rules. |
| NFR-1.11 | Platform-specific values (web server accounts, expected privilege brokers, system paths) come from `otea-platform` only. |
| NFR-1.12 | Public items are documented; each crate has a short crate-level doc comment. |
| NFR-1.13 | Disk use is bounded by `max_db_size` plus `activity.max_size`; no WAL file exceeds `journal_size_limit` after a checkpoint. |
| NFR-1.14 | eBPF programs are observation programs only (tracepoints, fentry or kprobe; ADR-0028), are embedded in the binary, pass the kernel verifier on the supported kernel, use bounded maps and ring buffers, and never write to kernel or process memory. Records lost in the ring buffer are counted and reported as an event. |
| NFR-1.15 | Every bundled rule declares an ATT&CK technique and at least one test case that must trigger it and one that must not. |
| NFR-1.16 | `SECURITY.md` exists in the repository root from the first commit, with a private reporting channel and response deadlines. |

## 3. Acceptance criteria

Defaults from the example config apply unless stated. `L` is the test laptop;
`A` is a second machine that is not allowlisted. "Fixture rule" is
`test.block_outbound` described above.

| ID | Given | When | Then |
|----|-------|------|------|
| AC-1.1 | Otea running on `L` | A binary is copied to `/tmp` and executed (`cp /bin/true /tmp/t && /tmp/t`) | Alert `exec.from_tmp` is printed in under 2 s with its ATT&CK technique; the event carries the real path as trusted and the command line as untrusted |
| AC-1.2 | Otea running on `L` | The web server user launches a shell (`sudo -u www-data /bin/sh -c true`) | Alert `exec.webserver_shell` is printed in under 2 s |
| AC-1.3 | A setuid-root test helper that is not in the expected list | An unprivileged user runs it | Alert `priv.unexpected_root` is printed; running `sudo true` raises none |
| AC-1.4 | A rule file in which one test case does not match its expectation | `otea rules test <file>` | Exit code is non-zero and the message names the rule id and the failing case |
| AC-1.5 | A rule file with an unknown field or an invalid condition | `otea rules check <file>`, then `otea run` with it in `rules.d` | Both exit non-zero and name the file, rule id and field |
| AC-1.6 | Enforce mode, fixture rule installed | A process on `L` connects to `A` | The alert is printed within 2 s; `nft list table inet otea` shows `A` in `blocked_v4` with about 1 h remaining; packets from `A` and to `A` are dropped; the action has status `applied` |
| AC-1.7 | Enforce mode, fixture rule, `A` on the allowlist | Same as AC-1.6 | Alert is printed marked `allowlisted`; the set does not contain `A`; traffic with `A` flows |
| AC-1.8 | Dry-run mode, fixture rule | Same as AC-1.6 | Alert is printed marked `dry-run`; action status is `dry_run`; `nft list ruleset` is identical before and after |
| AC-1.9 | Enforce mode with an empty allowlist | `otea run` | Exit code is non-zero and the message names `allowlist.addresses` |
| AC-1.10 | Fixture rule with a block duration of 1 minute | A block is applied and 90 s pass | `A` is no longer in the set and can be reached again; `blocks list` shows it as `expired` |
| AC-1.11 | A pre-existing ruleset with other tables | `run` with a block, then `teardown` | Everything outside `inet otea` is byte-identical before and after; the table is gone after `teardown` |
| AC-1.12 | An active block with time remaining | The process is stopped, the table is deleted by hand, the process is started | The block is restored with its remaining time, not the full duration |
| AC-1.13 | A database with events | `otea verify` | Reports success; after one row is edited with `sqlite3`, it reports the first broken sequence number and exits non-zero |
| AC-1.14 | An active block for `A` | `otea unblock A` | `A` leaves the set in both directions; the action is `reverted`; an event records it |
| AC-1.15 | A config with an unknown key or an invalid duration | `otea check-config` | Exit code is non-zero and the message names the key |
| AC-1.16 | A running process | SIGTERM | Exits with code 0 within 5 s; the database passes `verify`; `bpftool prog show` lists no Otea program |
| AC-1.17 | An IPv6-capable setup | AC-1.6 over IPv6 | The address is in `blocked_v6` |
| AC-1.18 | Otea running | A file named with terminal escape sequences and bidirectional control characters is executed from `/tmp` | The alert line contains no control or invisible characters; `events list --json` shows the name only inside the untrusted envelope, escaped |
| AC-1.19 | `retention = "7d"`, synthetic events spread over 30 days (fake clock) | Maintenance runs | Only the last 7 days remain; the file size decreases; `verify` passes |
| AC-1.20 | `max_db_size = "50MB"`, dry-run, synthetic load equivalent to six months | The load completes | The file stays under 50 MB, a `StorageCapReached` event exists, `verify` passes |
| AC-1.21 | `on_stop = "remove"`, an active block | SIGTERM | Table `inet otea` no longer exists; the rest of the ruleset is unchanged |
| AC-1.22 | A file list of `/etc`, `/var` and `/usr` taken before the first run (excluding `/var/log` and `/var/cache`) | Several runs, then `teardown --purge` | No table `inet otea`; `data_dir` is gone; `activity.db` and its WAL files are gone; no eBPF program, map or pinned object remains; the only remaining difference is the binary, the operator's config file and the operator's rule files |
| AC-1.23 | Enforce mode on a kernel or configuration where a required probe cannot attach (simulated by disabling it in a test build) | `otea run` | Exit code is non-zero and the message names the probe; in dry-run the process starts and records the missing probe as an event |
| AC-1.31 | A rule file that uses the field `sequence` | `otea rules check <file>`, then `otea run` with it in `rules.d` | Both exit non-zero and the message says that `sequence` is available from Phase 3 |
| AC-1.32 | A rule file without `version`, and one with `version: 99` | `otea rules check <file>` | Exit code is non-zero and the message names the file and the missing or unknown version |
| AC-1.33 | Enforce mode; the fixture rule pointed at the DNS server configured in `/etc/resolv.conf`; that server is not in `allowlist.addresses` | A process on `L` connects to that server | The alert is printed marked `allowlisted (implicit)`; the address does not enter the set; name resolution keeps working; `otea check-config` lists the server with origin `/etc/resolv.conf` |
| AC-1.34 | Otea running, no rule matching `/bin/true` | `/bin/true` is executed 100 times in 10 seconds by the same user from the same parent | The activity log holds exactly one record for it with counter 100 and first and last times within those 10 seconds |
| AC-1.35 | An `activity.db` with at least one sealed block | One row of a sealed block is edited with `sqlite3`, then `otea verify` | Reports the altered block and exits non-zero; before the edit it reports success |
| AC-1.36 | `activity.max_size` set to a small value, dry-run, synthetic load of distinct executions and connections | The load completes | `activity.db` stays under the cap; an `ActivityEvicted` event exists with a count and a time range; `verify` passes, with evicted blocks reported as `expired` |
| AC-1.37 | Otea running | A process running as the web server user opens a connection and then executes `/bin/sh` in the same PID | The `exec.webserver_shell` alert event contains the ancestors of the process (up to 8 levels) and the recent connections of the same PID |

Checklist (verified by inspection or CI):

- [ ] AC-1.24 Each decoder's and parser's fuzz target runs 10 minutes with no crash.
- [ ] AC-1.25 `grep -r "flush ruleset"` finds nothing in the source tree.
- [ ] AC-1.26 No crate other than `otea-store` depends on `sqlx`; no crate other than `otea-platform` contains distro names, account names or system paths; `unsafe` appears only in the two eBPF crates, each block with a `SAFETY:` comment.
- [ ] AC-1.27 NFR-1.6 and NFR-1.7 measured and recorded in `progress.md`.
- [ ] AC-1.28 All CI jobs in NFR-1.10 pass on the release commit, including `otea rules test` on the bundled rules.
- [ ] AC-1.29 Every bundled rule has an ATT&CK technique and passing positive and negative test cases (NFR-1.15).
- [ ] AC-1.30 `SECURITY.md` is present and names a private reporting channel (NFR-1.16).

## 4. Out of scope

Sequence rules (Phase 3); hunting queries over the activity log (Phase 3);
daemon mode, systemd unit, Unix socket, running without root, `pause`/`resume`,
packaging with remove and purge, notifications (Phase 1.5); learning mode,
secret access, file-open probes, anomalous outbound traffic and DNS (2); AI
interface (capability layer and adapters), hunting queries, incidents, evidence capture (3); file integrity,
unknown binaries, external anchor (4); container context and the `forward`
hook and the `forward` chain (5); central, uplink, remote actions, the implicit
allowlist entry for the central, HTTP API, dashboard (6); log sources
and log-based rules for SSH brute force and HTTP path scanning (future);
process-level actions; aarch64 and RHEL implementations; UDP and inbound
connection events; IPv6 prefix blocking.

Accepted temporary state: Phase 1 runs as root in the foreground on the test
laptop only. Phase 1.5 removes this.

## 5. How to test on the laptop

Setup:

1. `L`: Debian 13 without desktop, kernel 6.12 with BTF, a web server package
   that creates the `www-data` account, `nftables`, `sqlite3`, `bpftool`.
2. `A`: any second machine on the same network. A third address is useful as
   the allowlisted admin machine.
3. Keep physical console access to `L` at all times. Recovery from any lockout:
   `otea teardown` or `nft delete table inet otea` at the console.
4. Record the baseline: `nft list ruleset > before.txt`.

Procedure:

1. Automated: `cargo test` (decoder fixtures, rule conditions and thresholds
   with a fake clock, store and chain tests, activity aggregation, sealing and
   eviction with a fake clock, responder against a fake firewall backend) and
   `otea rules test` on `rules/`.
   Lockdown check (ADR-0028): attach the three probes with Secure Boot
   enabled and with it disabled; record both results in `progress.md`.
2. First run in dry-run: `sudo otea run --config ./otea.toml`.
3. Trigger the bundled rules: AC-1.1 (`/tmp` execution), AC-1.2 (web server
   shell), AC-1.3 (setuid helper), AC-1.18 (hostile file name).
4. Install the fixture rule in `rules.d`; connect from `L` to `A`, for example
   `curl -s -o /dev/null --max-time 2 http://A/`. Check AC-1.8.
5. Switch to `enforce` with the admin address allowlisted and repeat step 4
   for AC-1.6 and AC-1.7, then walk through the remaining criteria in order.
6. After each run compare `nft list ruleset` with `before.txt` (AC-1.11) and
   check `bpftool prog show` (AC-1.16).
7. Load test for NFR-1.6: a loop that spawns short-lived processes and opens
   connections to addresses in documentation ranges (`203.0.113.0/24`,
   `2001:db8::/32`) in dry-run mode.
8. Retention and size cap (AC-1.19, AC-1.20): run the synthetic load with a
   short `retention` and a small `max_db_size`, then check file size and `verify`.
   Activity log (AC-1.34 to AC-1.37): inspect `activity.db` read-only with
   `sqlite3`; repeat the load with a small `activity.max_size`; edit one row
   of a sealed block and run `verify`.
9. Record results, measurements and deviations in `progress.md`.

Fixtures for automated tests are eBPF records captured on `L`, with addresses
replaced by documentation ranges and user names anonymized. Detection
scenarios replayed in CI use these recorded events, not live probes.

## Open decisions

- Whether a bundled rule with suggested action `block_ip` ships in this phase
  (for example a threshold of outbound connections to distinct destinations by
  one process). Until decided, only the fixture rule exercises the responder.
- How the upstream DNS servers are obtained for the implicit allowlist when
  `systemd-resolved` is in use and `/etc/resolv.conf` only lists `127.0.0.53`
  (ADR-0026).
- How per-PID context (FR-1.29) is obtained when aggregated activity records
  (FR-1.26) do not keep every PID (see `architecture.md`).
- Result of the lockdown check with Secure Boot (ADR-0028); recorded in
  `platform-support.md` if a probe fails.
- Default list of expected privilege brokers for `priv.unexpected_root`
  (start: `sudo`, `su`, `sshd`, `login`, `cron`, `systemd`, `polkit` helpers).
- Final ATT&CK technique ids of the bundled rules.
- Exact rule syntax (see `architecture.md`) and the YAML library
  (`tech-stack.md`).
- IPv6: block single addresses now; consider `/64` aggregation later.
- Default block duration after observing real behavior.
