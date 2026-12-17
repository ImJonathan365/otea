# Architecture

## 1. Deployment modes

Same binaries, different configuration. Two switches in the daemon config decide
the mode: `[dashboard] enabled` and `[uplink] enabled`.

| Mode | Local dashboard | Uplink | Central |
|------|-----------------|--------|---------|
| 1. Standalone | optional, 127.0.0.1 | off | none |
| 2. Agent to own central | off | on | self-hosted `otea-server` |
| 3. Agent to hosted central | off | on | multi-tenant `otea-server` (conditional, Phase 7) |
| 4. Hybrid | on | on | either |

No central, self-hosted or hosted, can execute commands on an agent (ADR-0003,
ADR-0019).

```
Mode 1 / 4 (single host)

+-------------------------------- Linux host --------------------------------+
|  kernel (eBPF probes)       watched files        log sources (future)      |
|          |                        |                      |                 |
|          v                        v                      v                 |
|  +------------------------------- otead --------------------------------+  |
|  | sources -> rules engine (+ baseline deviations) -> responder         |  |
|  |    |             |                                     |             |  |
|  |    |             +--> evidence capture                 v             |  |
|  |    |             +--> notifiers              nftables (inet otea)    |  |
|  |    v             v                                                   |  |
|  |  activity.db (sealed blocks) --seals--> otea.db (events, hash chain) |  |
|  |                                                                      |  |
|  | local API: Unix socket (CLI) | AI adapters   | HTTP on 127.0.0.1     |  |
|  +----------------------------------------------------------------------+  |
|        ^                  ^                    ^                           |
|    otea (CLI)         AI client      browser through an SSH tunnel         |
+----------------------------------------------------------------------------+

Mode 2 / 3 / 4 (fleet)

 host A: otead --+
 host B: otead --+-- outbound stream, mTLS --> otea-server --> PostgreSQL
 host C: otead --+   (agents never listen)         |
                                         multi-server dashboard
```

Storage has two tiers (ADR-0027): observations that raise no alert go to the
activity log (`activity.db`, short retention, sealed by blocks); alerts,
actions and every other security event go to `otea.db` (hash chain). Block
seals are events in the chain. Sources are eBPF first (ADR-0016). Watched files arrive with the integrity
monitor (Phase 4); log sources are future work. Notifiers are outbound only
(webhook, email, ntfy). The AI interface is a capability layer inside the
local API; adapters for AI clients sit on top of it and reach it through a separate
socket for the AI role (section 7, ADR-0029, ADR-0030).

## 2. Components

| Component | Role | Storage | Listens on |
|-----------|------|---------|------------|
| `otead` | Daemon: collects, evaluates rules, responds, stores, notifies, serves the local API with the AI capability layer | Two SQLite files (WAL) in `/var/lib/otea/`: `otea.db` and `activity.db` | Unix socket; optional `127.0.0.1` HTTP |
| `otea` | CLI client of the daemon | none | nothing |
| `otea-server` | Central: receives events, fleet view, issues signed actions, watches heartbeats | PostgreSQL (RLS in hosted mode) | HTTPS (dashboard/API), gRPC (agents) |
| Dashboard | One web frontend, single-server and multi-server modes, embedded in the binaries (Phase 6) | none | served by the daemon or the server |

Internal components of the daemon:

| Component | Crate | Role | Phase |
|-----------|-------|------|-------|
| eBPF sources | `otea-ebpf-monitor`, `otea-ebpf-programs` | Load observation probes (tracepoints, fentry or kprobe; ADR-0028), decode kernel records into drafts with field provenance | 1 |
| Rules engine | `otea-rules` | Evaluate declarative rules (ADR-0017): single-event matches and sliding-window thresholds; sequences and incidents from Phase 3 | 1 (sequences and incidents: 3) |
| Activity log | `otea-store` | Aggregate, store, seal and expire observations that raise no alert; supply context to alerts (ADR-0027) | 1 (hunting queries: 3) |
| Responder | `otea-responder` | Policy, allowlist with implicit entries, nftables backend; chains `input` and `output`, `forward` from Phase 5 (ADR-0026) | 1 |
| Notifiers | `otea-notify` | Webhook, email, ntfy; outbound, opt-in, rate limited; never include secrets | 1.5 |
| Baseline | `otea-baseline` | Learning mode, versioned per-host baseline, deviations as events (ADR-0022) | 2 |
| Evidence capture | daemon, using `otea-platform` | Read-only snapshot on critical alerts, stored as an event in the chain | 3 |
| AI capability layer | daemon local API; types in `otea-api-types` | Read, Hunt and Propose capabilities with authorization, limits, audit and the untrusted envelope, implemented once (ADR-0020, ADR-0021, ADR-0029) | 3 |
| AI adapters (candidates) | `otea-mcp` (A), `otea` CLI with compact output (B), typed local API for client-side orchestration (C) | Thin translators over the capability layer, no security logic; the chosen adapter is recorded in an ADR at the close of Phase 3 | 3 |
| Integrity monitor | `otea-integrity` | File integrity against a baseline signed offline (ADR-0014); binaries that belong to no package | 4 |
| External anchor | daemon, using `otea-store` | Signed checkpoints of the chain head to an append-only destination (ADR-0023) | 4 |
| Uplink and heartbeat | daemon, using `otea-protocol` | Outbound stream to the central; heartbeat (ADR-0023) | 6 |

Bundled rule families (data in `rules/`, evaluated by `otea-rules`; every rule
is mapped to an ATT&CK technique and has test cases replayed in CI):

| Family | Detects | Needs | Phase |
|--------|---------|-------|-------|
| Execution and privilege | Execution from `/tmp` and `/dev/shm`; a web server process spawning a shell; unexpected transition to UID 0 | Process and privilege probes | 1 |
| Secret access | Reads of `~/.ssh`, `.env` files and cloud credentials (for example `~/.aws/credentials`); access to the cloud metadata endpoint `169.254.169.254` | File-open probe, outbound connection probe | 2 |
| Anomalous outbound traffic | New destinations per process, unusual DNS, mining patterns, possible exfiltration | Outbound connection and DNS observation, baseline deviations | 2 |
| Injection attempts | Instruction-shaped text in `untrusted` fields (ADR-0021) | Untrusted envelope | 3 |
| Unknown binaries | Execution of files that belong to no package | `PackageQuery` through `otea-integrity` | 4 |
| Log-based (future) | SSH brute force, HTTP path scanning | `otea-logwatch` sources | unscheduled |

Rule format:

| Aspect | Rule |
|--------|------|
| Version | Every rule file declares `version: 1`; a missing or unknown version is rejected |
| Phase 1 conditions | Single-event matches and sliding-window thresholds per subject (N events of a kind per process, user or address in T minutes) |
| Phase 3 conditions | Sequences ("A then B, same subject, within T") and incidents. The field `sequence` is reserved and rejected until then |
| History for windows and sequences | Bounded engine state; the activity log supplies context and, from Phase 3, hunting |

Phase 1 ships a single `otea` binary that runs the pipeline in the foreground
(`otea run`). Phase 1.5 moves the pipeline into `otead`. The pipeline lives
in library crates so the move does not rewrite logic.

## 3. Workspace

```
otea/
  Cargo.toml                  workspace
  SECURITY.md                 disclosure policy (from the first commit)
  LICENSE-APACHE, LICENSE-AGPL, LICENSES.md   license texts and per-component table
  rust-toolchain.toml         pinned compiler
  deny.toml                   dependency policy (licenses, sources, advisories)
  .github/workflows/          CI
  crates/
    otea-core/                Event, Alert, Action, ActivityRecord, Incident, EvidenceSnapshot, Severity, field provenance, config, EventStore trait, hash chain
    otea-platform/            platform abstraction traits + Debian implementation
    otea-store/               EventStore implementations (features: sqlite, postgres); activity log (sqlite)
    otea-ebpf-monitor/        eBPF loader, capability probing and event decoding (Phase 1)
    otea-ebpf-programs/       kernel-side eBPF programs, built separately (Phase 1)
    otea-rules/               declarative rules engine and correlation (Phase 1)
    otea-baseline/            learning mode and behavior baseline (Phase 2)
    otea-responder/           response policy, allowlist, nftables backend
    otea-notify/              webhook, email and ntfy notifiers (Phase 1.5)
    otea-integrity/           file integrity monitor (Phase 4)
    otea-mcp/                 MCP adapter over the capability layer; candidate A (Phase 3, ADR-0029)
    otea-api-types/           DTOs of the local and central APIs (OCSF JSON)
    otea-protocol/            agent-central protobuf messages and codecs (Phase 6)
    otea-logwatch/            log sources and parsers, kept for future log-based rules
  bins/
    otead/  otea/  otea-server/
  rules/                      bundled rules with their test cases
  dashboard/                  web frontend (Phase 6)
  packaging/                  systemd units, AppArmor profile, deb/rpm metadata
  fuzz/                       fuzz targets for parsers
```

The crate list is the same in `tech-stack.md` (section "Workspace crates") and
in the commit scopes of `workflow.md`. A change to one updates all three.

Licenses (ADR-0015): everything under `crates/`, `otead`, `otea`, `rules/`,
`packaging/` and `fuzz/` is Apache-2.0 (author decision, `progress.md`);
`otea-server` and `dashboard/` are AGPL-3.0.

### Dependency rules

- `otea-core` depends on no other workspace crate and has no I/O.
- Feature crates (`ebpf-monitor`, `rules`, `baseline`, `responder`, `notify`,
  `integrity`, `mcp`, `logwatch`) depend on `core` and, if needed, `platform`.
  They never depend on each other. `otea-rules` and `otea-baseline` depend
  only on `core` (and `platform` if needed).
- `otea-mcp` additionally depends on `api-types` (ADR-0020). Adapters translate
  only; authorization, limits and audit live in the capability layer of
  `otead` (ADR-0029).
- `otea-ebpf-programs` is built separately for the kernel target and shares
  only plain record definitions with `otea-ebpf-monitor`.
- `otea-store` depends on `core` and, if needed, `platform`.
- Only binaries wire crates together and choose a store implementation.
- `api-types` and `protocol` depend only on `core`. `api-types` is for
  Unix socket, AI adapter and HTTP clients and carries the request and
  response types of the capability layer; `protocol` is for the agent-central
  channel. They are separate so the wire contract with remote agents can be
  versioned independently.
- No Apache-2.0 crate depends on AGPL-3.0 code (ADR-0015).

## 4. Data model

All modules emit one type (ADR-0010), aligned with OCSF (ADR-0018) and carrying
field provenance (ADR-0021). Sketch (not final code):

```rust
pub struct Event {
    pub id: EventId,            // UUIDv7, time ordered
    pub seq: u64,               // per-host sequence, assigned by the store (Otea extension)
    pub time: Timestamp,        // UTC
    pub host_id: HostId,
    pub class: EventClass,      // OCSF class: ProcessActivity, NetworkActivity,
                                // FileSystemActivity, Authentication, ...
    pub activity: Activity,     // OCSF activity within the class
    pub severity: Severity,     // Info, Warning, Critical
    pub source: Source,         // Ebpf, Rules, Baseline, Responder, Integrity,
                                // Notify, Mcp, System (Logwatch in the future)
    pub actor: Option<Actor>,   // process and user: trusted fields from the kernel
    pub subject: Subject,       // typed: process, file, connection, ip, user
    pub container: Option<ContainerContext>, // cgroup id, container id, image (Phase 5)
    pub attrs: Attrs,           // small typed key-value map of trusted values
    pub untrusted: Untrusted,   // envelope for attacker-controlled text (ADR-0021)
    pub prev_hash: Hash,        // BLAKE3 chain, see ADR-0005 (Otea extension)
    pub hash: Hash,
}
```

| Type | Meaning | Produced by |
|------|---------|-------------|
| `Event` | Normalized observation | every module |
| `Alert` | Rule id + severity + ATT&CK technique + contributing event ids + bounded copy of related activity (ADR-0027) | rules engine |
| `ActivityRecord` | Aggregated observation that raised no alert: key, counter, first and last time, same provenance and envelope as `Event`. Stored in `activity.db`, not in the chain | sources, through the activity log |
| `Action` | Response with status `pending`, `applied`, `dry_run`, `failed`, `expired`, `reverted` | responder |
| `Incident` | Group of related alerts and events produced by a correlation rule, or proposed by an operator or AI client with cited event ids | rules engine (Phase 3) |
| `EvidenceSnapshot` | Read-only capture taken on a critical alert: process tree, connections, binary hash, user, container. Bounded in size, maskable | evidence capture (Phase 3) |

Field provenance:

| Provenance | Meaning | Examples |
|------------|---------|----------|
| `trusted` | Comes from the kernel or eBPF | PID, UID, hash, real path, `SO_PEERCRED` |
| `untrusted` | Text an attacker can choose | Command lines, file names, user names, URLs, user agents, log text |

- `untrusted` text lives only in the `untrusted` envelope: escaped, truncated,
  without control characters or invisible Unicode. A new field is `untrusted`
  until classified otherwise.
- A trusted text value that an attacker can influence (paths, names) keeps
  its exact bytes for rule matching and is demoted to the envelope on output
  when it contains forbidden characters (ADR-0031).
- Alerts, action state changes, incidents, evidence snapshots, notifications
  sent, baseline changes and AI calls are also appended as events, so the hash
  chain covers the full history.
- Two event kinds tie the activity log to the chain: `ActivityBlockSealed`
  (id range, record count and BLAKE3 hash of a closed block) and
  `ActivityEvicted` (count and time range of records deleted by the size cap
  before their retention).
- The external format (export, local API and every AI adapter, central API) is OCSF JSON; the
  Otea-specific fields (`seq`, hash chain, provenance) travel in a documented
  extension. The chain is computed over the canonical binary encoding of
  ADR-0005, not over JSON.

Severity mapping to OCSF `severity_id` (author decision, `progress.md`):

| Otea severity | OCSF `severity_id` |
|---------------|--------------------|
| `Info` | 1 Informational |
| `Warning` | 3 Medium |
| `Critical` | 5 Critical |

Storage tiers (ADR-0027):

| Tier | Content | File | Default retention | Integrity |
|------|---------|------|-------------------|-----------|
| Security events | Alerts, actions, system events, AI audit, evidence, activity seals | `otea.db` | 90 days, `max_db_size` | BLAKE3 chain per event |
| Activity log | Observations that raise no alert: executions, privilege changes, outbound connections; from Phase 2, opens of sensitive paths and DNS | `activity.db` | 48 hours or 256 MB | Sealed by blocks (every 5 minutes or 10,000 records) |

Only security-relevant observations become events in the chain. Everything
else is aggregated (60-second window per key) into the activity log, which is
short, bounded and local: it never leaves the host by default, and the uplink
sends security events only.

## 5. Event flow, end to end

```
[source] -> [decoder] -> draft -> [baseline: deviation?] -> [rules engine]
                                                                 |
                 no alert                                        |  alert
        +--------------------------------------------------------+----------+
        v                                                                   v
[activity log: aggregate]                        Event + Alert + copied context
        |                                                                   |
        v                                                                   v
   activity.db --(block closed: ActivityBlockSealed)-------------------> otea.db
                                                                            |
                                    [evidence capture] (critical) <---------+
                                    [notifiers] <---------------------------+
                                                                            v
   remote action (central) ------------------------------->  [responder policy]
   AI proposal (approved by a human) --------------------->  allowlist? mode? limits?
                                                                            |
                  Action(pending) persisted -> [firewall backend] -> Action(applied|failed)
                                                                            |
                                        [terminal | SSE] and [uplink queue -> central]
```

1. A source reads raw input (eBPF record; later inotify event or log line).
2. A decoder turns it into an `EventDraft` with field provenance, or discards
   it. Decoders never panic and never trust field contents; attacker-chosen
   text goes into the `untrusted` envelope.
3. With an approved baseline (Phase 2), the draft is compared against it; a
   deviation becomes an observation of its own that rules can use.
4. The rules engine evaluates declarative rules with bounded window state and
   may emit an `Alert`. Sequence rules and `Incident` objects arrive in
   Phase 3.
5. If no rule raises an alert, the draft is aggregated into the activity log
   (`activity.db`). The writer closes a block every 5 minutes or 10,000
   records and appends an `ActivityBlockSealed` event to the chain. If a rule
   raises an alert, the store appends the triggering observation and the alert
   to `otea.db`, assigns `seq`, computes the chain hash, and copies the
   related activity into the event: ancestors of the process (up to 8 levels)
   and recent connections and executions of the same PID and its children
   within the rule's window, bounded in size.
6. On a critical alert, evidence capture takes a read-only, size-bounded,
   maskable snapshot and stores it as an event in the chain (Phase 3).
7. The responder applies policy to the rule's suggested action: allowlist
   first, then mode (dry-run or enforce), then limits (max duration, max
   entries).
8. The action is persisted as `pending` before execution, then updated. Persist
   first, act second: nothing happens on the host that is not on record.
9. Notifiers publish the alert: terminal in Phase 1; webhook, email and ntfy
   from Phase 1.5 (opt-in, rate limited, no secrets); SSE from Phase 6.
10. With uplink enabled, security events are queued in SQLite and streamed to
    the central; the queue survives network loss and restarts. The activity
    log is never sent.
11. Remote actions arrive on the same stream, are verified, and enter step 7 like
    a local alert would (see ADR-0003).
12. Proposals from an AI client (`block_ip`, an incident, a verdict annotation)
    arrive through any AI adapter and are handled by the capability layer;
    they must cite event ids, are recorded as
    events and rate limited. A proposed action requires human approval by
    default and then enters step 7 exactly like a remote action. A verdict is
    an annotation: it never deletes, hides or lowers the severity of anything.

## 6. Runtime model

- One tokio runtime. Each source, the rules stage, the responder and the
  notifiers are tasks joined by bounded channels.
- Backpressure: a slow stage must never block a source indefinitely. When a
  channel is full, drafts of severity `Info` are dropped and counted; the count is
  itself reported as an event. Higher severities wait. Records lost in the
  kernel ring buffer are counted and reported the same way.
- Rule state is bounded (capacity cap with eviction of the oldest subject);
  rule evaluation has cost limits (T-RULE).
- Notifiers never block the pipeline: a slow or failing destination drops
  notifications, never events.
- Shutdown on SIGTERM: stop sources, drain channels, flush the store, exit.
  With `on_stop = "keep"` (default) active blocks stay in the kernel and expire
  on their own; with `"remove"` the table is deleted (ADR-0013).
- Maintenance: at startup and hourly the writer applies retention, the size cap
  and incremental vacuum (ADR-0013) to `otea.db`, and retention and `max_size`
  to `activity.db` (ADR-0027); an early deletion forced by the cap emits
  `ActivityEvicted`.
- The activity aggregation table is bounded; activity writes never delay or
  drop observations that match a rule.
- Startup: verify config, probe eBPF capabilities, load and validate rules,
  open both stores, read the implicit allowlist entries, reconcile nftables
  (table, sets and every chain of the active phase) with unexpired actions,
  then attach probes.

## 7. Interfaces

| Interface | Transport | Auth | Phase |
|-----------|-----------|------|-------|
| CLI to daemon | Unix socket `/run/otea/otead.sock`, mode 0660, group `otea` | file permissions + `SO_PEERCRED` audit | 1.5 |
| AI client (adapter under evaluation) | Unix socket `/run/otea/otead-ai.sock`, mode 0660, group `otea-ai`; off-host clients through SSH local socket forwarding with a restricted key (ADR-0030); never a network listener | AI role fixed by the socket and checked with `SO_PEERCRED` on every request; Read, Hunt and Propose only; every call recorded in the chain with role, uid and adapter | 3 |
| Local dashboard/API | HTTP on `127.0.0.1`, REST + SSE | session token, Host and Origin checks | 6 |
| Agent to central | gRPC bidirectional stream (tonic) over TLS 1.3 | mTLS, one certificate per agent | 6 |
| Central dashboard/API | HTTPS, REST + SSE | user accounts, tenant scoping | 6-7 |

Outbound-only channels (not interfaces that accept input): notifications
(Phase 1.5) and the external chain anchor (Phase 4).

Everything an AI client can do through any adapter is also available to a
human through the CLI (ADR-0020).

### AI interface: capability layer and adapters (Phase 3)

Security lives in one place: a capability layer inside the local API of
`otead`, independent of the transport (ADR-0029). Adapters only translate.

```
            AI client (the model lives here, cloud or local)
                |                  |                          |
           MCP  |     otea CLI     |    script in the client's |
                |     + skill      |    own sandbox            |
                v                  v                          v
+------------------------ adapters (thin, no security logic) ----------------+
| A: otea-mcp     | B: otea --format compact / --json | C: typed local API   |
+-------------------------------------+--------------------------------------+
                                      | otea-api-types (requests, responses)
                                      v
+--------------------- capability layer in otead's local API ----------------+
| Read | Hunt (declarative, bounded) | Propose     Never row: does not exist |
| authorization of the caller, limits on time, size and rate                 |
| audit event per call, with the adapter used                                |
| untrusted envelope and masking (ADR-0021, ADR-0004)                        |
+-----------+------------------------------------------+---------------------+
            |                                          |
            v                                          v
   otea.db and activity.db (read)       responder policy -> human approval
```

| Element | Rule |
|---------|------|
| Capability layer | Implements ADR-0020 once: Read, Hunt, Propose; the Never row has no implementation |
| Adapters | Translate requests and responses; cannot add, widen or skip a check; candidates A, B and C, possibly D (A and B together) |
| Invariants | The eight invariants of ADR-0029 apply to every adapter |
| Operations | Five to seven composite operations, for example `incident_context(alert_id)`; the list is an open decision |
| Investigation skill | Short, static guide shipped with the project: alert, context, hunting, proposal |
| Choice | Measured in Phase 3 with the protocol of ADR-0029; recorded in a new ADR at phase close |
| Roles | Operator (group `otea`, `otead.sock`) and AI (group `otea-ai`, `otead-ai.sock`); the role comes from the socket and the kernel-verified groups, never from the request (ADR-0030) |
| Deployment | Production clients run off the protected server and connect through SSH socket forwarding with a restricted key, or run as an unprivileged user in group `otea-ai` only (ADR-0029, ADR-0030, T-AI-9) |

## 8. Central server (Phase 6+)

- Ingests events per agent, stores them in PostgreSQL through the same
  `EventStore` trait, verifies each agent's chain continuity.
- Raises an alert when an agent sends no heartbeat within a configurable
  period (ADR-0023).
- Serves the multi-server dashboard and issues signed, expiring, predefined actions.
- Shared intelligence: an address blocked on several agents can be proposed to the
  others as a remote `block_ip`; each agent still applies its own policy.
- Hosted mode adds `tenant_id` to every row with Row-Level Security, under
  the principles of ADR-0019.

## 9. Filesystem layout

| Path | Content | Owner / mode |
|------|---------|--------------|
| `/etc/otea/otea.toml` | Configuration | `root:otea` 0640 |
| `/etc/otea/rules.d/` | Operator rules (ADR-0017) | `root:root`, not group- or world-writable |
| `/etc/otea/certs/` | Agent certificate and key (Phase 6) | `otea:otea` 0700 |
| `/var/lib/otea/otea.db` | Security events (hash chain) | `otea:otea` 0600 |
| `/var/lib/otea/activity.db` | Activity log (ADR-0027), with its WAL files | `otea:otea` 0600 |
| `/var/lib/otea/baseline/` | Versioned behavior baseline (Phase 2, ADR-0022) | `otea:otea` 0700 |
| `/run/otea/otead.sock` | Operator socket (CLI) | `otea:otea` 0660 |
| `/run/otea/otead-ai.sock` | AI socket, only when `[ai] enabled = true` (Phase 3, ADR-0030) | `otea:otea-ai` 0660 |
| `/etc/otea/baseline_signers` | Allowed signers for the integrity baseline (Phase 4, ADR-0014) | `root:root` 0644 |

Bundled rules are installed read-only with the package; their location is
fixed in `packaging/` when Phase 1.5 is specified.

Otea's own logs go to journald only. This table plus the systemd unit, the
AppArmor profile, the binaries, the bundled rules, the `otea` user, the
`otea-ai` group (Phase 3) and the nftables table is the complete host footprint;
removal of each item is defined in ADR-0013 as amended by ADR-0026 and ADR-0030
(purge also deletes the `otea-ai` group): `activity.db` and `/var/lib/otea/baseline/`
go with purge of `/var/lib/otea/`; `/etc/otea/rules.d/` is operator
configuration, kept by remove and deleted by purge.

## Open decisions

- Whether process-level actions (suspend or kill) are ever allowed, and under
  which safeguards.
- The exact syntax of the rule language (conditions, thresholds, later
  sequences, how rules reference platform values and mark themselves as
  high-signal). The format is versioned (`version: 1`).
- The exact syntax and limits of the bounded hunting query language
  (declarative, filters and aggregates on the server; ADR-0029).
- The list of five to seven AI interface operations, their syntax and how they
  group the capabilities of ADR-0020 (start of Phase 3, ADR-0029).
- The compact output format (tabular, field selection, summaries by default).
- Whether proposal C needs a client library (for example `otea-client`);
  conditional on the evaluation, not added to the crate list.
- The adapter chosen for the AI interface: decided at the close of Phase 3
  with the measurements of ADR-0029 and recorded in a new ADR.
- Location and format of the investigation skill in the repository.
- How the upstream DNS servers are obtained for the implicit allowlist when
  `systemd-resolved` is in use: `/etc/resolv.conf` then lists only
  `127.0.0.53`, which loopback already covers, and the real resolvers are
  elsewhere (ADR-0026).
- How per-PID context is copied into an alert when aggregated activity
  records keep a key and a counter but not every PID (ADR-0027, points 2
  and 3): from the bounded in-memory process table, or by keeping PIDs in the
  record.
- Which storage tier holds baseline deviation events that raise no alert
  (Phase 2 file).
- The OCSF class of `Action` and `System` events: provisionally Base Event
  (`class_uid` 0, `activity_id` 0) in `otea-core`; revisit before
  `events list --json` prints them (FR-1.6).

Resolved: protection of services published from containers is decided by
ADR-0025 (Phase 5); the chain layout by ADR-0026; what is stored when no rule
matches by ADR-0027; the host footprint additions by ADR-0026. The question of a shared `detect` crate is closed by
ADR-0017: detection lives in `otea-rules`.
