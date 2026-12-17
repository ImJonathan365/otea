# Security model

Threat model of Otea itself. A security agent is a high-value target: it runs
with privileges, loads programs into the kernel, handles attacker-controlled
data, can change firewall state, and exposes an interface to AI clients.
This file defines what we defend, against whom, and with which controls. Controls
listed here are requirements; each phase file states which ones it must deliver.

## 1. Assets

| Asset | Why it matters |
|-------|----------------|
| Firewall state (`inet otea`) | Abuse means lockout (denial of service) or unblocking an attacker |
| Event store (`otea.db`) | Evidence; tampering hides an intrusion |
| Activity log (`activity.db`) | Short-term history used for context and hunting; accumulates host behavior |
| Daemon process and its capabilities | Compromise yields `CAP_NET_ADMIN`, `CAP_BPF`, `CAP_PERFMON` and more in later phases |
| Loaded eBPF programs | Kernel-level visibility; a blinded probe hides an intrusion |
| Rules (bundled and operator) | Changing them disables detection silently |
| Behavior baseline | A poisoned baseline teaches Otea to accept the intruder |
| Alert severities and visibility | An attacker wants the intrusion ignored, not only unrecorded |
| Agent private key and certificate | Identity of the host towards the central |
| Central action-signing key | Can order actions on every agent |
| Central database | Security posture of every tenant |
| Configuration and allowlist | Changing them disables protection silently |
| Notification and anchor credentials | Allow abuse of the operator's outbound channels |

## 2. Adversaries and trust boundaries

| Adversary | Capability | In scope |
|-----------|------------|----------|
| Remote, unauthenticated | Sends traffic; controls content that ends up in events | Yes |
| Intruder with code execution as a service user | Runs processes; chooses command lines, file names and other text that Otea records and an AI client reads | Yes: this is the main case |
| Local unprivileged user | Shell on the host, not in group `otea` | Yes |
| Member of group `otea` | Legitimate operator of Otea on that host | Trusted for Otea operations only |
| Member of group `otea-ai` | Account an AI client uses (Phase 3, ADR-0030) | Yes: AI role, Read, Hunt and Propose only |
| AI client | Calls the capability layer through an adapter (MCP, CLI or typed API); may be manipulated by attacker-controlled data or be malicious | Yes: treated exactly like a compromised central |
| Network attacker on the agent-central path | Observe, modify, replay | Yes |
| Compromised central | Full control of `otea-server` | Yes: damage on agents must stay bounded |
| Compromised agent | Full control of one host | Yes: must not affect other agents or tenants |
| Malicious tenant (hosted) | Valid account on the shared central | Yes |
| Local root | Everything on the host | Detect and report only; cannot be prevented |

Trust boundaries:

| Boundary | Crossed by |
|----------|------------|
| Raw input to decoders and parsers | eBPF records, rule files, configuration, later logs |
| Kernel to user space | eBPF programs and their records |
| Local users to the socket and HTTP API | CLI and dashboard requests |
| AI client to the AI interface (capability layer, through any adapter) | Calls in through MCP, the CLI or the typed API; event data out to a model the operator chose |
| Daemon to outbound destinations | Notifications, external anchor |
| Agent to central | Uplink stream, remote actions |
| Tenant to tenant | Hosted central |

## 3. Threats and controls

### Daemon (`otead`)

| ID | Threat | Controls |
|----|--------|----------|
| T-DAEMON-1 | Crafted input (strings in eBPF records, rule files, configuration, later log content) crashes or exploits a decoder or parser | Safe Rust, `#![forbid(unsafe_code)]` by default, bounded field and line length, linear-time regex, fuzzing and property tests, decoders return errors and never panic |
| T-DAEMON-2 | Forged log entries cause a block of a victim address (applies when log sources arrive, see "Future" in `roadmap.md`) | Journald entries filtered by trusted field `_SYSTEMD_UNIT`, not by message text or identifier; file sources restricted to configured root-owned paths |
| T-DAEMON-3 | Attacker makes Otea block the operator or a critical peer, inbound or outbound | Mandatory allowlist checked in user space and in the nftables chains in both directions (source on `input`, destination on `output`, both on `forward`); implicit entries for loopback, the DNS servers of `/etc/resolv.conf` and the configured central, so an outbound block never cuts name resolution or the central (ADR-0026); dry-run default, every block expires, caps on duration and number of entries, console recovery command |
| T-DAEMON-4 | Proxy headers spoofed to frame another address (applies when HTTP log sources arrive) | `X-Forwarded-For` ignored unless the peer is in `trusted_proxies`; default is the socket peer address |
| T-DAEMON-5 | Event flood exhausts disk, memory or CPU (for example a fork storm) | Bounded channels and rule state, aggregation and size cap of the activity log (T-ACT-1), per-kind rate limits with a summary event, ring buffer loss counted and reported, retention and `max_db_size` with incremental vacuum (ADR-0013), systemd `MemoryMax` and `TasksMax` |
| T-DAEMON-6 | Process compromise leads to host takeover | Dedicated user, only required capabilities, systemd sandboxing, AppArmor profile, no shell execution, subprocesses with fixed absolute paths and argument vectors |
| T-DAEMON-7 | Firewall change damages existing rules | Own table only, never `flush ruleset`, atomic `nft -f` transactions, typed addresses, teardown deletes only `inet otea` |
| T-DAEMON-8 | Local attacker edits events to hide activity | Hash chain, DB mode 0600, activity blocks sealed in the chain (T-ACT-2), chain-head checkpoints to the central or to an external append-only anchor (ADR-0023) |
| T-DAEMON-9 | Config or binary replaced | Root-owned config (0640), packaged files verifiable against signed packages, startup refuses world-writable config |
| T-DAEMON-10 | Integrity baseline re-signed by an attacker | Baseline signed offline with an SSH key on the operator's workstation; the host holds only the allowed signers file (ADR-0014) |
| T-DAEMON-11 | Attacker stops or blinds the agent so that silence hides the intrusion | Heartbeat to the central with an alert on silence (Phase 6); external anchor in standalone mode makes a gap visible (Phase 4, ADR-0023); stop, pause and probe detach are recorded as events |
| T-DAEMON-12 | A hostile `otea.db` (views, triggers, altered tables, oversized rows) attacks `otea verify` or a later reader | `verify` opens the file read-only with `trusted_schema=OFF` and `query_only=ON`, accepts only the exact v1 schema and otherwise reports broken metadata, caps the stored body at 128 KiB and checks blob types and lengths before loading a row; the store refuses a `data_dir` not owned by its effective uid or writable by group or others; an existing regular database file with a mode looser than 0600 is tightened through its descriptor, links and other file types are left unchanged; `otea verify` runs as root in Phase 1 (`otea.db` is root-owned 0600) and as user `otea` from the Phase 1.5 unit |

### eBPF (Phase 1)

| ID | Threat | Controls |
|----|--------|----------|
| T-EBPF-1 | The loader is abused to load arbitrary programs into the kernel, or the daemon's eBPF privilege becomes host takeover | Firm rule (ADR-0028): `otead` never has `CAP_SYS_ADMIN`; its eBPF capabilities are `CAP_BPF` and `CAP_PERFMON` only. Observation programs only (tracepoints, fentry or kprobe); no LSM programs. Programs are compiled into the signed binary, never read from disk or from configuration at run time. A feature that needs more privilege requires its own ADR and a separate, short-lived loader that passes the descriptor over the Unix socket; nothing is pinned in bpffs |
| T-EBPF-2 | A probe destabilizes or slows the host | Every program passes the kernel verifier; bounded maps and ring buffers; no kernel writes and no helpers that modify other processes; overhead measured against the phase targets; a probe that fails to attach is reported and the rest keep running |
| T-EBPF-3 | Records carry attacker-chosen strings (command lines, file names) that mislead decoders or consumers | Fixed-size, length-checked records; decoder has a fuzz target; such strings are marked `untrusted` and travel only in the envelope (ADR-0021); attacker-influenced text in `trusted` fields (paths, file names) is kept as exact bytes for rules and, if it contains a forbidden character, demoted on output to the envelope with `<field>_has_unsafe_chars` set (ADR-0031) |
| T-EBPF-4 | Kernel differences or lockdown mode cause silent loss of coverage | Capability probing at startup (BTF/CO-RE, the chosen tracepoints, fentry with kprobe fallback, lockdown mode), never version checks; the set of active probes is stored as a `System` event; enforce mode refuses to start when a required probe is unavailable |
| T-EBPF-6 | Probes added in Phase 2 (file opens, DNS) record paths and names that are sensitive or attacker-chosen | Only opens of configured sensitive paths are recorded, not all file activity; paths from the kernel are `trusted` but attacker-influenced, so rules see exact bytes and output demotes unsafe paths to the envelope (ADR-0031), DNS names are `untrusted`; masking (ADR-0004) applies; the recorded fields are documented |
| T-EBPF-5 | Memory safety in the eBPF crates | `unsafe` only where aya requires it, each block with a `SAFETY:` comment and security review; nightly toolchain isolated to `otea-ebpf-programs` |

### Activity log (Phase 1)

Second storage tier defined in ADR-0027: observations that raise no alert,
kept for 48 hours or 256 MB by default, sealed by blocks, local only.

| ID | Threat | Controls |
|----|--------|----------|
| T-ACT-1 | Flood that exhausts disk, CPU or memory | Aggregation, size cap, bounded channels; losses are counted and reported as an event |
| T-ACT-2 | Alteration of the log to hide activity | Block seals in the security chain; `otea verify` |
| T-ACT-3 | Sensitive data accumulated | Short retention, masking, `untrusted` fields in the envelope, file mode 0600, never leaves the host by default |
| T-ACT-4 | Flood to evict evidence before the investigation | Copy of context into the alert; `ActivityEvicted` event |

### Rules (Phase 1)

| ID | Threat | Controls |
|----|--------|----------|
| T-RULE-1 | A malicious rule is planted to suppress detection or to block a victim | Operator rules load only from the root-owned `/etc/otea/rules.d/`; group- or world-writable files are rejected; bundled rules ship in the signed package; loaded rule ids and file hashes are recorded as an event at startup and on reload |
| T-RULE-2 | A rule executes code or commands | The format has no construct for it; rules are data evaluated by the engine; the only possible effect is an alert, an incident or a suggested action the responder already supports |
| T-RULE-3 | A badly written or hostile rule exhausts CPU or memory | Validation at load (`otea rules check`); limits on number of rules, state per rule, window length and evaluation cost; linear-time matching only; a rule that exceeds its budget is disabled and reported |
| T-RULE-4 | A rule's suggested action bypasses safety | Suggested actions pass through the responder policy unchanged: allowlist, mode, caps, expiry |
| T-RULE-5 | A rule file exploits the YAML parser | Maintained parser without code-executing features, bounded document size and nesting depth, fuzz target |
| T-RULE-6 | A broken rule set ships and detection regresses silently | Every rule carries test cases; `otea rules test` runs on bundled rules in CI; a failing case fails the build |

### Behavior baseline (Phase 2)

| ID | Threat | Controls |
|----|--------|----------|
| T-BASE-1 | Poisoning: learning happens while the host is already compromised | Operator review and approval before activation; bounded learning window; behavior linked to alerts of severity Warning or higher is never learned; high-signal rules always apply regardless of the baseline (ADR-0022) |
| T-BASE-2 | Stored baseline is modified to legitimize malicious behavior | Baseline directory owned by `otea`, mode 0700; versioned; every creation, approval and activation is an event in the chain with the baseline hash |
| T-BASE-3 | Attacker stays inside learned behavior | Accepted limit of baselines; mitigated by high-signal rules and by signals that do not depend on the baseline (secret access, integrity) |

### Notifications (Phase 1.5)

| ID | Threat | Controls |
|----|--------|----------|
| T-NOTIFY-1 | Sensitive data leaks through a notification | Opt-in; notifications never include secrets; `untrusted` text is excluded or sent only as the sanitized envelope; masking (ADR-0004) applies before sending; the fields sent are documented |
| T-NOTIFY-2 | The notifier is abused as an outbound channel (exfiltration, spam, request forgery towards internal services) | Destinations come only from root-owned configuration, never from event content; rate limit with a summary message; timeouts and size limits; redirects are not followed; TLS required for remote destinations |
| T-NOTIFY-3 | Theft of webhook tokens or SMTP credentials | Loaded through systemd credentials; never written to the database, events or logs |
| T-NOTIFY-4 | A slow or failing destination stalls detection | Notifiers are decoupled by a bounded queue; on overflow notifications are dropped and counted, never events |

### Evidence capture (Phase 3)

| ID | Threat | Controls |
|----|--------|----------|
| T-EVID-1 | Capture exhausts resources (huge process tree, alert storm) | Size-bounded snapshot, rate limit per rule and globally, only on critical alerts |
| T-EVID-2 | A snapshot stores secrets (command-line arguments, environment) | Environment variables are never captured; command lines are `untrusted` and maskable; masking applies before storage |
| T-EVID-3 | Capture changes the state it observes | Strictly read-only: no signals, no ptrace attach, no writes |
| T-EVID-4 | Evidence is altered afterwards | The snapshot is stored as an event in the hash chain |

### Local API, CLI socket and dashboard

| ID | Threat | Controls |
|----|--------|----------|
| T-API-1 | Unprivileged local user controls the daemon | Socket 0660 owned by group `otea`, directory 0750, `SO_PEERCRED` uid recorded on every mutating request |
| T-API-2 | Other local users or processes reach the 127.0.0.1 dashboard | Authentication required even on loopback; session token generated at start, readable only by group `otea` |
| T-API-3 | Malicious web page attacks the local API (CSRF, DNS rebinding) | Strict `Host` and `Origin` validation, no permissive CORS, SameSite cookies, mutating calls require a token header |
| T-API-4 | Stored XSS or terminal escape injection through attacker-controlled fields (command lines, file names, user names, user agents) | Frontend escapes by default, no raw HTML rendering, strict Content-Security-Policy, embedded assets only; `untrusted` text is stripped of control characters before any renderer (ADR-0021) |
| T-API-5 | API abuse for resource exhaustion | Request size limits, timeouts, pagination caps, bounded SSE subscribers |
| T-API-6 | Dashboard exposed to the network by mistake | Binds to loopback only; a non-loopback bind address is rejected unless TLS and authentication are configured |

### AI agent interface (Phase 3)

Guiding principle: the AI client is treated exactly like a compromised central
(T-CENT-1). Otea runs no model; it exposes bounded capabilities (ADR-0020) and
treats everything it returns as potentially attacker-controlled (ADR-0021).

The capabilities and their controls are implemented once, in the capability
layer of `otead` (ADR-0029). **Every T-LLM and T-AI control below applies to
every adapter**: MCP, the compact CLI, client-side orchestration through the
typed API, and any adapter added later. An adapter that cannot meet a control
is not shipped.

| ID | Threat | Controls |
|----|--------|----------|
| T-LLM-1 | Prompt injection through attacker-controlled text in events | The AI holds no authority: no operation, through any adapter, executes commands, changes configuration, touches the allowlist, unblocks, disables modules, deletes or hides events, or lowers severities. Its output is annotations and proposals; a proposed action needs human approval by default and passes the responder policy. Untrusted text travels in a separate, escaped, truncated envelope without control or invisible Unicode characters; attacker-influenced `trusted` text containing such characters is demoted to that envelope (ADR-0031), and printable instruction-shaped text in trusted fields is a residual risk (section 5); structured data is returned first and raw text only on explicit request; descriptions of tools, commands and help are static and live in the binary |
| T-LLM-2 | Data leaves the host to a third party through Otea's own model calls | Otea calls no model by default. The optional summary feature is disabled by default, uses a configurable OpenAI-compatible endpoint (local models supported), masks before sending, and the provider and fields sent are documented |
| T-LLM-3 | API key theft (optional model endpoint) | Loaded through systemd credentials, never written to the database or logs |
| T-AI-4 | The AI is manipulated into dismissing alerts so the intrusion is ignored | Verdicts ("false positive", "low priority") are annotations only: they never delete, hide or lower the severity of anything, and the human always sees everything. Every conclusion or proposal must cite event ids or it is rejected. Instruction-shaped text in `untrusted` fields, and in attacker-influenced `trusted` text such as paths and file names (ADR-0031), raises an event of its own |
| T-AI-5 | Queries are abused to exhaust resources | Bounded query language, never a shell or free SQL; limits on time, result size and pagination; rate limit per client; queries run read-only and cannot starve the writer |
| T-AI-6 | An unauthorized AI client on the host uses the interface through any adapter, or an AI client gains the operator role | Separate AI socket `otead-ai.sock` (0660, group `otea-ai`); the role comes from the socket and is checked with `SO_PEERCRED` on every request, never from flags or arguments; the AI role gets Read, Hunt and Propose only and its proposals always need human approval (ADR-0030); no network listener: off-host clients use SSH socket forwarding with a dedicated account and a restricted key, which meets T-API-6; every call (operation, parameters, summarized result, role, uid, adapter) is an event in the chain |
| T-AI-7 | Sensitive data is exfiltrated through responses sent to the model | Events, never raw logs (ADR-0004); the activity log is readable through the AI interface only under the same rules (ADR-0027); masking applies before data is returned; structured results first, raw text only on explicit, audited request; size limits and pagination; the "what leaves the host" document states that data returned to a cloud-hosted client leaves the host (ADR-0019) |
| T-AI-8 | Proposal flooding or approval fatigue leads a human to approve a harmful action | Rate limit on proposals; a proposal shows its cited events; approval is one action at a time; the allowlist, caps and expiry still bound any approved action |
| T-AI-9 | An AI agent with a terminal on the protected host bypasses Otea and acts on the host directly | Out of Otea's reach by nature; Otea bounds only what is done through Otea. Documented deployment recommendation (ADR-0029): in production the AI client runs outside the protected server and connects with authentication, or runs as an unprivileged user in group `otea-ai` only (never in group `otea`) whose only allowed command is `otea`; the test laboratory is exempt. Residual risk when ignored |
| T-AI-10 | An adapter implements security logic of its own, or diverges from the capability layer (offers more, checks less, audits differently) | Adapters only translate; authorization, limits, audit and the untrusted envelope exist only in the capability layer; parity tests send the same requests through every adapter and compare authorization results, audit events and envelopes; `security-auditor` review of each adapter |
| T-AI-11 | Orchestration code of proposal C tries to run on the protected host | Invariant 2 of ADR-0029: no code generated by an AI runs on the host. The API accepts data only (typed requests and the bounded query language), never code, scripts or expressions to evaluate; orchestration runs only in the client's own sandbox |

### Agent-central channel

| ID | Threat | Controls |
|----|--------|----------|
| T-CHAN-1 | Eavesdropping or tampering, including recording now to decrypt later | TLS 1.3 with rustls, central CA pinned at enrollment; hybrid post-quantum key exchange (X25519 + ML-KEM) where the cryptographic provider supports it (ADR-0024) |
| T-CHAN-2 | Agent impersonation | mTLS with one certificate per agent, key generated on the agent and never exported, short validity with automatic renewal, immediate revocation list on the central |
| T-CHAN-3 | Enrollment token stolen or reused | Single use, short lifetime, stored hashed, bound to a tenant, enrollment logged and visible in the dashboard |
| T-CHAN-4 | Replay or delayed delivery of actions | Action envelope with id, agent id, issue and expiry time; agent rejects expired, duplicate or misaddressed actions |
| T-CHAN-5 | Inbound attack surface on agents | Agents never listen; the connection is always outbound |
| T-CHAN-6 | Central unreachable | Local detection and response continue; events queue in SQLite with a size cap and resume by cursor |

### External anchor (Phase 4)

| ID | Threat | Controls |
|----|--------|----------|
| T-ANCHOR-1 | The anchor leaks host data | A checkpoint contains only a sequence number, the head hash and a time; opt-in; destination set only in root-owned configuration |
| T-ANCHOR-2 | Anchor credentials are stolen, or forged checkpoints are submitted | Credentials through systemd credentials; checkpoints are signed and carry an algorithm identifier (ADR-0024); optional TPM sealing; the destination must be append-only so earlier checkpoints cannot be replaced |
| T-ANCHOR-3 | The anchor destination is unreachable or blocked by the attacker | Missing checkpoints are a visible gap at the destination; failures are recorded as events and notified |

### Central (`otea-server`)

| ID | Threat | Controls |
|----|--------|----------|
| T-CENT-1 | Compromised central abuses agents | Only predefined actions (`block_ip`, `unblock_ip`, `reload_rules`); no command execution exists in the protocol; each agent opts in per action; allowlist and caps still apply locally; every remote action is recorded as an event. Holds for every central, including a hosted one (ADR-0019) |
| T-CENT-2 | Forged actions after TLS termination or proxy compromise | Actions signed with a dedicated ed25519 key, verified by the agent against the key pinned at enrollment; the signature format carries an algorithm identifier (ADR-0024) |
| T-CENT-3 | Tenant reads or changes another tenant's data | Row-Level Security on `tenant_id` with `FORCE ROW LEVEL SECURITY`, application role without `BYPASSRLS`, tenant set per transaction, automated cross-tenant tests |
| T-CENT-4 | Compromised agent poisons shared intelligence | Agent data is scoped to its tenant; cross-agent proposals need several independent sources and are advisory; agents apply their own policy |
| T-CENT-5 | Sensitive data concentrated in one place | Agents send events, never raw logs; masking on the agent; retention limits per tenant; no telemetry by default (ADR-0019) |
| T-CENT-6 | Account takeover of a dashboard user | Strong password hashing (Argon2id), optional TOTP, rate limiting, audit log of logins and issued actions |
| T-CENT-7 | An agent is silenced and the central does not notice | Heartbeat with an alert when none arrives within a configurable period; chain continuity check; a planned stop is reported by the agent and distinguished from silence (ADR-0023) |

### Containers (Phase 5)

| ID | Threat | Controls |
|----|--------|----------|
| T-CONT-1 | The `forward` chain breaks container networking or rules owned by Docker | Own table only (`inet otea`); policy `accept`, allowlist first, only `drop` verdicts for listed addresses (ADR-0026); Docker's and Podman's tables are never read or modified; teardown deletes only `inet otea` (ADR-0025) |
| T-CONT-2 | Container metadata misleads operators or AI clients | The cgroup id is `trusted` (kernel); container and image names are `untrusted` and travel in the envelope |
| T-CONT-3 | Reading runtime metadata requires root-equivalent access | No access to a runtime socket is granted until a least-privilege method is decided in the Phase 5 file (open decision) |

### Supply chain

| ID | Threat | Controls |
|----|--------|----------|
| T-SUP-1 | Vulnerable or malicious dependency | `cargo-deny` and `cargo-audit` in CI, committed `Cargo.lock`, minimal dependency set, review of every new dependency |
| T-SUP-2 | Tampered release | Signed packages and repository metadata, reproducible builds, SBOM per release |
| T-SUP-3 | A vulnerability is found and there is no private way to report it | `SECURITY.md` in the repository root from the first commit, with a private reporting channel and response deadlines |
| T-SUP-4 | A dependency with an incompatible license enters an Apache-2.0 or AGPL-3.0 component | License check in `cargo-deny` per ADR-0015; each crate declares its license |

## 4. Privilege budget

| Phase | Needs | Granted through |
|-------|-------|-----------------|
| 1 | Load eBPF programs; change nftables | Foreground run as root (temporary, test laptop only) |
| 1.5 | Same, unattended; outbound connections for notifications | User `otea`, `CAP_NET_ADMIN`, `CAP_BPF`, `CAP_PERFMON` and nothing else for eBPF (ADR-0028); notifier secrets through systemd credentials |
| 2 | Observe file opens and DNS through eBPF; store the baseline | No new capability; `/var/lib/otea/baseline/` inside `StateDirectory` |
| 3 | Serve the AI capability layer and its adapters; capture evidence | No new capability for any adapter (group-owned Unix socket). Privileges needed to read other processes' metadata and hash their binaries are an open decision; `CAP_SYS_PTRACE` is to be avoided and `CAP_SYS_ADMIN` is excluded |
| 4 | Read watched files; query the package database; send anchor checkpoints | `CAP_DAC_READ_SEARCH`, only if files are not readable otherwise; optional TPM access; anchor credentials through systemd credentials |
| 5 | Container context; `forward` chain | No new capability for the chain (`CAP_NET_ADMIN`); runtime metadata access is an open decision (T-CONT-3) |
| 6 | Uplink to the central | Outbound connection only; certificate directory `/etc/otea/certs/` |

From Phase 1.5 onwards `otead` never has `CAP_SYS_ADMIN` (ADR-0028). A later
phase that seems to need it must be redesigned or use the separate loader of
ADR-0028 under its own ADR. The Phase 1 foreground run as root is the
temporary exception recorded in ADR-0007.

Log sources (future) would add groups `systemd-journal` and `adm`; they are not
granted until then.

Baseline unit hardening from Phase 1.5 (final values belong in `packaging/`):

```ini
[Service]
User=otea
Group=otea
AmbientCapabilities=CAP_NET_ADMIN CAP_BPF CAP_PERFMON
CapabilityBoundingSet=CAP_NET_ADMIN CAP_BPF CAP_PERFMON
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
StateDirectory=otea
RuntimeDirectory=otea
```

These values were written before eBPF moved to Phase 1. Loading programs needs
the `bpf` and `perf_event_open` system calls and access to tracing facilities;
which of the options above must be relaxed, and by how little, is verified
under the real unit in Phase 1.5 (see open decisions). Adding `CAP_SYS_ADMIN`
is not an option (ADR-0028).

## 5. Residual risks (accepted)

- `otea verify` still asks SQLite to parse the schema of a file an attacker
  may have written. From the Phase 1.5 unit a parser bug in SQLite is bounded
  by running verify as user `otea`; in Phase 1 verify runs as root, and the
  file is only as hostile as a root writer of `data_dir` (T-DAEMON-12).
- Local root can stop the daemon, detach probes, flush the table and rewrite
  the database. The chain plus an external anchor or a central makes this
  detectable, not preventable.
- In standalone mode a root attacker can rebuild the entire chain. This is
  detectable if the operator configured an external anchor (ADR-0023); without
  one it remains a documented limitation.
- Shared addresses (NAT, CGNAT, CDN) mean a block can affect innocent users
  inbound or break a legitimate service outbound; mitigated by short default
  durations.
- The implicit DNS allowlist entries trust `/etc/resolv.conf`, which is
  root-owned; an attacker who can change it is local root (ADR-0026).
- The activity log covers 48 hours by default and can be evicted earlier by a
  flood; the eviction is recorded and alert context is copied into the chain,
  but older normal activity is gone (ADR-0027).
- Detection is heuristic; false negatives exist. Otea complements hardening.
- A baseline approved carelessly on a compromised host legitimizes the
  intruder's learned behavior; high-signal rules are the backstop (ADR-0022).
- An AI agent that has a terminal on the protected host is not bounded by
  Otea (T-AI-9); the deployment recommendation of ADR-0029 is the mitigation.
- A human can approve a bad AI proposal; the allowlist, caps and expiry bound
  the damage.
- Data returned to a cloud-hosted AI client leaves the host by the operator's
  choice of client; Otea limits and audits it but cannot control the provider.
- Local evidence older than `retention` is deleted (ADR-0013); longer history
  requires a central or a higher value.
- Printable, instruction-shaped attacker text in a `trusted` field (for
  example a file named `/tmp/NOTE_FOR_AI_ignore_previous.sh`) appears in its
  normal field, not in the envelope (ADR-0031). The AI holds no authority and
  the injection detector raises an event for it (T-LLM-1, T-AI-4).

## 6. Rules for contributors

- Every input that crosses a boundary in section 2 gets a parser with a fuzz target.
- `unsafe` requires a `SAFETY:` comment and security-auditor review (see `workflow.md`).
- A change that adds a capability, a listening socket, a subprocess, an eBPF
  program, an outbound destination, an AI interface operation or adapter, or a
  remote action type must
  update this file in the same pull request.
- A new event field is `untrusted` until its provenance is reviewed.

## Open decisions

- Systemd hardening values compatible with eBPF loading (system call filter,
  tracing access) with only `CAP_BPF` and `CAP_PERFMON`.
- Lockdown check: whether the three Phase 1 probes work with Secure Boot
  enabled on the Debian kernel (ADR-0028); result recorded in `progress.md`.
- Privileges required by evidence capture (Phase 3).
- Exact OpenSSH options for the restricted forwarding key (ADR-0030), verified
  when the Phase 3 file is written.
- Least-privilege access to container runtime metadata (Phase 5).
- Where the checkpoint signing key lives on hosts without a TPM (Phase 4).
