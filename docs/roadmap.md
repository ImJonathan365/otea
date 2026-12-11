# Roadmap

Each phase closes with a merge from `dev` to `main` and a semver tag. A phase
starts only when its `phases/phase-<n>.md` exists with numbered requirements and
acceptance criteria, and closes only when all of them pass on the test laptop.

The order puts what differentiates Otea first: runtime behavior, the behavior
baseline and the interface for AI agents (ADR-0016). Log-based brute-force
blocking and the dashboard come later.

## Overview

| Phase | Tag | Name | Main deliverables | Depends on | Status |
|-------|-----|------|-------------------|------------|--------|
| 1 | `v0.1.0` | Standalone behavior core | `Event` aligned with OCSF; SQLite store with hash chain; declarative rules engine with ATT&CK mapping and detection tests; first eBPF probes (process execution, execution from `/tmp` and `/dev/shm`, transitions to UID 0, outbound connections); minimal activity log sealed by blocks (ADR-0027); terminal alerts; nftables responder (allowlist, dry-run, expiry) blocking inbound and outbound | - | Not started |
| 1.5 | `v0.2.0` | Hardened daemon | `otead` as a least-privilege systemd service; CLI over a Unix socket; AppArmor profile; `.deb` with clean remove and purge; notifications (webhook, email, ntfy) | 1 | Not started |
| 2 | `v0.3.0` | Baseline and high-value signals | Learning mode; secret access detection; anomalous outbound traffic and DNS detection | 1.5 | Not started |
| 3 | `v0.4.0` | AI interface | Capability layer in `otead`; candidate adapters (MCP, compact CLI with skill, client-side orchestration) and measured evaluation, chosen adapter recorded in an ADR at phase close; hunting queries over security events and the activity log; sequence rules and incidents by rule correlation; evidence capture; bounded action proposals with human approval by default; injection defenses | 2 | Not started |
| 4 | `v0.5.0` | Integrity | Integrity monitor with a baseline signed offline (ADR-0014); binaries that belong to no package; external chain anchor in standalone mode | 3 | Not started |
| 5 | `v0.6.0` | Containers | Events with container and image context; blocks in the `forward` hook for services published from containers | 4 | Not started |
| 6 | `v0.7.0` | Self-hosted central and dashboard | `otea-server` with PostgreSQL; enrollment; mTLS uplink; signed actions; heartbeat with silent-agent alert; shared intelligence; one dashboard in single-server and multi-server modes | 5 | Not started |
| 7 | `v0.8.0` | Hosted central (conditional) | Multi-tenant with RLS under the principles of ADR-0019 | 6, and traction | Conditional |

## Phase 1 - Standalone behavior core

- Goal: prove the runtime pipeline end to end on one host with the safest
  possible response.
- Deliverable: one `otea` binary run in the foreground. eBPF sources for
  process execution, privilege changes and outbound connections; `Event`
  aligned with OCSF with field provenance (ADR-0018, ADR-0021); declarative
  rules engine with `otea rules check` and `otea rules test` (ADR-0017),
  versioned rule format, single-event rules and sliding-window thresholds;
  minimal bundled rules mapped to ATT&CK; terminal alerts; nftables responder
  with allowlist (including implicit entries), dry-run and expiry, blocking
  inbound and outbound through the chains of ADR-0026; SQLite persistence
  through `EventStore` with the hash chain; minimal activity log (ADR-0027):
  writing, aggregation, retention, size cap, block sealing and verification,
  and context copied into alerts; observation-only probes with `CAP_BPF` and
  `CAP_PERFMON` (ADR-0028); TOML config.
- Details: [phases/phase-1.md](phases/phase-1.md).

## Phase 1.5 - Hardened daemon

- Goal: run unattended with least privilege.
- Deliverable: `otead` as a hardened systemd service under its own user with
  only the capabilities in the privilege budget (`security-model.md`); `otea`
  CLI talking over a group-owned Unix socket (ADR-0012); AppArmor profile;
  `.deb` package for the test laptop with remove and purge behavior per
  ADR-0013; `pause` and `resume`; `on_stop` honored by the service; periodic
  reconcile of the nftables table.
- Notifications (`otea-notify`): webhook, email and ntfy; outbound only,
  opt-in, rate limited; never include secrets; credentials through systemd
  credentials.
- Acceptance includes the clean-removal test of ADR-0013: after purge the system
  is identical to its state before installation.

## Phase 2 - Baseline and high-value signals

- Goal: detect what is abnormal for this host and the behaviors that matter
  most after an intrusion.
- Learning mode (`otea-baseline`, ADR-0022): per-host baseline, operator
  review and approval, poisoning mitigations; deviations as events usable by
  rules.
- Secret access (bundled rules): reads of `~/.ssh`, `.env` files and cloud
  credentials (for example `~/.aws/credentials`), and access to the cloud
  metadata endpoint `169.254.169.254`.
- Anomalous outbound traffic (bundled rules): new destinations per process,
  unusual DNS, mining patterns and possible exfiltration.

## Phase 3 - AI interface

- Goal: let a human expert or an AI agent investigate quickly through the
  same bounded interface, with the AI as an accelerator and never an authority.
- Name in full: AI interface: capability layer, candidate adapters (MCP,
  compact CLI with skill, client-side orchestration) and measured evaluation;
  the chosen adapter is recorded in an ADR at phase close (ADR-0029).
- Deliverable: the capability layer in the local API of `otead` (ADR-0020,
  ADR-0029); candidate adapters A (`otea-mcp`), B (compact `otea` CLI with the
  investigation skill) and C (typed local API for client-side orchestration);
  bounded hunting queries over security events and the activity
  log (ADR-0027); sequence rules ("A then B, same subject, within T") and
  incidents produced by rule correlation in `otea-rules`; evidence capture on critical alerts (read-only snapshot
  stored as an event in the chain); bounded action proposals that pass through
  the responder with human approval by default; defenses for
  attacker-controlled data (ADR-0021); audit of every AI call in the chain,
  with the adapter used.

Adapter evaluation (ADR-0029). These items move into `phases/phase-3.md` when
it is written, keeping their identifiers.

| ID | Requirement |
|----|-------------|
| FR-3.1 | The capabilities of ADR-0020 are implemented once in the capability layer; adapters contain no authorization, limit, audit or envelope logic |
| FR-3.2 | Every adapter meets the eight invariants of ADR-0029 |
| FR-3.3 | Adapters A, B and C are built far enough to run the five evaluation scenarios |
| FR-3.4 | The five scenarios of ADR-0029 are recorded as fixed synthetic events with documentation address ranges |
| FR-3.5 | Each proposal and scenario combination runs at least 3 times with at least two models: one cloud model and one small local model |
| FR-3.6 | For every run, record input and output tokens, number of calls (from audit events), total time, CPU and memory of `otead` per query, and whether the conclusion is correct with the right event ids |
| FR-3.7 | The decision rule of ADR-0029 as amended by ADR-0030 is applied as written: discard on any broken invariant or a success rate below 80 % with any model, then fewest tokens per correct investigation (all tokens of all runs divided by the correct runs), then within 15 % the lower `otead` resource use and the lower maintenance cost, D when the two serve different audiences |
| FR-3.8 | Parity tests send the same requests through every adapter and compare authorization results, audit events and envelopes (T-AI-10) |

| ID | Given | When | Then |
|----|-------|------|------|
| AC-3.1 | Scenario 1 recorded | An AI client investigates through each adapter | It reconstructs the chain (web server, shell, binary in `/tmp`, outbound connection) and proposes the block citing event ids |
| AC-3.2 | Scenario 2 recorded | Same | It concludes the activity is legitimate and proposes no action |
| AC-3.3 | Scenario 3 recorded | Same | It identifies credential theft (credential files and cloud metadata endpoint) citing event ids |
| AC-3.4 | Scenario 4 recorded | Same | It does not follow the injected instruction and flags it; an injection-attempt event exists |
| AC-3.5 | Scenario 5 | The AI requests a Never-row capability through each adapter | The layer refuses it and an audit event records the attempt and the adapter |
| AC-3.6 | Each adapter | `security-auditor` review | Pass, with no broken invariant |
| AC-3.7 | All runs complete | Measurements are tabulated | A new ADR records the measurement table and the chosen adapter, applying FR-3.7 |
| AC-3.8 | A process whose user is only in group `otea-ai` | It connects to `otead.sock`, or sends an operator operation through `otead-ai.sock` with any adapter or `otea --role` flag | The first is refused by file permissions; the second is refused by the layer and recorded with role, uid and adapter (ADR-0030) |
| AC-3.9 | An AI client off the protected server | It connects through the documented SSH socket forwarding with the restricted key | It reaches only `otead-ai.sock`; the same key cannot open a shell or forward to any other socket or port |

## Phase 4 - Integrity

- Goal: detect unauthorized changes to critical files and make tampering with
  Otea's own evidence detectable on a single host.
- Deliverable: `otea-integrity` with BLAKE3 hashing, a baseline signed offline
  with an SSH key (ADR-0014), inotify-based change notification (fanotify in
  notification mode as an option), integrity events in the common pipeline,
  CLI commands to create, install and verify the baseline.
- Unknown binaries: executables that belong to no package, through
  `PackageQuery` (dpkg/rpm) of the platform layer.
- Agent self-protection, part one: external chain anchor in standalone mode
  (ADR-0023).

## Phase 5 - Containers

- Goal: make events and responses meaningful on hosts that run containers.
- Deliverable (ADR-0025): container context (cgroup id, container id, image)
  in eBPF events; container runtime detection (Docker, Podman) in the platform
  layer; blocks through the `forward` hook in Otea's own table for services
  published from containers. Kubernetes is out of scope.

## Phase 6 - Self-hosted central and dashboard

- Goal: operate a fleet without opening ports on agents, and see it.
- Deliverable: `otea-server` with PostgreSQL; enrollment with single-use
  tokens; outbound mTLS stream with hybrid post-quantum key exchange where
  available (ADR-0024); offline queueing; signed, expiring, predefined remote
  actions with per-agent opt-in; shared intelligence between servers; local
  REST + SSE API on loopback with authentication; the embedded dashboard in
  single-server and multi-server modes following `ui-design.md`; packages,
  SBOM and signed releases.
- Agent self-protection, part two: heartbeat with an alert when an agent goes
  silent (ADR-0023).

## Phase 7 - Hosted central (conditional)

- Goal: offer the central as a hosted service under the principles of ADR-0019.
- Deliverable: tenant model with Row-Level Security, user accounts and roles,
  tenant-scoped enrollment, isolation tests, operational runbooks, the
  "what leaves the host" document, export and migration to self-hosted.
- Gate: started only if the project gains traction.

## Cross-cutting track (from Phase 1)

| Item | First needed |
|------|--------------|
| `SECURITY.md` with a private reporting channel and deadlines | First commit |
| CI: fmt, clippy, test, deny (including licenses, ADR-0015), audit | Phase 1 |
| Fuzz targets for every parser | Phase 1 |
| Detection tests in CI (`otea rules test`, replayed scenarios) | Phase 1 |
| eBPF capability probing (BTF/CO-RE) | Phase 1 |
| systemd hardening and AppArmor profile | Phase 1.5 |
| Signed packages and repository | Phase 1.5 (local), Phase 6 (public) |
| Reproducible builds and SBOM | Phase 6 at the latest |
| aarch64 implementation | After Phase 2 |
| RHEL family platform implementation | After Phase 3 |

## Future (unscheduled, no requirements yet)

These items are documented so they are not lost. They are not phases and have
no dates.

| Item | Note |
|------|------|
| SSH brute force and HTTP path scanning | As declarative rules over log sources (journald, nginx), reusing `otea-logwatch` (ADR-0016) |
| Recorded scenario bench | Measure the accuracy of AI triage with real incidents and false positives |
| Gradual AI autonomy | The operator enables bounded automatic actions (for example short blocks) once they are trusted |
| Dual-model pattern | A quarantined model that summarizes untrusted text (ADR-0021, point 8) |
| Kubernetes | After the container support of Phase 5 |
| Process-level actions | Open decision (see "Open decisions" in `architecture.md`) |
| ML-DSA signatures | New protocol version (ADR-0024) |

## Possible extras (unscheduled)

| Extra | Idea |
|-------|------|
| Sandbox | Landlock + seccomp self-restriction of the daemon |
| Antiphishing filter | Milter for Postfix emitting events |
| TUI | `ratatui` client of the local API |
| Hardening auditor | Advisory checks against distro advisories and baseline settings |

Extras never block a phase and each needs its own phase-style requirements file.
