# Architecture decision records

One short record per decision. ADRs are immutable once accepted: to change a
decision, add a new ADR with status `Accepted` and mark the old one
`Superseded by ADR-<nnnn>`. A new ADR that only adds detail to an
older one marks it as amended in the old ADR's status line.

## Index

| ADR | Decision | Status |
|-----|----------|--------|
| [0001](0001-sqlite-on-agent-postgresql-on-central.md) | SQLite on the agent, PostgreSQL on the central, behind `EventStore` | Accepted (amended by 0013, 0027) |
| [0002](0002-agent-initiated-connection-with-mtls.md) | Agents initiate the connection; mTLS per agent; single-use enrollment tokens | Accepted (amended by 0024) |
| [0003](0003-predefined-signed-remote-actions.md) | The central can only request predefined, signed, expiring actions | Accepted (amended by 0019) |
| [0004](0004-events-not-raw-logs.md) | Agents send events, not raw logs; masking on the agent | Accepted |
| [0005](0005-event-hash-chain.md) | Events form a hash chain | Accepted (amended by 0013, 0023) |
| [0006](0006-nftables-dedicated-table.md) | Dedicated nftables table, timeout sets, allowlist, dry-run | Accepted (amended by 0026) |
| [0007](0007-least-privilege-and-hardening.md) | Least privilege, systemd and AppArmor hardening, minimal `unsafe`, fuzzing | Accepted (amended by 0028) |
| [0008](0008-transparency-and-supply-chain.md) | Transparency: no obfuscation, signed packages, reproducible builds, SBOM | Accepted (amended by 0013, 0024) |
| [0009](0009-platform-abstraction-layer.md) | Platform abstraction layer; Debian implemented first | Accepted |
| [0010](0010-single-event-type-and-workspace.md) | One `Event` type across a Cargo workspace of small crates | Accepted (amended by 0017, 0018) |
| [0011](0011-embedded-single-dashboard.md) | One web frontend with two modes, embedded in the binaries | Accepted |
| [0012](0012-daemon-cli-over-unix-socket.md) | Daemon and CLI split over a group-owned Unix socket | Accepted (amended by 0030) |
| [0013](0013-lifecycle-retention-and-clean-removal.md) | Lifecycle, retention and clean removal | Accepted (amended by 0026, 0027, 0030) |
| [0014](0014-integrity-baseline-signed-offline.md) | Integrity baseline signed offline with an SSH key | Accepted |
| [0015](0015-project-name-and-licensing.md) | Project name Otea; Apache-2.0 agent, AGPL-3.0 central and dashboard | Accepted |
| [0016](0016-runtime-behavior-first.md) | Runtime behavior first; log-based blocking deferred | Accepted |
| [0017](0017-declarative-detection-rules.md) | Declarative detection rules with ATT&CK mapping and test cases | Accepted |
| [0018](0018-event-schema-aligned-with-ocsf.md) | Event schema aligned with OCSF | Accepted |
| [0019](0019-central-and-hosted-offering-principles.md) | Central and hosted offering principles | Accepted |
| [0020](0020-ai-agent-interface-over-mcp.md) | AI agent interface over MCP with bounded capabilities | Accepted (amended by 0029) |
| [0021](0021-attacker-controlled-data-for-ai-consumers.md) | Handling attacker-controlled data for AI consumers | Accepted (amended by 0031) |
| [0022](0022-behavior-baseline-learning-mode.md) | Behavior baseline (learning mode) | Accepted |
| [0023](0023-external-chain-anchoring-and-agent-heartbeat.md) | External chain anchoring and agent heartbeat | Accepted |
| [0024](0024-cryptographic-agility-and-post-quantum-plan.md) | Cryptographic agility and post-quantum plan | Accepted |
| [0025](0025-container-awareness.md) | Container awareness | Accepted |
| [0026](0026-nftables-chain-layout.md) | nftables chain layout for inbound, outbound and forwarded traffic | Accepted |
| [0027](0027-two-tier-local-storage.md) | Two-tier local storage: security events and activity log | Accepted |
| [0028](0028-ebpf-attach-points-and-privilege-boundary.md) | eBPF attach points and privilege boundary | Accepted |
| [0029](0029-ai-interface-capability-layer-and-evaluated-adapters.md) | AI interface: transport-independent capability layer and evaluated adapters | Accepted (amended by 0030) |
| [0030](0030-ai-caller-identity-remote-transport-and-metric.md) | AI caller identity, off-host transport and evaluation metric | Accepted |
| [0031](0031-attacker-influenced-text-in-trusted-fields.md) | Attacker-influenced text in trusted fields | Accepted |

## Relations

| ADR | Relation |
|-----|----------|
| 0013 | Amends 0001, 0005, 0008 |
| 0017 | Amends 0010 |
| 0018 | Amends 0010 |
| 0019 | Amends 0003 (reaffirms it) |
| 0020 | Supersedes the LLM part of the old Phase 4 (Analyst layer) |
| 0023 | Amends 0005 |
| 0024 | Amends 0002, 0008 |
| 0026 | Amends 0006, 0013 (host footprint) |
| 0027 | Amends 0001, 0013 (retention of the activity log) |
| 0028 | Amends 0007 |
| 0029 | Amends 0020 (ADR-0021 unchanged, applies to every adapter) |
| 0030 | Amends 0012 (second socket and group), 0013 (host footprint), 0029 (decision rule) |
| 0031 | Amends 0021 (meaning of `trusted` for text values) |

## Phase references in ADRs 0001 to 0014

ADRs are immutable, so the bodies of ADRs 0001 to 0014 still name phases as
they were numbered on 2026-11-13. The roadmap was reordered on 2026-11-15
(ADR-0016). Read old phase numbers through this table; `roadmap.md` is the
current source.

| Old phase | Old content | Current phase |
|-----------|-------------|---------------|
| 1 | Minimal standalone | 1 (new scope: standalone behavior core) |
| 1.5 | Daemon and CLI split | 1.5 |
| 2 | File integrity monitor | 4 |
| 3 | Local HTTP API and dashboard | 6 |
| 3 | eBPF monitor | 1 |
| 4 | Analyst layer | Removed: correlation in the rules engine (3), LLM explanations replaced by the AI interface (3) |
| 5 | Agent and self-hosted central | 6 |
| 6 | Multi-tenant SaaS | 7 (hosted central, conditional) |

## Template

```markdown
# ADR-NNNN: Title

- Status: Proposed | Accepted | Accepted (amended by ADR-NNNN) | Superseded by ADR-NNNN
- Date: YYYY-MM-DD

## Context
What forces the decision. Facts and constraints only.

## Decision
What was decided, stated so that it can be checked.

## Consequences
Positive, negative and follow-up work. Include open points if any.
```

File name: `NNNN-short-title-in-kebab-case.md`, numbered sequentially.

## MCP references in ADRs 0017 to 0027

ADR-0029 turned the AI interface into a capability layer with candidate
adapters, of which MCP is one. Where ADRs 0017, 0018, 0020 and 0027 say "the
MCP interface" or "MCP", read "the AI interface (capability layer and its
adapters)". Statements in ADR-0020 that are specific to the MCP server (its
socket, the crate `otea-mcp`) apply to adapter A.
