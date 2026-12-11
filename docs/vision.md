# Vision

## Problem

Small teams run Linux servers exposed to the internet. The context they
operate in has changed:

- AI models able to find and exploit vulnerabilities shrink the time between
  a patch and its exploitation.
- Attackers get in through vulnerabilities and valid credentials, not only by
  guessing passwords. What matters is detecting what they do afterwards.
- Small teams are the most exposed: they have no security staff and no time
  to operate a heavy platform.

The tools that protect them tend to fall into two groups:

- Simple log-based blockers: easy to install, but limited to one signal, with
  little context, no runtime visibility, and no fleet view.
- Full security platforms: powerful, but heavy to deploy, hard to audit, and often
  dependent on a vendor cloud that receives raw host data.

There is room for a tool that is small, auditable, safe by default, works fully
offline on one server, scales to a fleet without changing the agent, and can be
operated by an AI agent without giving that agent authority over the host.

## What Otea is

> Runtime detection and response for Linux servers. Small, auditable, safe by
> default, and built to be operated by humans and AI agents alike, within
> boundaries the agent itself can never cross.

Otea observes what actually happens on a server (processes, files, access to
secrets, network connections and containers) through eBPF, and detects
intrusion behavior regardless of how the attacker got in. Its rules are
declarative and mapped to MITRE ATT&CK, and its events follow the OCSF schema
and form a verifiable, tamper-evident chain. It responds with bounded,
reversible, expiring actions. It exposes a bounded AI interface (MCP or other
adapters) with limited capabilities so that an AI agent, in the cloud or local, can investigate,
correlate and propose responses, without being able to execute commands or
disable protections. It works on a single server with no connection and scales
to a fleet with a central that is self-hosted or hosted, and no central can
take control of the hosts.

In one line: *the trusted layer of truth between your server and the AI that
defends it.*

The name is an acronym of *Observe, Trace, Explain, Act* (ADR-0015).

## Goals

| # | Goal | How it is measured |
|---|------|--------------------|
| G1 | Detect intrusion behavior at runtime | Acceptance criteria per phase; detection tests per rule |
| G2 | Respond automatically without locking out the operator | Mandatory allowlist, dry-run default, expiring blocks |
| G3 | Be safe to run as a privileged component | Least privilege, hardening, threat model of the agent itself |
| G4 | Stay light | Resource targets in each phase file |
| G5 | Be transparent and auditable | Open source, standard paths, signed packages, SBOM, reproducible builds |
| G6 | One codebase from one server to a fleet | Deployment modes differ only in configuration |
| G7 | Respect privacy | Agents send events, never raw logs; sensitive fields can be masked; no telemetry by default |
| G8 | Be understandable | Small crates, one event type, documented decisions |
| G9 | Operable by humans and AI agents through the same bounded interface | Every capability of the AI interface also exists in the CLI, whatever the adapter; the "Never" row of ADR-0020 does not exist in the interface |
| G10 | Useful to small teams without a security staff | A stranger installs, understands and uninstalls it using only the repository |

## Audience

| Audience | Need | Deployment mode |
|----------|------|-----------------|
| Solo developers and homelab operators | Protect one or two servers with no extra infrastructure | Standalone |
| Small teams and SMEs | Fleet view on infrastructure they control | Agent to self-hosted central |
| Teams without ops capacity | Same fleet view, hosted | Agent to hosted central (conditional, Phase 7) |
| Operators who delegate investigation to an AI agent | A bounded, audited interface the agent can use safely | Any mode, a bounded AI interface (MCP or other adapters) |

## What Otea is not

- Not an offensive tool. It contains no exploitation, scanning-of-third-parties or
  evasion capability.
- Not a remote administration tool. The central can never run arbitrary commands
  on an agent (see ADR-0003, ADR-0019).
- Not an autonomous AI: an AI agent never holds authority over the host.
- Not an antivirus or a malware signature scanner.
- Not a SIEM or log aggregator. It stores normalized events, not log archives.
  Its activity history is short, bounded and local (48 hours by default,
  ADR-0027).
- Not a network firewall manager. It owns one nftables table and never edits
  rules that belong to the operator, firewalld or ufw.
- Not a replacement for fail2ban or CrowdSec in its first releases: log-based
  brute-force blocking is deferred (ADR-0016).
- Not a compliance product. A hardening auditor may come later as an extra; it
  will advise, not certify.
- Not a replacement for patching, key-based SSH authentication or backups.

## Principles

1. Safe by default: dry-run first, allowlist mandatory, every block expires.
2. Least privilege: specific capabilities, sandboxed service, no inbound ports on agents.
3. Fail safe: a failure in Otea must not take down or lock out the host.
4. Untrusted input everywhere: event text, rule files, network peers and AI
   output are attacker-influenced.
5. Transparency: nothing obfuscated, nothing hidden from the operator.
6. Distro specifics stay behind one abstraction layer.
7. Boring technology where possible; novelty only where it buys security or clarity.
8. The AI is an accelerator, never an authority.
9. Behavior over signatures.

## Licensing and central principles

Otea is an open source project meant for real use.

| Component | License (ADR-0015) |
|-----------|--------------------|
| `otead`, the `otea` CLI and all library crates | Apache-2.0 |
| `otea-server` and the dashboard | AGPL-3.0 |

Principles for the central and any hosted offering (ADR-0019):

- Every security capability is available in the self-hosted version; a hosted
  offering charges for operation only (hosting, backups, updates).
- No telemetry by default; one document lists exactly what leaves the host.
- Full export in OCSF and migration from hosted to self-hosted without friction.
- No central, including one operated by the author, can execute commands on
  agents.

The hosted phase happens only if there is traction.

## Success criteria for the first public release

- Phases 1 through 3 closed on the Debian test laptop, each against its
  acceptance criteria.
- A stranger can install, understand and uninstall Otea using only the
  repository.
- An AI agent can investigate a test incident using only the AI interface
  (MCP or other adapters).
- The threat model in `security-model.md` matches what the code actually enforces.
