# ADR-0020: AI agent interface over MCP with bounded capabilities

- Status: Accepted (amended by ADR-0029)
- Date: 2026-11-15
- Supersedes: the LLM explanation part of the old Phase 4 (Analyst layer)

## Context

Operators increasingly delegate investigation to AI agents. The old plan had
Otea call an LLM to explain incidents. That puts a model inside the product,
ties it to providers, and gives little to an operator who already works with
an agent. An agent with a shell on the host, on the other hand, is an
unbounded risk. Small teams without security staff need the speed of an agent
without handing it authority.

## Decision

Guiding principle: **the AI is treated exactly like a compromised central**
(T-CENT-1). Only predefined, bounded, recorded capabilities exist, and all of
them are subject to local policy. Otea runs no model: it exposes tools over
the Model Context Protocol (MCP) and the model lives in the client, in the
cloud or local. The interface is model-agnostic.

| Layer | The AI can | Control |
|-------|------------|---------|
| Read | List incidents and alerts; get the context of an event; process tree; connections of a PID; integrity and baseline status; verify the chain | Read only; pagination and size limits |
| Hunt | Structured queries over already normalized events (for example, processes launched by a user in a time window) | Bounded query language, never a shell or free SQL; time and result limits |
| Propose | Propose `block_ip`; propose an incident; annotate a verdict | Goes through the same responder (allowlist, caps, expiry); human approval required by default; rate limit |
| Never | Execute commands; change configuration; touch the allowlist; unblock; disable modules; delete or hide events; lower severities | Does not exist in the interface |

Additional requirements:

- **Local transport.** The MCP server listens on the daemon's Unix socket (or
  a socket of its own with the same group permissions), never on the network
  by default. Remote access only with authentication and TLS, the same rule as
  T-API-6.
- **Audit.** Every call from an AI client (tool, parameters, summarized
  result, client) is recorded as an event in the hash chain.
- **Same model for humans.** Everything the AI can do is also available to an
  expert through the CLI.
- **Privacy.** ADR-0004 remains in force and is central here: the interface
  serves normalized events, never raw logs, and the configured masking applies
  before anything is returned to a client.
- **Otea's own model calls (optional).** If Otea ever calls a model itself
  (for example for automatic summaries), it uses a configurable endpoint
  compatible with the OpenAI API (which covers Ollama, llama.cpp and cloud
  providers), disabled by default, with masking. T-LLM-2 and T-LLM-3 are kept.
- **Crate.** `otea-mcp`, depending on `otea-core` and `otea-api-types`.
- Handling of attacker-controlled data returned to the client is defined in
  ADR-0021.

## Consequences

- Humans and AI agents are first-class operators of the same bounded
  interface; the AI is an accelerator, never an authority.
- A manipulated or malicious AI client can at worst read what a member of the
  access group can read, spend bounded query budget and file proposals that a
  human must approve. It cannot act on the host.
- No model dependency, API key or provider lock-in in the default install.
- The tool set becomes a contract; adding a tool to the Propose layer or any
  capability from the Never row requires a new ADR.
- Data returned to a cloud-hosted model leaves the host through the client;
  this must be stated in the "what leaves the host" document (ADR-0019) and is
  threat T-AI-7.
- The bounded query language must be designed (open decision in
  `architecture.md`).
- Gradual autonomy (operator-enabled automatic bounded actions) is future
  work and needs its own ADR.
