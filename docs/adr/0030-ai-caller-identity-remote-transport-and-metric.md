# ADR-0030: AI caller identity, off-host transport and evaluation metric

- Status: Accepted
- Date: 2026-12-08
- Amends: ADR-0012 (a second socket and group), ADR-0013 (host footprint),
  ADR-0029 (decision rule and two consequences left open)

## Context

ADR-0029 left three questions open:

- Proposal B exposes the capability layer through the `otea` CLI, which human
  operators also use. "The command does not exist" no longer protects the
  Never row, so the layer must know who is calling.
- Decision 4 of ADR-0029 recommends an AI client that runs off the protected
  server, but no authenticated remote transport exists before the HTTP API of
  Phase 6.
- The decision rule ranks proposals by "tokens per correct investigation"
  without defining it, and does not say what happens to a cheap proposal that
  is often wrong.

## Decision

### 1. Two roles, identified by the kernel

| Role | Group | Socket | Mode | May use |
|------|-------|--------|------|---------|
| Operator | `otea` | `/run/otea/otead.sock` | `otea:otea` 0660 (as in ADR-0012) | Every operation of the local API |
| AI | `otea-ai` | `/run/otea/otead-ai.sock` | `otea:otea-ai` 0660 | Read, Hunt and Propose of ADR-0020 only |

- The role is fixed by the socket the connection arrived on and checked again
  with `SO_PEERCRED` on every request: the peer's groups must include the
  group of that socket. Nothing the client sends (flags, headers, arguments)
  can change the role.
- The capability layer evaluates every request against the caller's role,
  whatever the adapter. A Never-row capability, or any operator operation that
  is not in Read, Hunt or Propose, is refused to the AI role and recorded as an
  event. A proposal from the AI role always waits for human approval (the
  `require_approval` setting of ADR-0020 cannot be turned off for this role
  before Phase 3 measurements justify an ADR that allows it).
- The `otea` CLI selects the socket by the caller's groups; `--role ai` forces
  the AI socket so an operator can test what an AI client sees. A member of
  both groups is treated as operator unless `--role ai` is given; the
  deployment guidance says that the AI user must belong to `otea-ai` only.
- Audit events record the role, the uid and the adapter.
- The AI socket exists only when `[ai] enabled = true` (default `false` until
  Phase 3 ships). The group is created by the package.

### 2. Off-host AI clients: forwarded socket over SSH

- Until the authenticated HTTP API of Phase 6, an AI client off the protected
  server reaches Otea through SSH local socket forwarding to
  `/run/otea/otead-ai.sock`. Otea opens no new port and adds no listener.
- The documented setup uses a dedicated account in group `otea-ai` only, with
  one key restricted in `authorized_keys`: `restrict`,
  re-enabling only local forwarding, limited to that socket (no PTY, no agent
  or X11 forwarding, no remote listening, and a forced command that exits). Exact OpenSSH options are verified when the Phase 3 file
  is written.
- SSH provides authentication and encryption, so T-API-6 is met without new
  code. A TLS listener in `otead` for AI clients is not added; if Phase 6 adds
  the HTTP API, a later ADR decides whether AI clients may use it.

### 3. Evaluation metric of ADR-0029

- **Tokens per correct investigation** of a proposal, per model: the sum of
  tokens over all its runs (correct and incorrect) divided by the number of
  correct runs. Input, cached input and output tokens are reported separately;
  the ranking uses their sum.
- **Quality floor:** a proposal whose success rate with any evaluated model is
  below 80 % (for 5 scenarios x 3 runs, fewer than 12 correct runs out of 15)
  is discarded, like a broken invariant.
- Rule 2 of the ADR-0029 decision rule is read with this definition and runs
  after the quality floor. The other rules are unchanged.

## Consequences

- The host footprint gains the group `otea-ai` and the socket
  `/run/otea/otead-ai.sock`; `apt purge otea` also deletes the group.
- Proposal B is safe for the Never row even though the binary is shared:
  authority comes from the kernel-verified group, not from the command.
- An AI agent with a shell as a member of group `otea` would act as operator.
  That is a deployment error covered by T-AI-9 and the deployment guidance.
- The SSH setup is operator configuration, not something Otea installs; the
  docs give a tested example.
- The quality floor can discard every proposal; then the closing ADR of Phase 3
  records that no adapter is ready and the phase does not close.
