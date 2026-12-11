# ADR-0022: Behavior baseline (learning mode)

- Status: Accepted
- Date: 2026-11-15

## Context

Static rules catch known-bad behavior. Much of what an intruder does is only
suspicious relative to what a given host normally does: a web service that
never spawned a child process, a database that never opened an outbound
connection. A per-host baseline turns "unusual here" into a signal. A baseline
that is learned from a host that is already compromised, however, teaches the
tool to accept the intruder.

## Decision

- During a configurable period Otea learns the normal behavior of the host:

| Dimension | Learned |
|-----------|---------|
| Processes | Which processes each service executes |
| Ancestry | Which parents those processes have |
| Network | Which destinations each process contacts |
| Files | Which sensitive files each process reads |

- After the baseline is active, deviations generate events that rules
  (ADR-0017) can use like any other event.
- The baseline is stored versioned under `/var/lib/otea/baseline/`.
- The operator reviews and approves a baseline before it becomes active. An
  unapproved baseline produces no deviations.
- Mitigations against poisoning (learning while the host is compromised):

| Mitigation | Effect |
|------------|--------|
| Operator approval | A human sees what will be considered normal |
| Bounded learning window | Learning ends; it is not continuous by default |
| No learning from alerted behavior | Behavior linked to alerts of severity Warning or higher is never learned |
| High-signal rules always apply | A baseline cannot suppress them |

- The baseline lives in the crate `otea-baseline`, which depends only on
  `otea-core` (and `otea-platform` if needed).

## Consequences

- Detection adapts to each host without writing host-specific rules.
- Review cost falls on the operator; the review output must be short and
  structured (counts and categories first) to be usable.
- Legitimate change (deployments, upgrades) produces deviations; re-learning
  and versioning must be cheap, and every baseline change is an event.
- A baseline approved carelessly on a compromised host remains a residual
  risk; the high-signal rules are the backstop.
- The baseline is distinct from the file integrity baseline of ADR-0014,
  which is signed offline. Whether behavior baselines should also be signed
  offline is an open point for the Phase 2 file.
- Which rules count as "high signal" must be marked in the rule metadata
  (open point for the rule format).
