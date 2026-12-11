# ADR-0025: Container awareness

- Status: Accepted
- Date: 2026-11-15

## Context

Many small teams run their services in containers on a single host. Two gaps
followed from the earlier design: events did not say which container a process
belonged to, and ADR-0006 covers only the `input` hook, while traffic to
services published from containers crosses `forward`. The old open decision in
`architecture.md` ("Protection of services published from containers") is
resolved here.

## Decision

- eBPF events include container context when it applies: cgroup id, container
  id and image.
- The responder can block traffic towards services published from containers
  through the `forward` hook, in its own table (`inet otea`), without touching
  Docker's tables or anyone else's.
- The platform layer detects the container runtime (Docker, Podman).
- Kubernetes is out of scope for now.
- Schedule: Phase 5.

## Consequences

- Alerts and evidence can name the container and image, which is what an
  operator needs to act.
- The one-table rule of ADR-0006 holds: a `forward` chain is added inside
  `inet otea`; no other table is read or modified. A `drop` there is final
  across tables, so the coexistence reasoning of `platform-support.md` applies
  unchanged.
- The cgroup id comes from the kernel and is `trusted`; container names and
  image names are chosen by whoever runs the container and are `untrusted`
  (ADR-0021).
- Resolving a container id to an image requires information from the runtime.
  Access to a runtime socket is equivalent to root on the host, so how that
  metadata is obtained with least privilege is an open point for the Phase 5
  file.
- Rootless and user-namespaced containers change what UID 0 means; rules about
  privilege transitions must take the user namespace into account.
- Kubernetes support is future work (`roadmap.md`).
