# ADR-0011: One web frontend with two modes, embedded in the binaries

- Status: Accepted
- Date: 2026-11-13

## Context

Both the daemon (single server) and the central (many servers) need a dashboard.
Two frontends would double the work and drift apart. Deploying a separate web
root or a Node runtime on a protected server adds moving parts and files that can
be tampered with.

## Decision

- One frontend codebase in `dashboard/`, written in TypeScript with a JS/TS
  framework, with two modes: single-server (served by `otead`) and
  multi-server (served by `otea-server`). The mode is reported by the API at
  load time.
- The frontend is built to static assets and embedded in the binaries with
  `rust-embed`. No runtime dependencies, no external requests.
- The backend API uses `axum`: REST for queries and commands, Server-Sent Events
  for real time. WebSocket is used only if a bidirectional need appears.
- The local dashboard is optional, binds to `127.0.0.1` only, and requires
  authentication even there. Remote access is through an SSH tunnel.
- Visual design follows tokens defined in one place (`ui-design.md`).

## Consequences

- One binary to install; the dashboard version always matches the API version.
- Building release binaries requires a Node toolchain at build time; a Cargo
  feature allows building the daemon without the dashboard.
- The two modes share components, so the API of both servers must expose
  compatible DTOs (`otea-api-types`).
- Embedded assets increase binary size slightly.
- Loopback is not a security boundary by itself: authentication plus `Host` and
  `Origin` validation are mandatory (see `security-model.md`).
- Framework: Svelte + Vite + TypeScript, confirmed by the author on 2026-11-13.
