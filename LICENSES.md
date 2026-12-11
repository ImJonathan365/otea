# Licenses

Licensing follows ADR-0015. Apache-2.0 components never depend on AGPL-3.0
code; `deny.toml` enforces the license of every dependency in CI.

| Text | Applies to |
|------|------------|
| `LICENSE-APACHE` | Apache-2.0 components |
| `LICENSE-AGPL` | AGPL-3.0 components |

## Components

| Component | Path | License | Status |
|-----------|------|---------|--------|
| `otea` | `bins/otea` | Apache-2.0 | Present |
| `otead` | `bins/otead` | Apache-2.0 | Planned |
| `otea-server` | `bins/otea-server` | AGPL-3.0-only | Planned (Phase 6) |
| `otea-core` | `crates/otea-core` | Apache-2.0 | Planned |
| `otea-platform` | `crates/otea-platform` | Apache-2.0 | Planned |
| `otea-store` | `crates/otea-store` | Apache-2.0 | Planned |
| `otea-ebpf-monitor` | `crates/otea-ebpf-monitor` | Apache-2.0 | Planned |
| `otea-ebpf-programs` | `crates/otea-ebpf-programs` | Apache-2.0 | Planned |
| `otea-rules` | `crates/otea-rules` | Apache-2.0 | Planned |
| `otea-baseline` | `crates/otea-baseline` | Apache-2.0 | Planned (Phase 2) |
| `otea-responder` | `crates/otea-responder` | Apache-2.0 | Planned |
| `otea-notify` | `crates/otea-notify` | Apache-2.0 | Planned (Phase 1.5) |
| `otea-integrity` | `crates/otea-integrity` | Apache-2.0 | Planned (Phase 4) |
| `otea-mcp` | `crates/otea-mcp` | Apache-2.0 | Planned (Phase 3) |
| `otea-api-types` | `crates/otea-api-types` | Apache-2.0 | Planned |
| `otea-protocol` | `crates/otea-protocol` | Apache-2.0 | Planned (Phase 6) |
| `otea-logwatch` | `crates/otea-logwatch` | Apache-2.0 | Planned |
| Bundled rules | `rules/` | Apache-2.0 | Planned |
| Packaging files | `packaging/` | Apache-2.0 | Planned |
| Fuzz targets | `fuzz/` | Apache-2.0 | Planned |
| Dashboard | `dashboard/` | AGPL-3.0-only | Planned (Phase 6) |
