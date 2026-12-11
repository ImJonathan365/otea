# Platform support

## 1. Strategy

| Tier | Platforms | Status |
|------|-----------|--------|
| Supported | Debian 13 (Trixie), kernel 6.12, x86_64 | Implemented and tested on the dedicated laptop |
| Designed for | RHEL 9/10 and derivatives (Rocky, Alma) | Abstraction exists, implementation after Phase 3 |
| Designed for | aarch64 (Debian 13 first) | Implementation after Phase 2 |
| Later | Ubuntu LTS | Not designed in detail |

Rules:

1. Everything distro-specific lives in `otea-platform`. No other crate reads
   `/etc/os-release`, hardcodes a system path or names a distro.
2. Feature crates ask the platform for specs (which accounts run the web
   server, which firewall front end is active, how packages are queried) and
   stay generic.
3. Only Debian is implemented. The RHEL implementation is a stub that returns
   `PlatformError::Unsupported` so the code path and tests exist from the start.
4. All platforms are compiled into the binary; selection is at runtime. No
   per-distro `cfg` flags outside `otea-platform`.
5. On an unknown distro Otea refuses to start in enforce mode and explains
   why. `platform.override = "debian"` allows a deliberate attempt.
6. Kernel capabilities are detected by probing, never by distro or kernel
   version (section 3). This is a requirement from Phase 1.
7. Architecture differences (x86_64, aarch64) are handled by CO-RE and by
   per-architecture builds of `otea-ebpf-programs`; no architecture checks
   outside the eBPF crates and `otea-platform`.

## 2. Detection

Read `/etc/os-release` once at startup: `ID`, `ID_LIKE`, `VERSION_ID`.

| `ID` / `ID_LIKE` | Platform |
|------------------|----------|
| `debian` | Debian |
| `rhel`, `rocky`, `almalinux`, or `ID_LIKE` contains `rhel` | RHEL family (stub) |
| anything else | Unsupported |

The detected platform, architecture, kernel version, eBPF capabilities, active
firewall front end and (from Phase 5) container runtime are logged at startup
and stored as a `System` event.

## 3. Abstraction layer

Sketch of the contract (names may change, responsibilities may not):

```rust
pub trait Platform: Send + Sync {
    fn id(&self) -> PlatformId;
    fn paths(&self) -> &SystemPaths;               // config, state, log, runtime dirs
    fn service_accounts(&self) -> &ServiceAccounts; // web server users, expected privilege brokers
    fn firewall_frontend(&self) -> FirewallFrontend; // None | Ufw | Firewalld
    fn mac_system(&self) -> MacSystem;             // AppArmor | Selinux | None
    fn package_query(&self) -> PackageQuery;       // Dpkg | Rpm
    fn container_runtime(&self) -> ContainerRuntime; // None | Docker | Podman (Phase 5)
    fn advisory_feed(&self) -> AdvisoryFeedSpec;   // DebianTracker | RedHatCsaf | ...
    fn ssh_log(&self) -> LogSourceSpec;            // Journald { unit } | File { path, format } (future)
    fn web_log_defaults(&self) -> Vec<LogSourceSpec>; // (future)
}
```

eBPF capability detection (required from Phase 1):

| Probe | How | Result |
|-------|-----|--------|
| BTF availability | Presence of kernel BTF (`/sys/kernel/btf/vmlinux`) | Required for CO-RE and fentry; without it Otea refuses enforce mode |
| Program and map types | Feature probing at load time | Set of probes that can attach |
| Chosen tracepoints | `sched/sched_process_exec` and `sock/inet_sock_set_state` present (ADR-0028) | Process and outbound connection probes |
| fentry | Attempted attach on `commit_creds`; kprobe as fallback | Privilege change probe; the method used is recorded |
| Lockdown mode | Read of the kernel lockdown state (Secure Boot usually enables it on Debian) | Recorded; a probe that fails under lockdown is reported by name |
| Active probe set | Result of the rows above | Stored as a `System` event |

Attach preference is tracepoints first, then fentry, then kprobe; only
observation programs, no LSM programs, and only `CAP_BPF` and `CAP_PERFMON`
(ADR-0028). Probing lives in `otea-ebpf-monitor`; the platform layer only
supplies paths.
Kernel version numbers are logged for diagnosis and never used for decisions.

| Concern | Abstracted as | Consumer |
|---------|---------------|----------|
| Web server accounts, expected privilege brokers | `ServiceAccounts` | bundled rules (Phase 1) |
| Coexistence with a firewall front end | `FirewallFrontend` | `responder` |
| Mandatory access control | `MacSystem` | packaging, self-check |
| Installed package inventory, file-to-package lookup | `PackageQuery` | `integrity`: binaries that belong to no package (Phase 4); hardening auditor (extra) |
| Container runtime | `ContainerRuntime` | `ebpf-monitor`, `responder` (Phase 5, ADR-0025) |
| Security advisories | `AdvisoryFeedSpec` | hardening auditor (extra) |
| Where auth logs are | `LogSourceSpec` | `logwatch` (future) |
| Default web log paths and ownership | `LogSourceSpec` | `logwatch` (future) |
| System paths and groups | `SystemPaths` | all binaries |

The firewall backend itself (nftables) is not distro-specific and stays in
`responder` behind its own `FirewallBackend` trait. The platform only reports
which front end is present so the responder can verify coexistence.

## 4. Debian and RHEL differences

| Area | Debian 13 | RHEL 9/10 family | Impact |
|------|-----------|------------------|--------|
| Web server user | `www-data` | `nginx`, `apache` | `ServiceAccounts`, used by bundled rules |
| Kernel BTF | available | available (verify on 9) | CO-RE requirement |
| Container runtime | Docker or Podman, optional | Podman by default | `ContainerRuntime` (Phase 5) |
| SSH service unit (future log sources) | `ssh.service` | `sshd.service` | Journald unit filter |
| SSH auth log (future log sources) | journald only by default (no rsyslog, no `/var/log/auth.log`) | journald and `/var/log/secure` (rsyslog) | Source type |
| Journal read access (future log sources) | group `systemd-journal` | group `systemd-journal` | Same |
| nginx access log (future log sources) | `/var/log/nginx/access.log`, readable by group `adm` | `/var/log/nginx/access.log`, owned by `nginx`, no `adm` convention | Supplementary group or ACL |
| Firewall front end | none by default; `ufw` optional (iptables-nft tables) | `firewalld` default (own nftables table) | Coexistence check |
| MAC | AppArmor | SELinux (targeted, enforcing) | Profile vs policy module and file contexts |
| Package format | `.deb`, apt repository | `.rpm`, dnf repository | Packaging tool and signing flow |
| Package inventory | `dpkg-query` | `rpm -qa` | `PackageQuery` |
| Security advisories | DSA / DLA, Debian Security Tracker | RHSA (Red Hat), RLSA (Rocky), ALSA (Alma) | `AdvisoryFeedSpec` |
| Kernel | 6.12 | 5.14 with backports (9), 6.12 (10) | eBPF feature probing, never version checks |
| glibc | newer | older on RHEL 9 | Build on the oldest target or link statically |
| Crypto policy | none system-wide | system-wide crypto policies, FIPS mode possible | TLS provider choice in Phase 6 (ADR-0024) |
| Service account creation | `sysusers.d` or `adduser --system` | `sysusers.d` | Prefer `sysusers.d` on both |
| FHS paths | `/etc/otea`, `/var/lib/otea`, `/run/otea` | same | None |
| Removal | `apt remove` keeps config and data; `apt purge` removes all | `dnf remove` removes all, modified config kept as `.rpmsave` | Maintainer scripts (ADR-0013) |

Values for RHEL must be re-verified on a real system before that implementation
starts; this table records the design assumptions.

## 5. Firewall coexistence

Otea only ever adds `drop` verdicts for specific addresses in its own table.
The layout is defined in ADR-0026: chains `input` (source) and `output`
(destination) from Phase 1 and `forward` (source or destination) from Phase 5
(ADR-0025), all with priority `filter - 10` and policy `accept`, sharing the
sets `blocked_v4`, `blocked_v6`, `allow_v4` and `allow_v6`. The principles
below apply to the three chains alike. In nftables a `drop` is final across all tables, while an `accept` only
ends the current base chain. Consequences:

- Otea never needs to read or modify rules owned by `ufw`, `firewalld`,
  Docker or the operator.
- Its base chains use a priority lower than the standard filter priority, so
  blocked addresses are dropped before other chains evaluate them.
- It cannot open anything: an allowlisted address (explicit or implicit) gets
  a `return` from Otea's chain, is merely skipped by Otea, and is still
  subject to every other firewall rule.
- A front end that reloads its own tables does not remove `inet otea`. A
  full `nft flush ruleset` by the operator does; the daemon detects the missing
  table at its periodic reconcile and restores it from the store.

## 6. Adding a platform (checklist)

1. Implement `Platform` for it in `otea-platform`; no changes elsewhere.
2. Add eBPF record fixtures captured on that distro and architecture to the
   decoder and rule tests.
3. Provide packaging metadata and the MAC policy in `packaging/`.
4. Run the phase acceptance criteria on a real machine or VM of that distro.
5. Update the table in section 4 with verified values and move the tier in section 1.

## Open decisions

- Static linking (musl) versus building against the oldest supported glibc.
- SELinux policy authoring approach for the RHEL family.
- Whether Ubuntu is handled as Debian with overrides or as its own platform.
- aarch64: the reference hardware for the acceptance run, and whether any
  probe needs an architecture-specific attach point.
- How container metadata (container id to image) is read with least privilege
  (Phase 5, T-CONT-3 in `security-model.md`).
- Lockdown: result of running the three Phase 1 probes with Secure Boot
  enabled and disabled on the test laptop (ADR-0028). Pending; a failing probe
  is recorded here and the decision changes only through an ADR.
- Upstream resolvers with `systemd-resolved`: how the implicit allowlist
  obtains the real DNS servers when `/etc/resolv.conf` lists only
  `127.0.0.53` (ADR-0026). Debian 13 does not enable `systemd-resolved` by
  default; to be verified per platform.
