# ADR-0028: eBPF attach points and privilege boundary

- Status: Accepted
- Date: 2026-11-15
- Amends: ADR-0007 (privilege budget)

## Context

eBPF moved to Phase 1 (ADR-0016). ADR-0007 named `CAP_BPF` and `CAP_PERFMON`
and left a separate loader process "to be evaluated". The attach points of
the three Phase 1 probes were an open decision in `phases/phase-1.md`. The
choice of attach point decides the privilege needed: some program types and
some helpers require `CAP_SYS_ADMIN`, which is close to full root and would
make a compromise of the daemon a compromise of the host.

## Decision

1. **`otead` never has `CAP_SYS_ADMIN`.** This is a rule, not a goal. The
   eBPF capabilities of the daemon are `CAP_BPF` and `CAP_PERFMON` only.
2. **Observation programs only**, chosen to work with those two capabilities:

| Probe (Phase 1) | Attach point | Why |
|-----------------|--------------|-----|
| Process execution | tracepoint `sched/sched_process_exec` | Stable kernel interface; fires after a successful `execve` |
| Outbound connections | tracepoint `sock/inet_sock_set_state`, transition to `TCP_SYN_SENT` | Stable; covers IPv4 and IPv6; runs in the context of the connecting process |
| Privilege changes | fentry on `commit_creds`, with kprobe as fallback if fentry is unavailable | No tracepoint exists; it is the only point that captures both `setuid` calls and setuid binaries |

3. **Attach preference:** tracepoints first. Fentry or kprobe only where no
   tracepoint exists, always with an availability check at startup (FR-1.5),
   never by kernel version.
4. **No LSM programs.** They would only be needed to prevent actions inside
   the kernel, and Otea detects and responds with bounded actions; it does not
   block system calls. Any future LSM program requires a new ADR.
5. **If a future feature requires more privilege,** it is solved with a
   **separate, minimal loader**: a short-lived process that loads the program,
   hands the descriptor to `otead` over the Unix socket (`SCM_RIGHTS`) and
   exits. No objects are pinned in bpffs, consistent with clean removal
   (ADR-0013). It requires its own ADR that justifies the capability.
6. **Verification pending on the test laptop:** with Secure Boot enabled, the
   Debian kernel enters *lockdown* mode, which can restrict reads of kernel
   memory from eBPF. The first probe task must test the three probes with
   Secure Boot enabled and disabled and record the result in `progress.md`.
   If a probe fails under lockdown, it is recorded in "Open decisions" of
   `platform-support.md`; the decision is not changed without an ADR.

## Consequences

- T-EBPF-1 becomes a firm rule and references this ADR.
- The privilege budget in `security-model.md` (Phase 1.5 onwards) cites this
  ADR. The evaluation of a separate loader mentioned in ADR-0007 is closed:
  no loader exists unless a later ADR introduces one under point 5.
- `platform-support.md` adds the lockdown check and the availability of BTF
  and fentry to capability probing.
- The exact names of the attach points are verified at implementation time.
  If one does not exist on the supported kernel, it is recorded as a deviation
  in `progress.md` and the replacement is proposed in an ADR that amends this
  one.
- The rule is stated for `otead`. The Phase 1 foreground run as root on the
  test laptop is the temporary exception already recorded in ADR-0007; the
  probes are nevertheless chosen so that they need only the two capabilities,
  and that is proven under the real unit in Phase 1.5.
- Probes that would need more than observation (for example enforcement in
  the kernel) are excluded by design, which also bounds what a compromised
  daemon can do through eBPF.
- Features that depend on reading other processes or container metadata
  (evidence capture, Phase 3; container metadata, Phase 5) must also be designed without `CAP_SYS_ADMIN`.
