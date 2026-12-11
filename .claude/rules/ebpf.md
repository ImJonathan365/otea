---
paths:
  - "crates/otea-ebpf-monitor/**"
  - "crates/otea-ebpf-programs/**"
---

# eBPF rules

- Attach points per ADR-0028: tracepoints first; fentry (kprobe fallback) only
  where no tracepoint exists. No LSM programs. Observation only: programs never
  write to kernel or process memory.
- Capabilities: `CAP_BPF` and `CAP_PERFMON` only. Anything that needs more is a
  design problem and goes to the author.
- Programs are compiled into the binary; never loaded from disk or config at
  run time. Nothing is pinned in bpffs.
- Probe for features at startup (BTF, CO-RE, attach point availability); never
  decide by kernel version.
- Maps and ring buffers are bounded. Lost records are counted and reported as
  an event.
- `otea-ebpf-programs` builds separately for the kernel target and shares only
  plain record definitions (`#[repr(C)]`, no pointers) with the monitor.
- `unsafe` only where aya requires it. Every block has a `SAFETY:` comment
  that states the invariant, and the change needs `security-auditor` review.
- Decoders of ring buffer records are parsers of untrusted input: bounds
  checks, no panics, fuzz target (`fuzz-target` skill).
- This machine never loads programs. Tests use captured records as fixtures;
  live probe tests are run by the author on the test laptop.
