---
name: fuzz-target
description: Add a cargo-fuzz target and property tests for an Otea decoder or parser of untrusted input. Use whenever a decoder of eBPF records, a parser of rule files, config, API requests, MCP messages or protocol messages is created or changed (NFR-1.4).
---

# Add a fuzz target for a parser

1. Identify the lowest-level function that receives raw bytes or text (for
   example `otea_ebpf_monitor::decode::exec_record(&[u8]) -> Result<...>` or
   `otea_rules::parse_file(&str) -> Result<...>`).
2. In `fuzz/` (create with `cargo fuzz init` if missing; the fuzz crate is not
   a workspace member), add `fuzz_targets/<crate>_<parser>.rs`:

   ```rust
   #![no_main]
   use libfuzzer_sys::fuzz_target;

   fuzz_target!(|data: &[u8]| {
       let _ = otea_ebpf_monitor::decode::exec_record(data);
   });
   ```

   Register it in `fuzz/Cargo.toml` with `[[bin]]`, `test = false`,
   `doc = false`.
3. Seed a corpus in `fuzz/corpus/<target>/` from the parser's fixtures
   (captured records with documentation address ranges, bundled rules).
4. Add `proptest` properties next to the parser:
   - Never panics for arbitrary bytes and strings.
   - Inputs longer than the bound are truncated or rejected and counted.
   - Output fields are within limits; untrusted text in the output contains no
     control or invisible Unicode characters.
5. Run a smoke session: `cargo +nightly fuzz run <target> -- -max_total_time=60`.
   Report executions and any crash. A crash becomes a regression test before
   it is fixed.
6. Record the target name in the task's progress entry; the phase close needs a
   10-minute run per target (Phase 1: AC-1.24).
