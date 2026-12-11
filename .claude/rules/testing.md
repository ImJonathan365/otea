---
paths:
  - "crates/**/*.rs"
  - "bins/**/*.rs"
  - "fuzz/**"
  - "rules/**"
  - "**/tests/**"
---

# Testing rules

- Unit tests next to the code (`#[cfg(test)] mod tests`); integration tests in
  `tests/`; fixtures in `tests/fixtures/`.
- Test names describe behavior: `blocks_both_directions_after_alert`.
- Time-dependent logic takes a clock trait; tests use a fake clock. No `sleep`
  in tests.
- Firewall logic is tested against the fake backend. eBPF logic is tested with
  captured records. Tests never call `nft`, `sudo`, `bpftool` or load programs.
- Fixtures use documentation address ranges (`192.0.2.0/24`,
  `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`) and anonymized user
  names.
- Every parser or decoder of untrusted input has fixture tests, a `proptest`
  property ("never panics, output bounded") and a fuzz target.
- Every bundled rule has positive and negative test cases run by
  `otea rules test`.
- A bug fix starts with a failing test that reproduces it.
- Automated acceptance criteria cite their id in the test name or doc comment
  (`AC-1.4`).
