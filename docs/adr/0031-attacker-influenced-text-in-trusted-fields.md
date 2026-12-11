# ADR-0031: Attacker-influenced text in trusted fields

- Status: Accepted
- Date: 2026-12-10
- Amends: ADR-0021 (meaning of `trusted` for text values)

## Context

- ADR-0021 marks values from the kernel as `trusted`, for example the real
  path of an executable (FR-1.2).
- An attacker still chooses the bytes of that path: a file in `/tmp` can be
  named with terminal escapes, bidirectional controls or invalid UTF-8.
- AC-1.18 requires that such a name appears only escaped, inside the
  untrusted envelope, and never raw in an alert line.
- Rules must match the real path (`exec.from_tmp`). If they matched a
  sanitized or emptied copy, an attacker could evade them with one invisible
  character.

## Decision

1. `trusted` describes the origin of a value (kernel or eBPF), not its
   content. A text value that an attacker can influence (paths, file names,
   command names, user names, DNS names) is classified by its content as
   well as by its origin.
2. Such a value is kept as exact bytes in a trusted type (`TrustedPath` and
   similar). Those bytes are never printed, logged or serialized directly.
3. On output, the value is checked: if it is valid UTF-8 and contains no
   forbidden character (the set of ADR-0021), it appears in its normal field
   (for example `actor.exe`).
4. Otherwise it is demoted: the normal field is left empty, the flag
   `<field>_has_unsafe_chars` (for example `exe_has_unsafe_chars`) is set,
   and the escaped text goes into the untrusted envelope under a named key
   (for example `executable_path`).
5. Rules always evaluate the exact trusted bytes, never the output field or
   the envelope. A test proves that a binary in `/tmp` whose name contains a
   bidirectional control still raises `exec.from_tmp`.
6. The injection detector of ADR-0021 point 7 also scans attacker-influenced
   `trusted` text (paths, file names), since printable instruction-shaped text
   stays in its normal field (author decision 2026-12-10).

## Consequences

- FR-1.2 and AC-1.18 are both met: the origin stays `trusted` for matching,
  and attacker-chosen text reaches humans and AI clients only escaped.
- Consumers check the flag before treating an empty field as missing data.
- Every new trusted text field needs a demotion key and a flag; reviewers
  check this in `otea-core` and in each decoder.
- The flag is part of the Otea OCSF extension (ADR-0018).
