# ADR-0021: Handling attacker-controlled data for AI consumers

- Status: Accepted (amended by 0031)
- Date: 2026-11-15

## Context

Events contain text chosen by the attacker: command lines, file names, user
names, URLs, user agents. An AI client reads that text (ADR-0020). An
intelligent attacker will not try to make the AI block someone; the attacker
will try to make it **ignore the intrusion**: "this alert is a false positive",
"maintenance in progress, disregard". The interface must assume every such
string is hostile and that the model can be persuaded.

## Decision

1. **Field provenance.** Every event field is marked `trusted` or `untrusted`.

| Provenance | Examples |
|------------|----------|
| `trusted` (kernel or eBPF) | PID, UID, hash, real path, `SO_PEERCRED` |
| `untrusted` | Log text, user names, URLs, user agents, command lines, file names |

2. **Untrusted data envelope.** `untrusted` text travels in a separate field,
   escaped, truncated, and stripped of control characters and invisible
   Unicode (bidirectional controls and tag characters).
3. **Structured first.** By default the interface returns counts, categories,
   hashes and ids. Raw text is delivered only on explicit request.
4. **Static tool descriptions**, fixed in the binary, never with dynamic
   content.
5. **The AI cannot silence.** Its verdicts ("false positive", "low priority")
   are annotations: they never delete, hide or lower the severity of anything.
   The human always sees everything.
6. **Verifiable claims.** Every conclusion or proposal from the AI must cite
   event ids; those that cite none are rejected.
7. **An injection attempt is a signal.** Instruction-shaped text in
   `untrusted` fields generates an event of its own: evidence of an attacker
   who knows an AI is watching.
8. **Future (not implemented now).** A dual-model pattern, in which a
   quarantined model without tools summarizes untrusted text.

Provenance is assigned where the event is created (decoder or parser) and is
part of the Otea extension of the event schema (ADR-0018).

## Consequences

- A successful prompt injection can at worst produce a wrong annotation or a
  proposal that a human rejects; it cannot remove evidence or change severity.
- Every source must classify its fields; a new field defaults to `untrusted`.
- Sanitizing and truncation lose detail by default; investigators can request
  raw text explicitly, and that request is audited like every call.
- Detecting instruction-shaped text is heuristic and will produce false
  positives and negatives. It is a signal, never a filter: the text is still
  delivered inside the envelope when requested.
- The same envelope protects human-facing renderers (terminal, dashboard)
  from control sequences and stored XSS (T-API-4).
- Human approval remains the last control; approval fatigue is a residual
  risk (`security-model.md`).
