---
paths:
  - "dashboard/**"
---

# Frontend rules (Svelte + Vite + TypeScript, Phase 6)

- Read `docs/ui-design.md` before any UI change.
- Colors, spacing, sizes and fonts come only from tokens in
  `dashboard/src/styles/tokens.css`. A literal value in a component is a defect.
- Color carries meaning only for severity, and always with a text label and a
  shape.
- All data from the API is attacker-influenced (command lines, file names,
  user names, DNS names). Show `untrusted` fields as text only; never use
  `{@html}`. Rely on Svelte escaping.
- No inline scripts or styles that would require relaxing the
  Content-Security-Policy. No external fonts, CDNs or trackers: assets are
  embedded in the binary.
- API types are generated from or mirrored on `otea-api-types`; keep them in
  sync in the same change.
- TypeScript in strict mode. Lint and type check pass before review.
- Keep dependencies minimal; each one is justified in `docs/tech-stack.md`.
