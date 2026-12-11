# UI design

Scope: the web dashboard (single-server and multi-server modes) and the optional
TUI. This file fixes principles and tokens only. No screens are designed yet.
The dashboard is built in Phase 6; the CLI uses the severity labels from
Phase 1.

## 1. Principles

1. Monochrome by default: blacks, grays and whites. This is a preference, not a
   closed decision; the palette must be replaceable without touching components.
2. Color carries meaning only for severity. Nothing else is colored.
3. Severity is never conveyed by color alone: always a text label, and a shape or
   icon where space allows.
4. Data first: dense, legible tables and timelines; no decorative elements.
5. One frontend, two modes. Multi-server mode adds a host dimension; it does not
   fork components.
6. Accessible: WCAG 2.1 AA contrast for text, full keyboard navigation, visible
   focus, `prefers-reduced-motion` respected.
7. Self-contained: no external fonts, scripts, analytics or CDNs. Everything is
   embedded in the binary.
8. Attacker-controlled strings (command lines, file names, user names, user
   agents) are `untrusted` fields (ADR-0021): always rendered as text, truncated
   visually, never interpreted, and visually distinct from trusted fields.

## 2. Design tokens

Single source of truth: `dashboard/src/styles/tokens.css`. Components reference
tokens only; a literal color, size or font in a component is a review failure.

```css
:root {
  /* Surfaces and text (default palette: monochrome dark) */
  --color-bg: #0b0b0c;
  --color-surface: #151516;
  --color-surface-raised: #1e1e20;
  --color-border: #2c2c2f;
  --color-text: #ededee;
  --color-text-muted: #9a9aa0;
  --color-accent: #ffffff;
  --color-focus: #ffffff;

  /* Severity (functional exception, subject to review) */
  --color-severity-info: #8a9bb0;
  --color-severity-warning: #c9a227;
  --color-severity-critical: #c2413b;

  /* Typography */
  --font-sans: system-ui, sans-serif;
  --font-mono: ui-monospace, "DejaVu Sans Mono", monospace;
  --font-size-sm: 0.8125rem;
  --font-size-md: 0.9375rem;
  --font-size-lg: 1.125rem;

  /* Space, shape, motion */
  --space-1: 0.25rem;
  --space-2: 0.5rem;
  --space-3: 1rem;
  --space-4: 1.5rem;
  --radius: 4px;
  --border-width: 1px;
  --duration-fast: 120ms;
}
```

| Token group | Rule |
|-------------|------|
| `--color-bg`, `--color-surface*`, `--color-border` | Structure only |
| `--color-text`, `--color-text-muted` | All text; muted for secondary data |
| `--color-accent`, `--color-focus` | Interactive emphasis and focus ring |
| `--color-severity-*` | Severity indicators only; never for layout or branding |
| `--font-mono` | Addresses, paths, hashes, identifiers |

Changing the palette means editing this one file (or adding a second selector
such as `[data-theme="light"]` that overrides the same names).

## 3. Severity presentation

| Severity | Token | Label | Shape |
|----------|-------|-------|-------|
| Info | `--color-severity-info` | `INFO` | circle |
| Warning | `--color-severity-warning` | `WARNING` | triangle |
| Critical | `--color-severity-critical` | `CRITICAL` | square |

The proposed hues are deliberately desaturated so they sit quietly on the
monochrome base. They are a proposal and are listed under open decisions. Their
contrast against `--color-bg` and `--color-surface` must be checked with a
contrast tool when the dashboard is built; adjust lightness, not the rule.

## 4. TUI mapping

- The TUI defines the same token names in one `theme` module and maps them to
  terminal styles. Components reference the theme, never raw colors.
- Truecolor when available, a 16-color fallback otherwise.
- `NO_COLOR` is honored: severity then relies on label and shape only, which
  principle 3 already guarantees.
- The CLI's alert output in Phase 1 follows the same severity labels and the
  same `NO_COLOR` rule.

## Open decisions

| # | Decision | Default until decided |
|---|----------|-----------------------|
| 1 | Final palette (monochrome is a preference) | Tokens above |
| 2 | Severity hues and whether a fourth level is ever shown | Three levels, hues above |
| 3 | Light theme | Not provided; token structure allows it |
| 4 | Frontend framework | Decided: Svelte + Vite + TypeScript (ADR-0011) |
| 5 | Real-time transport for the dashboard | SSE; WebSocket only if bidirectional needs appear |
| 6 | Charting approach | Hand-written SVG until a library is justified |
| 7 | Iconography | Minimal inline SVG set, no icon font |
| 8 | Screen inventory and navigation | To be designed at the start of Phase 6 |
