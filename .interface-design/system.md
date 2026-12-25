# Delete Guard Interface Design System

Saved via `dammyjay93/interface-design` for reuse across both **DSH (`dsh-delete-guard`)** and **Antigravity (`agy-powertools-mods-delete-guard`)** control surfaces.

## Direction & Feel
- **Archetype**: Precision safety instrument (circuit breaker / thermal fuse / audit ledger).
- **Temperature & Native Fit**: Strictly theme-inheriting — zero hardcoded light/dark palette overrides; every surface, hairline, and ink tone derives from host semantic variables (`--dsw-*` in DSH, `--background`/`--card`/`--border`/`--foreground`/`--primary` in Antigravity).
- **Density**: Workbench-tight (`4px` base grid; `16px 18px` panel padding, `12px–20px` section rhythm, `6px–10px` control gaps).

## Depth & Border Strategy
- **Committed Strategy**: Quiet **hairlines + tonal surface shifts** (no dramatic drop shadows, no double-edged shadow+thick-border stacks).
- **Elevation Steps**:
  1. `--dg-recess`: Slightly darker inset well for inputs, code blocks, segmented tracks, and telemetry footer.
  2. `--dg-canvas`: Host page background.
  3. `--dg-plate`: Primary instrument panels (`1px solid var(--dg-hairline)`).
  4. `--dg-plate-elev`: Floating popovers & active segmented thumbs (`1px` hairline + whisper `0 1px 2px` shadow on light).
- **Concentric Radius Scale**:
  - Outer panel: `12px` (`--dg-radius-lg`)
  - Inner controls / rows / inputs / audit entries: `8px` (`--dg-radius-md`)
  - Chips / pills / active segment thumb / inline badges: `6px` (`--dg-radius-sm`)

## Visual Hierarchy & Typography
- **One Focal Point**: Unified **Safety Interlock Header** combining shield emblem, live armed posture pill, active reviewer route badge, and an integrated 4-column hairline-divided telemetry strip (`tabular-nums` `20px/600` primary figures over `11px/500` muted labels) — replacing monotonous 4 equal KPI boxes.
- **Asymmetric Layout**: Wide view uses a `1.32fr : 1fr` two-column workbench (Primary: Interlocks + Reviewer Routing; Secondary: Static Lexer Workbench + Audit Ledger + Update Verification), collapsing cleanly to 1 column and 2×2 telemetry via `@container (max-width: 760px)`.
- **4-Tier Ink Hierarchy**:
  - Ink 1 (`600` / primary): titles, numerals, active labels
  - Ink 2 (`500` / secondary): field labels, posture pills
  - Ink 3 (`400` / tertiary): descriptions, rationales
  - Ink 4 (`400` / caption): metadata, timestamps, version pills
- **Single Brand Accent + Scoped Status Tones**:
  - Brand accent (`--dg-accent`): active switches, selected routes, primary CTA only.
  - Status tones (`--dg-armed`, `--dg-caution`, `--dg-trip`): strictly reserved for armed/allow, ask/partial, and fuse-deny/error indicators.

## Reusable Component Patterns
- **Interlock Switch Row**: Full-width `<button role="switch" aria-checked>`, `10px` padding, `36×20px` capsule track (`16px` thumb translating `16px`), hairline divider between rows, zero negative-margin hacks.
- **Segmented Control**: `3px` inset track (`--dg-recess`), `30px` button height, `6px` radius active thumb (`--dg-plate-elev`), `scale(0.98)` press feedback.
- **Panel Header**: `display: flex; align-items: flex-start; justify-content: space-between; gap: 12px` with `flex: 1 1 auto` title group and `flex: none; white-space: nowrap` action buttons.
- **Paired Form Grid**: 2-column grid with `align-items: end` so paired inputs stay baseline-aligned regardless of label length.
- **Audit Ledger Entry**: `3px` semantic left accent bar + top verdict/metadata row (`tabular-nums` ms) + inset monospace command box + concise rationale.
- **Portal Popover**: Viewport-aware placement (opens upward when space permits, automatically flips downward near top viewport edge) with explicit `--dg-*` token declarations on the portal root.
- **Motion**: GPU-only `transform`/`opacity` (`120–160ms cubic-bezier(0.23, 1, 0.32, 1)`), `scale(0.97)` button press, full `@media (prefers-reduced-motion: reduce)` disablement.
