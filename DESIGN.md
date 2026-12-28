---
name: REA Workbench
description: Evidence-first, browser-native reverse-engineering workbench laid out like a patent disclosure.
colors:
  ink: "#12171b"
  ink-raised: "#1b2228"
  ink-line: "#2e3a42"
  vellum: "#f2f3ee"
  sheet: "#fbfbf8"
  cobalt: "#2547c4"
  cobalt-deep: "#1b3596"
  cobalt-soft: "#dde4fa"
  vermilion: "#c3402a"
  amber: "#8a5a12"
  olive: "#4b5a3d"
  rule: "#c9cdc2"
  text: "#151b1f"
  muted: "#566269"
  rail-text: "#d9ddd7"
typography:
  display:
    fontFamily: "Archivo, Helvetica Neue, Arial, sans-serif"
    fontSize: "25px"
    fontWeight: 700
    lineHeight: 1.14
    letterSpacing: "-0.025em"
  headline:
    fontFamily: "Archivo, Helvetica Neue, Arial, sans-serif"
    fontSize: "21px"
    fontWeight: 700
    lineHeight: 1.15
    letterSpacing: "-0.02em"
  title:
    fontFamily: "Archivo, Helvetica Neue, Arial, sans-serif"
    fontSize: "14px"
    fontWeight: 600
    lineHeight: 1.35
  body:
    fontFamily: "Archivo, Helvetica Neue, Arial, sans-serif"
    fontSize: "14px"
    fontWeight: 400
    lineHeight: 1.45
  label:
    fontFamily: "Archivo, Helvetica Neue, Arial, sans-serif"
    fontSize: "12px"
    fontWeight: 600
    lineHeight: 1.45
    letterSpacing: "0.01em"
  data:
    fontFamily: "JetBrains Mono, ui-monospace, Menlo, monospace"
    fontSize: "12px"
    fontWeight: 400
    lineHeight: 1.55
  micro:
    fontFamily: "JetBrains Mono, ui-monospace, Menlo, monospace"
    fontSize: "11px"
    fontWeight: 500
    lineHeight: 1.4
    letterSpacing: "0.08em"
rounded:
  xs: "2px"
  circle: "50%"
spacing:
  xxs: "4px"
  xs: "7px"
  sm: "10px"
  md: "14px"
  lg: "18px"
  xl: "24px"
  xxl: "28px"
components:
  button-primary:
    backgroundColor: "{colors.ink}"
    textColor: "{colors.sheet}"
    rounded: "{rounded.xs}"
    padding: "0 10px"
    height: "30px"
    typography: "{typography.label}"
  button-primary-hover:
    backgroundColor: "{colors.cobalt}"
    textColor: "#ffffff"
  button-secondary:
    backgroundColor: "{colors.sheet}"
    textColor: "{colors.text}"
    rounded: "{rounded.xs}"
    padding: "0 10px"
    height: "30px"
    typography: "{typography.label}"
  rail:
    backgroundColor: "{colors.ink}"
    textColor: "{colors.rail-text}"
    width: "236px"
  workspace:
    backgroundColor: "{colors.vellum}"
    textColor: "{colors.text}"
  reference-numeral:
    backgroundColor: "{colors.sheet}"
    textColor: "{colors.text}"
    rounded: "{rounded.circle}"
    size: "22px"
    typography: "{typography.micro}"
  finding-stamp:
    backgroundColor: "{colors.vermilion}"
    textColor: "#ffffff"
    rounded: "{rounded.xs}"
    padding: "1px 5px"
    typography: "{typography.micro}"
---

# Design System: REA Workbench

## Overview

**Creative North Star: "The Patent Drawing"**

The workbench is a patent disclosure for software. A carbon-ink shell and cool drawing vellum hold indexed views of one artifact, and every claim in the verdict is tied by a numbered reference character back to a drawing, a byte range, a string, or a decoded instruction. The world contributes only type, palette, density, and one signature move — numbered reference characters anchored to a hatched byte-terrain figure and cross-referenced in an observation list. Navigation and controls stay standard: rail, tabs, tables, inputs, dialogs, segmented controls.

The surface refuses the category default of black hacker terminals with neon-green dumps. Evidence is not dumped; it is drawn, numbered, and pinned. The interface stays a working product first: an analyst should know where targets, views, and the agent live before noticing the world.

**Key Characteristics:**
- Carbon ink top bar and rail against a cool vellum workspace, with a paper-toned agent panel.
- Patent cobalt for selection, links, and active navigation; vermilion only for risk, findings, and stamps.
- Hatched terrain plates instead of gradient decoration; numbered circle references instead of status icons.
- Archivo for interface and display voice; JetBrains Mono for bytes, addresses, identifiers, and data.
- 1px rules, 2px corners, dense tables, and generous plate margins.

## Colors

A restrained working palette with two signal hues: cool carbon and vellum do the structural work, cobalt and vermilion do the semantic work, and hatching carries density.

### Primary
- **Patent Cobalt** (`#2547c4`, deep `#1b3596`, soft `#dde4fa`): Active tab underlines, links, offsets, reference numerals on hover, evidence chips, selected hex bytes, and checkmarks on completed plan steps.
- **Vermilion Stamp** (`#c3402a`): High-severity findings, risk tags, bundled-artifact stamps, and the brand registration dot. Never used for ordinary links or decoration.

### Neutral
- **Carbon Ink** (`#12171b`, raised `#1b2228`, line `#2e3a42`): Top bar, target rail, dark data marks, primary buttons.
- **Drawing Vellum** (`#f2f3ee`) and **Sheet** (`#fbfbf8`): Workspace ground and raised paper surfaces (plates, tables, dialogs, inputs).
- **Rule** (`#c9cdc2`) and **soft rule** (`#dde0d7`): Table rows, panel dividers, and control borders.
- **Text** (`#151b1f`), **Muted** (`#566269`), **Rail text** (`#d9ddd7`): Body, supporting labels, and inverse text.

### Tertiary
- **Amber** (`#8a5a12`, soft `#efdfc0`): Medium severity, heuristic notices.
- **Olive** (`#4b5a3d`, soft `#dfe4d6`): Low severity and resolved unknowns.

### Named Rules
**The Cobalt-Does-Work Rule.** Cobalt always marks something actionable or selected: a tab, a link, a byte, a checked step, a chip. It is never decorative.

**The Vermilion-Reserve Rule.** Vermilion marks risk, analyst-pinned findings, and bundled artifact stamps — nowhere else.

**The Hatch-Not-Gradient Rule.** Tone and category inside the byte terrain are carried by diagonal hatch patterns and flat fills; gradients are reserved for scroll fades only.

## Typography

**Display / Body Font:** Archivo (variable, weights 400–800), a plane-grotesque with a technical temperament suited to labels and headlines without falling into terminal monospace.

**Label-Mono / Data Font:** JetBrains Mono (variable), reserved for bytes, addresses, reference numerals, offsets, file paths, table identifiers, timestamps, and small tracked labels — not for body prose or as a "technical" costume.

### Hierarchy
- **Display** (700, 25px, line-height 1.14, tracking -0.025em, balanced): The verdict headline only; maximum 27ch.
- **Headline** (700, 21px, line-height 1.15, tracking -0.02em): Target filename in the header and compare titles.
- **Title** (600, 14px, line-height 1.35): Observation titles, group titles, and dialog titles.
- **Body** (400, 14px, line-height 1.45, measure ≤68ch): Verdict summary and explanatory copy.
- **Label** (600, 12px): Buttons, tabs, fields, chips.
- **Data** (400, 12px, line-height 1.55): Hex bytes, disassembly, pseudocode, tables, evidence details.
- **Micro** (500, 11px floor for functional text, tracking 0.08em, uppercase): Section labels, table headers, step names, stamps. No functional text below 11px; code/data contexts may use 10–12px.

## Layout

- **Shell:** Grid rows `54px` top bar, fluid workspace, `26px` status bar. Desktop columns `236px` rail, fluid main, `332px` agent panel.
- **Workspace:** Target header with badges and actions, horizontally arranged view tabs, then a scrolling view with `18–24px` padding and a `1060px` maximum content width.
- **Overview:** Verdict + 2-column fact grid, full-width byte-terrain plate, then a 2-column grid of structure table (1.32fr) and numbered observations (0.9fr). Tables scroll horizontally rather than compressing columns.
- **Detail views:** Side lists are `248px` (functions), detail panes `270px` (hex inspector), split grids 50/50 (code, compare).
- **Spacing rhythm:** 4, 7, 10, 14, 18, 24, 28px. Section heading has more space above than below; table rows use 7px vertical padding.
- **Breakpoints:** At `1180px` the agent panel becomes an off-canvas drawer; at `960px` the rail also becomes a drawer, the command field collapses, the top bar shows icon buttons, and all multi-column views collapse to one column. At `560px` type sizes and padding tighten; no horizontal document scroll at `390px`.

## Elevation & Depth

The system is flat paper and ink; hierarchy comes from rules, tint, and hatch patterns, not stacked shadows.

**Shadow Vocabulary**
- **Dialog lift:** `0 10px 22px rgba(8,12,14,.26)` — modal dialogs only.
- **Drawer edge:** `-8px 0 18px` (agent) and `8px 0 18px` (rail) `rgba(8,12,14,.2)` — off-canvas panels under `1180px`/`960px`.
- **Toast lift:** `0 6px 14px rgba(8,12,14,.24)` — transient notifications only.

Plates, tables, observation rows, and cards never carry shadows; a 1px ink border or a tonal fill separates them.

## Shapes

- **Corners:** 2px radius on buttons, inputs, tags, chips, dialogs, and code blocks; plates and panels are square.
- **Circles:** Numbered reference characters (`22px`), status dots (`6px`), and agent mark (`24px`) are the only circles.
- **Borders:** 1px ink (`#151b1f`) frames plates, tables, and side panels; 1px rule (`#c9cdc2`) divides rows; dashed 1px borders mark drop zones, unknowns, and archived markers.
- **No pills, no side-stripe callouts, no clipped geometric masks.**

## Components

- **Buttons:** 30px tall, 2px radius, 12px/600 Archivo. Primary is ink fill with sheet text; hover flips to cobalt. Secondary is sheet fill with rule border; hover goes white with ink border. Quiet buttons are text-only with a vellum hover.
- **Tabs:** Text-only at 12px/600 with a `2px` cobalt underline on the active tab and a mono count pill; all ten views fit the desktop workspace without scrolling.
- **Inputs and search:** Sheet fill, 1px rule border, 2px radius; focus adds a cobalt border and 1px cobalt ring. Placeholder text uses muted `#5b676d` for AA contrast.
- **Reference numeral:** A 22px circle with 1px ink border (vermilion for high/medium, amber for secondary emphasis). Clickable numerals fill ink on hover. It appears on the terrain figure, observation rows, and graph evidence nodes as the same personal mark.
- **Byte-terrain plate:** A framed `FIG. 1` sheet containing a 128-block entropy step chart over a class strip. Fills use hatch patterns: packed/red, code/olive, text/cobalt-pale, dense/amber-pale, zero/flat. Section boundaries are dashed verticals; numbered markers drop a leader line to the baseline. Caption and bundled-artifact stamp live in a ruled footer.
- **Observation row:** 24px reference circle, title + detail + severity/kind meta, pin button at right. Pinned state uses cobalt-pale fill and "Pinned".
- **Agent message:** Left-aligned on the panel ground with a small `REA` reference circle and mono micro label; structured result items use hairline dividers and mono values; evidence chips are cobalt outline.
- **Tables:** 10px uppercase mono headers, 12px data rows, 7px row padding, clickable rows tint cobalt on hover, selected rows use cobalt-pale. No zebra striping, no nested cards.
- **Dialogs:** Native `<dialog>` with ink border, sheet body, 2px corner, 12px footer strip; command palette uses a large search field and cobalt-pale active row.

## Do's and Don'ts

### Do:
- **Do** tie every observation to a numbered reference and a concrete view, offset, function, or line.
- **Do** keep functional text at or above 11px and body copy at 14px; use mono only for data and labels.
- **Do** preserve the flat rule-and-plate hierarchy; separate regions with 1px ink or rule lines, not shadows.
- **Do** mark bundled reference artifacts with the vermilion `BUNDLED ARTIFACT` badge and stamp.
- **Do** state limits: heuristic pseudocode, static-only analysis, capped scans, and unobserved runtime behavior.
- **Do** use cobalt for the primary interaction and vermilion only for findings/risk/stamps.

### Don't:
- **Don't** introduce neon green, terminal-black themes, glow effects, or gradient text.
- **Don't** use rounded pill buttons, large card grids, nested cards, or side-stripe callout borders.
- **Don't** use vermilion for ordinary buttons, links, or decoration.
- **Don't** hide the working UI behind decorative world motifs; the patent world lives in type, palette, density, and the numbered terrain move only.
- **Don't** show invented benchmarks, customer claims, or unlabelled sample data.
