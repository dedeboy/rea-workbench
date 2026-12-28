---
version: 1
slug: "index-html"
primary_target: "index.html"
related_targets: []
---

# Surface brief — REA Workbench

## Scope
Single-page browser workbench for reverse-engineering local artifacts: target intake, live auto-investigation, indexed artifact views, Ask REA agent, evidence graph, findings/unknowns, compare, snapshots, and report export. Built-in synthetic targets ship for instant use.

## Mode
operate

## Audience
Security researchers / RE analysts triaging an unknown local binary, JS app, archive, or network capture; plus curious developers and CTF learners.

## Job
Load a target, understand what it is and what stands out, follow evidence to bytes/code, ask guided questions, pin findings, compare versions, and export a report — entirely in the browser.

## Proof
Real client-side analysis: format identification, SHA-256/SHA-1/CRC32, byte/entropy map, strings, hex selection, ELF/PE/Mach-O/WASM/ZIP/JAR/APK/JS/HAR parsing, x86-64/AArch64 instruction decoding, heuristic pseudocode, imports/symbols/call refs, JS endpoints/IPC/secrets/sinks, archive listing, diff, evidence provenance, report downloads.

## Constraints
Static HTML/CSS/JS, no build step, no network requests, no uploads, works from a static file server. Built-in demo artifacts labelled synthetic. Heuristic engines state their confidence and limits.

## Direction contract

THESIS: A reverse-engineering workbench laid out like a patent disclosure: each claim in the verdict is tied by a numbered reference character to a byte-terrain drawing or decoded instruction, so evidence is examined like a mechanism rather than dumped like terminal output. The category default it refuses is the black hacker terminal / neon green dump.

OWN-WORLD: Cool drawing-vellum ground with a carbon-ink rail and top bar; patent cobalt for selection and links; vermilion for findings, risk, and stamps; hatched fills for entropy and unknown regions; Archivo for interface and display, JetBrains Mono for bytes, addresses, and reference numerals; 1px rules, numbered reference bubbles, tabular fields. Recognisable with all text removed by hatched terrain plates, carbon rail, cobalt/vermilion marks.

STORY: The analyst lands on a target already under investigation: reads a compact verdict, sees the byte terrain annotated with reference numerals, follows a numeral into a section, string, or instruction, asks REA a question and watches new evidence stream in, pins a finding, compares a second target, and exports the report.

FIRST VIEWPORT: 1440x900 working bench: carbon 54px top bar with wordmark, command field, snapshot/export; 228px carbon left rail with Targets, Investigation plan, Findings and Unknowns; main vellum workspace with target header, indexed tabs, Overview verdict, large numbered byte-terrain plate, section strip, metadata and observations; 320px paper-toned REA Agent panel with Ask field, suggestion chips, live activity log and evidence. Mobile: same tools with rail behind a Targets button and agent below.

FORM: grounded candidate 3 of 7 (patent drawing & specification); ground and mechanics: numbered reference characters + hatched terrain + carbon/cobalt/vermilion. seed:5ad0e839c1ec83fb

FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance

## Open decisions
None blocking; all requested capabilities in scope. Roll ran degraded (no catalog challengers or comps); direction chosen through structured question fallback. Code-led.
