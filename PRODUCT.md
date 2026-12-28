# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Stack

delegated: static HTML/CSS/JS, zero runtime dependencies, analysis engines written as browser ES modules; hostable from any static server.

## Users

Security researchers and reverse-engineering analysts triaging an unknown local artifact; curious developers who want to see how a file, app, or capture works without installing a toolchain; CTF players and students learning reverse engineering with guided evidence.

## Product Purpose

An interactive, browser-native reverse-engineering workbench. It turns an opaque artifact into inspectable evidence: identify the format, hash it, map headers and sections, extract strings, view bytes, decode instructions, find symbols, imports and exports, read web or JavaScript code, browse archives, and compare two versions. Every observation enters a provenance-linked investigation that produces findings, answers, and an exportable report. Success is a user loading a target and, within seconds, knowing what it is, what it does, what looks suspicious, and what to examine next.

## Positioning

The referenced GitHub project (morluto/rea, "Reverse Engineer Anything") is an agent-oriented CLI and MCP server that emits Evidence for an AI agent to read. This workbench is its active in-browser counterpart: real parsers, decoders, and scanners run locally, each tool run streams into a live investigation, and the evidence graph, questions, findings, guided agent answers, compare mode, and report export are first-class interactive surfaces rather than text handed to another process.

## Operating Context

Primary interface: text-based CLI (`rea analyze`, `rea function`, `rea decompile`, `rea xrefs`, `rea strings`, `rea compare-artifacts`, `rea batch`, `rea mcp` MCP server on stdio). Optional GUI used in a desktop browser tab or packaged as desktop/Android app. The analyst drags a local file onto the workbench or loads a bundled real artifact, runs tools from the command bar or agent suggestions, clicks through evidence to bytes or code, pins findings and unknowns, saves snapshots locally, and exports JSON or Markdown. Works offline once loaded; no server-side processing.

## Capabilities and Constraints

Confirmed scope: full reverse-engineering tool chain. Identify and hash artifacts; compute entropy and byte-class maps; parse ELF, PE, Mach-O, WASM, ZIP, APK, JAR, PDF, images and plain/JS sources; extract ASCII and UTF-16 strings; search, filter and jump to bytes; interactive hex viewer; x86-64 and AArch64 instruction decoding; heuristic pseudocode reconstruction; imports, exports, symbols, sections, segments and call references; JavaScript static analysis for imports, routes, IPC channels, endpoints, secrets and dangerous sinks; archive browser; HAR/network capture analysis; compare two targets; evidence graph and activity timeline; questions and unknowns; findings; Ask REA guided deterministic agent; command palette; snapshots; JSON and Markdown report export. Constraints: client-side only, no uploads and no network calls; no bundled external decompiler binaries (disassembly and pseudocode are built-in heuristic engines with stated confidence); very large targets are bounded with a visible limit; bundled targets are real compiled, captured, or upstream files and are labelled as bundled artifacts.

## Brand Commitments

Product name: REA Workbench. Voice: precise, evidence-first, calm but alive; no hype, no invented benchmarks or commercial claims. Bundled artifacts are real files with recorded provenance and SHA-256. Iconography is authored inline SVG with one stroke grammar.

## Evidence on Hand

Reference capability inventory from the public README and docs of github.com/morluto/rea (supported targets, CLI/Evidence concepts, tools). No proprietary assets. Bundled artifacts are real compiled programs, a real Electron app, a real Chromium HAR capture, an unmodified F-Droid APK, a WABT-compiled WASM module, and upstream jQuery; provenance and hashes are recorded in README.md.

## Product Principles

1. Evidence over claims: every conclusion cites bytes, code, or a recorded observation.
2. Active investigation: loading a target starts the work; the agent proposes and runs the next probe.
3. Local-first privacy: nothing leaves the browser.
4. One workbench, many tools: no disconnected viewers; every tool adds to one investigation.
5. Show the limits: heuristic output is marked as such, and unknowns stay visible.

## Accessibility & Inclusion

Keyboard-first command palette, visible focus states, WCAG AA contrast, reduced-motion support, semantic controls and labels.
