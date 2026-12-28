# REA Workbench

A local-first, browser-native reverse-engineering workbench: drop an artifact, watch an investigation plan run, read a verdict tied to numbered evidence, inspect bytes and decoded instructions, ask the built-in REA agent, compare builds, pin findings, and export a report.

It is a standalone web app with no build step and no runtime dependencies. All parsing, hashing, scanning, disassembly, and reporting happen in the browser tab; nothing is uploaded or fetched over the network.

## Run

```bash
cd /workspace/projects/IEExploit
python3 -m http.server 4173
```

Open `http://localhost:4173/`. The bundled `vaultcheck.elf` (a real compiled AArch64 binary) loads and investigates itself on first paint. Drop any local file (up to 80 MB) on the window, or pick another bundled target from the rail.

## Download (GitHub Releases)

Prebuilt packages are attached to [Releases](../../releases/latest):

| Platform | Asset | Notes |
|---|---|---|
| Windows x64 | `REA-Workbench-1.0.0-win32-x64.zip` | Portable: unzip and run `REA Workbench.exe` |
| Windows ARM64 | `REA-Workbench-1.0.0-win32-arm64.zip` | Portable: unzip and run `REA Workbench.exe` |
| macOS Intel | `REA-Workbench-1.0.0-darwin-x64.zip` | Unsigned; unzip and right-click **Open** the app on first launch |
| macOS Apple silicon | `REA-Workbench-1.0.0-darwin-arm64.zip` | Unsigned; unzip and right-click **Open** the app on first launch |
| Linux x64 | `REA-Workbench-1.0.0-linux-x64.tar.gz` | Portable: extract and run `./REA Workbench` |
| Linux ARM64 | `REA-Workbench-1.0.0-linux-arm64.tar.gz` | Portable: extract and run `./REA Workbench` |
| Android 7.0+ | `REA-Workbench-1.0.0-android.apk` | Signed APK (min SDK 24, target SDK 34); offline WebView shell, no network permission |

Desktop builds are Electron packages of the exact same offline web app loaded through a private `app://rea-workbench/` scheme. The Android build is a native WebView shell that serves the bundled assets from a private virtual https origin, including the file picker for dropping local artifacts. `SHA256SUMS.txt` is attached to each release.

Tests:

```bash
npm test
```

This runs the engine tests over every real bundled artifact and the Courier Electron app's own unit tests.

## Bundled real targets

Every bundled file is a real artifact with provenance recorded below and a SHA-256 stored on its entry in `src/samples.js`. Nothing is simulated bytes.

| Target | Format | Origin | SHA-256 | What it demonstrates |
|---|---|---|---|---|
| `vaultcheck.elf` | ELF64 · AArch64 · PIE | Built from `artifacts/source/vaultcheck.c` with `aarch64-linux-gnu-gcc -O2 -fPIE -pie` | `e11e41e76af9bddedffbb1da7b0c165f9ab3cad602579ca95595093567b7a7a5` | Real glibc-linked binary: sections, symbols, PLT resolution, xrefs to strings, AArch64 disassembly, heuristic pseudocode, token-gate logic, embedded flag, endpoint |
| `vaultcheck-v2.elf` | ELF64 · AArch64 · PIE | Built from `artifacts/source/vaultcheck_v2.c` (same toolchain) | `e1d64c1d8a7dc09fdfc4c071bd488a36c6eded1456de6cec2684dcfdf553cc77` | Real next build: adds `normalize_token`, changes endpoint and strings — compare with `vaultcheck.elf` |
| `courier-desktop.js` | JavaScript / Electron main process | Source of this project's real Electron notes client, `artifacts/source/courier-desktop/` (MIT); the folder contains `preload.js`, renderer, and passing Node tests | `ae286d5b2f9714285922adf3ad076b976a19874779c217e20e6c6c6ce23ac0dd` | Imports, 10 IPC channels, routes, endpoints, a hardcoded API token, environment access, functions |
| `browse-session.har` | HAR capture | Recorded with Playwright + Chromium while visiting real public pages (`example.com`, `neverssl.com`, `httpbin.org`, including a real 404) | `90375696585103fa010cc6c38f0136d3997ee554760b4393ca2cfe6f255a22b4` | 8 real requests over 4 hosts, plaintext HTTP redirects, a failed request, a wildcard-CORS response, response bodies |
| `urlchecker.apk` | APK (ZIP) | Unmodified F-Droid build 47 of **URL Checker 3.5** by TrianguloY (`com.trianguloy.urlchecker`, CC BY 4.0) — https://f-droid.org/packages/com.trianguloy.urlchecker/ | `ddcbf344519bff30db9550d16f37104150b816ed401f95370d551f183a9e5520` | 298 real members, real DEX strings and URLs, APK signature files, Android binary-XML manifest string-pool decoding with real permissions |
| `checksum.wasm` | WebAssembly module | Compiled from `artifacts/source/checksum.wat` with WABT `wat2wasm` 1.0.39 (module exports `memory`, `add`, `fnv1a`; imports `env.log`) | `6dca9f8e21e32dad0f4d45e128049a64565cbd4bdb8aafce5acc39f51e1704af` | Imports, exports, functions, memory, data segment, name section |
| `jquery-3.7.1.js` | JavaScript library | Upstream unmodified jQuery 3.7.1 production source (MIT) — https://jquery.com/ | `78a85aca2f0b110c29e0d2b137e09f0a1fb7a8e554b499f740d6744dc8962cfe` | Real 285 KB library: 93 functions, 50+ endpoints in comments/docs, `.exec()` and `innerHTML` sinks |

Licences and attribution: `urlchecker.apk` is © TrianguloY, CC BY 4.0, redistributed unmodified from F-Droid; `jquery-3.7.1.js` is © OpenJS Foundation and other contributors, MIT; `courier-desktop` and the C sources are original to this build under the project's terms. The C sources, WAT source, Courier project, and build commands are kept in `artifacts/source/`, and the HAR capture script is reproducible with Playwright.

## What is inside

- **Intake and investigation:** drag/drop or file picker, seven bundled real targets, automatic seven-step plan with live activity log, per-target evidence records, snapshots in `localStorage`.
- **Overview:** verdict, key facts, SHA-256/SHA-1/CRC32, interactive byte-terrain plate with numbered reference characters, sections table, numbered observations with pin-to-finding.
- **Strings:** ASCII and UTF-16LE extraction, search, kind filters (URLs/web, flags/secrets, paths, text), click any row to jump into Hex with a highlight.
- **Hex:** paged byte viewer, selectable bytes and ranges (Shift-click), jump-to-offset, text search, copy hex, save a selection as evidence.
- **Disassembly:** function list with application/runtime split, address/bytes/mnemonic/operands/comments, resolved PLT names and string references, call chips for navigation, and a heuristic pseudocode mode with an explicit confidence caveat.
- **Symbols:** symbol table filtering (functions, imports, data, exports), addresses, sizes, sections, linked libraries.
- **Code:** JavaScript static analysis for imports, functions, IPC channels, routes, endpoints, hardcoded credentials, dangerous sinks, environment variables, and base64 blobs; records carry source and line numbers.
- **Network:** HAR request index, host bars, request/response headers, query parameters, payload previews, traffic flags.
- **Archive:** ZIP/JAR/WAR/APK inventory, sizes, compression, CRC32, timestamps, extracted text previews, Android binary-XML manifest string pool decoding (package, permissions, component names), real DEX string/URL scanning.
- **Compare:** pick any other target or local file; diff size, hashes, metadata, sections, functions, strings, endpoints, imports, and libraries; swap sides.
- **Evidence graph:** target → evidence nodes → findings/unknowns map with selectable nodes and linked-view jump.
- **Ask REA agent:** deterministic local question router over the analysis (summary, signals, secrets, endpoints, function dossiers, strings search, entropy, imports, IPC, archive, compare, next probes). Every answer becomes an evidence record with chips.
- **Export:** Markdown report, JSON evidence bundle, copy Markdown.
- **Command palette:** `Ctrl/⌘ + K` for targets, views, tools, and actions.
- **Responsive and accessible:** rail and agent drawers on narrow screens, keyboard-focusable controls, reduced-motion support, AA-contrast text in static surfaces.

## Real analysis engine

- Format identification and SHA-256/SHA-1/CRC32 hashing.
- ELF (32/64, LE/BE): program and section headers, symbol tables, dynamic dependencies, PLT-to-symbol resolution, mitigations (PIE/NX/RELRO/canary/FORTIFY), entry and symbol discovery.
- PE (PE32/PE32+): COFF and optional headers, sections, imports by DLL/name/ordinal, exports, mitigations (ASLR, DEP/NX, CFG, high-entropy VA, integrity).
- Mach-O (thin 32/64 and universal slices): segments, sections, dylibs, symbols, LC_MAIN entry, PIE/code-signature signals.
- ZIP/JAR/WAR/APK: central-directory inventory, inflate preview of select text members, Android AXML string-pool extraction for binary manifests, DEX string and URL scanning.
- WebAssembly: types, imports, functions, memory, exports, custom sections.
- Disassembly: built-in AArch64 and x86-64 decoders covering common integer, memory, and control-flow instructions used by compiled code; unknown encodings remain visibly marked `dc32`/`db`.
- Strings and entropy: ASCII/UTF-16LE extraction, classification, 128-block entropy terrain, high-entropy range detection, byte-class strip.
- JavaScript and HAR analyzers: real static pattern indexing over source and captured requests with line/source provenance.

## Limits

- Disassembly is a decoder subset, not a full ISA implementation. Pseudocode is a heuristic register-level reconstruction with flat labels, not compiler-grade decompilation; every view states this.
- JavaScript, ELF, PE, Mach-O, and WASM analysis is static. Nothing is executed, debugged, or replayed.
- ZIP extraction supports stored and deflate members via the browser's `DecompressionStream`; other compression methods are reported as unsupported in the preview.
- String scans stop at the first 8 MB; archive text extraction covers selected text members and the first 24 candidates (plus binary Android manifests via AXML string pool decoding); files over 80 MB are refused.
- Pattern matches are leads, not proof. The app keeps unknowns visible rather than hiding them.

## Project layout

```
index.html             app shell and icon sprite
styles.css             design system implementation
src/app.js             state, rendering, investigation flow, agent, dialogs
src/samples.js         generated from artifacts/ by scripts/build-samples.mjs
src/engine/analyze.js  orchestrator, indicators, verdict
src/engine/formats.js  format detection, ELF/PE/Mach-O/ZIP/WASM/AXML parsers
src/engine/profile.js  strings and entropy profiling
src/engine/code.js     AArch64 and x86-64 decoders
src/engine/lift.js     heuristic pseudocode lifters
src/engine/source.js   JavaScript and HAR static analysis
src/engine/agent.js    deterministic Ask REA router and probes
src/engine/diff.js     artifact comparison
src/engine/report.js   Markdown report and JSON evidence bundle
src/engine/util.js     hashing, byte readers, CRC32, entropy helpers
artifacts/             real bundled targets (ELFs, app JS, HAR, APK, WASM, jQuery)
artifacts/source/      C/WAT/app sources and build scripts for compiled artifacts
scripts/build-samples.mjs  regenerates src/samples.js from artifacts/
scripts/build-desktop.mjs  Electron packaging for Windows, macOS and Linux
scripts/build-android.sh   aapt2 + javac + R8/D8 + apksigner Android build
scripts/zipalign.py        ZIP alignment helper used by the Android build
scripts/make-icons.py      PNG/ICO/ICNS icon generator
desktop/               Electron main process, package.json, icons
android/               AndroidManifest.xml, MainActivity.java, resources
tests/engine.test.mjs  Node engine tests over real artifacts
PRODUCT.md             product truth
DESIGN.md              design system and tokens
```

## Build desktop and Android packages

Desktop (downloads Electron 45.8.2 for each target; outputs to `dist/`, or `RELEASE_DIR` if set):

```bash
npm install
node scripts/build-desktop.mjs                 # win32 x64/arm64, darwin x64/arm64, linux x64/arm64
node scripts/build-desktop.mjs linux-arm64     # a single target
```

Android (requires `aapt2`, JDK 17+ with `javac`/`jar`/`keytool`, an Android platform `android.jar` such as API 34, the R8/D8 jar and `apksigner.jar`; override paths with env vars):

```bash
AAPT2=/path/to/aapt2 \
ANDROID_JAR=/path/to/android-34/android.jar \
D8_JAR=/path/to/r8-9.6.3.jar \
APKSIGNER_JAR=/path/to/apksigner.jar \
bash scripts/build-android.sh
```

The first Android build creates `android/release.keystore` (gitignored) and reuses it for later updates; keep that file to ship upgradeable releases with the same signing identity. The checked-in icon generator (`python3 scripts/make-icons.py`) rebuilds the Android mipmaps and desktop PNG/ICO/ICNS icons.

## Relationship to the GitHub REA project

The capability inventory was based on the public README and documentation of [morluto/rea](https://github.com/morluto/rea) ("Reverse Engineer Anything"), an agent-oriented CLI/MCP server that returns evidence to an AI agent. This workbench keeps the evidence-first idea and moves it into an interactive browser tool: built-in parsers and decoders run locally, the investigation plan and agent answer in-page, evidence is clickable and graphable, compare and report export are first-class, and no external agent or tool installation is required.

## License / use

Code in this project is original to this build unless noted above. Bundled artifacts are real software: compiled binaries built from the included C sources, a real Electron app, a compiled WebAssembly module, a real Chromium HAR capture of public sites, an unmodified F-Droid APK (CC BY 4.0), and unmodified upstream jQuery (MIT). Use analysis tools only on software you own or are authorized to examine.
