# REA Workbench

A **text-first reverse-engineering CLI and MCP server**. Ask a coding agent — or run one command in your terminal — to inspect a local artifact and return cited evidence: functions, disassembly, heuristic pseudocode, strings, endpoints, secrets, network requests, archive members and structural diffs. Everything runs locally; nothing is uploaded and nothing is executed.

The same project also ships an optional browser GUI (`rea ui`) and Electron/Android packages built from it. The primary interface is the terminal. See [USAGE.md](USAGE.md) for the complete walkthrough.

## Quick start

```bash
git clone https://github.com/dedeboy/rea-workbench
cd rea-workbench
node bin/rea.mjs analyze artifacts/vaultcheck.elf
```

The CLI has no runtime dependencies. To get a global `rea` command, install the package from the repo or from the release tarball:

```bash
npm install -g .                       # from a clone
npm install -g ./rea-workbench-1.1.0.tgz   # or the release asset
rea analyze artifacts/vaultcheck.elf
```

Example output:

```
REA Workbench 1.1.0 · analyze
target    /…/artifacts/vaultcheck.elf
format    ELF64 · AArch64 · PIE executable · 64-bit
size      69.1 KB · sha256 e11e41e7…7a7a5
verdict   AArch64 ELF64 PIE with a token check, a hash routine, embedded endpoints
counts    sections 28 · functions 4 (app) · symbols 89 · imports 22 · strings 94

SIGNALS
  [medium] Embedded flag-like token — 1 flag-shaped string: "REA{evidence_c0de_aarch64}" …
  [info] Embedded endpoints — 1 URL string: https://telemetry.example.invalid/v2/checkin

APPLICATION FUNCTIONS
  0x780      main  → verify_token, print_report, fprintf@plt
  0x984      verify_token  → strlen@plt, strcmp@plt, checksum
```

Every command supports `--json` for a machine-readable Evidence envelope (`evidence_id`, target hashes, `summary`, `normalized_result`, limitations, next steps) and `--evidence_output FILE` to save the complete bundle.

## MCP server for coding agents

Register the server with `rea setup`:

```bash
rea setup                 # prints the MCP config
rea setup --write         # writes ./.mcp.json
rea mcp                   # start the MCP server on stdio
```

`.mcp.json` for any MCP-capable agent:

```json
{
  "mcpServers": {
    "rea-workbench": {
      "command": "node",
      "args": ["/absolute/path/to/rea-workbench/bin/rea.mjs", "mcp"]
    }
  }
}
```

The server speaks newline-delimited JSON-RPC 2.0 on stdio (Content-Length framing is also accepted), writes logs to stderr only, and exposes these 19 tools:

| Tool | Purpose |
|---|---|
| `analyze_artifact` | Universal analysis of any supported file |
| `analyze_binary` | ELF / PE / Mach-O: sections, symbols, imports, mitigations, functions, signals |
| `analyze_javascript_application` | JS file, directory, JS archive or APK: imports, IPC, routes, endpoints, secrets, sinks |
| `analyze_har` | Network capture: requests, auth headers, failures, CORS, flags |
| `analyze_android_application` | APK: members, DEX strings/URLs, signatures, manifest package/permissions |
| `inspect_artifact` | Members, sections, symbols, imports, exports, WASM/HAR/JS inventories |
| `compare_artifacts` | Structural diff: functions, strings, sections, endpoints, imports |
| `list_functions` | Application/runtime/JavaScript functions with addresses and call relationships |
| `analyze_function` | Function dossier: calls, callers, string refs, pseudocode, instructions |
| `decompile_function` | Heuristic pseudocode for a function |
| `disassemble_function` | AArch64 / x86-64 decoded instructions |
| `xrefs` | Callers, string references, instruction references |
| `search_strings` | String search with kind filter (url, flag, secret, path, …) |
| `search_artifact` | Search functions, symbols, strings, signals and JS facts |
| `list_providers` | Static + runtime provider availability (builtin, radare2, ghidra, ida, hopper, gdb, frida) |
| `debug_with_gdb` | Run a target under gdb: breakpoints, `--ex` commands, backtrace, registers |
| `list_frida_devices` | List Frida devices |
| `list_frida_processes` | List processes visible to Frida |
| `instrument_with_frida` | Attach/spawn under Frida with a JS script, capture messages, detach |

Suggested agent workflow: call `analyze_artifact` (or a format-specific analyzer), then follow up with `function` / `decompile` / `xrefs` / `search_strings`, and cite the `evidence_id` of each result. Pass `provider` on analysis/function tools to use an external engine. MCP tool results include both readable text and the structured Evidence object.

## CLI commands

Run `rea --help` or `rea <command> --help` for full options.

```bash
rea analyze path/to/file [--detail summary|complete] [--json] [--evidence_output FILE]
rea analyze-binary path/to/program
rea analyze-javascript-application path/to/app-or-dir [--include-skipped]
rea analyze-android-application path/to/app.apk
rea analyze-har path/to/capture.har
rea inspect-artifact path/to/archive-or-binary

rea list-functions path/to/program
rea function path/to/program verify_token [--pseudocode]
rea decompile path/to/program verify_token
rea instructions path/to/program 0x984
rea xrefs path/to/program verify_token
rea search path/to/program telemetry
rea strings path/to/program --kind url

rea compare-artifacts old.elf new.elf
rea compare left.json right.json            # complete evidence bundles
rea evidence-import evidence.json
rea evidence-export evidence.json --out canonical.json

rea batch calls.json --out results/         # several MCP tool calls in one process
rea providers | rea capabilities | rea doctor
rea mcp | rea setup [--write]
rea ui [--port 4173]                        # optional browser GUI

# External static providers (default is the built-in engine)
rea analyze path/to/elf --provider radare2
rea decompile path/to/elf verify_token --provider radare2
rea decompile path/to/elf verify_token --provider ghidra
rea function path/to/elf verify_token --provider ida
rea decompile path/to/elf verify_token --provider hopper
rea providers --json
rea doctor --provider ghidra --json

# Runtime inspection
rea debug-with-gdb path/to/elf --break verify_token --args 'REA{evidence_c0de_aarch64}' --ex bt --ex 'info registers pc'
rea list-frida-devices
rea list-frida-processes --limit 20
rea instrument-with-frida path/to/elf --spawn --script-file hook.js --duration-ms 2000
```

Notes:

- `--detail summary` is the default so large analyses stay readable. Use `--detail complete` (or `--evidence_output`) when you want the full analysis embedded in evidence; `compare` on evidence files requires complete bundles.
- `rea batch` takes a JSON array of `{"id","tool","arguments"}` objects (tool names match the MCP tools) and writes one JSONL record per call.
- `rea strings`, `inspect-artifact` and `analyze` support `--format jsonl` for collection output.
- Exit status: `0` success, `1` analysis/tool failure, `2` usage error. With `--json`, errors are printed as `{"$rea":"error/v1","ok":false,"error":{code,message}}`.

## Analysis providers (Ghidra, IDA, Hopper, radare2) and runtime inspection (GDB, Frida)

The built-in engine always works with zero dependencies. External engines plug into the same CLI/MCP contract through `--provider`; the evidence envelope records `provider.id`, version, parameters and results.

| Provider | Kind | Setup | Operations | Notes |
|---|---|---|---|---|
| `builtin` (default) | static | none | analyze, inspect, function, decompile, instructions, xrefs, strings, search, compare | Built-in parsers, AArch64/x86-64 decoder subset, heuristic pseudocode |
| `radare2` | static | `radare2` on PATH or `R2_PATH=/path/to/radare2` | analyze, function, decompile, instructions, xrefs, search | Real **pdc** pseudo-C decompiler | 
| `ghidra` | static | `GHIDRA_INSTALL_DIR` pointing at a Ghidra install + compatible JDK + native decompiler for your OS/CPU | analyze, function, decompile, instructions, xrefs, search | Runs `support/analyzeHeadless` with `providers/ghidra/ghidra_scripts/ReaExport.java`; uses Ghidra's DecompInterface |
| `ida` | static | `IDA_INSTALL_DIR` or `IDA_PATH` with `idat64`/`idat` + valid Hex-Rays license | analyze, function, decompile, instructions, xrefs, search | Runs `-A -S providers/ida/rea_ida_export.py`; decompile uses Hex-Rays |
| `hopper` | static | `HOPPER_PATH` to a licensed Hopper with Python runtime (macOS/Linux) | analyze, function, decompile, instructions, xrefs, search | Launches Hopper with `--python providers/hopper/rea_hopper_export.py <target>`; uses `procedure.decompile()` |
| `gdb` | runtime | GNU `gdb` on PATH or `GDB_PATH` | `debug-with-gdb` | Batch debug: `--break sym`, `--args`, repeated `--ex "command"`, `--timeout-ms`, `--no-run` |
| `frida` | runtime | optional npm dependency `frida` (installed by `npm install` when available) | `list-frida-devices`, `list-frida-processes`, `instrument-with-frida` | Spawn (paused until script loads) or attach, capture `send()`/error messages for a bounded duration, unload/detach. On hosts without ptrace permission, the command fails with the Frida error (e.g. this sandbox reports `Unable to perform ptrace seize`). |

Discover what is ready on the current machine:

```bash
rea providers                 # table of providers + fail reasons
rea providers --json
rea doctor --provider radare2 --json
rea doctor --provider ghidra --json
rea doctor --provider ida --json
rea doctor --provider hopper --json
rea doctor --provider gdb --json
rea doctor --provider frida --json
```

Examples:

```bash
# Ghidra headless decompilation (once Ghidra + JDK + native decompiler are ready)
rea decompile artifacts/vaultcheck.elf verify_token --provider ghidra --json
rea xrefs artifacts/vaultcheck.elf verify_token --provider ghidra --json

# IDA Pro + Hex-Rays
rea decompile artifacts/vaultcheck.elf verify_token --provider ida --json

# Hopper
rea decompile artifacts/vaultcheck.elf verify_token --provider hopper --json

# GDB batch run (this actually runs the target under gdb)
rea debug-with-gdb artifacts/vaultcheck.elf --break verify_token \
  --args 'REA{evidence_c0de_aarch64}' --ex bt --ex 'info registers pc' --json

# Frida instrumentation
rea list-frida-devices --json
rea instrument-with-frida artifacts/vaultcheck.elf --spawn \
  --script 'Interceptor.attach(DebugSymbol.fromName("verify_token").address, { onEnter() { send("hit"); } });' \
  --duration-ms 2000 --json
```

Provider notes and limits:

- **Ghidra**: `ReaExport.java` is compiled by Ghidra from source in `providers/ghidra/ghidra_scripts/` (also compile-checked against Ghidra 12.2 jars with JDK 25). Ghidra 12.2 requires Java 25+ and ships a native decompiler only for the OS/CPU it supports (on Linux ARM64 the stock install provides only `linux_x86_64`; `doctor` reports this honestly instead of pretending to be ready).
- **IDA**: requires IDA Pro with a headless `idat`/`idat64` binary; `decompile` requires a working Hex-Rays license (reported as `decompiler_unavailable` otherwise).
- **Hopper**: requires a licensed Hopper installation with Python scripting enabled and a display/X server for the GUI-launched Python runtime. Set `HOPPER_PYTHON_FLAG` if your build uses `-Y`/another spelling.
- **GDB**: `debug-with-gdb` executes the target. Output is gdb's batch transcript; use `--ex` for registers, memory, backtraces, etc. Timeout kills the debugger; inspect the transcript.
- **Frida**: optional dependency. Scripts execute inside the target with that process's authority; script source is never stored in evidence (only its SHA-256 and path). On failure after spawn, the adapter unloads/detaches and kills the process it spawned.
- All external providers are optional; `npm test` runs the built-in engine, CLI/MCP, the real radare2 provider, real gdb and real Frida discovery when present on the host.

## How this relates to morluto/rea

The upstream [morluto/rea](https://github.com/morluto/rea) ("Reverse Engineer Anything") is an agent-oriented CLI/MCP server that routes native deep analysis to external providers such as Hopper, Ghidra, IDA, Binary Ninja, JADX or Kuna. This project keeps the same text-first shape — terminal commands, MCP tools for coding agents, saved Evidence, batch execution — and adds:

- **Zero-dependency built-in engine.** No Hopper/Ghidra/IDA installation is required for the supported formats: ELF (32/64, LE/BE), PE, Mach-O, WebAssembly, ZIP/JAR/APK, HAR, JavaScript, JSON and text; Android binary-XML manifest decoding; DEX string/URL scanning.
- **Built-in disassembly and heuristic pseudocode** for a common subset of AArch64 and x86-64, with explicit "heuristic, verify against disassembly" caveats.
- **Evidence envelopes** with deterministic `evidence_id`, hashes, limitations, next steps, `--evidence_output` bundles and `compare` on complete bundles.
- **Extra surfaces in the same engine:** optional browser GUI (`rea ui`), Electron desktop packages and an Android WebView APK.

Differences and limits, stated plainly:

- Our native analysis is **static only** and uses a built-in instruction-subset decoder, not a full decompiler. It does not match Hopper/Ghidra/IDA output for deep native work, firmware, .NET/IL, dynamic memory analysis, Frida/GDB debugging or managed/JVM workflows.
- Provider adapters for Ghidra, IDA, Hopper and radare2 plus GDB/Frida runtime inspection are now included in the same text-first CLI/MCP shape. We still do not implement REA's full plugin/provider registry, snapshot replay engine, complete MCP contract surface, or exact CLI/flag vocabulary. Command names are similar where practical (`analyze`, `function`, `decompile`, `xrefs`, `strings`, `compare-artifacts`, `batch`, `mcp`), but outputs are our own `$rea: "evidence/v1"` schema.
- JavaScript and HAR analysis are static pattern/structural indexing, not a JS runtime analysis.

## Bundled real targets

Every bundled file is a real artifact with provenance recorded below and a SHA-256 stored on its entry in `src/samples.js`. Nothing is simulated bytes.

| Target | Format | Origin | SHA-256 |
|---|---|---|---|
| `vaultcheck.elf` | ELF64 · AArch64 · PIE | Built from `artifacts/source/vaultcheck.c` with `aarch64-linux-gnu-gcc -O2 -fPIE -pie` | `e11e41e76af9bddedffbb1da7b0c165f9ab3cad602579ca95595093567b7a7a5` |
| `vaultcheck-v2.elf` | ELF64 · AArch64 · PIE | Built from `artifacts/source/vaultcheck_v2.c` (same toolchain) | `e1d64c1d8a7dc09fdfc4c071bd488a36c6eded1456de6cec2684dcfdf553cc77` |
| `courier-desktop.js` | JavaScript / Electron main process | Source of this project's Electron notes client, `artifacts/source/courier-desktop/` (MIT) | `ae286d5b2f9714285922adf3ad076b976a19874779c217e20e6c6c6ce23ac0dd` |
| `browse-session.har` | HAR capture | Recorded with Playwright + Chromium on real public sites (`example.com`, `neverssl.com`, `httpbin.org`, including a real 404) | `90375696585103fa010cc6c38f0136d3997ee554760b4393ca2cfe6f255a22b4` |
| `urlchecker.apk` | APK (ZIP) | Unmodified F-Droid build 47 of **URL Checker 3.5** by TrianguloY (`com.trianguloy.urlchecker`, CC BY 4.0) — https://f-droid.org/packages/com.trianguloy.urlchecker/ | `ddcbf344519bff30db9550d16f37104150b816ed401f95370d551f183a9e5520` |
| `checksum.wasm` | WebAssembly module | Compiled from `artifacts/source/checksum.wat` with WABT `wat2wasm` 1.0.39 | `6dca9f8e21e32dad0f4d45e128049a64565cbd4bdb8aafce5acc39f51e1704af` |
| `jquery-3.7.1.js` | JavaScript library | Upstream unmodified jQuery 3.7.1 production source (MIT) — https://jquery.com/ | `78a85aca2f0b110c29e0d2b137e09f0a1fb7a8e554b499f740d6744dc8962cfe` |

Licences and attribution: `urlchecker.apk` is © TrianguloY, CC BY 4.0, redistributed unmodified from F-Droid; `jquery-3.7.1.js` is © OpenJS Foundation and other contributors, MIT; `courier-desktop` and the C/WAT sources are original to this build. Sources and build commands live in `artifacts/source/`.

## Download (GitHub Releases)

Releases attach the following packages:

| Platform | Asset | Notes |
|---|---|---|
| Any (Node.js ≥ 18) | `rea-workbench-1.2.1.tgz` | Text CLI + MCP server + providers + optional GUI; `npm install -g ./rea-workbench-1.2.1.tgz` |
| Windows x64 / ARM64 | `REA-Workbench-1.2.1-win32-*.zip` | Optional GUI app: unzip and run `REA Workbench.exe` |
| macOS Intel / Apple silicon | `REA-Workbench-1.2.1-darwin-*.zip` | Optional GUI app; unsigned, right-click Open on first launch |
| Linux x64 / ARM64 | `REA-Workbench-1.2.1-linux-*.tar.gz` | Optional GUI app: extract and run `./REA Workbench` |
| Android 7.0+ | `REA-Workbench-1.2.1-android.apk` | Optional GUI shell (min SDK 24 / target SDK 34, versionCode 4); offline WebView, no network permission |

The CLI/MCP package is the text-based tool (v1.2.1 adds provider adapters, runtime inspection and GUI agent fixes). The desktop and Android packages wrap the same engine in an optional graphical workbench; the GUI is also available from the CLI tarball via `rea ui`. Every v1.2.1 release asset (CLI tarball, six desktop builds, Android APK, SHA256SUMS) is published together.

## Optional browser GUI

The GUI is one file-based app served by `rea ui` (default `http://127.0.0.1:4173/`) and packaged by Electron/Android. It offers an interactive view of the same engine: target intake and investigation plan, byte-terrain overview, strings, hex, disassembly, symbols, JavaScript/HAR views, archive browser, compare, evidence graph, Ask REA question router, snapshots and report export. See `DESIGN.md` for the design system and `PRODUCT.md` for product scope.

## Build desktop and Android packages

Desktop (downloads Electron for each target; outputs to `dist/`, or `RELEASE_DIR` if set):

```bash
npm install
node scripts/build-desktop.mjs                 # win32 x64/arm64, darwin x64/arm64, linux x64/arm64
node scripts/build-desktop.mjs linux-arm64     # one or more targets
```

Android (requires `aapt2`, JDK 17+ with `javac`/`jar`/`keytool`, an Android platform `android.jar` such as API 34, the R8/D8 jar and `apksigner.jar`; override paths with env vars):

```bash
AAPT2=/path/to/aapt2 \
ANDROID_JAR=/path/to/android-34/android.jar \
D8_JAR=/path/to/r8-9.6.3.jar \
APKSIGNER_JAR=/path/to/apksigner.jar \
VERSION_NAME=1.1.0 VERSION_CODE=2 \
bash scripts/build-android.sh
```

The first Android build creates `android/release.keystore` (gitignored) and reuses it for later updates; keep that file to ship upgradeable releases with the same signing identity. `python3 scripts/make-icons.py` rebuilds the Android mipmaps and desktop PNG/ICO/ICNS icons.

## Project layout

```
bin/rea.mjs            `rea` command entry point
src/cli/main.mjs       CLI argument parsing, dispatch, batch, setup, doctor
src/cli/commands.mjs   command implementations and text views
src/cli/core.mjs       loading, summaries, evidence envelopes, formatters
src/cli/tools.mjs      MCP tool definitions and handlers
src/cli/mcp.mjs        stdio MCP server (JSON-RPC 2.0)
src/cli/ui.mjs         optional GUI static server
src/cli/providers/     provider registry + radare2, ghidra, ida, hopper, gdb, frida adapters
providers/             external engine scripts: ghidra/ReaExport.java, ida/rea_ida_export.py, hopper/rea_hopper_export.py
src/engine/            analysis engine: analyze, formats, profile, code, lift, source, agent, diff, report, util
src/samples.js         generated from artifacts/ by scripts/build-samples.mjs
index.html, styles.css, src/app.js   optional browser GUI
artifacts/             real bundled targets (ELFs, app JS, HAR, APK, WASM, jQuery)
artifacts/source/      C/WAT/app sources and build scripts for compiled artifacts
scripts/               build-samples, build-desktop, build-android, zipalign, make-icons
desktop/               Electron main process, package.json, icons
android/               AndroidManifest.xml, MainActivity.java, resources
tests/engine.test.mjs  engine tests over real artifacts
tests/cli.test.mjs     CLI + MCP + batch tests
PRODUCT.md, DESIGN.md  product truth and GUI design system
```

## License / use

Code in this project is original to this build unless noted above. Bundled artifacts are real software: compiled binaries from the included C sources, a real Electron app, a compiled WebAssembly module, a real Chromium HAR capture of public sites, an unmodified F-Droid APK (CC BY 4.0), and unmodified upstream jQuery (MIT). Use analysis tools only on software you own or are authorized to examine.
