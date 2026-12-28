# REA Workbench — usage guide

Version: **1.2.1** (CLI/MCP, desktop GUI, Android GUI).

REA Workbench has two faces over the same local engine:

1. **Text tools** — `rea` CLI and `rea mcp` MCP server for terminals and coding agents.
2. **App** — the graphical workbench on Windows, macOS, Linux and Android (and `rea ui` in a browser).

Nothing is uploaded. The label `LOCAL ONLY` / `NO NETWORK CALLS` in the app means the analysis runs entirely on your machine — it is a privacy statement, not an error.

---

## 1. Install

### Desktop app (optional GUI)

Download from the latest GitHub Release:

| OS | Asset | Run |
|---|---|---|
| Windows | `REA-Workbench-1.2.1-win32-x64.zip` or `win32-arm64.zip` | Unzip, run `REA Workbench.exe` |
| macOS | `REA-Workbench-1.2.1-darwin-x64.zip` or `darwin-arm64.zip` | Unzip, right-click the app → **Open** (unsigned) |
| Linux | `REA-Workbench-1.2.1-linux-x64.tar.gz` or `linux-arm64.tar.gz` | Extract, run `./REA Workbench` |

### Android app (optional GUI)

Download `REA-Workbench-1.2.1-android.apk` from the release and open it on the phone (allow "install unknown apps" for your browser/file manager). Minimum Android 7.0 (SDK 24). The APK is signed and requests **no** network permission; it serves the bundled UI from a private virtual origin inside the app.

### CLI + MCP (the text-based tool)

Requires Node.js 18+. From the release:

```bash
npm install -g ./rea-workbench-1.2.1.tgz
rea --version
```

From a clone instead:

```bash
git clone https://github.com/dedeboy/rea-workbench
cd rea-workbench
node bin/rea.mjs --help        # no install needed
npm install -g .               # optional: global `rea` command
```

Optional Frida support installs with `npm install` (listed as an optional dependency). If it was skipped: `npm install -g frida` or install the project with optional dependencies.

### Browser UI (no install)

```bash
rea ui                 # http://127.0.0.1:4173/ 
# or from a clone without installing:
node bin/rea.mjs ui
# or: python3 -m http.server 4173
```

---

## 2. Using the app (desktop / Android / browser UI)

1. **Pick a target.** On launch `vaultcheck.elf` (a real compiled AArch64 binary) is loaded and investigated. Use the left rail to open another bundled target, or drop a local file / choose a file. Limit is 80 MB.
2. **Run the investigation plan.** The app auto-runs a local plan (identify, hash, strings, disassemble, scan, score). Wait until the target header shows the artifact is parsed and the agent status says `ready`.
3. **Inspect tabs.** Overview, Strings, Hex, Disassembly, Symbols, Code, Network, Archive, Compare, Evidence graph. Click evidence chips to jump between views; use `Ctrl/⌘ + K` for the command palette.
4. **Ask REA.** Use the agent panel on the right (wide window). On a narrow window or phone, tap the **Ask REA** button in the top bar — the panel slides in, and it also opens automatically when you submit an agent question from the palette.
   Examples: `Summarize this artifact`, `What looks suspicious?`, `Find secrets`, `Show endpoints`, `What is verify_token?`, `Explain renderDraft`, `Check entropy`, `Search for "REA{"`, `What should I check next?`, `how do I use this tool?`.
   The in-app agent is a **deterministic, offline question router over the current artifact** — it is not a cloud LLM and does not connect to the internet. Unknown questions return a help/fallback answer; they are never silently dropped.
5. **Pin findings / track unknowns.** Use Pin finding on signals and answer items; Findings/Unknowns appear in the agent panel and evidence graph.
6. **Export.** Export Markdown report or JSON evidence bundle from the top bar. Snapshots stay in local storage.
7. **If Ask REA seems unresponsive:** make sure a target is selected and parsed, click **Ask REA** so the panel is visible on narrow screens, and check that your message appears in the conversation. Errors are shown as an agent message; reload if the UI was interrupted.

---

## 3. Using the CLI (`rea`)

Run `rea --help` or `rea <command> --help`. Add `--json` for machine-readable Evidence and `--evidence_output FILE` to save the complete bundle.

### Core analysis

```bash
rea analyze path/to/file                 # universal: ELF, PE, Mach-O, WASM, ZIP/APK, HAR, JS, JSON, text
rea analyze path/to/file --detail complete --evidence_output evidence.json --json
rea analyze-binary path/to/program       # native binary focus
rea analyze-javascript-application path/to/file-or-dir [--include-skipped]
rea analyze-android-application path/to/app.apk
rea analyze-har path/to/capture.har
rea inspect-artifact path/to/archive-or-binary [--detail complete]
rea list-functions path/to/program
```

### Functions, disassembly, references

```bash
rea function path/to/program verify_token [--pseudocode]
rea decompile path/to/program verify_token
rea instructions path/to/program 0x984
rea xrefs path/to/program verify_token
rea xrefs path/to/program "REA{evidence_c0de_aarch64}"
rea search path/to/program telemetry
rea strings path/to/program --kind url --limit 50
```

### Compare and Evidence

```bash
rea compare-artifacts old.elf new.elf --json
rea analyze old.elf --detail complete --evidence_output old.json --json
rea analyze new.elf --detail complete --evidence_output new.json --json
rea compare old.json new.json --json
rea evidence-import evidence.json
rea evidence-export evidence.json --out canonical.json
```

### Batch (many MCP tool calls in one process)

`calls.json`:

```json
[
  { "id": "a", "tool": "analyze_artifact", "arguments": { "path": "artifacts/vaultcheck.elf" } },
  { "id": "b", "tool": "decompile_function", "arguments": { "path": "artifacts/vaultcheck.elf", "function": "verify_token" } }
]
```

```bash
rea batch calls.json --out results/
```

Each line of stdout is a JSONL record `{id,tool,status,duration_ms,result|error}`; successful results are also written to `results/<id>.json`.

### Static providers (`--provider`)

Default is the built-in engine. Other providers plug in through the same commands:

```bash
rea providers                              # readiness table for everything
rea doctor --provider radare2 --json
rea analyze path/to/elf --provider radare2
rea decompile path/to/elf verify_token --provider radare2   # real pdc pseudo-C
rea decompile path/to/elf verify_token --provider ghidra    # Ghidra DecompInterface
rea decompile path/to/elf verify_token --provider ida       # Hex-Rays
rea decompile path/to/elf verify_token --provider hopper    # Hopper procedure.decompile()
```

Setup:

| Provider | Requirement |
|---|---|
| `radare2` | `radare2` on PATH or `R2_PATH=/path/to/radare2`. Working out of the box where installed. |
| `ghidra` | `GHIDRA_INSTALL_DIR=/path/to/ghidra` + compatible JDK + native decompiler for your OS/CPU. Ghidra 12.2 needs Java 25+; on Linux ARM64 stock Ghidra ships only the x86-64 decompiler, so `doctor` reports it not ready. |
| `ida` | `IDA_INSTALL_DIR` or `IDA_PATH` pointed at an IDA install containing `idat64`/`idat`; Hex-Rays license for decompile. |
| `hopper` | `HOPPER_PATH=/path/to/hopper` (on macOS typically `/Applications/Hopper Disassembler v4.app/Contents/MacOS/hopper`), a licensed Hopper with Python runtime and a display. |

When a provider is not installed/ready, the command fails with a clear `provider_unavailable` error and `rea doctor --provider <id>` shows which check failed.

### Runtime inspection

```bash
# GDB (runs the target under gdb in batch mode)
rea debug-with-gdb path/to/program \
  --break verify_token --args 'REA{evidence_c0de_aarch64}' \
  --ex bt --ex 'info registers pc' --ex 'x/s $x0'

# Frida (requires the optional frida Node binding)
rea list-frida-devices
rea list-frida-processes --limit 20
rea instrument-with-frida path/to/program --spawn \
  --script 'Interceptor.attach(DebugSymbol.fromName("verify_token").address, { onEnter() { send("hit"); } });' \
  --duration-ms 2000
# or --pid 1234 (attach) / --script-file hook.js
```

`debug-with-gdb` and `instrument-with-frida` execute the target/script locally; only use them on software you own or are authorized to examine. On hosts without ptrace permission (e.g. some sandboxes) Frida reports `Unable to perform ptrace seize`.

---

## 4. Using the MCP server with a coding agent

1. Write the MCP config:

   ```bash
   rea setup --write            # writes ./.mcp.json in the current directory
   ```

   It contains:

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

   For Claude Code the `.mcp.json` is project-scoped; other agents use the same command/args in their MCP settings. Restart the agent after adding it. You can also run `rea mcp` yourself to test (JSON-RPC over stdio; logs go to stderr only).

2. Ask the coding agent a question that names a file, e.g.:

   > Use the rea-workbench tools to analyze `artifacts/vaultcheck.elf`. Summarize the signals, decompile `verify_token`, and cite the evidence IDs.

   The agent calls `analyze_artifact`, then follow-ups such as `analyze_function`, `decompile_function`, `xrefs`, `search_strings`. Pass `"provider": "ghidra"` (or `ida`/`hopper`/`radare2`) on a tool call to use an external engine.

3. If the coding agent says it has no tools or nothing happens:
   - Confirm `.mcp.json` is in the project directory the agent opened (or configured in its MCP settings) and restart the agent.
   - Check the absolute path to `bin/rea.mjs` exists (run `rea doctor`).
   - Test the server by hand: `printf '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}\n' | rea mcp` should print 19 tools.
   - Ask the agent to "call `list_providers` from rea-workbench" to verify the connection.

MCP tools (19): `analyze_artifact`, `analyze_binary`, `analyze_javascript_application`, `analyze_har`, `analyze_android_application`, `inspect_artifact`, `compare_artifacts`, `list_functions`, `analyze_function`, `decompile_function`, `disassemble_function`, `xrefs`, `search_strings`, `search_artifact`, `list_providers`, `debug_with_gdb`, `list_frida_devices`, `list_frida_processes`, `instrument_with_frida`.

---

## 5. App vs CLI vs MCP — which do I use?

| Goal | Use |
|---|---|
| Explore a file visually, click evidence, pin findings, export a report | **App** (`rea ui`, desktop build, or Android APK) |
| Quick scripted answer / JSON output / compare in CI | **CLI** (`rea analyze … --json`) |
| Let Claude Code / Cursor / another coding agent investigate a target autonomously | **MCP** (`rea setup --write`, then ask the agent) |
| Use Ghidra/IDA/Hopper/radare2 for deeper decompilation | **CLI/MCP with `--provider`** |
| Observe runtime behavior (breakpoints, registers, instrumentation) | **`debug-with-gdb` / `instrument-with-frida`** |

## 6. Quick troubleshooting

- **`NO NETWORK` / `LOCAL ONLY` in the app** — the app is offline by design; it never uploads targets. It is not a network failure. To use an AI model, pair the MCP server with your coding agent.
- **Ask REA did not answer** — make sure the agent panel is open (click **Ask REA** on narrow windows/phones; it auto-opens when you ask from the command palette), wait for `ready`, and check the conversation for an error message. Questions about a function by name (`What is verify_token?`) or `how do I use this tool?` are routed correctly from v1.2.1 onward.
- **`rea: command not found`** — use `node bin/rea.mjs …` or install the release tarball globally (`npm install -g ./rea-workbench-1.2.1.tgz`).
- **Provider not ready** — run `rea doctor --provider <id>`; it lists the failing check and remediation.
- **Android APK won't install** — allow unknown sources for the file manager/browser; requires Android 7+; the APK is signed with the project release key.
- **macOS won't open the app** — the build is unsigned: right-click the app → Open → Open.
