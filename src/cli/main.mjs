import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { VERSION, CliError, absPath } from './core.mjs';
import {
  analyzeCommand, analyzeJsApplicationCommand, analyzeHarCommand, analyzeAndroidCommand,
  inspectArtifactCommand, functionCommand, decompileCommand, instructionsCommand, xrefsCommand,
  searchCommand, stringsCommand, compareArtifactsCommand, compareCommand, evidenceImportCommand,
  listFunctionsCommand,
} from './commands.mjs';
import { TOOL_DEFINITIONS, callTool } from './tools.mjs';
import { listStaticProviderMeta, getProvider, radare2, ghidra, ida, hopper, gdb, frida } from './providers/index.mjs';
import { startMcpServer } from './mcp.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const BOOL_FLAGS = new Set(['json', 'help', 'version', 'pseudocode', 'timings', 'include-skipped', 'overwrite', 'jsonl', 'quiet', 'continue', 'no-run', 'spawn']);
const VALUE_FLAGS = new Set(['detail', 'evidence_output', 'out', 'kind', 'limit', 'port', 'format', 'target', 'write', 'provider', 'ex', 'break', 'args', 'timeout-ms', 'script-file', 'script', 'duration-ms', 'device', 'pid']);

const GENERAL_HELP = `REA Workbench ${VERSION} — text-first reverse-engineering CLI and MCP server

USAGE
  rea <command> [arguments] [options]
  rea mcp                         start the MCP server on stdio
  rea setup                       print MCP client configuration
  rea --help | rea <command> --help

COMMANDS
  analyze <file>                  universal analysis: format, hashes, verdict, signals, functions
  analyze-binary <file>           native binary (ELF, PE, Mach-O)
  analyze-javascript-application <file|dir>   static JavaScript analysis
  analyze-android-application <apk>           APK manifest, permissions, DEX, members
  analyze-har <har>                           network capture analysis
  inspect-artifact <file>         members, sections, symbols, imports, exports
  list-functions <file>           application/runtime/JavaScript functions
  function <file> <name|0xaddr>   function dossier (calls, callers, strings, pseudocode)
  decompile <file> <name|0xaddr>  heuristic pseudocode
  instructions <file> <name|0xaddr>  decoded instructions
  xrefs <file> <name|addr|string> callers, string refs and instruction references
  search <file> <query>           search symbols, functions, strings, signals, JS facts
  strings <file> [query]          list/filter extracted strings
  compare-artifacts <left> <right>  structural diff of two artifacts (builtin engine)
  compare <left> <right>          compare raw artifacts or complete evidence files
  debug-with-gdb <target>         run target under GNU gdb (breakpoints, --ex commands)
  instrument-with-frida <target>  attach/spawn under Frida with a JS script
  list-frida-devices              list Frida devices
  list-frida-processes            list processes visible to Frida
  evidence-import <bundle.json>   validate an evidence bundle
  evidence-export <bundle.json> [--out FILE]  canonicalize an evidence bundle
  batch <calls.json|->            run several tools in one process, JSONL output
  providers                       list analysis providers and readiness
  capabilities                    list formats, commands, MCP tools and limits
  doctor [--provider ID]          environment/provider readiness check
  setup [--write [file]]          print or write MCP configuration (.mcp.json)
  ui [--port 4173]                optional browser interface (same engine)
  version                         print version

COMMON OPTIONS
  --json                          machine-readable Evidence JSON on stdout
  --format json|jsonl             output format (jsonl is supported for collections)
  --detail summary|complete       summary is default; complete embeds full analysis
  --provider ID                   builtin (default), radare2, ghidra, ida, hopper (static)
                                  gdb and frida are runtime providers with their own commands
  --evidence_output FILE          also write the complete Evidence bundle to FILE
  --timings                       write a timing record to stderr
  --help                          command help

EXIT STATUS
  0 success · 1 analysis/tool failure · 2 usage error

Evidence is saved with --evidence_output and can be inspected or compared later with
inspect/compare/evidence-import. Analysis is static and local: no code is executed or uploaded.
`;

const COMMAND_HELP = {
  analyze: `rea analyze <file> [--detail summary|complete] [--evidence_output FILE] [--json]\n\nUniversal analysis for any supported file. Prints target identity and hashes, verdict, signals, functions and next steps. Use --detail complete to embed the full analysis in the Evidence bundle.`,
  'analyze-binary': `rea analyze-binary <file> [--detail summary|complete] [--json]\n\nAnalyze a native binary (ELF, PE, Mach-O): sections, symbols, imports, mitigations, AArch64/x86-64 disassembly and heuristic pseudocode.`,
  'analyze-javascript-application': `rea analyze-javascript-application <file|directory> [--include-skipped] [--json]\n\nStatically analyze JavaScript: imports, exports, functions, IPC channels, routes, endpoints, secrets, sinks, env vars, base64 blobs. Directories are walked skipping node_modules, .git, build and dist unless --include-skipped is given.`,
  'analyze-android-application': `rea analyze-android-application <apk> [--json]\n\nInspect an APK: member inventory, DEX strings/URLs, signature files, Android binary-XML manifest string pool (package, permissions), indicators.`,
  'analyze-har': `rea analyze-har <file.har> [--json]\n\nAnalyze a HAR capture: requests, hosts, methods, auth headers, failed requests, wildcard CORS, payload flags.`,
  'inspect-artifact': `rea inspect-artifact <file> [--detail summary|complete] [--json]\n\nList archive members, binary sections/symbols/imports/exports, WASM imports/exports, HAR entries or JavaScript facts.`,
  'list-functions': `rea list-functions <file> [--json]\n\nList application and runtime functions with addresses, sizes, calls and callers; for JavaScript, list functions with line numbers.`,
  function: `rea function <file> <name|0xaddr> [--pseudocode] [--json]\n\nReturn a function dossier: address, size, calls, callers, referenced strings, decoded instructions and (with --pseudocode) heuristic pseudocode. Addresses inside a function resolve to that function.`,
  decompile: `rea decompile <file> <name|0xaddr> [--json]\n\nReturn heuristic pseudocode for a function. This is a register-level reconstruction; verify against disassembly with \`rea instructions\`.`,
  instructions: `rea instructions <file> <name|0xaddr> [--json]\n\nPrint decoded AArch64 or x86-64 instructions for the function at the given name or address, with PLT names and string references in comments.`,
  xrefs: `rea xrefs <file> <name|addr|string> [--json]\n\nFind callers, string references and instruction references to a function, symbol, address or string.`,
  search: `rea search <file> <query> [--json]\n\nSearch functions, symbols, strings, indicators and JavaScript facts (endpoints, IPC, secrets, sinks, imports) for a substring.`,
  strings: `rea strings <file> [query] [--kind url|flag|secret|path|email|format|text] [--limit N] [--json]\n\nList or filter ASCII/UTF-16LE strings extracted from the artifact. Default limit is 100 (max 1000).`,
  'compare-artifacts': `rea compare-artifacts <left> <right> [--json]\n\nCompare two artifacts: functions added/removed/changed, strings, sections, endpoints, imports, metadata and hash identity.`,
  compare: `rea compare <left> <right> [--json]\n\nCompare two raw artifacts, or two complete evidence bundles that embed full analysis (analyze --detail complete --evidence_output FILE).`,
  'evidence-import': `rea evidence-import <bundle.json> [--json]\n\nValidate an Evidence bundle written by --evidence_output and print its identity and summary.`,
  'evidence-export': `rea evidence-export <bundle.json> [--out FILE]\n\nRead an Evidence bundle and write it back in canonical pretty-printed JSON.`,
  batch: `rea batch <calls.json|-> [--out DIR] [--continue]\n\nRun several MCP tool calls in one process. Input is a JSON array of {"id","tool","arguments"} objects (or - for stdin). Output is JSONL records: {id,tool,status,duration_ms,result|error}. With --out DIR each successful result is written to DIR/<id>.json. --continue keeps going after a failed call.`,
  providers: `rea providers [--json]\n\nList analysis providers and their supported operations.`,
  capabilities: `rea capabilities [--json]\n\nList version, formats, commands, MCP tools and analysis limits.`,
  doctor: `rea doctor [--json]\n\nCheck Node.js version, platform and engine readiness.`,
  setup: `rea setup [--write [file]] [--json]\n\nPrint (or with --write, write to .mcp.json or the given file) the MCP server configuration for coding agents. Uses the current absolute path to bin/rea.mjs.`,
  ui: `rea ui [--port 4173]\n\nOptional browser interface serving the same engine (the GUI is not required for CLI or MCP use).`,
  'debug-with-gdb': `rea debug-with-gdb <target> [--break SYMBOL_OR_ADDR]... [--ex "GDB COMMAND"]... [--args "target args"] [--timeout-ms N] [--no-run] [--json]\n\nRun the target under GNU gdb in batch mode. Default flow: load file, set breakpoints, run with args, then execute --ex commands. Use --no-run to skip the initial run and drive gdb entirely with --ex. Executes the target locally; only use on authorized software.`,
  'instrument-with-frida': `rea instrument-with-frida <target> [--pid PID | --spawn] --script-file FILE | --script CODE [--duration-ms N] [--device ID] [--args "spawn args"] [--json]\n\nAttach to a process or spawn an executable under Frida, load JavaScript instrumentation, capture send()/error messages for a bounded duration, then unload and detach. Requires the optional frida Node bindings. Executes code with target authority; only use on authorized software.`,
  'list-frida-devices': `rea list-frida-devices [--json]\n\nList Frida devices (local and remote). Requires the optional frida Node bindings.`,
  'list-frida-processes': `rea list-frida-processes [--device ID] [--limit N] [--offset N] [--json]\n\nList processes visible to Frida on a device (default: local device), sorted by PID. Requires the optional frida Node bindings.`,
  providers: `rea providers [--json]\n\nList static providers (builtin, radare2, ghidra, ida, hopper) and runtime providers (gdb, frida) with availability checks.`,
  doctor: `rea doctor [--provider ID] [--json]\n\nCheck Node.js/engine readiness, or with --provider check one provider: radare2, ghidra, ida, hopper, gdb, frida.`,
  capabilities: `rea capabilities [--json]\n\nList version, formats, commands, MCP tools, providers and analysis limits.`,
  mcp: `rea mcp\n\nStart the Model Context Protocol server on stdio. Speaks newline-delimited JSON-RPC (also accepts Content-Length framing); log output goes to stderr only.`,
};

function parseArgs(argv) {
  const positionals = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--') { positionals.push(...argv.slice(i + 1)); break; }
    if (a === '-h') { flags.help = true; continue; }
    if (a === '-v') { flags.version = true; continue; }
    if (a === '-') { positionals.push('-'); continue; }
    if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      let key, val;
      if (eq >= 0) { key = a.slice(2, eq); val = a.slice(eq + 1); }
      else { key = a.slice(2); }
      if (BOOL_FLAGS.has(key)) { flags[key] = true; if (eq >= 0) flags[key] = val !== 'false' && val !== '0'; continue; }
      if (val === undefined) {
        if (VALUE_FLAGS.has(key)) {
          const next = argv[i + 1];
          if (next !== undefined && !next.startsWith('--')) { val = next; i++; }
          else if (key === 'write') { val = true; }
        } else {
          const next = argv[i + 1];
          if (next !== undefined && !next.startsWith('--') && !/^[a-z0-9-]+$/.test(next)) { val = next; i++; }
          else val = true;
        }
      }
      if (val === undefined) val = true;
      if (Object.prototype.hasOwnProperty.call(flags, key)) {
        if (Array.isArray(flags[key])) flags[key].push(val);
        else flags[key] = [flags[key], val];
      } else {
        flags[key] = val;
      }
      continue;
    }
    positionals.push(a);
  }
  return { positionals, flags };
}

function emitJsonl(ev) {
  const r = ev.normalized_result || {};
  let rows = null, key = null;
  for (const k of ['items', 'members', 'entries', 'rows', 'functions', 'strings', 'application_functions']) {
    if (Array.isArray(r[k])) { rows = r[k]; key = k; break; }
  }
  if (!rows) { process.stdout.write(JSON.stringify(ev) + '\n'); return; }
  for (const row of rows) process.stdout.write(JSON.stringify(row) + '\n');
  process.stdout.write(JSON.stringify({ $rea: 'jsonl/v1', type: 'metadata', records: { path: ['normalized_result', key], emitted: rows.length, source: rows.length }, context: { evidence_id: ev.evidence_id } }) + '\n');
}

function emitResult(result, flags) {
  if (flags.json || flags.format === 'json') process.stdout.write(JSON.stringify(result.evidence, null, 2) + '\n');
  else if (flags.format === 'jsonl' || flags.jsonl) emitJsonl(result.evidence);
  else process.stdout.write(result.text + '\n');
}

async function outputWithEvidence(result, flags, completeFactory) {
  if (flags.evidence_output) {
    const outPath = absPath(String(flags.evidence_output));
    let ev = result.evidence;
    if (completeFactory) {
      const full = await completeFactory();
      ev = full.evidence;
    }
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, JSON.stringify(ev, null, 2) + '\n');
    if (flags.json || flags.format === 'json' || flags.format === 'jsonl' || flags.jsonl) process.stderr.write(`evidence saved to ${outPath}\n`);
    else process.stdout.write(`\nevidence  saved to ${outPath}\n`);
  }
  emitResult(result, flags);
}

function requireArg(positionals, index, name) {
  const v = positionals[index];
  if (v === undefined || v === '') throw new CliError(`Missing required argument: ${name}`, 'usage');
  return v;
}

async function runBatch(positionals, flags) {
  const input = requireArg(positionals, 0, 'calls file (or -)');
  let text;
  if (input === '-') text = fs.readFileSync(0, 'utf8');
  else text = fs.readFileSync(absPath(input), 'utf8');
  let calls;
  try { calls = JSON.parse(text); } catch (e) { throw new CliError(`Invalid JSON in batch input: ${e.message}`, 'invalid_input'); }
  if (!Array.isArray(calls)) throw new CliError('Batch input must be a JSON array', 'invalid_input');
  const outDir = flags.out ? absPath(String(flags.out)) : null;
  if (outDir) fs.mkdirSync(outDir, { recursive: true });
  const seen = new Set();
  for (const c of calls) {
    if (!c || (typeof c.id !== 'string' && !Number.isInteger(c.id)) || c.id === '') throw new CliError('Each batch call needs a nonempty string or integer id', 'invalid_input');
    const id = String(c.id);
    if (seen.has(id)) throw new CliError(`Duplicate batch id: ${id}`, 'invalid_input');
    seen.add(id);
    if (outDir && !/^[A-Za-z0-9._-]+$/.test(id)) throw new CliError(`Unsafe batch id for file output: ${id}`, 'invalid_input');
    if (typeof c.tool !== 'string' || !c.tool) throw new CliError(`Batch call ${id} needs a tool name`, 'invalid_input');
  }
  let failed = false;
  for (const c of calls) {
    const id = String(c.id);
    const started = Date.now();
    let record;
    try {
      const out = await callTool(c.tool, c.arguments || {});
      const duration = Date.now() - started;
      if (outDir) fs.writeFileSync(path.join(outDir, `${id}.json`), JSON.stringify(out.evidence, null, 2) + '\n');
      record = { id: c.id, tool: c.tool, status: 'ok', duration_ms: duration, result: out.evidence, text: out.text };
    } catch (err) {
      failed = true;
      const code = err instanceof CliError ? err.code : 'analysis_failed';
      record = { id: c.id, tool: c.tool, status: 'error', duration_ms: Date.now() - started, error: { code, message: err.message || String(err) } };
    }
    process.stdout.write(JSON.stringify(record) + '\n');
    if (failed && !flags.continue) break;
  }
  if (failed) process.exitCode = 1;
}

function mcpConfig() {
  return {
    mcpServers: {
      'rea-workbench': {
        command: 'node',
        args: [path.join(ROOT, 'bin', 'rea.mjs'), 'mcp'],
      },
    },
  };
}

function printJsonOrText(obj, text, flags) {
  if (flags.json || flags.format === 'json') process.stdout.write(JSON.stringify(obj, null, 2) + '\n');
  else process.stdout.write(text + '\n');
}

async function run() {
  const argv = process.argv.slice(2);
  if (!argv.length) { process.stdout.write(GENERAL_HELP); return; }
  if (argv[0] === 'help' || argv[0] === '--help' || argv[0] === '-h') { process.stdout.write(GENERAL_HELP); return; }
  if (argv[0] === '--version' || argv[0] === 'version') {
    if (argv.includes('--json')) process.stdout.write(JSON.stringify({ name: 'rea-workbench', version: VERSION }) + '\n');
    else process.stdout.write(`rea-workbench ${VERSION}\n`);
    return;
  }
  const command = argv[0];
  const { positionals, flags } = parseArgs(argv.slice(1));
  if (flags.version) { process.stdout.write(`rea-workbench ${VERSION}\n`); return; }
  if (flags.help) { process.stdout.write((COMMAND_HELP[command] || GENERAL_HELP) + '\n'); return; }

  const timings = flags.timings ? { start: Date.now() } : null;
  const finish = () => {
    if (timings) {
      const rec = { rea_timings: { command, command_ms: Date.now() - timings.start } };
      process.stderr.write(JSON.stringify(rec) + '\n');
    }
  };

  try {
    switch (command) {
      case 'analyze':
      case 'analyze-binary': {
        const target = requireArg(positionals, 0, 'file');
        const detail = flags.detail || 'summary';
        const opts = { detail, command, provider: flags.provider };
        const res = await analyzeCommand(target, opts);
        await outputWithEvidence(res, flags, () => analyzeCommand(target, { detail: 'complete', command, provider: flags.provider }));
        break;
      }
      case 'analyze-javascript-application': {
        const target = requireArg(positionals, 0, 'file or directory');
        const res = await analyzeJsApplicationCommand(target, { includeSkipped: !!flags['include-skipped'] });
        await outputWithEvidence(res, flags);
        break;
      }
      case 'analyze-android-application': {
        const target = requireArg(positionals, 0, 'apk');
        const res = await analyzeAndroidCommand(target);
        await outputWithEvidence(res, flags);
        break;
      }
      case 'analyze-har': {
        const target = requireArg(positionals, 0, 'har file');
        const res = await analyzeHarCommand(target);
        await outputWithEvidence(res, flags);
        break;
      }
      case 'inspect-artifact': {
        const target = requireArg(positionals, 0, 'file');
        const detail = flags.detail || 'summary';
        const res = await inspectArtifactCommand(target, { detail });
        await outputWithEvidence(res, flags, () => inspectArtifactCommand(target, { detail: 'complete' }));
        break;
      }
      case 'list-functions': {
        const target = requireArg(positionals, 0, 'file');
        const res = await listFunctionsCommand(target);
        await outputWithEvidence(res, flags);
        break;
      }
      case 'function': {
        const target = requireArg(positionals, 0, 'file');
        const fn = requireArg(positionals, 1, 'function name or address');
        const res = await functionCommand(target, fn, { pseudocode: !!flags.pseudocode, provider: flags.provider });
        await outputWithEvidence(res, flags);
        break;
      }
      case 'decompile': {
        const target = requireArg(positionals, 0, 'file');
        const fn = requireArg(positionals, 1, 'function name or address');
        const res = await decompileCommand(target, fn, { provider: flags.provider });
        await outputWithEvidence(res, flags);
        break;
      }
      case 'instructions': {
        const target = requireArg(positionals, 0, 'file');
        const fn = requireArg(positionals, 1, 'function name or address');
        const res = await instructionsCommand(target, fn, { provider: flags.provider });
        await outputWithEvidence(res, flags);
        break;
      }
      case 'xrefs': {
        const target = requireArg(positionals, 0, 'file');
        const q = requireArg(positionals, 1, 'function, address or string');
        const res = await xrefsCommand(target, q, { provider: flags.provider });
        await outputWithEvidence(res, flags);
        break;
      }
      case 'search': {
        const target = requireArg(positionals, 0, 'file');
        const q = requireArg(positionals, 1, 'query');
        const res = await searchCommand(target, q, { provider: flags.provider });
        await outputWithEvidence(res, flags);
        break;
      }
      case 'strings': {
        const target = requireArg(positionals, 0, 'file');
        const query = positionals[1] || '';
        const res = await stringsCommand(target, query, { kind: flags.kind, limit: flags.limit });
        await outputWithEvidence(res, flags);
        break;
      }
      case 'compare-artifacts': {
        const left = requireArg(positionals, 0, 'left artifact');
        const right = requireArg(positionals, 1, 'right artifact');
        const res = await compareArtifactsCommand(left, right);
        await outputWithEvidence(res, flags);
        break;
      }
      case 'compare': {
        const left = requireArg(positionals, 0, 'left artifact or evidence');
        const right = requireArg(positionals, 1, 'right artifact or evidence');
        const res = await compareCommand(left, right);
        await outputWithEvidence(res, flags);
        break;
      }
      case 'evidence-import': {
        const file = requireArg(positionals, 0, 'bundle.json');
        const res = await evidenceImportCommand(file);
        await outputWithEvidence(res, flags);
        break;
      }
      case 'evidence-export': {
        const file = requireArg(positionals, 0, 'bundle.json');
        const abs = absPath(file);
        let data;
        try { data = JSON.parse(fs.readFileSync(abs, 'utf8')); } catch (e) { throw new CliError(`Cannot read evidence bundle ${abs}: ${e.message}`, 'invalid_input'); }
        if (!data || data.$rea !== 'evidence/v1') throw new CliError(`${abs} is not a REA Workbench evidence bundle`, 'invalid_input');
        const canonical = JSON.stringify(data, null, 2) + '\n';
        if (flags.out) {
          const out = absPath(String(flags.out));
          if (fs.existsSync(out) && !flags.overwrite) throw new CliError(`Refusing to overwrite ${out}; pass --overwrite`, 'already_exists');
          fs.mkdirSync(path.dirname(out), { recursive: true });
          fs.writeFileSync(out, canonical);
        } else process.stdout.write(canonical);
        break;
      }
      case 'batch': {
        await runBatch(positionals, flags);
        break;
      }
      case 'mcp': {
        startMcpServer();
        return;
      }
      case 'debug-with-gdb': {
        const target = requireArg(positionals, 0, 'target executable');
        const res = await gdb.debugWithGdb(target, { breakpoints: flags.break || [], commands: flags.ex || [], runArgs: flags.args, timeoutMs: flags['timeout-ms'], noRun: !!flags['no-run'] });
        await outputWithEvidence(res, flags);
        break;
      }
      case 'list-frida-devices': {
        const res = await frida.listDevices();
        await outputWithEvidence(res, flags);
        break;
      }
      case 'list-frida-processes': {
        const res = await frida.listProcesses({ deviceId: flags.device, limit: flags.limit, offset: flags.offset });
        await outputWithEvidence(res, flags);
        break;
      }
      case 'instrument-with-frida': {
        const target = positionals[0] != null ? positionals[0] : null;
        if (target == null && flags.pid == null) throw new CliError('Missing target (file path, process name or --pid)', 'usage');
        const res = await frida.instrument(target, {
          pid: flags.pid, spawn: !!flags.spawn, script: flags.script, scriptFile: flags['script-file'],
          durationMs: flags['duration-ms'], device: flags.device, args: flags.args,
        });
        await outputWithEvidence(res, flags);
        break;
      }
      case 'providers': {
        const providers = listStaticProviderMeta();
        for (const mod of [gdb, frida]) {
          let doc;
          try { doc = await mod.doctor(); } catch (e) { doc = { available: false, version: null, checks: [{ name: 'error', ok: false, detail: e.message }] }; }
          providers.push({ id: mod.id, kind: 'runtime', name: mod.name, description: mod.description, available: !!doc.available, version: doc.version || null, capabilities: mod.capabilities || [], checks: doc.checks, remediation: doc.remediation || null });
        }
        const obj = { providers };
        if (flags.json || flags.format === 'json') process.stdout.write(JSON.stringify(obj, null, 2) + '\n');
        else {
          const lines = ['providers'];
          for (const p of providers) {
            lines.push(`\n  ${p.id.padEnd(10)} ${p.available ? 'available' : 'not ready'}${p.version ? ' · ' + p.version : ''} · ${p.kind || 'static'}\n           ${p.name} — ${p.description}`);
            for (const c of p.checks || []) if (!c.ok) lines.push(`           [fail] ${c.name}: ${c.detail}`);
          }
          process.stdout.write(lines.join('\n') + '\n');
        }
        break;
      }
      case 'capabilities': {
        const obj = {
          name: 'rea-workbench', version: VERSION,
          commands: Object.keys(COMMAND_HELP),
          mcp_tools: TOOL_DEFINITIONS.map((t) => t.name),
          providers: { static: ['builtin', 'radare2', 'ghidra', 'ida', 'hopper'], runtime: ['gdb', 'frida'] },
          formats: ['elf', 'pe', 'macho', 'wasm', 'zip', 'apk', 'jar', 'har', 'javascript', 'json', 'text'],
          architectures: ['AArch64', 'x86-64', 'x86', 'ARM', 'RISC-V (format-level)', 'others via format parse'],
          limits: { max_target_bytes: 80 * 1024 * 1024, string_scan_bytes: 8 * 1024 * 1024, archive_text_members: 24, debounce: null },
          notes: ['Disassembly covers a common subset of AArch64 and x86-64; unknown encodings are marked dc32/db.', 'Pseudocode is a heuristic register-level reconstruction, not compiler-grade decompilation.', 'Nothing is executed, uploaded or fetched over the network.'],
        };
        printJsonOrText(obj, `REA Workbench ${VERSION}\ncommands: ${obj.commands.join(', ')}\nmcp tools: ${obj.mcp_tools.join(', ')}\nformats: ${obj.formats.join(', ')}`, flags);
        break;
      }
      case 'doctor': {
        if (flags.provider) {
          const id = String(flags.provider).toLowerCase();
          let obj;
          if (id === 'builtin') obj = { id: 'builtin', name: 'REA Workbench built-in engine', available: true, version: VERSION, checks: [{ name: 'engine', ok: true, detail: 'built-in parsers and decoders loaded' }] };
          else if (id === 'gdb') obj = await gdb.doctor();
          else if (id === 'frida') obj = await frida.doctor();
          else {
            const mods = { radare2, ghidra, ida, hopper };
            if (!mods[id] && id !== 'r2') throw new CliError(`Unknown provider: ${flags.provider}`, 'unknown_provider');
            obj = (id === 'r2' ? radare2 : mods[id]).doctor();
          }
          const obj2 = { ok: !!obj.available, ...obj };
          if (flags.json || flags.format === 'json') process.stdout.write(JSON.stringify(obj2, null, 2) + '\n');
          else {
            const lines = [`provider  ${obj.id} · ${obj.name}${obj.version ? ' ' + obj.version : ''} · ${obj2.ok ? 'ready' : 'not ready'}`];
            for (const c of obj.checks || []) lines.push(`  ${c.ok ? 'ok  ' : 'FAIL'} ${c.name.padEnd(18)} ${c.detail}`);
            if (obj2.remediation && !obj2.ok) lines.push(`  remediation: ${obj2.remediation}`);
            process.stdout.write(lines.join('\n') + '\n');
          }
          if (!obj2.ok) process.exitCode = 1;
          break;
        }
        const major = parseInt(process.versions.node.split('.')[0], 10);
        const checks = [
          { name: 'node', ok: major >= 18, detail: process.version },
          { name: 'engine', ok: true, detail: 'built-in parsers and decoders loaded' },
          { name: 'ui assets', ok: fs.existsSync(path.join(ROOT, 'index.html')), detail: path.join(ROOT, 'index.html') },
          { name: 'bundled samples', ok: fs.existsSync(path.join(ROOT, 'artifacts', 'vaultcheck.elf')), detail: path.join(ROOT, 'artifacts') },
        ];
        const obj = { ok: checks.every((c) => c.ok), version: VERSION, platform: process.platform, arch: process.arch, node: process.version, checks };
        printJsonOrText(obj, obj.checks.map((c) => `${c.ok ? 'ok  ' : 'FAIL'} ${c.name.padEnd(18)} ${c.detail}`).join('\n') + '\n\nRun `rea providers` or `rea doctor --provider <id>` to check radare2, ghidra, ida, hopper, gdb and frida.', flags);
        if (!obj.ok) process.exitCode = 1;
        break;
      }
      case 'setup': {
        const config = mcpConfig();
        if (flags.write) {
          const target = typeof flags.write === 'string' ? absPath(flags.write) : absPath('.mcp.json');
          if (fs.existsSync(target) && !flags.overwrite) throw new CliError(`${target} exists; pass --overwrite to replace it`, 'already_exists');
          fs.mkdirSync(path.dirname(target), { recursive: true });
          fs.writeFileSync(target, JSON.stringify(config, null, 2) + '\n');
          printJsonOrText({ written: target, config }, `MCP configuration written to ${target}\nRestart your agent, then call the rea-workbench tools.`, flags);
        } else if (flags.json || flags.format === 'json') {
          process.stdout.write(JSON.stringify(config, null, 2) + '\n');
        } else {
          process.stdout.write([
            'Add this MCP server to your coding agent (.mcp.json for Claude Code, or the MCP settings of your client):',
            '',
            JSON.stringify(config, null, 2),
            '',
            'Or run: rea setup --write   (writes ./.mcp.json in the current directory)',
            'Check the CLI directly with: rea analyze /path/to/artifact --json',
          ].join('\n') + '\n');
        }
        break;
      }
      case 'ui': {
        const port = parseInt(String(flags.port || '4173'), 10);
        if (!Number.isInteger(port) || port < 0 || port > 65535) throw new CliError('Invalid --port', 'usage');
        const { startUiServer } = await import('./ui.mjs');
        startUiServer(port);
        return;
      }
      default:
        throw new CliError(`Unknown command: ${command}\nRun \`rea --help\` for commands.`, 'usage');
    }
    finish();
  } catch (err) {
    const code = err instanceof CliError ? err.code : 'internal_error';
    const message = err?.message || String(err);
    const exitCode = code === 'usage' ? 2 : 1;
    if (flags.json || flags.format === 'json') {
      process.stdout.write(JSON.stringify({ $rea: 'error/v1', ok: false, error: { code, message } }, null, 2) + '\n');
    } else {
      process.stderr.write(`rea: ${message}\n`);
      if (code === 'usage') process.stderr.write('Run `rea --help` for usage.\n');
    }
    process.exitCode = exitCode;
  }
}

await run();
