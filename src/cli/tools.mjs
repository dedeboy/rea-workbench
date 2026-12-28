import { VERSION, CliError } from './core.mjs';
import { listStaticProviderMeta, radare2, ghidra, ida, hopper, gdb, frida } from './providers/index.mjs';
import { providerEvidence } from './providers/common.mjs';

const PROVIDER_SCHEMA = { type: 'string', description: 'Static analysis provider: builtin (default), radare2, ghidra, ida or hopper. The provider must be installed and ready.' };
import {
  analyzeCommand, analyzeJsApplicationCommand, analyzeHarCommand, analyzeAndroidCommand,
  inspectArtifactCommand, compareArtifactsCommand, functionCommand, decompileCommand,
  instructionsCommand, xrefsCommand, searchCommand, stringsCommand, listFunctionsCommand,
} from './commands.mjs';

export const TOOL_DEFINITIONS = [
  {
    name: 'analyze_artifact',
    description: 'Analyze any local artifact (ELF, PE, Mach-O, WASM, ZIP/APK/JAR, HAR, JS, JSON, text) and return an evidence summary with signals, functions and next steps.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Absolute or cwd-relative path to the artifact.' },
        detail: { type: 'string', enum: ['summary', 'complete'], description: 'summary (default) omits full per-instruction data; complete embeds the full analysis.' },
        provider: PROVIDER_SCHEMA,
      },
      required: ['path'],
    },
  },
  {
    name: 'analyze_binary',
    description: 'Analyze a native binary (ELF, PE, Mach-O) with the built-in engine or an external provider (radare2, ghidra, ida, hopper).',
    inputSchema: { type: 'object', properties: { path: { type: 'string' }, provider: PROVIDER_SCHEMA }, required: ['path'] },
  },
  {
    name: 'analyze_javascript_application',
    description: 'Statically analyze a JavaScript file, directory, JS archive or APK: imports, functions, IPC channels, routes, endpoints, secrets, sinks, transformers and env access.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'JavaScript file, directory, archive or APK.' },
        include_skipped: { type: 'boolean', description: 'For directories, include node_modules/.git/build/dist.' },
      },
      required: ['path'],
    },
  },
  {
    name: 'analyze_har',
    description: 'Analyze a HAR network capture: requests, hosts, methods, auth headers, failures, CORS wildcards and flags.',
    inputSchema: { type: 'object', properties: { path: { type: 'string' } }, required: ['path'] },
  },
  {
    name: 'analyze_android_application',
    description: 'Analyze an Android APK: member inventory, DEX strings, signature files, binary AndroidManifest string pool (package, permissions), member signals.',
    inputSchema: { type: 'object', properties: { path: { type: 'string' } }, required: ['path'] },
  },
  {
    name: 'inspect_artifact',
    description: 'List stored members/sections/symbols/imports/exports of an artifact without running it.',
    inputSchema: {
      type: 'object',
      properties: { path: { type: 'string' }, detail: { type: 'string', enum: ['summary', 'complete'] } },
      required: ['path'],
    },
  },
  {
    name: 'compare_artifacts',
    description: 'Structurally compare two artifacts: functions added/removed/changed, strings, sections, endpoints, imports and metadata.',
    inputSchema: {
      type: 'object',
      properties: { left: { type: 'string' }, right: { type: 'string' } },
      required: ['left', 'right'],
    },
  },
  {
    name: 'list_functions',
    description: 'List application and runtime functions (with addresses, sizes, calls, callers) and JavaScript functions.',
    inputSchema: { type: 'object', properties: { path: { type: 'string' } }, required: ['path'] },
  },
  {
    name: 'analyze_function',
    description: 'Return a function dossier: address, size, calls, callers, referenced strings and heuristic pseudocode.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string' },
        function: { type: 'string', description: 'Function name, symbol name or 0x address (address may point inside a function).' },
        provider: PROVIDER_SCHEMA,
      },
      required: ['path', 'function'],
    },
  },
  {
    name: 'decompile_function',
    description: 'Return heuristic pseudocode for a function (register-level reconstruction; verify against disassembly).',
    inputSchema: {
      type: 'object',
      properties: { path: { type: 'string' }, function: { type: 'string' }, provider: PROVIDER_SCHEMA },
      required: ['path', 'function'],
    },
  },
  {
    name: 'disassemble_function',
    description: 'Disassemble a function (AArch64 or x86-64 built-in decoder) with resolved PLT names and string references.',
    inputSchema: {
      type: 'object',
      properties: { path: { type: 'string' }, function: { type: 'string' }, provider: PROVIDER_SCHEMA },
      required: ['path', 'function'],
    },
  },
  {
    name: 'xrefs',
    description: 'Find references to a function, symbol, string or address: callers, call edges, string references and instruction matches.',
    inputSchema: {
      type: 'object',
      properties: { path: { type: 'string' }, target: { type: 'string', description: 'Function name, symbol, 0x address or string text.' } },
      required: ['path', 'target'],
    },
  },
  {
    name: 'search_strings',
    description: 'Search strings in an artifact, filtered by text and/or kind (url, flag, secret, path, email, format, text).',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string' },
        query: { type: 'string' },
        kind: { type: 'string', enum: ['url', 'flag', 'secret', 'path', 'email', 'format', 'text'] },
        limit: { type: 'integer', minimum: 1, maximum: 1000 },
      },
      required: ['path'],
    },
  },
  {
    name: 'search_artifact',
    description: 'Search functions, symbols, strings, indicators and JavaScript facts for a text query.',
    inputSchema: {
      type: 'object',
      properties: { path: { type: 'string' }, query: { type: 'string' }, provider: PROVIDER_SCHEMA },
      required: ['path', 'query'],
    },
  },
  {
    name: 'list_providers',
    description: 'List static analysis providers (builtin, radare2, ghidra, ida, hopper) and runtime providers (gdb, frida) with availability and setup checks.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'debug_with_gdb',
    description: 'Execute a target under GNU gdb in batch mode for live runtime inspection (breakpoints, registers, backtrace, memory). Runs the target locally; only use on authorized software.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string' },
        breakpoints: { type: 'array', items: { type: 'string' }, description: 'Breakpoints as symbol names or addresses (e.g. ["verify_token"]).' },
        commands: { type: 'array', items: { type: 'string' }, description: 'GDB commands run after the initial breakpoint/run step (e.g. ["bt", "info registers pc"]).' },
        args: { type: 'string', description: 'Arguments passed to the target when running it.' },
        timeout_ms: { type: 'integer', minimum: 1000, maximum: 600000 },
        no_run: { type: 'boolean', description: 'Do not run automatically; supply your own run/start command in commands.' },
      },
      required: ['path'],
    },
  },
  {
    name: 'list_frida_devices',
    description: 'List Frida devices (local and remote). Requires optional frida Node bindings.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'list_frida_processes',
    description: 'List processes visible to Frida on a device (default local). Requires optional frida Node bindings.',
    inputSchema: {
      type: 'object',
      properties: { device: { type: 'string' }, limit: { type: 'integer', minimum: 1 }, offset: { type: 'integer', minimum: 0 } },
    },
  },
  {
    name: 'instrument_with_frida',
    description: 'Attach to a process or spawn a target under Frida, load caller-supplied JavaScript instrumentation, capture messages for a bounded duration, then unload/detach. Scripts run with target authority; only use on authorized software.',
    inputSchema: {
      type: 'object',
      properties: {
        target: { type: 'string', description: 'Executable path to spawn, process name, or numeric pid.' },
        pid: { type: 'integer' },
        spawn: { type: 'boolean' },
        script: { type: 'string', description: 'Inline Frida JavaScript.' },
        script_file: { type: 'string', description: 'Path to a Frida JavaScript file.' },
        duration_ms: { type: 'integer', minimum: 0, maximum: 300000 },
        device: { type: 'string' },
        args: { type: 'string', description: 'Arguments for spawn mode.' },
      },
      required: ['target'],
    },
  },
];

const HANDLERS = {
  analyze_artifact: (a) => analyzeCommand(a.path, { detail: a.detail || 'summary', command: 'analyze_artifact', provider: a.provider }),
  analyze_binary: (a) => analyzeCommand(a.path, { detail: a.detail || 'summary', command: 'analyze_binary', provider: a.provider }),
  analyze_javascript_application: (a) => analyzeJsApplicationCommand(a.path, { includeSkipped: !!a.include_skipped }),
  analyze_har: (a) => analyzeHarCommand(a.path),
  analyze_android_application: (a) => analyzeAndroidCommand(a.path),
  inspect_artifact: (a) => inspectArtifactCommand(a.path, { detail: a.detail || 'summary' }),
  compare_artifacts: (a) => compareArtifactsCommand(a.left, a.right),
  list_functions: (a) => listFunctionsCommand(a.path),
  analyze_function: (a) => functionCommand(a.path, a.function, { instructions: false, provider: a.provider }),
  decompile_function: (a) => decompileCommand(a.path, a.function, { provider: a.provider }),
  disassemble_function: (a) => instructionsCommand(a.path, a.function, { provider: a.provider }),
  xrefs: (a) => xrefsCommand(a.path, a.target, { provider: a.provider }),
  search_strings: (a) => stringsCommand(a.path, a.query || '', { kind: a.kind, limit: a.limit }),
  search_artifact: (a) => searchCommand(a.path, a.query, { provider: a.provider }),
  list_providers: () => listProvidersTool(),
  debug_with_gdb: (a) => gdb.debugWithGdb(a.path, { breakpoints: a.breakpoints, commands: a.commands, runArgs: a.args, timeoutMs: a.timeout_ms, noRun: a.no_run }),
  list_frida_devices: () => frida.listDevices(),
  list_frida_processes: (a) => frida.listProcesses({ device: a.device, limit: a.limit, offset: a.offset }),
  instrument_with_frida: (a) => frida.instrument(a.target, { pid: a.pid, spawn: a.spawn, script: a.script, scriptFile: a.script_file, durationMs: a.duration_ms, device: a.device, args: a.args }),
};

export function validateArgs(def, args) {
  if (args == null) args = {};
  if (typeof args !== 'object' || Array.isArray(args)) throw new CliError('arguments must be a JSON object', 'invalid_request');
  const schema = def.inputSchema || {};
  for (const req of schema.required || []) {
    if (args[req] === undefined || args[req] === null || args[req] === '') throw new CliError(`Missing required argument: ${req}`, 'invalid_request');
  }
  for (const [k, spec] of Object.entries(schema.properties || {})) {
    if (args[k] === undefined) continue;
    if (spec.type === 'string' && typeof args[k] !== 'string') throw new CliError(`Argument ${k} must be a string`, 'invalid_request');
    if (spec.type === 'boolean' && typeof args[k] !== 'boolean') throw new CliError(`Argument ${k} must be a boolean`, 'invalid_request');
    if (spec.type === 'integer') {
      if (!Number.isInteger(args[k])) throw new CliError(`Argument ${k} must be an integer`, 'invalid_request');
      if (spec.minimum != null && args[k] < spec.minimum) throw new CliError(`Argument ${k} must be >= ${spec.minimum}`, 'invalid_request');
      if (spec.maximum != null && args[k] > spec.maximum) throw new CliError(`Argument ${k} must be <= ${spec.maximum}`, 'invalid_request');
    }
    if (spec.enum && !spec.enum.includes(args[k])) throw new CliError(`Argument ${k} must be one of: ${spec.enum.join(', ')}`, 'invalid_request');
  }
  return args;
}

export async function callTool(name, args = {}) {
  const def = TOOL_DEFINITIONS.find((t) => t.name === name);
  if (!def) throw new CliError(`Unknown tool: ${name}`, 'unknown_tool');
  validateArgs(def, args);
  const handler = HANDLERS[name];
  return handler(args);
}

export async function listProvidersTool() {
  const staticRows = listStaticProviderMeta();
  const runtimeRows = [];
  for (const [id, mod] of Object.entries({ gdb, frida })) {
    let doc;
    try { doc = await mod.doctor(); } catch (e) { doc = { id, name: mod.name, available: false, checks: [{ name: 'error', ok: false, detail: e.message }] }; }
    runtimeRows.push({ id, kind: 'runtime', name: mod.name, description: mod.description, available: !!doc.available, version: doc.version || (mod.version ? mod.version() : null), capabilities: mod.capabilities || [], checks: doc.checks });
  }
  const providers = staticRows.concat(runtimeRows);
  const target = { kind: 'runtime', path: 'rea://providers', name: 'providers', format: 'runtime', format_label: 'REA runtime', size: 0, hashes: { sha256: null } };
  const evidence = providerEvidence({
    command: 'list-providers', target, provider: { id: 'rea-workbench', name: 'REA Workbench', version: VERSION },
    params: {}, summary: { providers: providers.map((p) => ({ id: p.id, available: p.available, kind: p.kind || 'static' })) },
    result: { providers },
  });
  const lines = ['REA Workbench · providers', ''];
  for (const p of providers) {
    lines.push(`  ${p.id.padEnd(10)} ${p.available ? 'available' : 'not ready'}${p.version ? ' · ' + p.version : ''}  ${p.name}`);
    if (!p.available && p.checks) for (const c of p.checks.filter((x) => !x.ok)) lines.push(`      - ${c.name}: ${c.detail}`);
  }
  return { evidence, text: lines.join('\n') };
}
