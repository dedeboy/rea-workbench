import { CliError } from './core.mjs';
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
      },
      required: ['path'],
    },
  },
  {
    name: 'analyze_binary',
    description: 'Analyze a native binary (ELF, PE, Mach-O) with the built-in parser, disassembler and heuristic pseudocode engine.',
    inputSchema: { type: 'object', properties: { path: { type: 'string' } }, required: ['path'] },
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
      },
      required: ['path', 'function'],
    },
  },
  {
    name: 'decompile_function',
    description: 'Return heuristic pseudocode for a function (register-level reconstruction; verify against disassembly).',
    inputSchema: {
      type: 'object',
      properties: { path: { type: 'string' }, function: { type: 'string' } },
      required: ['path', 'function'],
    },
  },
  {
    name: 'disassemble_function',
    description: 'Disassemble a function (AArch64 or x86-64 built-in decoder) with resolved PLT names and string references.',
    inputSchema: {
      type: 'object',
      properties: { path: { type: 'string' }, function: { type: 'string' } },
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
      properties: { path: { type: 'string' }, query: { type: 'string' } },
      required: ['path', 'query'],
    },
  },
];

const HANDLERS = {
  analyze_artifact: (a) => analyzeCommand(a.path, { detail: a.detail || 'summary', command: 'analyze_artifact' }),
  analyze_binary: (a) => analyzeCommand(a.path, { detail: a.detail || 'summary', command: 'analyze_binary' }),
  analyze_javascript_application: (a) => analyzeJsApplicationCommand(a.path, { includeSkipped: !!a.include_skipped }),
  analyze_har: (a) => analyzeHarCommand(a.path),
  analyze_android_application: (a) => analyzeAndroidCommand(a.path),
  inspect_artifact: (a) => inspectArtifactCommand(a.path, { detail: a.detail || 'summary' }),
  compare_artifacts: (a) => compareArtifactsCommand(a.left, a.right),
  list_functions: (a) => listFunctionsCommand(a.path),
  analyze_function: (a) => functionCommand(a.path, a.function, { instructions: false }),
  decompile_function: (a) => decompileCommand(a.path, a.function),
  disassemble_function: (a) => instructionsCommand(a.path, a.function),
  xrefs: (a) => xrefsCommand(a.path, a.target),
  search_strings: (a) => stringsCommand(a.path, a.query || '', { kind: a.kind, limit: a.limit }),
  search_artifact: (a) => searchCommand(a.path, a.query),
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
