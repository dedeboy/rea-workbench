import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { analyzeArtifact } from '../engine/analyze.js';
import { analyzeJavaScript } from '../engine/source.js';
import { diffAnalyses } from '../engine/diff.js';
import { appFunctions, nextProbes } from '../engine/agent.js';
export { appFunctions, nextProbes };

const PKG = JSON.parse(fs.readFileSync(new URL('../../package.json', import.meta.url), 'utf8'));
export const VERSION = PKG.version;
export const MAX_TARGET_BYTES = 80 * 1024 * 1024;

export class CliError extends Error {
  constructor(message, code = 'invalid_request') {
    super(message);
    this.name = 'CliError';
    this.code = code;
  }
}

export function sha256Hex(value) {
  return crypto.createHash('sha256').update(value).digest('hex');
}

export function absPath(p) {
  return path.resolve(process.cwd(), p);
}

export function plain(value) {
  return JSON.parse(JSON.stringify(value, (key, v) => {
    if (key === '_ctx' || key === 'functionsRaw') return undefined;
    if (typeof v === 'function') return undefined;
    if (typeof v === 'bigint') return v.toString();
    return v;
  }));
}

export function readBytes(targetPath) {
  const p = absPath(targetPath);
  let st;
  try {
    st = fs.statSync(p);
  } catch {
    throw new CliError(`No such file: ${p}`, 'not_found');
  }
  if (!st.isFile()) throw new CliError(`Not a regular file: ${p} (use analyze-javascript-application for a directory)`, 'invalid_input');
  if (st.size > MAX_TARGET_BYTES) throw new CliError(`Target is ${st.size} bytes; limit is ${MAX_TARGET_BYTES} bytes`, 'limit');
  return { p, bytes: new Uint8Array(fs.readFileSync(p)), st };
}

export async function analyzePath(targetPath, opts = {}) {
  const { p, bytes, st } = readBytes(targetPath);
  const analysis = await analyzeArtifact(bytes, { name: path.basename(p), isSample: false });
  return { analysis, absPath: p, size: st.size, bytes };
}

export function targetInfo(abs, analysis) {
  return {
    path: abs,
    name: analysis.name,
    size: analysis.size,
    format: analysis.format,
    format_label: analysis.formatLabel,
    arch: analysis.arch,
    bits: analysis.bits,
    endian: analysis.endian,
    entry: analysis.entry,
    hashes: analysis.hashes,
  };
}

export function summarizeAnalysis(a) {
  const fns = appFunctions(a);
  const fnsAll = a.disasm?.functions || [];
  const summary = {
    format: a.format,
    format_label: a.formatLabel,
    arch: a.arch || null,
    bits: a.bits || null,
    endian: a.endian || null,
    entry: a.entry ?? null,
    verdict: a.verdict || null,
    counts: {
      sections: (a.sections || []).length,
      segments: (a.segments || []).length,
      symbols: (a.symbols || []).length,
      functions: fns.length,
      runtime_functions: Math.max(0, fnsAll.length - fns.length),
      imports: (a.imports || []).length,
      exports: (a.exports || []).length,
      libraries: (a.libraries || []).length,
      strings: a.strings?.total ?? (a.strings?.all || []).length,
      indicators: (a.indicators || []).length,
      high_entropy_ranges: a.entropy?.highRanges?.length ?? 0,
    },
    indicators: (a.indicators || []).map((i) => ({ severity: i.severity, title: i.title, detail: i.detail })),
    mitigations: (a.mitigations || []).map((m) => ({ name: m.name, state: m.state, detail: m.detail })),
    application_functions: fns.slice(0, 24).map((f) => ({
      name: f.name, address: f.address, size: f.size || 0, calls: f.calls || [],
    })),
    entropy: { overall: a.entropy?.overall ?? null, peak: a.entropy?.max ?? null },
  };
  if (a.js) {
    summary.javascript = {
      lines: a.js.lines,
      bytes: a.js.bytes,
      imports: a.js.imports.length,
      exports: a.js.exports.length,
      functions: a.js.functions.length,
      ipc: a.js.ipc.length,
      routes: a.js.routes.length,
      endpoints: a.js.endpoints.length,
      secrets: a.js.secrets.length,
      sinks: a.js.sinks.length,
      env_vars: a.js.envVars.length,
      base64_blobs: a.js.base64.length,
    };
  }
  if (a.network) {
    summary.network = { ...a.network.summary, hosts: a.network.hosts, methods: a.network.methods };
  }
  if (a.archive) {
    summary.archive = {
      kind: a.archive.kind,
      members: a.archive.members.length,
      abis: a.archive.abis || [],
      permissions: a.archive.permissions || [],
      signature_files: a.archive.sigFiles || [],
      dex_files: a.archive.dexFiles || [],
      member_signals: (a.archive.memberSignals || []).slice(0, 12),
    };
  }
  if (a.wasm) summary.wasm = a.wasm;
  return summary;
}

export function buildEvidence({ command, analysis = null, abs = null, params = {}, summary = null, result = null, target = null, limitations = [], next = [], provider = null }) {
  const evidenceId = 'ev_' + sha256Hex(JSON.stringify({
    command,
    params,
    sha: analysis?.hashes?.sha256 || target?.hashes?.sha256 || null,
  })).slice(0, 32);
  return {
    $rea: 'evidence/v1',
    ok: true,
    evidence_id: evidenceId,
    command,
    generated_at: new Date().toISOString(),
    provider: provider || { id: 'builtin', name: 'REA Workbench built-in engine', version: VERSION },
    target: target || (analysis && abs ? targetInfo(abs, analysis) : null),
    parameters: params,
    summary: summary || (analysis ? summarizeAnalysis(analysis) : null),
    normalized_result: result || (analysis ? summarizeAnalysis(analysis) : null),
    limitations: limitations || analysis?.limitations || [],
    next: next.length ? next : (analysis ? nextProbes(analysis) : []),
  };
}

/* ---------- function / xref helpers ---------- */

export function findFunction(analysis, query) {
  const fns = analysis.disasm?.functions || [];
  if (!fns.length) return null;
  const q = String(query || '').trim();
  if (!q) return null;
  const lower = q.toLowerCase();
  const hex = q.match(/^0x([0-9a-f]+)$/i);
  if (hex) {
    const addr = parseInt(hex[1], 16);
    const exact = fns.find((f) => f.address === addr);
    if (exact) return exact;
    return fns.find((f) => addr >= f.address && addr < f.address + Math.max(f.size || 0, (f.instructions?.length || 0) * 4)) || null;
  }
  let f = fns.find((x) => x.name === q) || fns.find((x) => x.name.toLowerCase() === lower);
  if (f) return f;
  f = fns.find((x) => x.name.toLowerCase().includes(lower) || lower.includes(x.name.toLowerCase()));
  if (f) return f;
  const sym = (analysis.symbols || []).find((s) => s.name === q || s.name.toLowerCase() === lower || (s.address && q.toLowerCase() === ('0x' + s.address.toString(16))));
  if (sym && sym.address != null) {
    f = fns.find((x) => x.address === sym.address) || null;
    if (f) return f;
  }
  return null;
}

export function functionDossier(analysis, fn, includeInstructions = true) {
  const callers = (analysis.callGraph || []).filter((e) => e.to === fn.name).map((e) => e.from);
  const strRefs = (fn.stringRefs || []).map((addr) => ({
    address: addr,
    value: analysis._ctx?.stringAt?.(addr) ?? null,
  }));
  const d = {
    name: fn.name,
    address: fn.address,
    size: fn.size || 0,
    offset: fn.offset ?? null,
    runtime: !!fn.runtime,
    arg_count: fn.argCount ?? null,
    instruction_count: (fn.instructions || []).length,
    calls: fn.calls || [],
    callers,
    string_references: strRefs,
    pseudocode: fn.pseudocode || null,
  };
  if (includeInstructions) {
    d.instructions = (fn.instructions || []).map((i) => ({
      address: i.address,
      bytes: i.bytes,
      mnemonic: i.mnemonic,
      operands: i.operands || '',
      comment: i.comment || undefined,
    }));
  }
  return d;
}

export function findJsFunction(analysis, query) {
  const q = String(query || '').toLowerCase();
  const fns = analysis.js?.functions || [];
  return fns.find((f) => f.name.toLowerCase() === q)
    || fns.find((f) => f.name.toLowerCase().includes(q) || q.includes(f.name.toLowerCase()))
    || null;
}

export function computeXrefs(analysis, query) {
  const q = String(query || '').trim();
  const lower = q.toLowerCase();
  const out = { query: q, function_callers: [], call_edges: [], string_references: [], instructions: [], symbols: [] };
  const hex = q.match(/^0x([0-9a-f]+)$/i);
  const addr = hex ? parseInt(hex[1], 16) : null;

  let fn = findFunction(analysis, q);
  let targetNames = new Set();
  if (fn) targetNames.add(fn.name);

  // symbol match
  const syms = (analysis.symbols || []).filter((s) => s.name === q || s.name.toLowerCase() === lower || (addr != null && s.address === addr));
  for (const s of syms) {
    if (s.address != null) out.symbols.push({ name: s.name, address: s.address, type: s.type, size: s.size });
    if (s.name) targetNames.add(s.name);
    if (s.address != null) {
      const f = (analysis.disasm?.functions || []).find((x) => x.address === s.address);
      if (f) targetNames.add(f.name);
    }
  }

  // strings matching the query text (or address)
  const stringHits = (analysis.strings?.all || []).filter((s) =>
    (addr != null && s.offset === addr) || s.value.toLowerCase().includes(lower));
  const stringAddrs = new Set();
  for (const s of stringHits.slice(0, 40)) {
    stringAddrs.add(s.value);
  }

  for (const edge of analysis.callGraph || []) {
    if (targetNames.has(edge.to)) out.call_edges.push(edge);
    if (targetNames.has(edge.to) && edge.from) out.function_callers.push(edge.from);
  }
  out.function_callers = Array.from(new Set(out.function_callers));

  for (const f of analysis.disasm?.functions || []) {
    const strHits = [];
    for (const a of f.stringRefs || []) {
      const v = analysis._ctx?.stringAt?.(a);
      if ((addr != null && a === addr) || (v && (stringAddrs.has(v) || v.toLowerCase().includes(lower)))) {
        strHits.push({ address: a, value: v });
      }
    }
    const instrHits = [];
    for (const ins of f.instructions || []) {
      const c = ins.comment || '';
      if ((addr != null && (ins.address === addr || ins.resolved === addr)) ||
          (targetNames.size && [...targetNames].some((n) => c.includes(n))) ||
          (stringAddrs.size && [...stringAddrs].some((v) => c.includes(v))) ||
          (ins.operands && ins.operands.toLowerCase().includes(lower))) {
        instrHits.push({ address: ins.address, text: `${ins.mnemonic} ${ins.operands || ''}`.trim(), comment: c || undefined });
      }
    }
    if (strHits.length) out.string_references.push({ function: f.name, address: f.address, strings: strHits });
    if (instrHits.length) out.instructions.push({ function: f.name, address: f.address, matches: instrHits.slice(0, 20) });
  }
  if (analysis.js) {
    out.javascript = [];
    const add = (kind, item, line) => {
      const s = JSON.stringify(item).toLowerCase();
      if (s.includes(lower)) out.javascript.push({ kind, line: item.line ?? line, item });
    };
    for (const x of analysis.js.endpoints) add('endpoint', x);
    for (const x of analysis.js.ipc) add('ipc', x);
    for (const x of analysis.js.secrets) add('secret', x);
    for (const x of analysis.js.sinks) add('sink', x);
    for (const x of analysis.js.functions) add('function', x);
    for (const x of analysis.js.imports) add('import', x);
  }
  return out;
}

/* ---------- JavaScript tree analysis ---------- */

const JS_EXT = new Set(['.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx']);
const SKIP_DIRS = new Set(['.git', 'node_modules', 'build', 'dist', '.next', '.cache']);

export function mergeJavaScriptResults(parts) {
  const out = { source: null, lines: 0, bytes: 0, imports: [], exports: [], ipc: [], routes: [], endpoints: [], secrets: [], sinks: [], envVars: [], base64: [], functions: [], stats: { nonEmpty: 0, maxLine: 0, longLines: 0, commentLines: 0, hexEscapes: 0, evalCount: 0, urlCount: 0, sinkCount: 0, secretCount: 0, importCount: 0 }, sources: [] };
  for (const p of parts) {
    if (!p) continue;
    out.lines += p.lines; out.bytes += p.bytes;
    out.sources.push(p.source || '(inline)');
    for (const k of ['imports', 'exports', 'ipc', 'routes', 'endpoints', 'secrets', 'sinks', 'envVars', 'base64', 'functions']) out[k].push(...p[k]);
    for (const k of Object.keys(p.stats)) out.stats[k] = (out.stats[k] || 0) + p.stats[k];
    out.stats.maxLine = Math.max(out.stats.maxLine, p.stats.maxLine);
  }
  return out;
}

export function analyzeJsTree(dirPath, opts = {}) {
  const root = absPath(dirPath);
  let st;
  try { st = fs.statSync(root); } catch { throw new CliError(`No such directory: ${root}`, 'not_found'); }
  if (!st.isDirectory()) throw new CliError(`Not a directory: ${root}`, 'invalid_input');
  const files = [];
  let totalBytes = 0;
  const maxFiles = opts.maxFiles || 400;
  const maxTotal = opts.maxBytes || 16 * 1024 * 1024;
  const walk = (dir, depth) => {
    if (depth > 10 || files.length >= maxFiles) return;
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const ent of entries) {
      if (files.length >= maxFiles) break;
      if (ent.isSymbolicLink()) continue;
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        if (SKIP_DIRS.has(ent.name) && !opts.includeSkipped) continue;
        walk(full, depth + 1);
      } else if (ent.isFile() && JS_EXT.has(path.extname(ent.name).toLowerCase())) {
        const size = fs.statSync(full).size;
        if (totalBytes + size > maxTotal) continue;
        totalBytes += size;
        files.push(full);
      }
    }
  };
  walk(root, 0);
  const parts = [];
  const fileRows = [];
  for (const f of files) {
    const text = fs.readFileSync(f, 'utf8');
    const rel = path.relative(root, f).split(path.sep).join('/');
    const p = analyzeJavaScript(text, { source: rel });
    parts.push(p);
    fileRows.push({ path: rel, bytes: p.bytes, lines: p.lines, functions: p.functions.length, secrets: p.secrets.length, sinks: p.sinks.length, endpoints: p.endpoints.length, ipc: p.ipc.length });
  }
  const merged = mergeJavaScriptResults(parts);
  return { root, files: fileRows, js: merged, totalBytes };
}

/* ---------- text formatters ---------- */

export function fmtBytes(n) {
  if (n == null) return '—';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}

export function fmtAddr(n) {
  return n == null ? '—' : '0x' + Number(n).toString(16);
}

function wrap(text, width = 96, indent = '  ') {
  const words = String(text || '').split(/\s+/);
  const lines = [];
  let cur = '';
  for (const w of words) {
    if ((cur + ' ' + w).trim().length > width - indent.length) { if (cur) lines.push(indent + cur); cur = w; }
    else cur = (cur ? cur + ' ' : '') + w;
  }
  if (cur) lines.push(indent + cur);
  return lines.join('\n');
}

export function formatAnalyzeText(ev) {
  const s = ev.summary;
  const t = ev.target;
  const lines = [];
  lines.push(`REA Workbench ${VERSION} · ${ev.command}`);
  lines.push(`target    ${t.path}`);
  lines.push(`format    ${t.format_label}${t.arch && !String(t.format_label || '').includes(t.arch) ? ' · ' + t.arch : ''}${t.bits && !/-bit/.test(String(t.format_label || '')) ? ' · ' + t.bits + '-bit' : ''}`);
  lines.push(`size      ${fmtBytes(t.size)} · sha256 ${t.hashes.sha256}`);
  if (ev.provider && ev.provider.id !== 'builtin') lines.push(`engine    ${ev.provider.name}${ev.provider.version ? ' ' + ev.provider.version : ''}`);
  if (t.hashes.sha1) lines.push(`hashes    sha1 ${t.hashes.sha1} · crc32 ${t.hashes.crc32}`);
  if (s.verdict) {
    lines.push(`verdict   ${s.verdict.headline}`);
  }
  if (s.counts) {
    const c = s.counts;
    lines.push(`counts    sections ${c.sections} · functions ${c.functions} (app) · symbols ${c.symbols} · imports ${c.imports} · strings ${c.strings}`);
  }
  if (s.indicators?.length) {
    lines.push('');
    lines.push('SIGNALS');
    for (const i of s.indicators) lines.push(`  [${i.severity}] ${i.title}${i.detail ? ' — ' + i.detail : ''}`);
  }
  if (s.application_functions?.length) {
    lines.push('');
    lines.push('APPLICATION FUNCTIONS');
    for (const f of s.application_functions.slice(0, 12)) {
      lines.push(`  ${fmtAddr(f.address).padEnd(10)} ${f.name}${f.calls?.length ? '  → ' + f.calls.join(', ') : ''}`);
    }
  }
  if (s.javascript) {
    const j = s.javascript;
    lines.push('');
    lines.push('JAVASCRIPT');
    lines.push(`  ${j.lines} lines · ${j.functions} functions · ${j.imports} imports · ${j.ipc} IPC · ${j.endpoints} endpoints · ${j.secrets} secrets · ${j.sinks} sinks`);
  }
  if (s.network) {
    const n = s.network;
    lines.push('');
    lines.push('NETWORK');
    lines.push(`  ${n.requests} requests · ${n.hosts?.length ?? n.hosts_count ?? 0} hosts · ${n.failed} failed · ${n.authCount} with auth · ${n.corsWildcard} wildcard CORS`);
  }
  if (s.archive) {
    const a = s.archive;
    lines.push('');
    lines.push('ARCHIVE');
    lines.push(`  kind ${a.kind} · ${a.members} members${a.permissions?.length ? ' · permissions ' + a.permissions.join(', ') : ''}`);
  }
  if (s.wasm) {
    lines.push('');
    lines.push('WEBASSEMBLY');
    lines.push(`  exports ${s.wasm.exports.map((e) => e.name).join(', ') || '—'} · imports ${s.wasm.imports.map((e) => e.name).join(', ') || '—'}`);
  }
  if (ev.limitations?.length) {
    lines.push('');
    lines.push('LIMITS');
    for (const l of ev.limitations.slice(0, 6)) lines.push('  - ' + l);
  }
  if (ev.next?.length) {
    lines.push('');
    lines.push('NEXT');
    for (const n of ev.next) lines.push('  - ' + n);
  }
  return lines.join('\n');
}

export function formatFunctionText(ev, opts = {}) {
  const r = ev.normalized_result;
  const lines = [];
  lines.push(`REA Workbench ${VERSION} · ${ev.command}`);
  lines.push(`target    ${ev.target.path}`);
  lines.push(`function  ${r.name} @ ${fmtAddr(r.address)}${r.runtime ? ' (runtime)' : ''}${r.size ? ' · ' + r.size + ' bytes' : ''}`);
  if (r.arg_count != null) lines.push(`args      ${r.arg_count}`);
  lines.push(`calls     ${r.calls.length ? r.calls.join(', ') : 'none'}`);
  lines.push(`callers   ${r.callers.length ? r.callers.join(', ') : 'none'}`);
  if (r.string_references?.length) {
    lines.push('strings   ' + r.string_references.map((s) => `"${s.value ?? fmtAddr(s.address)}"`).join(', '));
  }
  if (opts.pseudocode && r.pseudocode) {
    lines.push('');
    lines.push('PSEUDOCODE (heuristic; verify against disassembly)');
    for (const l of r.pseudocode.split('\n')) lines.push('  ' + l);
  }
  if (opts.instructions && r.instructions?.length) {
    lines.push('');
    lines.push('INSTRUCTIONS');
    for (const i of r.instructions) {
      lines.push(`  ${fmtAddr(i.address).padEnd(10)} ${(i.bytes || '').padEnd(10)} ${(i.mnemonic + ' ' + (i.operands || '')).trim().padEnd(32)}${i.comment ? ' ; ' + i.comment : ''}`);
    }
  }
  if (!opts.instructions && !opts.pseudocode) {
    lines.push(`decoded   ${r.instruction_count} instructions`);
    lines.push(`next      rea decompile ${ev.target.path} ${r.name}`);
    lines.push(`          rea instructions ${ev.target.path} ${r.name}`);
  }
  lines.push('');
  lines.push('Note: pseudocode is a heuristic register-level reconstruction, not compiler-grade decompilation.');
  return lines.join('\n');
}

export function formatStringsText(ev, rows) {
  const lines = [`REA Workbench ${VERSION} · strings · ${ev.target.path}`, `showing ${rows.length} of ${ev.normalized_result.total} matching strings`, ''];
  for (const s of rows) lines.push(`${fmtAddr(s.offset).padEnd(10)} ${String(s.kind).padEnd(8)} ${s.encoding.padEnd(9)} ${s.value}`);
  return lines.join('\n');
}

export function formatSearchText(ev) {
  const r = ev.normalized_result;
  const lines = [`REA Workbench ${VERSION} · search "${r.query}" in ${ev.target.path}`, ''];
  if (r.functions?.length) {
    lines.push('FUNCTIONS');
    for (const f of r.functions) lines.push(`  ${fmtAddr(f.address).padEnd(10)} ${f.name}`);
  }
  if (r.symbols?.length) {
    lines.push('SYMBOLS');
    for (const s of r.symbols.slice(0, 40)) lines.push(`  ${fmtAddr(s.address).padEnd(10)} ${s.name}${s.type ? ' [' + s.type + ']' : ''}`);
  }
  if (r.strings?.length) {
    lines.push('STRINGS');
    for (const s of r.strings) lines.push(`  ${fmtAddr(s.offset).padEnd(10)} ${String(s.kind).padEnd(8)} ${s.value}`);
  }
  if (r.indicators?.length) {
    lines.push('SIGNALS');
    for (const i of r.indicators) lines.push(`  [${i.severity}] ${i.title} — ${i.detail}`);
  }
  if (r.javascript?.length) {
    lines.push('JAVASCRIPT');
    for (const j of r.javascript.slice(0, 40)) lines.push(`  ${j.kind}${j.line ? ':' + j.line : ''} ${JSON.stringify(j.item)}`);
  }
  if (!lines[2]) lines.push('No matches.');
  return lines.join('\n');
}

export function formatXrefsText(ev) {
  const r = ev.normalized_result;
  const lines = [`REA Workbench ${VERSION} · xrefs "${r.query}" in ${ev.target.path}`, ''];
  if (r.function_callers?.length) { lines.push('CALLED BY'); for (const c of r.function_callers) lines.push('  ' + c); }
  if (r.symbols?.length) { lines.push('SYMBOLS'); for (const s of r.symbols) lines.push(`  ${fmtAddr(s.address).padEnd(10)} ${s.name} ${s.type || ''}`); }
  if (r.string_references?.length) {
    lines.push('STRING REFERENCES');
    for (const g of r.string_references) {
      lines.push(`  in ${g.function} @ ${fmtAddr(g.address)}`);
      for (const s of g.strings) lines.push(`    ${fmtAddr(s.address)} "${s.value ?? ''}"`);
    }
  }
  if (r.instructions?.length) {
    lines.push('INSTRUCTION MATCHES');
    for (const g of r.instructions) {
      lines.push(`  in ${g.function} @ ${fmtAddr(g.address)}`);
      for (const m of g.matches) lines.push(`    ${fmtAddr(m.address).padEnd(10)} ${m.text}${m.comment ? ' ; ' + m.comment : ''}`);
    }
  }
  if (r.javascript?.length) {
    lines.push('JAVASCRIPT');
    for (const j of r.javascript.slice(0, 30)) lines.push(`  ${j.kind}${j.line ? ':' + j.line : ''} ${JSON.stringify(j.item)}`);
  }
  if (lines.length <= 3) lines.push('No references found.');
  return lines.join('\n');
}

export function formatCompareText(ev) {
  const d = ev.normalized_result;
  const lines = [`REA Workbench ${VERSION} · ${ev.command}`, `left      ${d.left.path}`, `right     ${d.right.path}`, `identical ${d.diff.summary.identical}`, ''];
  const s = d.diff.summary;
  lines.push(`functions +${d.diff.functions.added.length} -${d.diff.functions.removed.length} ~${d.diff.functions.changed.length} · strings +${s.stringsAdded} -${s.stringsRemoved} · sections ~${s.sectionsChanged} · endpoints +${s.endpointsAdded} -${s.endpointsRemoved} · size ${s.sizeDelta >= 0 ? '+' : ''}${s.sizeDelta} B`);
  if (d.diff.functions.added.length) { lines.push('', 'ADDED FUNCTIONS'); for (const f of d.diff.functions.added) lines.push(`  ${fmtAddr(f.address).padEnd(10)} ${f.name}`); }
  if (d.diff.functions.removed.length) { lines.push('', 'REMOVED FUNCTIONS'); for (const f of d.diff.functions.removed) lines.push(`  ${fmtAddr(f.address).padEnd(10)} ${f.name}`); }
  if (d.diff.functions.changed.length) { lines.push('', 'CHANGED FUNCTIONS'); for (const f of d.diff.functions.changed) lines.push(`  ${fmtAddr(f.address).padEnd(10)} ${f.name}`); }
  if (d.diff.endpoints.added.length) { lines.push('', 'ADDED ENDPOINTS'); for (const e of d.diff.endpoints.added) lines.push('  + ' + e); }
  if (d.diff.endpoints.removed.length) { lines.push('', 'REMOVED ENDPOINTS'); for (const e of d.diff.endpoints.removed) lines.push('  - ' + e); }
  if (d.diff.strings.added.length) { lines.push('', 'ADDED STRINGS'); for (const x of d.diff.strings.added.slice(0, 20)) lines.push('  + ' + x.value); }
  if (d.diff.strings.removed.length) { lines.push('', 'REMOVED STRINGS'); for (const x of d.diff.strings.removed.slice(0, 20)) lines.push('  - ' + x.value); }
  return lines.join('\n');
}

export function formatArchiveText(ev) {
  const r = ev.normalized_result;
  const lines = [`REA Workbench ${VERSION} · ${ev.command} · ${ev.target.path}`];
  if (r.kind) lines.push(`kind ${r.kind} · ${r.member_count} members`);
  if (r.permissions?.length) lines.push('permissions ' + r.permissions.join(', '));
  if (r.abis?.length) lines.push('abis ' + r.abis.join(', '));
  if (r.signature_files?.length) lines.push('signatures ' + r.signature_files.join(', '));
  if (r.dex_files?.length) lines.push('dex ' + r.dex_files.join(', '));
  lines.push('');
  lines.push('MEMBERS');
  for (const m of r.members || []) lines.push(`  ${String(m.size).padStart(8)}  ${m.comp_size != null ? String(m.comp_size).padStart(8) : '        '}  ${m.name}`);
  return lines.join('\n');
}

export function formatHarText(ev) {
  const r = ev.normalized_result;
  const lines = [`REA Workbench ${VERSION} · analyze-har · ${ev.target.path}`, `${r.summary.requests} requests · ${r.summary.hosts} hosts · ${r.summary.failed} failed · ${r.summary.authCount} with auth · ${r.summary.corsWildcard} wildcard CORS`, ''];
  for (const e of r.entries) lines.push(`  #${String(e.index).padEnd(3)} ${String(e.status).padEnd(4)} ${e.method.padEnd(6)} ${e.host}  ${fmtBytes(e.resSize)}  ${e.mime}`);
  if (r.flags?.length) { lines.push('', 'FLAGS'); for (const f of r.flags) lines.push(`  [${f.severity}] ${f.title} — ${f.detail}`); }
  return lines.join('\n');
}

export function formatJsText(ev) {
  const r = ev.normalized_result;
  const lines = [`REA Workbench ${VERSION} · analyze-javascript-application · ${ev.target?.path || r.path}`, `${r.totals.files} files · ${r.totals.lines} lines · ${r.totals.functions} functions · ${r.totals.imports} imports · ${r.totals.ipc} IPC · ${r.totals.endpoints} endpoints · ${r.totals.secrets} secrets · ${r.totals.sinks} sinks`, ''];
  if (r.secrets.length) { lines.push('SECRETS'); for (const s of r.secrets) lines.push(`  ${s.source || ''}:${s.line}  ${s.name} = ${s.value}`); lines.push(''); }
  if (r.ipc.length) { lines.push('IPC'); for (const s of r.ipc.slice(0, 40)) lines.push(`  ${s.source || ''}:${s.line}  ${s.channel} (${s.action || ''})`); lines.push(''); }
  if (r.endpoints.length) { lines.push('ENDPOINTS'); for (const s of r.endpoints.slice(0, 40)) lines.push(`  ${s.source || ''}:${s.line}  ${s.url}`); lines.push(''); }
  if (r.sinks.length) { lines.push('SINKS'); for (const s of r.sinks.slice(0, 40)) lines.push(`  ${s.source || ''}:${s.line}  [${s.severity}] ${s.name} — ${s.snippet || ''}`); lines.push(''); }
  if (r.indicators?.length) { lines.push('SIGNALS'); for (const i of r.indicators) lines.push(`  [${i.severity}] ${i.title} — ${i.detail}`); }
  return lines.join('\n');
}
