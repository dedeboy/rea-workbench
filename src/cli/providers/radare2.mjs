import { CliError, fmtAddr, fmtBytes } from '../core.mjs';
import { findOnPath, runTool, fileIdentity, providerEvidence } from './common.mjs';

const ID = 'radare2';
const NAME = 'radare2';
let cachedVersion = null;

export function locate() {
  const explicit = process.env.R2_PATH || process.env.RADARE2_PATH;
  if (explicit) return findOnPath([explicit, 'radare2', 'r2']) || explicit;
  return findOnPath(['radare2', 'r2']);
}

export function version() {
  if (cachedVersion) return cachedVersion;
  const bin = locate();
  if (!bin) return null;
  const res = runTool(bin, ['-v'], { timeoutMs: 10000 });
  const m = (res.stdout || '').match(/radare2\s+([0-9][0-9A-Za-z.+-]*)/);
  cachedVersion = m ? m[1] : 'unknown';
  return cachedVersion;
}

export function doctor() {
  const bin = locate();
  const checks = [];
  checks.push({ name: 'binary', ok: !!bin, detail: bin || 'radare2 not found on PATH (set R2_PATH)' });
  if (bin) {
    const res = runTool(bin, ['-v'], { timeoutMs: 10000 });
    checks.push({ name: 'runs', ok: res.status === 0, detail: (res.stdout || res.stderr || '').split('\n')[0].slice(0, 120) });
    const decomp = runTool(bin, ['-q', '-c', 'pdc', '-'], { timeoutMs: 10000, input: '' });
    checks.push({ name: 'pdc decompiler', ok: !/Command .* not .*exist|Unknown command/i.test((decomp.stdout || '') + (decomp.stderr || '')), detail: 'pdc pseudo-C decompiler command' });
  }
  return { id: ID, name: NAME, available: checks.every((c) => c.ok), checks, version: version() };
}

function runR2(targetPath, command, opts = {}) {
  const bin = locate();
  if (!bin) throw new CliError('radare2 binary not found. Install radare2 or set R2_PATH.', 'provider_unavailable');
  const args = ['-e', 'scr.color=false', '-e', 'scr.interactive=false', '-e', 'bin.relocs.apply=true', '-e', 'anal.timeout=180', '-q', '-c', command, targetPath];
  const res = runTool(bin, args, { timeoutMs: opts.timeoutMs || 180000, maxBuffer: 128 * 1024 * 1024 });
  if (res.timedOut) throw new CliError(`radare2 timed out after ${opts.timeoutMs || 180000} ms`, 'timeout');
  if (res.status !== 0) {
    throw new CliError(`radare2 failed (exit ${res.status}): ${(res.stderr || res.stdout || '').split('\n').filter(Boolean).slice(0, 3).join(' | ').slice(0, 400)}`, 'provider_failed');
  }
  return res.stdout;
}

function extractSections(stdout, names) {
  const out = {};
  const lines = stdout.split(/\r?\n/);
  let current = null;
  const buffer = {};
  for (const line of lines) {
    if (names.includes(line.trim())) {
      current = line.trim();
      buffer[current] = [];
      continue;
    }
    if (current) buffer[current].push(line);
  }
  for (const name of names) out[name] = (buffer[name] || []).join('\n').trim();
  return out;
}

function parseJson(text, what) {
  const trimmed = (text || '').trim();
  if (!trimmed) return null;
  try { return JSON.parse(trimmed); } catch (e) {
    throw new CliError(`radare2 returned invalid JSON for ${what}: ${e.message}`, 'provider_failed');
  }
}

function runMarked(targetPath, entries, opts = {}) {
  const marks = entries.map((e, i) => `REA_MARK_${i}_${e.name}`);
  const command = 'aaa; ' + entries.map((e, i) => `?e ${marks[i]}; ${e.cmd}`).join('; ');
  const stdout = runR2(targetPath, command, opts);
  const sections = extractSections(stdout, marks);
  const out = {};
  entries.forEach((e, i) => { out[e.name] = sections[marks[i]]; });
  return out;
}

function overview(targetPath, opts = {}) {
  const identity = fileIdentity(targetPath);
  const raw = runMarked(targetPath, [
    { name: 'funcs', cmd: 'aflj' },
    { name: 'imports', cmd: 'iij' },
    { name: 'exports', cmd: 'iej' },
    { name: 'sections', cmd: 'iSj' },
    { name: 'info', cmd: 'iIj' },
    { name: 'strings', cmd: 'izj' },
  ], opts);
  const functions = parseJson(raw.funcs, 'functions') || [];
  const imports = parseJson(raw.imports, 'imports') || [];
  const exports = parseJson(raw.exports, 'exports') || [];
  const sections = parseJson(raw.sections, 'sections') || [];
  const info = parseJson(raw.info, 'info') || {};
  const strings = parseJson(raw.strings, 'strings') || [];
  const appFunctions = functions.filter((f) => !/^(sym\.imp\.|sub\.|entry|reloc\.)/.test(f.name) && !/^sym\.imp\./.test(f.name));
  const result = {
    provider: ID,
    arch: info.machine || info.arch || null,
    bits: info.bits || null,
    endian: info.endian || null,
    binary_type: info.class || info.bintype || null,
    entry: functions.find((f) => /(^|\.)main$/.test(f.name))?.addr ?? null,
    function_count: functions.length,
    application_function_count: appFunctions.length,
    functions: functions.map((f) => ({ name: f.name, address: f.addr ?? f.offset, size: f.size ?? f.realsz ?? 0, nbbs: f.nbbs ?? null, signature: f.signature || null })),
    imports: imports.map((i) => ({ name: i.name, type: i.type, plt: i.plt ?? null })),
    exports: exports.map((e) => ({ name: e.name, address: e.vaddr ?? e.offset ?? null, type: e.type })),
    sections: sections.map((s) => ({ name: s.name, address: s.vaddr ?? null, size: s.vsize ?? s.size ?? null, paddr: s.paddr ?? null, psize: s.psize ?? null, flags: s.flags || null })),
    strings_count: strings.length,
    strings_sample: strings.slice(0, 100).map((s) => ({ value: s.string, vaddr: s.vaddr ?? null, paddr: s.paddr ?? null, section: s.section || null })),
    decompiler: 'radare2 pdc',
  };
  return { identity, result };
}

function functionsOf(targetPath, opts = {}) {
  const raw = runR2(targetPath, 'aaa; aflj', opts);
  return parseJson(raw, 'functions') || [];
}

function resolveFunction(functions, query) {
  const q = String(query || '').trim();
  if (!q) return null;
  const lower = q.toLowerCase();
  const hex = q.match(/^0x([0-9a-f]+)$/i);
  if (hex) {
    const addr = parseInt(hex[1], 16);
    return functions.find((f) => f.addr === addr) || functions.find((f) => addr >= f.addr && addr < f.addr + Math.max(f.size || 0, f.realsz || 0)) || null;
  }
  const names = (f) => [f.name, f.name.replace(/^sym\./, ''), f.name.replace(/^sym\.imp\./, '')].map((x) => x.toLowerCase());
  return functions.find((f) => names(f).includes(lower))
    || functions.find((f) => names(f).some((n) => n.endsWith('.' + lower) || n.includes(lower)))
    || functions.find((f) => f.name.toLowerCase().includes(lower))
    || null;
}

function callTargetsFromOps(ops) {
  const calls = [];
  for (const op of ops || []) {
    const dis = op.opcode || op.disasm || '';
    const m = dis.match(/^(?:bl|call|blx|blr|jal|jmp)\s+(.+)$/i);
    if (m) calls.push(m[1].trim());
  }
  return Array.from(new Set(calls));
}

export async function analyze(targetPath, opts = {}) {
  const { identity, result } = overview(targetPath, opts);
  const summary = {
    provider: ID, format: identity.format, format_label: identity.format_label,
    arch: result.arch, bits: result.bits, endian: result.endian, entry: result.entry,
    verdict: { headline: `radare2 overview: ${result.application_function_count} application functions, ${result.imports.length} imports`, summary: `${result.sections.length} sections · ${result.strings_count} strings · ${infoText(result)}` },
    counts: { sections: result.sections.length, functions: result.application_function_count, symbols: result.functions.length, imports: result.imports.length, strings: result.strings_count },
    indicators: [],
    application_functions: result.functions.filter((f) => !/^sym\.imp\./.test(f.name)).slice(0, 20),
  };
  const provider = { id: ID, name: NAME, version: version() };
  const ev = providerEvidence({ command: opts.command || 'analyze', target: identity, provider, params: { provider: ID }, summary, result, next: [`rea decompile ${identity.path} <function> --provider radare2 --json`] });
  const lines = [
    `REA Workbench · ${ev.command} (provider: radare2${provider.version ? ' ' + provider.version : ''})`,
    `target    ${identity.path}`,
    `format    ${identity.format_label}`,
    `size      ${fmtBytes(identity.size)} · sha256 ${identity.hashes.sha256}`,
    `arch      ${result.arch || 'unknown'} · ${result.bits || '?'}-bit · ${result.endian || '?'} · ${result.binary_type || ''}`,
    `counts    functions ${result.function_count} (app ${result.application_function_count}) · imports ${result.imports.length} · exports ${result.exports.length} · sections ${result.sections.length} · strings ${result.strings_count}`,
    `decompiler radare2 pdc`,
    '',
    'APPLICATION FUNCTIONS',
  ];
  for (const f of result.functions.filter((f) => !/^sym\.imp\./.test(f.name)).slice(0, 30)) {
    lines.push(`  ${fmtAddr(f.address).padEnd(10)} ${String(f.size).padStart(5)} B  ${f.name}${f.signature ? '  ' + f.signature : ''}`);
  }
  return { evidence: ev, text: lines.join('\n') };
}
function infoText(r) { return `${r.function_count} total functions`; }

export async function functionDossier(targetPath, query, opts = {}) {
  const functions = functionsOf(targetPath, opts);
  const fn = resolveFunction(functions, query);
  if (!fn) throw new CliError(`radare2: function not found: ${query}`, 'not_found');
  const raw = runMarked(targetPath, [
    { name: 'pdc', cmd: `s ${fn.addr}; pdc` },
    { name: 'pdf', cmd: `s ${fn.addr}; pdfj` },
    { name: 'axt', cmd: `s ${fn.addr}; axtj` },
  ], opts);
  const pdf = parseJson(raw.pdf, 'pdf') || {};
  const axt = parseJson(raw.axt, 'axt') || [];
  const ops = (pdf.ops || []).map((o) => ({ address: o.addr, bytes: o.bytes || '', mnemonic: (o.opcode || o.disasm || '').split(/\s+/)[0] || '', operands: (o.opcode || o.disasm || '').split(/\s+/).slice(1).join(' '), comment: o.comment || undefined }));
  const callers = Array.from(new Set(axt.filter((r) => r.type === 'CALL').map((r) => r.fcn_name || r.flag || (r.from != null ? fmtAddr(r.from) : '?'))));
  const addrToName = new Map(functions.map((f) => [f.addr, f.name]));
  const calls = callTargetsFromOps(pdf.ops || []).map((c) => {
    const m = String(c).match(/^0x([0-9a-f]+)$/i);
    return m ? (addrToName.get(parseInt(m[1], 16)) || c) : c;
  });
  const dossier = {
    provider: ID, name: fn.name, address: fn.addr, size: fn.size ?? fn.realsz ?? 0,
    runtime: /^sym\.imp\./.test(fn.name), instruction_count: ops.length,
    calls, callers, string_references: [],
    pseudocode: (raw.pdc || '').trim() || null,
    instructions: ops,
  };
  const identity = fileIdentity(targetPath);
  const provider = { id: ID, name: NAME, version: version() };
  const ev = providerEvidence({ command: opts.command || 'function', target: identity, provider, params: { provider: ID, function: query }, summary: { provider: ID, format: identity.format, format_label: identity.format_label, indicators: [] }, result: dossier });
  ev.next = [`rea decompile ${identity.path} ${fn.name} --provider radare2 --json`, `rea instructions ${identity.path} ${fn.name} --provider radare2 --json`];
  const lines = [
    `REA Workbench · ${ev.command} (provider: radare2${provider.version ? ' ' + provider.version : ''})`,
    `target    ${identity.path}`,
    `function  ${fn.name} @ ${fmtAddr(fn.addr)} · ${dossier.size} bytes · ${ops.length} instructions`,
    `calls     ${calls.length ? calls.join(', ') : 'none'}`,
    `callers   ${callers.length ? callers.join(', ') : 'none'}`,
    '',
    'PSEUDOCODE (radare2 pdc; verify against disassembly)',
    ...String(dossier.pseudocode || '(no pseudocode)').split('\n').map((l) => '  ' + l),
  ];
  return { evidence: ev, text: lines.join('\n') };
}

export async function decompile(targetPath, query, opts = {}) {
  return functionDossier(targetPath, query, { ...opts, command: 'decompile' });
}

export async function instructions(targetPath, query, opts = {}) {
  const functions = functionsOf(targetPath, opts);
  const fn = resolveFunction(functions, query);
  if (!fn) throw new CliError(`radare2: function not found: ${query}`, 'not_found');
  const pdf = parseJson(runR2(targetPath, `aaa; s ${fn.addr}; pdfj`, opts), 'pdf') || {};
  const ops = (pdf.ops || []).map((o) => ({ address: o.addr, bytes: o.bytes || '', mnemonic: (o.opcode || o.disasm || '').split(/\s+/)[0] || '', operands: (o.opcode || o.disasm || '').split(/\s+/).slice(1).join(' '), comment: o.comment || undefined }));
  const result = { provider: ID, name: fn.name, address: fn.addr, size: fn.size || 0, instructions: ops };
  const identity = fileIdentity(targetPath);
  const provider = { id: ID, name: NAME, version: version() };
  const ev = providerEvidence({ command: 'instructions', target: identity, provider, params: { provider: ID, function: query }, summary: { provider: ID, format: identity.format, format_label: identity.format_label, indicators: [] }, result });
  const lines = [`REA Workbench · instructions (provider: radare2${provider.version ? ' ' + provider.version : ''})`, `target    ${identity.path}`, `function  ${fn.name} @ ${fmtAddr(fn.addr)} · ${ops.length} instructions`, '', 'INSTRUCTIONS'];
  for (const i of ops) lines.push(`  ${fmtAddr(i.address).padEnd(10)} ${(i.bytes || '').padEnd(12)} ${(i.mnemonic + ' ' + (i.operands || '')).trim()}`);
  return { evidence: ev, text: lines.join('\n') };
}

export async function xrefs(targetPath, query, opts = {}) {
  const functions = functionsOf(targetPath, opts);
  const fn = resolveFunction(functions, query);
  const result = { provider: ID, query, function_callers: [], references: [], strings: [] };
  if (fn) {
    result.function = { name: fn.name, address: fn.addr };
    const axt = parseJson(runR2(targetPath, `aaa; s ${fn.addr}; axtj`, opts), 'axt') || [];
    result.references = axt;
    result.function_callers = Array.from(new Set(axt.filter((r) => r.type === 'CALL').map((r) => r.fcn_name || r.flag || '?')));
  }
  const strings = parseJson(runR2(targetPath, 'izj', opts), 'strings') || [];
  result.strings = strings.filter((s) => String(s.string || '').toLowerCase().includes(String(query).toLowerCase())).slice(0, 100);
  const identity = fileIdentity(targetPath);
  const provider = { id: ID, name: NAME, version: version() };
  const ev = providerEvidence({ command: 'xrefs', target: identity, provider, params: { provider: ID, target: query }, summary: { provider: ID, format: identity.format, format_label: identity.format_label, indicators: [] }, result });
  const lines = [`REA Workbench · xrefs "${query}" (provider: radare2${provider.version ? ' ' + provider.version : ''})`, `target    ${identity.path}`, ''];
  if (result.function) lines.push(`function  ${result.function.name} @ ${fmtAddr(result.function.address)}`);
  if (result.function_callers.length) { lines.push('CALLED BY'); for (const c of result.function_callers) lines.push('  ' + c); }
  if (result.references.length) { lines.push('REFERENCES'); for (const r of result.references.slice(0, 60)) lines.push(`  ${r.type || '?'} @ ${fmtAddr(r.from)} in ${r.fcn_name || '?'} -> ${r.opcode || ''}`); }
  if (result.strings.length) { lines.push('STRINGS'); for (const s of result.strings) lines.push(`  ${fmtAddr(s.vaddr)} ${s.string}`); }
  if (lines.length <= 4) lines.push('No references found.');
  return { evidence: ev, text: lines.join('\n') };
}

export async function search(targetPath, query, opts = {}) {
  const q = String(query || '').toLowerCase();
  const functions = functionsOf(targetPath, opts);
  const raw = runMarked(targetPath, [{ name: 'strings', cmd: 'izj' }, { name: 'imports', cmd: 'iij' }], opts);
  const strings = parseJson(raw.strings, 'strings') || [];
  const imports = parseJson(raw.imports, 'imports') || [];
  const result = {
    provider: ID, query,
    functions: functions.filter((f) => f.name.toLowerCase().includes(q)).map((f) => ({ name: f.name, address: f.addr, size: f.size })),
    imports: imports.filter((i) => String(i.name || '').toLowerCase().includes(q)),
    strings: strings.filter((s) => String(s.string || '').toLowerCase().includes(q)).slice(0, 100).map((s) => ({ value: s.string, vaddr: s.vaddr, paddr: s.paddr })),
  };
  const identity = fileIdentity(targetPath);
  const provider = { id: ID, name: NAME, version: version() };
  const ev = providerEvidence({ command: 'search', target: identity, provider, params: { provider: ID, query }, summary: { provider: ID, format: identity.format, format_label: identity.format_label, indicators: [] }, result });
  const lines = [`REA Workbench · search "${query}" (provider: radare2${provider.version ? ' ' + provider.version : ''})`, `target    ${identity.path}`, ''];
  if (result.functions.length) { lines.push('FUNCTIONS'); for (const f of result.functions) lines.push(`  ${fmtAddr(f.address).padEnd(10)} ${f.name}`); }
  if (result.imports.length) { lines.push('IMPORTS'); for (const i of result.imports) lines.push(`  ${i.name}`); }
  if (result.strings.length) { lines.push('STRINGS'); for (const s of result.strings) lines.push(`  ${fmtAddr(s.vaddr).padEnd(10)} ${s.value}`); }
  if (lines.length <= 4) lines.push('No matches.');
  return { evidence: ev, text: lines.join('\n') };
}

export default {
  id: ID, name: NAME, description: 'radare2 analysis + pdc pseudo-C decompiler', locate, version, doctor,
  capabilities: ['analyze', 'function', 'decompile', 'instructions', 'xrefs', 'search'],
  analyze, function: functionDossier, decompile, instructions, xrefs, search,
};
