import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { CliError, fmtBytes } from '../core.mjs';
import { findOnPath, runTool, fileIdentity, providerEvidence } from './common.mjs';

const ID = 'ida';
const NAME = 'IDA Pro';
const HERE = path.dirname(fileURLToPath(import.meta.url));
const SCRIPT = path.resolve(HERE, '..', '..', '..', 'providers', 'ida', 'rea_ida_export.py');
let cachedVersion = null;

function candidates() {
  const exe = process.platform === 'win32' ? ['.exe'] : [''];
  const names = [];
  for (const base of ['idat64', 'idat', 'ida64', 'ida']) for (const ext of exe) names.push(base + ext);
  const roots = [];
  for (const env of ['IDA_INSTALL_DIR', 'IDA_PATH', 'IDADIR']) if (process.env[env]) roots.push(process.env[env]);
  roots.push('/opt/ida', '/opt/ida-pro', '/usr/local/ida', '/Applications/IDA Pro.app/Contents/MacOS');
  try {
    for (const d of ['/opt', path.join(os.homedir(), 'ida'), path.join(os.homedir(), 'Applications')]) {
      for (const n of fs.readdirSync(d).filter((n) => /^ida/i.test(n))) roots.push(path.join(d, n));
    }
  } catch { /* ignore */ }
  return { names, roots };
}

export function locate() {
  if (process.env.IDA_PATH && fs.existsSync(process.env.IDA_PATH)) return process.env.IDA_PATH;
  const { names, roots } = candidates();
  for (const root of roots) {
    for (const name of names) {
      const full = path.join(root, name);
      try { fs.accessSync(full, fs.constants.X_OK); if (fs.statSync(full).isFile()) return full; } catch { /* next */ }
    }
  }
  return findOnPath(names);
}

export function version() {
  return cachedVersion;
}

export function doctor() {
  const bin = locate();
  const checks = [
    { name: 'binary', ok: !!bin, detail: bin || 'IDA headless binary (idat/idat64) not found — set IDA_INSTALL_DIR or IDA_PATH' },
    { name: 'script', ok: fs.existsSync(SCRIPT), detail: SCRIPT },
    { name: 'hexrays', ok: true, detail: 'Hex-Rays availability is checked at decompile time (license and install dependent)' },
  ];
  return { id: ID, name: NAME, available: checks.every((c) => c.ok), version: version(), checks, remediation: checks.every((c) => c.ok) ? null : 'Install IDA Pro with a headless idat/idat64 binary and set IDA_INSTALL_DIR. Hex-Rays requires a valid decompiler license.' };
}

function runIda(targetPath, command, query, opts = {}) {
  const bin = locate();
  if (!bin) throw new CliError('IDA Pro headless binary not found. Set IDA_INSTALL_DIR or IDA_PATH.', 'provider_unavailable');
  if (!fs.existsSync(SCRIPT)) throw new CliError(`IDA export script missing: ${SCRIPT}`, 'provider_unavailable');
  const identity = fileIdentity(targetPath);
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'rea-ida-'));
  const copyPath = path.join(tmp, identity.name);
  fs.copyFileSync(identity.path, copyPath);
  const reqPath = path.join(tmp, 'request.json');
  const respPath = path.join(tmp, 'response.json');
  const logPath = path.join(tmp, 'ida.log');
  fs.writeFileSync(reqPath, JSON.stringify({ command, query: query == null ? '' : String(query) }));
  const timeoutMs = Number.isFinite(Number(opts.timeoutMs)) ? Number(opts.timeoutMs) : 600000;
  const args = ['-A', `-L${logPath}`, `-S${SCRIPT}`, copyPath];
  try {
    const res = runTool(bin, args, { timeoutMs, maxBuffer: 64 * 1024 * 1024, env: { REA_IDA_REQUEST: reqPath, REA_IDA_RESPONSE: respPath } });
    if (res.timedOut) throw new CliError(`IDA headless timed out after ${timeoutMs} ms`, 'timeout');
    if (!fs.existsSync(respPath)) {
      let logTail = '';
      try { logTail = fs.readFileSync(logPath, 'utf8').split('\n').slice(-8).join(' | '); } catch { /* ignore */ }
      const tail = ((res.stderr || '') + ' ' + (res.stdout || '') + ' ' + logTail).trim().slice(-600);
      throw new CliError(`IDA produced no response (exit ${res.status}). ${tail}`, 'provider_failed');
    }
    let resp;
    try { resp = JSON.parse(fs.readFileSync(respPath, 'utf8')); } catch (e) { throw new CliError(`IDA response was not valid JSON: ${e.message}`, 'provider_failed'); }
    if (!resp.ok) throw new CliError(`IDA: ${resp.error?.message || 'unknown error'}`, resp.error?.code || 'provider_failed');
    return { identity, data: resp.data };
  } finally {
    try { fs.rmSync(tmp, { recursive: true, force: true }); } catch { /* ignore */ }
  }
}

function providerMeta() { return { id: ID, name: NAME, version: version() }; }

function summarizeIda(identity, data) {
  const fns = data.functions || [];
  return {
    provider: ID, format: identity.format, format_label: identity.format_label,
    verdict: { headline: `IDA Pro analysis: ${data.function_count ?? fns.length} functions, ${(data.imports || []).length} imports`, summary: `${data.program || identity.name}` },
    counts: { functions: data.function_count ?? fns.length, imports: (data.imports || []).length },
    indicators: [], application_functions: fns.slice(0, 24),
  };
}

export async function analyze(targetPath, opts = {}) {
  const { identity, data } = runIda(targetPath, 'overview', '', opts);
  const provider = providerMeta();
  const summary = summarizeIda(identity, data);
  const result = { provider: ID, ...data };
  const ev = providerEvidence({ command: opts.command || 'analyze', target: identity, provider, params: { provider: ID }, summary, result, next: [`rea decompile ${identity.path} <function> --provider ida --json`] });
  const lines = [
    `REA Workbench · ${ev.command} (provider: IDA Pro)`,
    `target    ${identity.path}`,
    `size      ${fmtBytes(identity.size)} · sha256 ${identity.hashes.sha256}`,
    `program   ${data.program || identity.name} · image base ${data.image_base || '?'}`,
    `counts    functions ${data.function_count ?? '?'} · imports ${(data.imports || []).length}`,
    '',
    'FUNCTIONS',
  ];
  for (const f of (data.functions || []).slice(0, 50)) lines.push(`  ${String(f.address).padEnd(14)} ${String(f.size).padStart(6)} B  ${f.name}`);
  return { evidence: ev, text: lines.join('\n') };
}

function formatFunction(identity, data, command, query, opts = {}) {
  const provider = providerMeta();
  const result = { provider: ID, ...data };
  const ev = providerEvidence({ command, target: identity, provider, params: { provider: ID, function: query }, summary: { provider: ID, format: identity.format, format_label: identity.format_label, indicators: [] }, result });
  const lines = [
    `REA Workbench · ${command} (provider: IDA Pro)`,
    `target    ${identity.path}`,
    `function  ${data.name} @ ${data.address} · ${data.size} bytes`,
    `calls     ${(data.calls || []).length ? data.calls.join(', ') : 'none'}`,
    `callers   ${(data.callers || []).length ? data.callers.join(', ') : 'none'}`,
  ];
  if (opts.pseudocode) lines.push('', 'PSEUDOCODE (Hex-Rays)', ...String(data.pseudocode || data.pseudocode_note || '(no pseudocode)').split('\n').map((l) => '  ' + l));
  if (opts.instructions) {
    lines.push('', 'INSTRUCTIONS');
    for (const i of data.instructions || []) lines.push(`  ${String(i.address).padEnd(14)} ${(i.bytes || '').padEnd(10)} ${(i.mnemonic + ' ' + (i.operands || '')).trim().padEnd(34)}${i.comment ? ' ; ' + i.comment : ''}`);
  }
  return { evidence: ev, text: lines.join('\n') };
}

export async function functionDossier(targetPath, query, opts = {}) {
  const { identity, data } = runIda(targetPath, 'function', query, opts);
  return formatFunction(identity, data, opts.command || 'function', query, {});
}
export async function decompile(targetPath, query, opts = {}) {
  const { identity, data } = runIda(targetPath, 'decompile', query, opts);
  return formatFunction(identity, data, 'decompile', query, { pseudocode: true });
}
export async function instructions(targetPath, query, opts = {}) {
  const { identity, data } = runIda(targetPath, 'instructions', query, opts);
  return formatFunction(identity, data, 'instructions', query, { instructions: true });
}
export async function xrefs(targetPath, query, opts = {}) {
  const { identity, data } = runIda(targetPath, 'xrefs', query, opts);
  const ev = providerEvidence({ command: 'xrefs', target: identity, provider: providerMeta(), params: { provider: ID, target: query }, summary: { provider: ID, format: identity.format, format_label: identity.format_label, indicators: [] }, result: { provider: ID, ...data } });
  const lines = [`REA Workbench · xrefs "${query}" (provider: IDA Pro)`, `target    ${identity.path}`, ''];
  if (data.function) lines.push(`function  ${data.function.name} @ ${data.function.address}`);
  if ((data.callers || []).length) { lines.push('CALLERS'); for (const c of data.callers) lines.push('  ' + c); }
  for (const key of ['references_to_entry', 'references_to']) if ((data[key] || []).length) { lines.push(key.toUpperCase()); for (const r of data[key].slice(0, 80)) lines.push(`  ${r.type} @ ${r.from}${r.function ? ' in ' + r.function : ''} -> ${r.to}`); }
  if ((data.matching_strings || []).length) { lines.push('MATCHING STRINGS'); for (const s of data.matching_strings.slice(0, 30)) lines.push(`  ${s.address} ${JSON.stringify(s.value)} (${(s.references || []).length} refs)`); }
  if (lines.length <= 4) lines.push('No references found.');
  return { evidence: ev, text: lines.join('\n') };
}
export async function search(targetPath, query, opts = {}) {
  const { identity, data } = runIda(targetPath, 'search', query, opts);
  const ev = providerEvidence({ command: 'search', target: identity, provider: providerMeta(), params: { provider: ID, query }, summary: { provider: ID, format: identity.format, format_label: identity.format_label, indicators: [] }, result: { provider: ID, ...data } });
  const lines = [`REA Workbench · search "${query}" (provider: IDA Pro)`, `target    ${identity.path}`, ''];
  if ((data.functions || []).length) { lines.push('FUNCTIONS'); for (const f of data.functions.slice(0, 60)) lines.push(`  ${String(f.address).padEnd(14)} ${f.name}`); }
  if ((data.imports || []).length) { lines.push('IMPORTS'); for (const i of data.imports.slice(0, 60)) lines.push(`  ${i.module ? i.module + '!' : ''}${i.name}`); }
  if ((data.strings || []).length) { lines.push('STRINGS'); for (const s of data.strings.slice(0, 60)) lines.push(`  ${s.address} ${JSON.stringify(s.value)}`); }
  if (lines.length <= 4) lines.push('No matches.');
  return { evidence: ev, text: lines.join('\n') };
}

export default { id: ID, name: NAME, description: 'IDA Pro headless + Hex-Rays decompiler', version, doctor, locate, analyze, function: functionDossier, decompile, instructions, xrefs, search, capabilities: ['analyze', 'function', 'decompile', 'instructions', 'xrefs', 'search'] };
