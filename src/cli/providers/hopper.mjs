import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { CliError, fmtBytes } from '../core.mjs';
import { findOnPath, runTool, fileIdentity, providerEvidence } from './common.mjs';

const ID = 'hopper';
const NAME = 'Hopper';
const HERE = path.dirname(fileURLToPath(import.meta.url));
const SCRIPT = path.resolve(HERE, '..', '..', '..', 'providers', 'hopper', 'rea_hopper_export.py');

function candidatePaths() {
  const out = [];
  if (process.env.HOPPER_PATH) out.push(process.env.HOPPER_PATH);
  if (process.platform === 'darwin') {
    for (const v of ['v5', 'v4', 'v3']) {
      out.push(`/Applications/Hopper Disassembler ${v}.app/Contents/MacOS/hopper`);
    }
    out.push('/Applications/Hopper.app/Contents/MacOS/hopper');
  }
  const onPath = findOnPath(['hopper']);
  if (onPath) out.push(onPath);
  return out;
}

export function locate() {
  for (const p of candidatePaths()) {
    try { fs.accessSync(p, fs.constants.X_OK); if (fs.statSync(p).isFile()) return p; } catch { /* next */ }
  }
  return null;
}

export function version() { return null; }

export function doctor() {
  const bin = locate();
  const checks = [
    { name: 'binary', ok: !!bin, detail: bin || 'Hopper launcher not found — set HOPPER_PATH (macOS: /Applications/Hopper Disassembler v4.app/Contents/MacOS/hopper)' },
    { name: 'script', ok: fs.existsSync(SCRIPT), detail: SCRIPT },
    { name: 'python runtime', ok: true, detail: 'Hopper must have its Python runtime configured (HOPPER_PYTHON or application settings); `--python` executes the export script' },
    { name: 'license/display', ok: true, detail: 'A licensed Hopper session and a display/X server are required to run headless automation' },
  ];
  return { id: ID, name: NAME, available: !!bin && fs.existsSync(SCRIPT), version: version(), checks, remediation: bin && fs.existsSync(SCRIPT) ? null : 'Install Hopper (a licensed copy with Python scripting) and set HOPPER_PATH.' };
}

function runHopper(targetPath, command, query, opts = {}) {
  const bin = locate();
  if (!bin) throw new CliError('Hopper launcher not found. Set HOPPER_PATH to the Hopper executable.', 'provider_unavailable');
  if (!fs.existsSync(SCRIPT)) throw new CliError(`Hopper export script missing: ${SCRIPT}`, 'provider_unavailable');
  const identity = fileIdentity(targetPath);
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'rea-hopper-'));
  const copyPath = path.join(tmp, identity.name);
  fs.copyFileSync(identity.path, copyPath);
  const reqPath = path.join(tmp, 'request.json');
  const respPath = path.join(tmp, 'response.json');
  fs.writeFileSync(reqPath, JSON.stringify({ command, query: query == null ? '' : String(query) }));
  const timeoutMs = Number.isFinite(Number(opts.timeoutMs)) ? Number(opts.timeoutMs) : 180000;
  const pythonFlag = process.env.HOPPER_PYTHON_FLAG || '--python';
  const args = [pythonFlag, SCRIPT, copyPath];
  try {
    const res = runTool(bin, args, { timeoutMs, maxBuffer: 64 * 1024 * 1024, env: { REA_HOPPER_REQUEST: reqPath, REA_HOPPER_RESPONSE: respPath } });
    if (res.timedOut) throw new CliError(`Hopper timed out after ${timeoutMs} ms`, 'timeout');
    if (!fs.existsSync(respPath)) {
      const tail = ((res.stderr || '') + ' ' + (res.stdout || '')).split('\n').filter(Boolean).slice(-8).join(' | ').slice(0, 600);
      throw new CliError(`Hopper produced no response (exit ${res.status}). ${tail}`, 'provider_failed');
    }
    let resp;
    try { resp = JSON.parse(fs.readFileSync(respPath, 'utf8')); } catch (e) { throw new CliError(`Hopper response was not valid JSON: ${e.message}`, 'provider_failed'); }
    if (!resp.ok) throw new CliError(`Hopper: ${resp.error?.message || 'unknown error'}`, resp.error?.code || 'provider_failed');
    return { identity, data: resp.data };
  } finally {
    try { fs.rmSync(tmp, { recursive: true, force: true }); } catch { /* ignore */ }
  }
}

function providerMeta() { return { id: ID, name: NAME, version: version() }; }

export async function analyze(targetPath, opts = {}) {
  const { identity, data } = runHopper(targetPath, 'overview', '', opts);
  const fns = data.functions || [];
  const summary = {
    provider: ID, format: identity.format, format_label: identity.format_label,
    verdict: { headline: `Hopper analysis: ${data.function_count ?? fns.length} procedures`, summary: data.program || identity.name },
    counts: { functions: data.function_count ?? fns.length, segments: (data.segments || []).length },
    indicators: [], application_functions: fns.slice(0, 24),
  };
  const ev = providerEvidence({ command: opts.command || 'analyze', target: identity, provider: providerMeta(), params: { provider: ID }, summary, result: { provider: ID, ...data }, next: [`rea decompile ${identity.path} <function> --provider hopper --json`] });
  const lines = [
    `REA Workbench · ${ev.command} (provider: Hopper)`,
    `target    ${identity.path}`,
    `size      ${fmtBytes(identity.size)} · sha256 ${identity.hashes.sha256}`,
    `program   ${data.program || identity.name}${data.entry_point ? ' · entry ' + data.entry_point : ''}`,
    `counts    procedures ${data.function_count ?? '?'} · segments ${(data.segments || []).length}`,
    '',
    'PROCEDURES',
  ];
  for (const f of fns.slice(0, 60)) lines.push(`  ${String(f.address).padEnd(14)} ${f.name}`);
  return { evidence: ev, text: lines.join('\n') };
}

function formatFunction(identity, data, command, query, opts = {}) {
  const provider = providerMeta();
  const ev = providerEvidence({ command, target: identity, provider, params: { provider: ID, function: query }, summary: { provider: ID, format: identity.format, format_label: identity.format_label, indicators: [] }, result: { provider: ID, ...data } });
  const lines = [
    `REA Workbench · ${command} (provider: Hopper)`,
    `target    ${identity.path}`,
    `function  ${data.name} @ ${data.address}${data.argument_count != null ? ' · args ' + data.argument_count : ''} · ${(data.instructions || []).length} instructions`,
    `calls     ${(data.calls || []).length ? data.calls.join(', ') : 'none'}`,
    `callers   ${(data.callers || []).length ? data.callers.join(', ') : 'none'}`,
  ];
  if (opts.pseudocode) lines.push('', 'PSEUDOCODE (Hopper)', ...String(data.pseudocode || data.pseudocode_note || '(no pseudocode)').split('\n').map((l) => '  ' + l));
  if (opts.instructions) {
    lines.push('', 'INSTRUCTIONS');
    for (const i of data.instructions || []) lines.push(`  ${String(i.address).padEnd(14)} ${(i.mnemonic + ' ' + (i.operands || '')).trim()}`);
  }
  return { evidence: ev, text: lines.join('\n') };
}

export async function functionDossier(targetPath, query, opts = {}) {
  const { identity, data } = runHopper(targetPath, 'function', query, opts);
  return formatFunction(identity, data, opts.command || 'function', query, {});
}
export async function decompile(targetPath, query, opts = {}) {
  const { identity, data } = runHopper(targetPath, 'decompile', query, opts);
  return formatFunction(identity, data, 'decompile', query, { pseudocode: true });
}
export async function instructions(targetPath, query, opts = {}) {
  const { identity, data } = runHopper(targetPath, 'instructions', query, opts);
  return formatFunction(identity, data, 'instructions', query, { instructions: true });
}
export async function xrefs(targetPath, query, opts = {}) {
  const { identity, data } = runHopper(targetPath, 'xrefs', query, opts);
  const ev = providerEvidence({ command: 'xrefs', target: identity, provider: providerMeta(), params: { provider: ID, target: query }, summary: { provider: ID, format: identity.format, format_label: identity.format_label, indicators: [] }, result: { provider: ID, ...data } });
  const lines = [`REA Workbench · xrefs "${query}" (provider: Hopper)`, `target    ${identity.path}`, ''];
  if (data.function) lines.push(`function  ${data.function.name} @ ${data.function.address}`);
  if ((data.callers || []).length) { lines.push('CALLERS'); for (const c of data.callers) lines.push('  ' + c); }
  if ((data.references || []).length) { lines.push('REFERENCES'); for (const r of data.references.slice(0, 80)) lines.push('  ' + JSON.stringify(r)); }
  if (lines.length <= 4) lines.push('No references found.');
  return { evidence: ev, text: lines.join('\n') };
}
export async function search(targetPath, query, opts = {}) {
  const { identity, data } = runHopper(targetPath, 'search', query, opts);
  const ev = providerEvidence({ command: 'search', target: identity, provider: providerMeta(), params: { provider: ID, query }, summary: { provider: ID, format: identity.format, format_label: identity.format_label, indicators: [] }, result: { provider: ID, ...data } });
  const lines = [`REA Workbench · search "${query}" (provider: Hopper)`, `target    ${identity.path}`, ''];
  if ((data.functions || []).length) { lines.push('PROCEDURES'); for (const f of data.functions.slice(0, 60)) lines.push(`  ${String(f.address).padEnd(14)} ${f.name}`); }
  if ((data.strings || []).length) { lines.push('STRINGS'); for (const s of data.strings.slice(0, 60)) lines.push(`  ${s.address} ${JSON.stringify(s.value)}`); }
  if (lines.length <= 4) lines.push('No matches.');
  return { evidence: ev, text: lines.join('\n') };
}

export default { id: ID, name: NAME, description: 'Hopper Disassembler + decompiler via Python launcher', version, doctor, locate, analyze, function: functionDossier, decompile, instructions, xrefs, search, capabilities: ['analyze', 'function', 'decompile', 'instructions', 'xrefs', 'search'] };
