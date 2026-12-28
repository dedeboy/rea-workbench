import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { CliError, fmtAddr, fmtBytes } from '../core.mjs';
import { findOnPath, runTool, fileIdentity, providerEvidence } from './common.mjs';

const ID = 'ghidra';
const NAME = 'Ghidra';
const HERE = path.dirname(fileURLToPath(import.meta.url));
const SCRIPT_DIR = path.resolve(HERE, '..', '..', '..', 'providers', 'ghidra', 'ghidra_scripts');
let cached = null;

function installDir() {
  const env = process.env.GHIDRA_INSTALL_DIR || process.env.GHIDRA_HOME || process.env.GHIDRA_PATH;
  if (env) return path.resolve(env);
  const candidates = ['/opt/ghidra', '/usr/local/ghidra', '/opt/ghidra_12.2_PUBLIC'];
  for (const c of candidates) if (fs.existsSync(path.join(c, 'support', 'analyzeHeadless'))) return c;
  try {
    for (const name of fs.readdirSync('/opt').filter((n) => /^ghidra/i.test(n)).sort().reverse()) {
      const full = path.join('/opt', name);
      if (fs.existsSync(path.join(full, 'support', 'analyzeHeadless'))) return full;
    }
  } catch { /* ignore */ }
  const onPath = findOnPath(['analyzeHeadless']);
  if (onPath) return path.dirname(path.dirname(onPath));
  return null;
}

function ghidraMeta(dir) {
  if (!dir) return { version: null, javaMin: null, javaMax: null };
  let props = {};
  try {
    const text = fs.readFileSync(path.join(dir, 'Ghidra', 'application.properties'), 'utf8');
    for (const line of text.split(/\r?\n/)) {
      const m = line.match(/^([^#=]+)=(.*)$/);
      if (m) props[m[1].trim()] = m[2].trim();
    }
  } catch { /* ignore */ }
  return {
    version: props['application.version'] || null,
    javaMin: props['application.java.min'] ? parseInt(props['application.java.min'], 10) : null,
    javaMax: props['application.java.max'] ? parseInt(props['application.java.max'], 10) : null,
  };
}

function javaInfo() {
  const javaBin = process.env.JAVA_HOME ? path.join(process.env.JAVA_HOME, 'bin', process.platform === 'win32' ? 'java.exe' : 'java') : findOnPath(['java', 'java.exe']);
  if (!javaBin || !fs.existsSync(javaBin)) return { bin: javaBin, version: null, detail: 'java not found (set JAVA_HOME)' };
  const res = runTool(javaBin, ['-version'], { timeoutMs: 10000 });
  const text = (res.stderr || '') + (res.stdout || '');
  const m = text.match(/version "([^"]+)"/) || text.match(/openjdk\s+([0-9][^\s]*)/);
  let major = null;
  if (m) {
    const parts = m[1].split(/[._+-]/);
    major = parseInt(parts[0], 10);
    if (major === 1 && parts[1]) major = parseInt(parts[1], 10);
  }
  return { bin: javaBin, version: m ? m[1] : null, major, detail: text.split('\n')[0] };
}

function nativeSupport(dir) {
  if (!dir) return { ok: false, detail: 'Ghidra install not found' };
  const osDir = path.join(dir, 'Ghidra', 'Features', 'Decompiler', 'os');
  const plat = process.platform === 'win32' ? 'win' : process.platform === 'darwin' ? 'mac' : 'linux';
  const arch = process.arch === 'x64' ? 'x86_64' : process.arch === 'arm64' ? 'arm64' : process.arch;
  const key = `${plat}_${arch}`;
  let dirs = [];
  try { dirs = fs.readdirSync(osDir); } catch { /* ignore */ }
  const exact = dirs.includes(key);
  const x86 = dirs.includes(`${plat}_x86_64`);
  if (exact) return { ok: true, detail: `native decompiler ${key} present` };
  if (plat === 'linux' && arch === 'arm64' && x86) {
    const qemu = findOnPath(['qemu-x86_64', 'qemu-x86_64-static']);
    return { ok: !!qemu, detail: qemu ? `no ${key} build; x86_64 decompiler with ${qemu}` : `Ghidra ships only linux_x86_64 decompiler here; this host is linux_arm64 (install qemu-x86_64 or an arm64 Ghidra build)` };
  }
  return { ok: false, detail: `no native decompiler for ${key} (available: ${dirs.join(', ') || 'none'})` };
}

export function inspect() {
  const dir = installDir();
  const headless = dir ? path.join(dir, 'support', process.platform === 'win32' ? 'analyzeHeadless.bat' : 'analyzeHeadless') : null;
  const meta = ghidraMeta(dir);
  const java = javaInfo();
  const nativeDec = nativeSupport(dir);
  const checks = [
    { name: 'install', ok: !!dir && !!headless && fs.existsSync(headless), detail: dir || 'set GHIDRA_INSTALL_DIR to a Ghidra installation root (contains support/analyzeHeadless)' },
    { name: 'script', ok: fs.existsSync(path.join(SCRIPT_DIR, 'ReaExport.java')), detail: path.join(SCRIPT_DIR, 'ReaExport.java') },
    { name: 'java', ok: !!java.bin && java.major != null && (meta.javaMin == null || java.major >= meta.javaMin) && (meta.javaMax == null || java.major <= meta.javaMax), detail: java.detail + (meta.javaMin != null ? ` · Ghidra needs Java ${meta.javaMin}${meta.javaMax ? '–' + meta.javaMax : '+'}` : '') },
    { name: 'native decompiler', ok: nativeDec.ok, detail: nativeDec.detail },
  ];
  return { dir, headless, meta, java, checks };
}

export function version() {
  try { return ghidraMeta(installDir()).version; } catch { return null; }
}

export function doctor() {
  const info = inspect();
  const available = info.checks.every((c) => c.ok);
  return {
    id: ID, name: NAME, available, version: info.meta.version,
    install_dir: info.dir, java: info.java.version,
    checks: info.checks,
    remediation: available ? null : 'Install Ghidra (set GHIDRA_INSTALL_DIR), a compatible JDK, and a native decompiler for this platform. See README.md (Providers).',
  };
}

export function capabilities() { return ['analyze', 'function', 'decompile', 'instructions', 'xrefs', 'search']; }

function runGhidra(targetPath, command, query, opts = {}) {
  const info = inspect();
  const missing = info.checks.filter((c) => !c.ok);
  if (missing.length) {
    const detail = missing.map((c) => `${c.name}: ${c.detail}`).join('; ');
    throw new CliError(`Ghidra provider is not ready — ${detail}`, 'provider_unavailable');
  }
  const identity = fileIdentity(targetPath);
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'rea-ghidra-'));
  const projectDir = path.join(tmp, 'project');
  fs.mkdirSync(projectDir, { recursive: true });
  const reqPath = path.join(tmp, 'request.json');
  const respPath = path.join(tmp, 'response.json');
  fs.writeFileSync(reqPath, JSON.stringify({ command, query: query == null ? '' : String(query) }));
  const timeoutMs = Number.isFinite(Number(opts.timeoutMs)) ? Number(opts.timeoutMs) : 600000;
  const projectName = `REAProject${process.pid}`;
  const args = [
    projectDir, projectName,
    '-import', identity.path,
    '-scriptPath', SCRIPT_DIR,
    '-postScript', 'ReaExport.java', reqPath, respPath,
    '-deleteProject',
    '-analysisTimeoutPerFile', '300',
  ];
  try {
    const res = runTool(info.headless, args, { timeoutMs, maxBuffer: 64 * 1024 * 1024 });
    if (res.timedOut) throw new CliError(`Ghidra headless timed out after ${timeoutMs} ms`, 'timeout');
    if (!fs.existsSync(respPath)) {
      const tail = ((res.stderr || '') + '\n' + (res.stdout || '')).split('\n').filter(Boolean).slice(-8).join(' | ').slice(0, 600);
      throw new CliError(`Ghidra headless produced no response (exit ${res.status}): ${tail}`, 'provider_failed');
    }
    let resp;
    try { resp = JSON.parse(fs.readFileSync(respPath, 'utf8')); } catch (e) { throw new CliError(`Ghidra response was not valid JSON: ${e.message}`, 'provider_failed'); }
    if (!resp.ok) throw new CliError(`Ghidra: ${resp.error?.message || 'unknown error'}`, resp.error?.code || 'provider_failed');
    return { identity, data: resp.data, logs: (res.stdout || '').slice(-2000) };
  } finally {
    try { fs.rmSync(tmp, { recursive: true, force: true }); } catch { /* ignore */ }
  }
}

function providerMeta() { return { id: ID, name: NAME, version: version() }; }

function summarizeGhidra(identity, data) {
  const fns = data.functions || [];
  const appFns = fns.filter((f) => !/^(thunk_FUN_|FUN_|_|__)/.test(f.name) || /^(FUN_|_)main$/.test(f.name));
  return {
    provider: ID,
    format: identity.format, format_label: identity.format_label,
    arch: data.language || null, entry: data.entry_point || null,
    verdict: { headline: `Ghidra analysis: ${data.function_count ?? fns.length} functions, ${(data.imports || []).length} imports`, summary: `${data.program || identity.name} · ${data.language || ''} · ${data.memory_blocks?.length || 0} memory blocks` },
    counts: { functions: data.function_count ?? fns.length, application_functions: appFns.length, imports: (data.imports || []).length, memory_blocks: (data.memory_blocks || []).length },
    indicators: [],
    application_functions: appFns.slice(0, 24),
  };
}

export async function analyze(targetPath, opts = {}) {
  const { identity, data } = runGhidra(targetPath, 'overview', '', opts);
  const provider = providerMeta();
  const summary = summarizeGhidra(identity, data);
  const result = { provider: ID, ...data };
  const ev = providerEvidence({ command: opts.command || 'analyze', target: identity, provider, params: { provider: ID }, summary, result, next: [`rea decompile ${identity.path} <function> --provider ghidra --json`, `rea function ${identity.path} <function> --provider ghidra --json`] });
  const lines = [
    `REA Workbench · ${ev.command} (provider: Ghidra${provider.version ? ' ' + provider.version : ''})`,
    `target    ${identity.path}`,
    `size      ${fmtBytes(identity.size)} · sha256 ${identity.hashes.sha256}`,
    `program   ${data.program || identity.name} · ${data.language || '?'} · ${data.executable_format || ''}`,
    `entry     ${data.entry_point || 'unknown'} · image base ${data.image_base || 'unknown'}`,
    `counts    functions ${data.function_count ?? '?'} · imports ${(data.imports || []).length} · memory blocks ${(data.memory_blocks || []).length}`,
    '',
    'FUNCTIONS',
  ];
  for (const f of (data.functions || []).filter((f) => !/^(thunk_)?FUN_[0-9a-f]+$/.test(f.name)).slice(0, 40)) lines.push(`  ${String(f.address).padEnd(14)} ${String(f.size).padStart(6)} B  ${f.name}`);
  return { evidence: ev, text: lines.join('\n') };
}

function formatFunctionEvidence(identity, data, provider, command, query, opts = {}) {
  const result = { provider: ID, ...data, calls: (data.calls || []).map((c) => (typeof c === 'string' ? c : c.name)), callers: data.callers || [] };
  const summary = { provider: ID, format: identity.format, format_label: identity.format_label, function: data.name, address: data.address, indicators: [] };
  const ev = providerEvidence({ command, target: identity, provider, params: { provider: ID, function: query }, summary, result, next: [`rea xrefs ${identity.path} ${data.name} --provider ghidra --json`] });
  const lines = [
    `REA Workbench · ${command} (provider: Ghidra${provider.version ? ' ' + provider.version : ''})`,
    `target    ${identity.path}`,
    `function  ${data.name} @ ${data.address}${data.external ? ' (external)' : ''}${data.thunk ? ' (thunk)' : ''} · ${data.size} bytes`,
    `calls     ${(result.calls || []).length ? result.calls.join(', ') : 'none'}`,
    `callers   ${(result.callers || []).length ? result.callers.join(', ') : 'none'}`,
  ];
  if ((data.string_references || []).length) lines.push(`strings   ${data.string_references.slice(0, 12).map((s) => JSON.stringify(s.value)).join(', ')}`);
  if (opts.pseudocode) {
    lines.push('', 'PSEUDOCODE (Ghidra decompiler)', ...String(data.pseudocode || '(no pseudocode)').split('\n').map((l) => '  ' + l));
  } else if (opts.instructions) {
    lines.push('', 'INSTRUCTIONS');
    for (const i of data.instructions || []) lines.push(`  ${String(i.address).padEnd(14)} ${(i.bytes || '').padEnd(10)} ${(i.mnemonic + ' ' + (i.operands || '')).trim().padEnd(34)}${i.comment ? ' ; ' + i.comment : ''}`);
  }
  return { evidence: ev, text: lines.join('\n') };
}

export async function functionDossier(targetPath, query, opts = {}) {
  const { identity, data } = runGhidra(targetPath, 'function', query, opts);
  return formatFunctionEvidence(identity, data, providerMeta(), opts.command || 'function', query, { pseudocode: false });
}

export async function decompile(targetPath, query, opts = {}) {
  const { identity, data } = runGhidra(targetPath, 'decompile', query, opts);
  return formatFunctionEvidence(identity, data, providerMeta(), 'decompile', query, { pseudocode: true });
}

export async function instructions(targetPath, query, opts = {}) {
  const { identity, data } = runGhidra(targetPath, 'instructions', query, opts);
  return formatFunctionEvidence(identity, data, providerMeta(), 'instructions', query, { instructions: true });
}

export async function xrefs(targetPath, query, opts = {}) {
  const { identity, data } = runGhidra(targetPath, 'xrefs', query, opts);
  const provider = providerMeta();
  const ev = providerEvidence({ command: 'xrefs', target: identity, provider, params: { provider: ID, target: query }, summary: { provider: ID, format: identity.format, format_label: identity.format_label, indicators: [] }, result: { provider: ID, ...data } });
  const lines = [`REA Workbench · xrefs "${query}" (provider: Ghidra${provider.version ? ' ' + provider.version : ''})`, `target    ${identity.path}`, ''];
  if (data.function) lines.push(`function  ${data.function.name} @ ${data.function.address}`);
  if ((data.callers || []).length) { lines.push('CALLERS'); for (const c of data.callers) lines.push('  ' + c); }
  for (const key of ['references_to_entry', 'references_to']) {
    if ((data[key] || []).length) { lines.push(key.toUpperCase()); for (const r of data[key].slice(0, 80)) lines.push(`  ${r.type} @ ${r.from}${r.function ? ' in ' + r.function : ''} -> ${r.to}`); }
  }
  if ((data.string_references || []).length) { lines.push('STRING REFERENCES'); for (const s of data.string_references.slice(0, 40)) lines.push(`  ${s.from} -> ${s.address} ${JSON.stringify(s.value)}`); }
  if ((data.matching_strings || []).length) { lines.push('MATCHING STRINGS'); for (const s of data.matching_strings.slice(0, 30)) lines.push(`  ${s.address} ${JSON.stringify(s.value)} (${(s.references || []).length} refs)`); }
  if (lines.length <= 4) lines.push('No references found.');
  return { evidence: ev, text: lines.join('\n') };
}

export async function search(targetPath, query, opts = {}) {
  const { identity, data } = runGhidra(targetPath, 'search', query, opts);
  const provider = providerMeta();
  const ev = providerEvidence({ command: 'search', target: identity, provider, params: { provider: ID, query }, summary: { provider: ID, format: identity.format, format_label: identity.format_label, indicators: [] }, result: { provider: ID, ...data } });
  const lines = [`REA Workbench · search "${query}" (provider: Ghidra${provider.version ? ' ' + provider.version : ''})`, `target    ${identity.path}`, ''];
  if ((data.functions || []).length) { lines.push('FUNCTIONS'); for (const f of data.functions.slice(0, 60)) lines.push(`  ${String(f.address).padEnd(14)} ${f.name}`); }
  if ((data.imports || []).length) { lines.push('IMPORTS'); for (const i of data.imports.slice(0, 60)) lines.push(`  ${i.namespace ? i.namespace + '::' : ''}${i.name}`); }
  if ((data.strings || []).length) { lines.push('STRINGS'); for (const s of data.strings.slice(0, 60)) lines.push(`  ${s.address} ${JSON.stringify(s.value)}`); }
  if (lines.length <= 4) lines.push('No matches.');
  return { evidence: ev, text: lines.join('\n') };
}

export default { id: ID, name: NAME, description: 'Ghidra headless analysis + native decompiler', version, doctor, locate: installDir, analyze, function: functionDossier, decompile, instructions, xrefs, search, capabilities: capabilities() };
