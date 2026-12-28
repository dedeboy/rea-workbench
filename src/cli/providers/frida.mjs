import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import { CliError } from '../core.mjs';
import { fileIdentity, providerEvidence } from './common.mjs';

const ID = 'frida';
const NAME = 'Frida';
const require = createRequire(import.meta.url);
let fridaModule = null;
let fridaVersion = null;

function loadFrida() {
  if (fridaModule) return fridaModule;
  try {
    fridaModule = require('frida');
    try {
      const entry = require.resolve('frida');
      const pkg = path.resolve(path.dirname(entry), '..', '..', 'package.json');
      fridaVersion = JSON.parse(fs.readFileSync(pkg, 'utf8')).version;
    } catch { fridaVersion = 'unknown'; }
    return fridaModule;
  } catch (e) {
    throw new CliError('Frida Node bindings are not installed. Run `npm install frida` (or install the project with optional dependencies) and retry.', 'provider_unavailable');
  }
}

export function version() {
  try { loadFrida(); return fridaVersion; } catch { return null; }
}

function withTimeout(promise, ms, label) {
  let timer;
  return Promise.race([
    promise.finally(() => clearTimeout(timer)),
    new Promise((_, reject) => { timer = setTimeout(() => reject(new CliError(`${label || 'Frida operation'} timed out after ${ms} ms`, 'timeout')), ms); }),
  ]);
}

function errMsg(e) { return e && e.message ? e.message : String(e); }

export async function doctor() {
  const checks = [];
  try {
    const frida = loadFrida();
    checks.push({ name: 'node bindings', ok: true, detail: `frida ${version()}` });
    try {
      const dev = await withTimeout(frida.getLocalDevice(), 5000, 'getLocalDevice');
      checks.push({ name: 'local device', ok: true, detail: `${dev.id} (${dev.name})` });
      try {
        const procs = await withTimeout(dev.enumerateProcesses({ scope: 'minimal' }), 5000, 'enumerateProcesses');
        checks.push({ name: 'process enumeration', ok: true, detail: `${procs.length} processes visible` });
      } catch (e) { checks.push({ name: 'process enumeration', ok: false, detail: errMsg(e) }); }
    } catch (e) { checks.push({ name: 'local device', ok: false, detail: errMsg(e) }); }
    checks.push({ name: 'attach/spawn', ok: true, detail: 'requires host ptrace permission (not exercised by doctor)' });
  } catch (e) {
    checks.push({ name: 'node bindings', ok: false, detail: errMsg(e) });
  }
  return { id: ID, name: NAME, available: checks.every((c) => c.ok || c.name === 'attach/spawn'), checks, version: version() };
}

export async function listDevices() {
  const frida = loadFrida();
  let devices = [];
  try {
    devices = await withTimeout(frida.enumerateDevices(), 8000, 'enumerateDevices');
  } catch (e) {
    try { const local = await withTimeout(frida.getLocalDevice(), 5000, 'getLocalDevice'); devices = [local]; } catch { throw e; }
  }
  const rows = devices.map((d) => ({ id: d.id, name: d.name, type: d.type }));
  const result = { provider: ID, devices: rows, count: rows.length };
  const provider = { id: ID, name: NAME, version: version() };
  const target = { kind: 'runtime', path: 'frida://devices', name: 'frida devices', format: 'runtime', format_label: 'Frida runtime', size: 0, hashes: { sha256: null } };
  const evidence = providerEvidence({ command: 'list-frida-devices', target, provider, params: { provider: ID }, summary: { provider: ID, devices: rows.length, indicators: [] }, result });
  const lines = [`REA Workbench · list-frida-devices (frida ${version() || '?'})`, '', 'DEVICES'];
  for (const d of rows) lines.push(`  ${String(d.id).padEnd(14)} ${String(d.type).padEnd(8)} ${d.name}`);
  if (!rows.length) lines.push('  (none)');
  return { evidence, text: lines.join('\n') };
}

export async function listProcesses(opts = {}) {
  const frida = loadFrida();
  const deviceId = opts.deviceId || opts.device || null;
  const dev = deviceId ? await withTimeout(frida.getDevice(deviceId), 8000, 'getDevice') : await withTimeout(frida.getLocalDevice(), 8000, 'getLocalDevice');
  const all = await withTimeout(dev.enumerateProcesses({ scope: 'minimal' }), 10000, 'enumerateProcesses');
  const sorted = all.map((p) => ({ pid: p.pid, name: p.name })).sort((a, b) => a.pid - b.pid);
  const offset = Math.max(0, parseInt(opts.offset, 10) || 0);
  const limit = opts.limit != null ? Math.max(1, parseInt(opts.limit, 10) || 0) : null;
  const page = limit != null ? sorted.slice(offset, offset + limit) : sorted.slice(offset);
  const result = { provider: ID, device: { id: dev.id, name: dev.name, type: dev.type }, total_processes: sorted.length, offset, limit, truncated: limit != null && offset + page.length < sorted.length, processes: page };
  const provider = { id: ID, name: NAME, version: version() };
  const target = { kind: 'runtime', path: `frida://${dev.id}/processes`, name: `frida processes (${dev.name})`, format: 'runtime', format_label: 'Frida runtime', size: 0, hashes: { sha256: null } };
  const evidence = providerEvidence({ command: 'list-frida-processes', target, provider, params: { provider: ID, device: dev.id, limit, offset }, summary: { provider: ID, device: dev.id, total_processes: sorted.length, returned: page.length, indicators: [] }, result });
  const lines = [`REA Workbench · list-frida-processes · device ${dev.id} (${dev.name})`, `${sorted.length} processes · showing ${page.length}${limit != null ? ` (offset ${offset}, limit ${limit})` : ''}`, '', '  PID      NAME'];
  for (const p of page) lines.push(`  ${String(p.pid).padEnd(8)} ${p.name}`);
  return { evidence, text: lines.join('\n') };
}

function serializePayload(payload) {
  try { return JSON.parse(JSON.stringify(payload)); } catch { return String(payload); }
}

export async function instrument(target, opts = {}) {
  const frida = loadFrida();
  const deviceId = opts.deviceId || opts.device || null;
  const dev = deviceId ? await withTimeout(frida.getDevice(deviceId), 8000, 'getDevice') : await withTimeout(frida.getLocalDevice(), 8000, 'getLocalDevice');
  const scriptFile = opts.scriptFile || null;
  const scriptSource = scriptFile ? fs.readFileSync(path.resolve(process.cwd(), scriptFile), 'utf8') : (opts.script || null);
  if (!scriptSource) throw new CliError('instrument-with-frida requires --script-file FILE or --script CODE', 'invalid_request');
  const scriptSha = crypto.createHash('sha256').update(scriptSource).digest('hex');
  const durationMs = Math.max(0, Number.isFinite(Number(opts.durationMs)) ? Number(opts.durationMs) : 2000);
  const maxMessages = 500;

  let pid = opts.pid != null ? parseInt(opts.pid, 10) : null;
  let mode = 'attach';
  let spawnArguments = null;
  let identity = null;
  if (opts.spawn || (target != null && fs.existsSync(path.resolve(process.cwd(), String(target))))) {
    if (target == null) throw new CliError('spawn mode requires a target path', 'invalid_request');
    identity = fileIdentity(String(target));
    const extra = opts.args ? String(opts.args).split(/\s+/).filter(Boolean) : [];
    spawnArguments = [identity.path, ...extra];
    mode = 'spawn';
  } else if (pid != null) {
    mode = 'attach';
  } else if (target != null) {
    const t = String(target);
    if (/^\d+$/.test(t)) { pid = parseInt(t, 10); mode = 'attach'; }
    else { mode = 'attach'; identity = { path: t, name: t, size: 0, format: 'process', format_label: 'process name', hashes: { sha256: null } }; }
  } else {
    throw new CliError('instrument-with-frida requires a target path, process name, or --pid', 'invalid_request');
  }

  const messages = [];
  let messagesTruncated = false;
  const cleanupErrors = [];
  let session = null;
  let script = null;
  let spawned = false;
  let resumed = false;
  let detached = false;
  let failure = null;

  try {
    if (mode === 'spawn') {
      pid = await withTimeout(dev.spawn(spawnArguments), 15000, 'spawn');
      spawned = true;
    }
    const targetArg = pid != null ? pid : String(target);
    session = await withTimeout(dev.attach(targetArg), 15000, 'attach');
    script = await session.createScript(scriptSource);
    script.message.connect((message, data) => {
      if (messages.length >= maxMessages) { messagesTruncated = true; return; }
      const m = { type: message.type };
      if (message.type === 'send') m.payload = serializePayload(message.payload);
      else {
        m.description = message.description || null;
        m.stack = message.stack || null;
        if (message.fileName != null) m.fileName = message.fileName;
        if (message.lineNumber != null) m.lineNumber = message.lineNumber;
        if (message.columnNumber != null) m.columnNumber = message.columnNumber;
      }
      if (data && data.length) m.data_base64 = data.toString('base64');
      messages.push(m);
    });
    await withTimeout(script.load(), 15000, 'script.load');
    if (spawned) {
      await withTimeout(dev.resume(pid), 10000, 'resume');
      resumed = true;
    }
    await new Promise((resolve) => setTimeout(resolve, durationMs));
  } catch (e) {
    failure = e;
  } finally {
    if (script) { try { await withTimeout(script.unload(), 8000, 'script.unload'); } catch (e) { cleanupErrors.push('unload: ' + errMsg(e)); } }
    if (session) { try { await withTimeout(session.detach(), 8000, 'session.detach'); detached = true; } catch (e) { cleanupErrors.push('detach: ' + errMsg(e)); } }
    if (spawned && !resumed && pid != null) {
      try { await withTimeout(dev.kill(pid), 8000, 'kill'); } catch (e) { cleanupErrors.push('kill: ' + errMsg(e)); }
    }
  }

  if (failure) {
    const suffix = cleanupErrors.length ? ` (cleanup: ${cleanupErrors.join('; ')})` : '';
    throw new CliError(`frida instrumentation failed: ${errMsg(failure)}${suffix}`, 'provider_failed');
  }

  const result = {
    provider: ID,
    mode,
    device: { id: dev.id, name: dev.name, type: dev.type },
    pid: pid ?? null,
    target: identity ? identity.path : (target != null ? String(target) : null),
    spawn_arguments: spawnArguments,
    script_sha256: scriptSha,
    script_file: scriptFile ? path.resolve(process.cwd(), scriptFile) : null,
    duration_ms: durationMs,
    messages,
    message_count: messages.length,
    messages_truncated: messagesTruncated,
    resumed,
    detached,
    cleanup_error: cleanupErrors.length ? cleanupErrors.join('; ') : null,
  };
  const provider = { id: ID, name: NAME, version: version() };
  const effTarget = identity || { kind: 'runtime', path: `frida://${mode}/${pid ?? target ?? 'target'}`, name: String(target ?? pid ?? 'frida target'), format: 'runtime', format_label: 'Frida runtime', size: 0, hashes: { sha256: null } };
  if (!effTarget.hashes) effTarget.hashes = { sha256: null };
  const evidence = providerEvidence({
    command: 'instrument-with-frida', target: effTarget, provider,
    params: { provider: ID, mode, pid: result.pid, target: result.target, script_sha256: scriptSha, duration_ms: durationMs, device: dev.id, spawn_arguments: spawnArguments },
    summary: { provider: ID, mode, pid: result.pid, device: dev.id, message_count: result.message_count, messages_truncated: messagesTruncated, duration_ms: durationMs, indicators: [] },
    result,
    limitations: [
      'Frida scripts execute inside the target process with that process\'s memory, filesystem and network authority. Only run on software you own or are authorized to examine.',
      'Script source is not stored in evidence; its SHA-256 and selected file path are retained.',
    ],
    next: ['rea list-frida-processes --json'],
  });
  const lines = [
    `REA Workbench · instrument-with-frida (frida ${version() || '?'})`,
    `mode      ${mode}${pid != null ? ' · pid ' + pid : ''}${dev ? ' · device ' + dev.id : ''}`,
    `target    ${result.target || '(runtime)'}`,
    `script    sha256 ${scriptSha}${scriptFile ? ' · ' + result.script_file : ' · inline'}`,
    `duration  ${durationMs} ms · messages ${messages.length}${messagesTruncated ? ' (truncated)' : ''}${result.cleanup_error ? ' · cleanup errors: ' + result.cleanup_error : ''}`,
    '',
    'MESSAGES',
  ];
  for (const m of messages) {
    if (m.type === 'send') lines.push('  send  ' + JSON.stringify(m.payload));
    else lines.push(`  error ${m.description || ''}${m.stack ? '\n        ' + m.stack.split('\n').join('\n        ') : ''}`);
  }
  if (!messages.length) lines.push('  (no messages captured)');
  return { evidence, text: lines.join('\n') };
}

export default { id: ID, name: NAME, description: 'Frida dynamic instrumentation (devices, processes, script sessions)', version, doctor, listDevices, listProcesses, instrument, capabilities: ['list-frida-devices', 'list-frida-processes', 'instrument-with-frida'] };
