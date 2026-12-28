import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { buildEvidence, CliError, fmtBytes } from '../core.mjs';
import { detectFormat, FORMAT_LABELS } from '../../engine/formats.js';

export function findOnPath(names) {
  const dirs = (process.env.PATH || '').split(path.delimiter).filter(Boolean);
  for (const name of names) {
    if (path.isAbsolute(name)) {
      try { fs.accessSync(name, fs.constants.X_OK); return name; } catch { continue; }
    }
    for (const dir of dirs) {
      const full = path.join(dir, name);
      try { fs.accessSync(full, fs.constants.X_OK); if (fs.statSync(full).isFile()) return full; } catch { /* next */ }
    }
  }
  return null;
}

export function runTool(command, args, opts = {}) {
  const timeout = opts.timeoutMs ?? 120000;
  const res = spawnSync(command, args, {
    encoding: 'utf8',
    timeout,
    maxBuffer: opts.maxBuffer ?? 128 * 1024 * 1024,
    env: { ...process.env, ...(opts.env || {}) },
    cwd: opts.cwd,
    input: opts.input,
  });
  return {
    status: res.status,
    signal: res.signal,
    stdout: res.stdout || '',
    stderr: res.stderr || '',
    error: res.error || null,
    timedOut: !!(res.error && res.error.code === 'ETIMEDOUT'),
  };
}

export function fileIdentity(targetPath) {
  const p = path.resolve(process.cwd(), targetPath);
  let st;
  try { st = fs.statSync(p); } catch { throw new CliError(`No such file: ${p}`, 'not_found'); }
  if (!st.isFile()) throw new CliError(`Not a regular file: ${p}`, 'invalid_input');
  if (st.size > 200 * 1024 * 1024) throw new CliError(`Target is ${st.size} bytes; provider limit is 200 MB`, 'limit');
  const bytes = fs.readFileSync(p);
  const det = detectFormat(new Uint8Array(bytes), path.basename(p));
  return {
    path: p,
    name: path.basename(p),
    size: st.size,
    format: det.format,
    format_label: FORMAT_LABELS[det.format] || det.format,
    arch: null, bits: null, endian: null, entry: null,
    hashes: {
      sha256: crypto.createHash('sha256').update(bytes).digest('hex'),
      sha1: crypto.createHash('sha1').update(bytes).digest('hex'),
      md5: crypto.createHash('md5').update(bytes).digest('hex'),
    },
  };
}

export function providerEvidence({ command, target, provider, params = {}, summary = null, result = null, limitations = [], next = [] }) {
  return buildEvidence({
    command, target, provider, params,
    summary: summary || { provider: provider.id, format: target.format, format_label: target.format_label, indicators: [] },
    result,
    limitations,
    next,
  });
}

export function formatProviderHeader(ev, title) {
  const lines = [
    `REA Workbench · ${title || ev.command}`,
    `target    ${ev.target.path}`,
    `format    ${ev.target.format_label}`,
    `size      ${fmtBytes(ev.target.size)} · sha256 ${ev.target.hashes.sha256}`,
    `engine    ${ev.provider.name}${ev.provider.version ? ' ' + ev.provider.version : ''}`,
  ];
  return lines;
}
