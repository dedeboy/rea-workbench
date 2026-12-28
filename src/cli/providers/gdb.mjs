import { CliError, fmtBytes } from '../core.mjs';
import { findOnPath, runTool, fileIdentity, providerEvidence } from './common.mjs';

const ID = 'gdb';
const NAME = 'GNU gdb';
let cachedVersion = null;

export function locate() {
  return process.env.GDB_PATH || findOnPath(['gdb', 'gdb.exe']);
}

export function version() {
  if (cachedVersion) return cachedVersion;
  const bin = locate();
  if (!bin) return null;
  const res = runTool(bin, ['--version'], { timeoutMs: 10000 });
  const first = (res.stdout || res.stderr || '').split('\n')[0] || '';
  const m = first.match(/GNU gdb[^\n]*/);
  cachedVersion = m ? m[0].replace(/\s+/g, ' ').trim() : first.slice(0, 80);
  return cachedVersion;
}

export function doctor() {
  const bin = locate();
  const checks = [];
  checks.push({ name: 'binary', ok: !!bin, detail: bin || 'gdb not found on PATH (set GDB_PATH)' });
  if (bin) {
    const res = runTool(bin, ['--version'], { timeoutMs: 10000 });
    checks.push({ name: 'runs', ok: res.status === 0, detail: (res.stdout || res.stderr || '').split('\n')[0].slice(0, 120) });
  }
  return { id: ID, name: NAME, available: checks.every((c) => c.ok), checks, version: version() };
}

function asArray(v) {
  if (v == null) return [];
  return Array.isArray(v) ? v : [v];
}

export async function debugWithGdb(targetPath, opts = {}) {
  const bin = locate();
  if (!bin) throw new CliError('gdb binary not found. Install gdb or set GDB_PATH.', 'provider_unavailable');
  const target = fileIdentity(targetPath);
  const breakpoints = asArray(opts.breakpoints).map(String).filter(Boolean);
  const commands = asArray(opts.commands).map(String).filter(Boolean);
  const runArgs = opts.runArgs != null ? String(opts.runArgs) : '';
  const timeoutMs = Number.isFinite(Number(opts.timeoutMs)) ? Number(opts.timeoutMs) : 30000;
  const noRun = !!opts.noRun;

  const argv = ['-q', '-nx', '-batch', '-ex', 'set pagination off', '-ex', 'set confirm off', '-ex', 'set debuginfod enabled off', '-ex', `file "${target.path.replace(/"/g, '\\"')}"`];
  for (const bp of breakpoints) argv.push('-ex', `break ${bp}`);
  if (!noRun) {
    const setArgs = runArgs ? ` ${runArgs}` : '';
    argv.push('-ex', `run${setArgs}`);
  }
  for (const c of commands) argv.push('-ex', c);

  const res = runTool(bin, argv, { timeoutMs, maxBuffer: 32 * 1024 * 1024 });
  const timedOut = res.timedOut;
  const exitCode = res.status;
  const result = {
    provider: ID,
    target: target.path,
    gdb_version: version(),
    breakpoints,
    commands,
    run_args: runArgs,
    no_run: noRun,
    exit_code: exitCode,
    signal: res.signal || null,
    timed_out: timedOut,
    stdout: res.stdout,
    stderr: res.stderr,
    argv,
  };
  const provider = { id: ID, name: NAME, version: version() };
  const summary = {
    provider: ID,
    format: target.format,
    format_label: target.format_label,
    target: target.path,
    exit_code: exitCode,
    timed_out: timedOut,
    breakpoints,
    command_count: commands.length,
    output_lines: (res.stdout + res.stderr).split('\n').length,
    indicators: [],
  };
  const evidence = providerEvidence({
    command: 'debug-with-gdb', target, provider,
    params: { provider: ID, breakpoints, commands, args: runArgs, timeout_ms: timeoutMs, no_run: noRun },
    summary, result,
    limitations: [
      'debug-with-gdb executes the target under gdb. Run it only on software you own or are authorized to examine.',
      'Output is gdb batch output; interpreting registers/memory requires reading the transcript or adding gdb commands with --ex.',
    ],
    next: [`rea analyze ${target.path} --json`, `rea function ${target.path} <symbol> --provider ghidra --json`],
  });
  const lines = [];
  lines.push(`REA Workbench · debug-with-gdb`);
  lines.push(`target    ${target.path}`);
  lines.push(`size      ${fmtBytes(target.size)} · sha256 ${target.hashes.sha256}`);
  lines.push(`engine    gdb${version() ? ' · ' + version() : ''}`);
  lines.push(`gdb args  ${breakpoints.length ? 'break ' + breakpoints.join(', ') : 'no breakpoints'}${noRun ? ' · no-run' : (runArgs ? ' · run ' + runArgs : ' · run')}`);
  lines.push(`exit      ${exitCode ?? (res.signal || 'n/a')}${timedOut ? ' (timed out after ' + timeoutMs + ' ms)' : ''}`);
  lines.push('');
  lines.push('GDB OUTPUT');
  const combined = [res.stdout, res.stderr].filter(Boolean).join('\n');
  for (const l of combined.split('\n')) lines.push('  ' + l);
  if (timedOut) lines.push('', `Note: gdb was stopped after ${timeoutMs} ms; the target may still be running or was terminated with the debugger.`);
  return { evidence, text: lines.join('\n') };
}

export default { id: ID, name: NAME, description: 'GNU gdb batch debugger for live runtime inspection', locate, version, doctor, capabilities: ['debug-with-gdb'], debugWithGdb };
