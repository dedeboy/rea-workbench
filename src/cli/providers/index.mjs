import { CliError } from '../core.mjs';
import radare2 from './radare2.mjs';
import ghidra from './ghidra.mjs';
import ida from './ida.mjs';
import hopper from './hopper.mjs';
import gdb from './gdb.mjs';
import frida from './frida.mjs';

const STATIC = { radare2, ghidra, ida, hopper };
const RUNTIME = { gdb, frida };

export const STATIC_PROVIDER_IDS = ['builtin', ...Object.keys(STATIC)];
export const RUNTIME_PROVIDER_IDS = Object.keys(RUNTIME);

export function getProvider(id) {
  const key = String(id || 'builtin').toLowerCase();
  if (key === 'r2') return radare2;
  if (STATIC[key]) return STATIC[key];
  throw new CliError(`Unknown provider: ${id}. Available static providers: ${STATIC_PROVIDER_IDS.join(', ')}`, 'unknown_provider');
}

export function getRuntimeProvider(id) {
  const key = String(id || '').toLowerCase();
  if (RUNTIME[key]) return RUNTIME[key];
  throw new CliError(`Unknown runtime provider: ${id}. Available: ${RUNTIME_PROVIDER_IDS.join(', ')}`, 'unknown_provider');
}

export function listStaticProviderMeta() {
  const rows = [{ id: 'builtin', name: 'REA Workbench built-in engine', description: 'Zero-dependency static analyzers, decoders and heuristic pseudocode', available: true, capabilities: ['analyze', 'inspect', 'function', 'decompile', 'instructions', 'xrefs', 'strings', 'search', 'compare', 'javascript', 'har', 'android', 'wasm'] }];
  for (const [id, mod] of Object.entries(STATIC)) {
    let doc = null;
    try { doc = mod.doctor(); } catch (e) { doc = { available: false, checks: [{ name: 'error', ok: false, detail: e.message }] }; }
    rows.push({ id, name: mod.name, description: mod.description, available: !!doc.available, version: doc.version || null, capabilities: mod.capabilities || [], checks: doc.checks, remediation: doc.remediation || null });
  }
  return rows;
}

export function runtimeProviders() { return RUNTIME; }
export { radare2, ghidra, ida, hopper, gdb, frida };
