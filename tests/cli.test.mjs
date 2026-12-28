import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const bin = path.join(root, 'bin', 'rea.mjs');
const artifact = (name) => path.join(root, 'artifacts', name);

function run(args, opts = {}) {
  const res = spawnSync(process.execPath, [bin, ...args], { cwd: root, encoding: 'utf8', timeout: 120000, ...opts });
  return res;
}
function runJson(args, opts = {}) {
  const res = run(args, opts);
  assert.equal(res.status, 0, `command failed: rea ${args.join(' ')}\n${res.stderr}\n${res.stdout.slice(0, 400)}`);
  try { return JSON.parse(res.stdout); } catch (e) { throw new Error(`invalid JSON from rea ${args.join(' ')}: ${e.message}\n${res.stdout.slice(0, 400)}`); }
}
function runJsonAny(args) {
  const res = run(args);
  try { return { status: res.status, json: JSON.parse(res.stdout), stderr: res.stderr }; } catch (e) { throw new Error(`invalid JSON from rea ${args.join(' ')} (exit ${res.status}): ${e.message}\n${(res.stdout || res.stderr || '').slice(0, 400)}`); }
}

// version + help
let r = run(['--version']);
assert.equal(r.status, 0);
assert.match(r.stdout, /^rea-workbench \d+\.\d+\.\d+/);
r = run(['--help']);
assert.equal(r.status, 0);
assert.match(r.stdout, /USAGE/);
assert.match(r.stdout, /rea mcp/);
r = run(['analyze', '--help']);
assert.equal(r.status, 0);
assert.match(r.stdout, /--detail/);

// analyze: text + json
r = run(['analyze', artifact('vaultcheck.elf')]);
assert.equal(r.status, 0, r.stderr);
assert.match(r.stdout, /ELF64 · AArch64 · PIE executable/);
assert.match(r.stdout, /REA\{evidence_c0de_aarch64\}/);
assert.match(r.stdout, /SIGNALS/);

const analysis = runJson(['analyze', artifact('vaultcheck.elf'), '--json']);
assert.equal(analysis.$rea, 'evidence/v1');
assert.equal(analysis.command, 'analyze');
assert.match(analysis.evidence_id, /^ev_[0-9a-f]{32}$/);
assert.equal(analysis.target.hashes.sha256.length, 64);
assert.equal(analysis.target.format, 'elf');
assert.equal(analysis.summary.format, 'elf');
assert.equal(analysis.summary.counts.functions, 4);
assert.ok(analysis.summary.indicators.some((i) => i.title.includes('flag-like token')));
assert.ok(analysis.normalized_result.application_functions.some((f) => f.name === 'verify_token'));

// function / decompile / instructions / xrefs / search / strings
const dossier = runJson(['function', artifact('vaultcheck.elf'), 'verify_token', '--json']);
assert.equal(dossier.normalized_result.name, 'verify_token');
assert.equal(dossier.normalized_result.address, 0x984);
assert.ok(dossier.normalized_result.calls.some((c) => c.includes('strlen')));
assert.ok(dossier.normalized_result.calls.includes('checksum'));
assert.ok(dossier.normalized_result.callers.includes('main'));
assert.ok(dossier.normalized_result.string_references.some((s) => s.value === 'REA{evidence_c0de_aarch64}'));
assert.match(dossier.normalized_result.pseudocode, /checksum\(/);

r = run(['decompile', artifact('vaultcheck.elf'), 'verify_token']);
assert.equal(r.status, 0, r.stderr);
assert.match(r.stdout, /PSEUDOCODE/);
assert.match(r.stdout, /checksum\(/);

const ins = runJson(['instructions', artifact('vaultcheck.elf'), '0x984', '--json']);
assert.ok(ins.normalized_result.instructions.some((i) => i.mnemonic === 'bl' && i.comment && i.comment.includes('checksum')));
assert.ok(ins.normalized_result.instructions.some((i) => i.comment && i.comment.includes('REA{')));

r = run(['xrefs', artifact('vaultcheck.elf'), 'verify_token']);
assert.equal(r.status, 0, r.stderr);
assert.match(r.stdout, /CALLED BY[\s\S]*main/);
const xr = runJson(['xrefs', artifact('vaultcheck.elf'), 'REA{evidence_c0de_aarch64}', '--json']);
assert.ok(xr.normalized_result.string_references.some((g) => g.function === 'verify_token'));

const searched = runJson(['search', artifact('vaultcheck.elf'), 'telemetry', '--json']);
assert.ok(searched.normalized_result.strings.some((s) => s.value.includes('telemetry.example.invalid')));

const urls = runJson(['strings', artifact('vaultcheck.elf'), '--kind', 'url', '--json']);
assert.equal(urls.normalized_result.total, 1);
assert.equal(urls.normalized_result.items[0].value, 'https://telemetry.example.invalid/v2/checkin');

r = run(['function', artifact('vaultcheck.elf'), 'does_not_exist']);
assert.equal(r.status, 1);
assert.match(r.stderr, /Function not found/);

// JavaScript: single file and directory
const js = runJson(['analyze-javascript-application', artifact('courier-desktop.js'), '--json']);
assert.equal(js.normalized_result.totals.ipc, 10);
assert.equal(js.normalized_result.totals.endpoints, 4);
assert.equal(js.normalized_result.secrets[0].name, 'COURIER_API_TOKEN');
assert.ok(js.normalized_result.endpoints.some((e) => e.url.includes('api.courier.example')));

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'rea-cli-test-'));
fs.writeFileSync(path.join(tmp, 'a.js'), "const TOKEN = 'sk_live_abcdefghijklmnop';\nfetch('https://api.example.test/v1/x');\nfunction hello() { return 1; }\n");
fs.mkdirSync(path.join(tmp, 'sub'));
fs.writeFileSync(path.join(tmp, 'sub', 'b.js'), "const x = document.getElementById('a');\nx.innerHTML = location.hash;\n");
const tree = runJson(['analyze-javascript-application', tmp, '--json']);
assert.equal(tree.normalized_result.totals.files, 2);
assert.equal(tree.normalized_result.totals.secrets, 1);
assert.ok(tree.normalized_result.sinks.some((s) => s.name.includes('innerHTML')));
assert.ok(tree.normalized_result.endpoints.some((e) => e.url.includes('api.example.test')));
fs.rmSync(tmp, { recursive: true, force: true });

// HAR
const har = runJson(['analyze-har', artifact('browse-session.har'), '--json']);
assert.equal(har.normalized_result.summary.requests, 8);
assert.equal(har.normalized_result.summary.failed, 1);
assert.equal(har.normalized_result.summary.corsWildcard, 1);
assert.ok(har.normalized_result.flags.some((f) => f.title.includes('Plaintext HTTP')));

// APK
const apk = runJson(['analyze-android-application', artifact('urlchecker.apk'), '--json']);
assert.equal(apk.normalized_result.kind, 'apk');
assert.equal(apk.normalized_result.member_count, 298);
assert.ok(apk.normalized_result.permissions.includes('android.permission.INTERNET'));
assert.equal(apk.normalized_result.package_guess, 'com.trianguloy.urlchecker');
assert.ok(apk.normalized_result.signature_files.some((f) => f.endsWith('.RSA')));
assert.ok(apk.normalized_result.dex_files.includes('classes.dex'));

const inspect = runJson(['inspect-artifact', artifact('urlchecker.apk'), '--json']);
assert.equal(inspect.normalized_result.member_count, 298);
assert.ok(inspect.normalized_result.members.some((m) => m.name === 'classes.dex'));

// WASM inspect
const wasm = runJson(['inspect-artifact', artifact('checksum.wasm'), '--json']);
assert.deepEqual(wasm.normalized_result.exports.map((e) => e.name), ['memory', 'add', 'fnv1a']);
assert.equal(wasm.normalized_result.imports.length, 1);

// list-functions
const fns = runJson(['list-functions', artifact('vaultcheck.elf'), '--json']);
assert.deepEqual(fns.normalized_result.application_functions.map((f) => f.name).sort(), ['checksum', 'main', 'print_report', 'verify_token']);

// compare-artifacts
const cmp = runJson(['compare-artifacts', artifact('vaultcheck.elf'), artifact('vaultcheck-v2.elf'), '--json']);
assert.equal(cmp.normalized_result.diff.summary.identical, false);
assert.ok(cmp.normalized_result.diff.functions.added.some((f) => f.name === 'normalize_token'));
assert.ok(cmp.normalized_result.diff.endpoints.added.includes('https://telemetry.example.invalid/v3/report'));
assert.ok(cmp.summary.added_functions.includes('normalize_token'));

// evidence_output + evidence-import + compare from complete evidence files
const bundle1 = path.join(tmp, 'v1-evidence.json');
const bundle2 = path.join(tmp, 'v2-evidence.json');
r = run(['analyze', artifact('vaultcheck.elf'), '--evidence_output', bundle1, '--json']);
assert.equal(r.status, 0, r.stderr);
const full1 = JSON.parse(fs.readFileSync(bundle1, 'utf8'));
assert.ok(full1.normalized_result.analysis, 'complete evidence bundle embeds full analysis');
assert.equal(full1.target.hashes.sha256, analysis.target.hashes.sha256);
r = run(['analyze', artifact('vaultcheck-v2.elf'), '--detail', 'complete', '--evidence_output', bundle2, '--json']);
assert.equal(r.status, 0, r.stderr);

const imp = runJson(['evidence-import', bundle1, '--json']);
assert.equal(imp.normalized_result.ok, true);
assert.equal(imp.normalized_result.command, 'analyze');

const cmpEv = runJson(['compare', bundle1, bundle2, '--json']);
assert.ok(cmpEv.normalized_result.diff.functions.added.some((f) => f.name === 'normalize_token'));

// batch
const callsPath = path.join(tmp, 'calls.json');
const batchOut = path.join(tmp, 'batch');
fs.writeFileSync(callsPath, JSON.stringify([
  { id: 'one', tool: 'analyze_artifact', arguments: { path: artifact('vaultcheck.elf') } },
  { id: 'two', tool: 'xrefs', arguments: { path: artifact('vaultcheck.elf'), target: 'verify_token' } },
]));
r = run(['batch', callsPath, '--out', batchOut]);
assert.equal(r.status, 0, r.stderr);
const rows = r.stdout.trim().split('\n').map((l) => JSON.parse(l));
assert.equal(rows.length, 2);
assert.equal(rows[0].id, 'one');
assert.equal(rows[0].status, 'ok');
assert.equal(rows[1].tool, 'xrefs');
assert.ok(rows[1].result.normalized_result.function_callers.includes('main'));
assert.ok(fs.existsSync(path.join(batchOut, 'one.json')));
assert.ok(fs.existsSync(path.join(batchOut, 'two.json')));
fs.rmSync(tmp, { recursive: true, force: true });

// errors and exit codes
r = run(['nope']);
assert.equal(r.status, 2);
assert.match(r.stderr, /Unknown command/);
r = run(['analyze', path.join(root, 'missing.bin'), '--json']);
assert.equal(r.status, 1);
const errJson = JSON.parse(r.stdout);
assert.equal(errJson.ok, false);
assert.equal(errJson.error.code, 'not_found');

// MCP stdio protocol
const messages = [
  { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1' } } },
  { jsonrpc: '2.0', method: 'notifications/initialized' },
  { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} },
  { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'decompile_function', arguments: { path: artifact('vaultcheck.elf'), function: 'verify_token' } } },
  { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'no_such_tool', arguments: {} } },
].map((m) => JSON.stringify(m)).join('\n') + '\n';
r = run(['mcp'], { input: messages, timeout: 30000 });
assert.equal(r.status, 0, r.stderr);
const mcpLines = r.stdout.trim().split('\n').map((l) => JSON.parse(l));
assert.equal(mcpLines.length, 4);
assert.equal(mcpLines[0].id, 1);
assert.equal(mcpLines[0].result.serverInfo.name, 'rea-workbench');
assert.equal(mcpLines[0].result.capabilities.tools.listChanged, false);
assert.equal(mcpLines[1].id, 2);
assert.ok(mcpLines[1].result.tools.some((t) => t.name === 'analyze_artifact'));
const callOk = mcpLines[2];
assert.equal(callOk.id, 3);
assert.ok(callOk.result.structuredContent.evidence_id.startsWith('ev_'));
assert.match(callOk.result.content[0].text, /PSEUDOCODE/);
const callErr = mcpLines[3];
assert.equal(callErr.result.isError, true);
assert.equal(callErr.result.structuredContent.error.code, 'unknown_tool');

// MCP Content-Length framing also works
const framedBody = JSON.stringify({ jsonrpc: '2.0', id: 9, method: 'ping', params: {} });
const framed = `Content-Length: ${Buffer.byteLength(framedBody)}\r\n\r\n${framedBody}`;
r = run(['mcp'], { input: framed, timeout: 15000 });
assert.equal(r.status, 0, r.stderr);
const pingResp = JSON.parse(r.stdout.trim());
assert.equal(pingResp.id, 9);
assert.deepEqual(pingResp.result, {});

// providers / capabilities / doctor / setup
const providers = runJson(['providers', '--json']);
assert.equal(providers.providers[0].id, 'builtin');
const caps = runJson(['capabilities', '--json']);
assert.ok(caps.mcp_tools.includes('analyze_artifact'));
const doctor = runJson(['doctor', '--json']);
assert.equal(doctor.ok, true);
const setup = runJson(['setup', '--json']);
assert.ok(setup.mcpServers['rea-workbench'].args[0].endsWith(path.join('bin', 'rea.mjs')));


// ---------- providers: radare2 (real decompiler) ----------
const prov = runJson(['providers', '--json']);
assert.ok(prov.providers.some((p) => p.id === 'builtin' && p.available));
assert.ok(prov.providers.some((p) => p.id === 'radare2'));
assert.ok(prov.providers.some((p) => p.id === 'ghidra' && Array.isArray(p.checks)));
assert.ok(prov.providers.some((p) => p.id === 'ida'));
assert.ok(prov.providers.some((p) => p.id === 'hopper'));
assert.ok(prov.providers.some((p) => p.id === 'gdb' && p.kind === 'runtime'));
assert.ok(prov.providers.some((p) => p.id === 'frida' && p.kind === 'runtime'));

const r2doc = runJsonAny(['doctor', '--provider', 'radare2', '--json']);
assert.equal(r2doc.json.id, 'radare2');
if (r2doc.json.ok) {
  const r2analyze = runJson(['analyze', artifact('vaultcheck.elf'), '--provider', 'radare2', '--json']);
  assert.equal(r2analyze.provider.id, 'radare2');
  assert.ok(r2analyze.normalized_result.functions.some((f) => f.name.includes('verify_token')));
  const r2decomp = runJson(['decompile', artifact('vaultcheck.elf'), 'verify_token', '--provider', 'radare2', '--json']);
  assert.equal(r2decomp.provider.id, 'radare2');
  assert.equal(r2decomp.normalized_result.name, 'sym.verify_token');
  assert.match(r2decomp.normalized_result.pseudocode, /verify_token/);
  assert.match(r2decomp.normalized_result.pseudocode, /strcmp/);
  assert.ok(r2decomp.normalized_result.callers.includes('main'));
  assert.ok(r2decomp.normalized_result.calls.some((c) => c.includes('checksum')));
  const r2ins = runJson(['instructions', artifact('vaultcheck.elf'), 'verify_token', '--provider', 'radare2', '--json']);
  assert.ok(r2ins.normalized_result.instructions.length > 10);
  const r2x = runJson(['xrefs', artifact('vaultcheck.elf'), 'verify_token', '--provider', 'radare2', '--json']);
  assert.ok(r2x.normalized_result.function_callers.includes('main'));
  const r2text = run(['analyze', artifact('vaultcheck.elf'), '--provider', 'radare2']);
  assert.equal(r2text.status, 0, r2text.stderr);
  assert.match(r2text.stdout, /provider: radare2/);
}

// ---------- provider readiness checks (ghidra / ida / hopper) ----------
for (const id of ['ghidra', 'ida', 'hopper']) {
  const d = runJsonAny(['doctor', '--provider', id, '--json']);
  assert.equal(d.json.id, id);
  assert.equal(typeof d.json.ok, 'boolean');
  assert.ok(Array.isArray(d.json.checks));
  assert.ok(d.json.checks.some((c) => c.name === 'script' && c.ok), `${id} export script exists`);
  // When not installed/ready, analyze --provider must fail with a clear provider error, not crash silently.
  if (!d.json.ok) {
    const res = run(['analyze', artifact('vaultcheck.elf'), '--provider', id]);
    assert.equal(res.status, 1);
    assert.match(res.stderr, /provider|Ghidra|IDA|Hopper|not found|not ready/i);
  }
}

// ---------- gdb runtime provider ----------
const gdbDoc = runJsonAny(['doctor', '--provider', 'gdb', '--json']);
assert.equal(gdbDoc.json.id, 'gdb');
if (gdbDoc.json.ok) {
  const gd = runJson(['debug-with-gdb', artifact('vaultcheck.elf'), '--break', 'verify_token', '--args', 'REA{evidence_c0de_aarch64}', '--ex', 'bt', '--ex', 'info registers pc', '--json']);
  assert.equal(gd.provider.id, 'gdb');
  assert.equal(gd.normalized_result.exit_code, 0);
  assert.match(gd.normalized_result.stdout, /Breakpoint 1/);
  assert.match(gd.normalized_result.stdout, /verify_token/);
  assert.match(gd.normalized_result.stdout, /#0 .*verify_token/);
  const gdText = run(['debug-with-gdb', artifact('vaultcheck.elf'), '--break', 'verify_token', '--args', 'REA{evidence_c0de_aarch64}', '--ex', 'bt']);
  assert.equal(gdText.status, 0, gdText.stderr);
  assert.match(gdText.stdout, /GDB OUTPUT/);
  assert.match(gdText.stdout, /Breakpoint 1/);
}

// ---------- frida runtime provider (optional bindings) ----------
const fridaDoc = runJsonAny(['doctor', '--provider', 'frida', '--json']);
assert.equal(fridaDoc.json.id, 'frida');
if (fridaDoc.json.ok) {
  const devs = runJson(['list-frida-devices', '--json']);
  assert.equal(devs.provider.id, 'frida');
  assert.ok(devs.normalized_result.count >= 1);
  const procs = runJson(['list-frida-processes', '--limit', '2', '--json']);
  assert.equal(procs.provider.id, 'frida');
  assert.ok(procs.normalized_result.total_processes >= 1);
  assert.ok(procs.normalized_result.processes.length <= 2);
  // Invalid pid must fail cleanly with a provider error.
  const bad = run(['instrument-with-frida', '--pid', '999999', '--script', 'send("x")', '--duration-ms', '50']);
  assert.equal(bad.status, 1);
  assert.match(bad.stderr, /frida/i);
}

// ---------- MCP exposes provider + runtime tools ----------
const mcpMsgs2 = [
  { jsonrpc: '2.0', id: 11, method: 'tools/list', params: {} },
  { jsonrpc: '2.0', id: 12, method: 'tools/call', params: { name: 'list_providers', arguments: {} } },
];
r = run(['mcp'], { input: mcpMsgs2.map((m) => JSON.stringify(m)).join('\n') + '\n', timeout: 30000 });
assert.equal(r.status, 0, r.stderr);
const mcpLines2 = r.stdout.trim().split('\n').map((l) => JSON.parse(l));
const toolNames = mcpLines2[0].result.tools.map((t) => t.name);
for (const name of ['list_providers', 'debug_with_gdb', 'list_frida_devices', 'list_frida_processes', 'instrument_with_frida']) assert.ok(toolNames.includes(name), `MCP tool ${name}`);
assert.ok(mcpLines2[1].result.structuredContent.normalized_result.providers.some((p) => p.id === 'radare2'));

console.log('cli tests passed: analyze, function/decompile/instructions/xrefs/search/strings, JS tree, HAR, APK, WASM, inspect, compare, evidence, batch, MCP stdio, providers, doctor, setup, radare2, gdb, frida, MCP provider tools');
