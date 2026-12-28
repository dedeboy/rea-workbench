import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { SAMPLES, decodeSample } from '../src/samples.js';
import { analyzeArtifact } from '../src/engine/analyze.js';
import { diffAnalyses } from '../src/engine/diff.js';
import { answerQuestion, nextProbes } from '../src/engine/agent.js';
import { disassembleX86 } from '../src/engine/code.js';
import { buildMarkdownReport, buildEvidenceBundle } from '../src/engine/report.js';
import { detectFormat, extractAndroidXmlStrings } from '../src/engine/formats.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const byId = Object.fromEntries(SAMPLES.map((s) => [s.id, s]));
async function analyzeSample(id) {
  const s = byId[id];
  assert.ok(s, `sample ${id} exists`);
  return analyzeArtifact(decodeSample(s), { name: s.name, isSample: true });
}

// Every bundled sample is a real file in artifacts/: bytes and SHA-256 must match.
for (const s of SAMPLES) {
  const file = s.name;
  const onDisk = fs.readFileSync(path.join(root, 'artifacts', file));
  assert.equal(onDisk.length, s.bytes, `${file} size matches the built sample`);
  const sha = crypto.createHash('sha256').update(onDisk).digest('hex');
  assert.equal(sha, s.sha256, `${file} sha256 matches provenance`);
  assert.deepEqual(Buffer.from(decodeSample(s)), onDisk, `${file} inline bytes equal the artifact on disk`);
}

const elf = await analyzeSample('sample-vaultcheck');
assert.equal(elf.format, 'elf');
assert.equal(elf.arch, 'AArch64');
assert.equal(elf.hashes.sha256.length, 64);
assert.equal(elf.hashes.sha1.length, 40);
assert.equal(elf.entry, 0x800);
assert.ok(elf.sections.length > 10);
assert.ok(elf.libraries.includes('libc.so.6'));
assert.ok(elf.symbols.some((s) => s.name === 'verify_token'));
assert.ok(elf.mitigations.some((m) => m.name === 'PIE' && m.state === 'enabled'));
assert.ok(elf.strings.all.some((s) => s.value === 'REA{evidence_c0de_aarch64}' && s.kind === 'flag'));
const appFns = elf.disasm.functions.filter((f) => !f.runtime).map((f) => f.name);
assert.deepEqual(appFns.sort(), ['checksum', 'main', 'print_report', 'verify_token']);
const verify = elf.disasm.functions.find((f) => f.name === 'verify_token');
assert.ok(verify.calls.some((c) => c.includes('strlen')));
assert.ok(verify.calls.some((c) => c.includes('strcmp')));
assert.ok(verify.calls.includes('checksum'));
assert.match(verify.pseudocode, /checksum\(/);
assert.ok(verify.instructions.some((i) => i.mnemonic === 'bl' && i.comment && i.comment.includes('checksum')));
assert.ok(verify.instructions.some((i) => i.stringRef != null && i.comment.includes('REA{')));
assert.ok(elf.callGraph.some((e) => e.from === 'main' && e.to === 'verify_token'));
assert.ok(elf.indicators.some((i) => i.title.includes('flag-like token') && i.severity === 'medium'));
assert.ok(elf.indicators.every((i) => typeof i.ref === 'number'));

const js = await analyzeSample('sample-courier');
assert.equal(js.format, 'javascript');
assert.equal(js.js.secrets.length, 1);
assert.equal(js.js.secrets[0].name, 'COURIER_API_TOKEN');
assert.ok(js.js.ipc.length >= 8);
assert.ok(js.js.endpoints.length >= 3);
assert.ok(js.js.endpoints.some((e) => e.url.includes('api.courier.example')));
assert.ok(js.indicators.some((i) => i.severity === 'high' && i.title.includes('credentials')));
assert.match(answerQuestion('Explain registerIpc', js, {}).text, /registerIpc/);
assert.equal(answerQuestion('Find secrets', js, {}).items[0].value, 'sk_live_courier_7f3a9c2e41b8d6a0');

const jq = await analyzeSample('sample-jquery');
assert.equal(jq.format, 'javascript');
assert.ok(jq.js.functions.length > 50);
assert.ok(jq.js.sinks.some((s) => s.name.includes('innerHTML')));
assert.ok(jq.js.endpoints.some((e) => e.url.includes('jquery.com')));

const har = await analyzeSample('sample-har');
assert.equal(har.format, 'har');
assert.equal(har.network.summary.requests, 8);
assert.equal(har.network.summary.hosts, 4);
assert.equal(har.network.summary.failed, 1);
assert.equal(har.network.summary.corsWildcard, 1);
assert.ok(har.network.flags.some((f) => f.severity === 'medium' && f.title.includes('404')));
assert.ok(har.network.flags.some((f) => f.title.includes('Plaintext HTTP')));

const apk = await analyzeSample('sample-apk');
assert.equal(apk.format, 'zip');
assert.equal(apk.archive.kind, 'apk');
assert.ok(apk.archive.members.length > 250);
assert.ok(apk.archive.permissions.includes('android.permission.INTERNET'));
assert.ok(apk.archive.sigFiles.some((f) => f.endsWith('.RSA')));
assert.ok(apk.archive.dexFiles.includes('classes.dex'));
assert.ok(apk.archive.extracted['AndroidManifest.xml'].text.includes('android.permission.INTERNET'));
assert.ok(apk.archive.extracted['AndroidManifest.xml'].text.includes('com.trianguloy.urlchecker'));
assert.ok(apk.indicators.some((i) => i.title.includes('Android package structure')));
const manifestBytes = Buffer.from([0x03, 0x00, 0x08, 0x00, 0x10, 0x00, 0x00, 0x00]);
assert.deepEqual(extractAndroidXmlStrings(manifestBytes), []);

const wasm = await analyzeSample('sample-wasm');
assert.equal(wasm.format, 'wasm');
assert.deepEqual(wasm.wasm.exports.map((e) => e.name), ['memory', 'add', 'fnv1a']);
assert.equal(wasm.wasm.imports.length, 1);
assert.equal(wasm.wasm.imports[0].name, 'env.log');

const elf2 = await analyzeSample('sample-vaultcheck-v2');
const d = diffAnalyses(elf, elf2);
assert.equal(d.summary.identical, false);
assert.ok(d.functions.added.some((f) => f.name === 'normalize_token'));
assert.ok(d.functions.changed.some((f) => f.name === 'verify_token'));
assert.ok(d.endpoints.added.includes('https://telemetry.example.invalid/v3/report'));
assert.ok(d.endpoints.removed.includes('https://telemetry.example.invalid/v2/checkin'));
assert.ok(d.strings.added.some((s) => s.value.includes('/v3/report')));

const q = answerQuestion('What looks suspicious?', elf, {});
assert.match(q.text, /signal/);
assert.ok(q.items.some((i) => i.label.includes('flag-like token')));
assert.match(answerQuestion('Explain verify_token', elf, {}).text, /checksum/);
assert.match(answerQuestion('Check entropy', elf, {}).text, /entropy/i);
assert.match(answerQuestion('Show endpoints', elf, {}).text, /telemetry\.example\.invalid/);
assert.ok(nextProbes(elf).length > 0);

const preSigns = '# REA Workbench report';
assert.ok(buildMarkdownReport({ name: 'vaultcheck.elf', analysis: elf, findings: [], unknowns: [{ text: 'x', resolved: false }], evidence: [], bundled: true }).startsWith(preSigns));
const bundle = buildEvidenceBundle({ id: 'sample-vaultcheck', name: 'vaultcheck.elf', bundled: true, isSample: true, analysis: elf, findings: [], unknowns: [], evidence: [] });
assert.equal(bundle.schema, 'rea-workbench/evidence-bundle/1');
assert.equal(bundle.target.hashes.sha256, elf.hashes.sha256);
assert.equal(bundle.target.bundled, true);

const x86 = new Uint8Array([0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x20, 0xe8, 0x00, 0x00, 0x00, 0x00, 0x48, 0x8d, 0x3d, 0x10, 0x00, 0x00, 0x00, 0x31, 0xc0, 0xc3]);
const decoded = disassembleX86(x86, 0, 0x1000, x86.length, { symbolAt: () => null, stringAt: () => null });
assert.deepEqual(decoded.map((i) => i.mnemonic), ['push', 'mov', 'sub', 'call', 'lea', 'xor', 'ret']);
assert.equal(decoded[4].resolved, 0x1014 + 0x10);
assert.equal(detectFormat(new Uint8Array([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0]), 'x.wasm').format, 'wasm');

const random = new Uint8Array(128).map((_, i) => (i * 73 + 11) & 0xff);
const unknown = await analyzeArtifact(random, { name: 'blob.bin' });
assert.equal(unknown.format, 'unknown');
assert.ok(unknown.verdict.headline.length > 0);

console.log('engine tests passed: real ELF, JS, jQuery, HAR, APK, WASM, diff, agent, reports, x86-64, unknown');
