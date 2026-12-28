import { detectFormat, parseElf, parsePe, parseMacho, parseZip, parseWasm, parseSimpleContainer, extractZipMember, extractAndroidXmlStrings, FORMAT_LABELS } from './formats.js';
import { extractStrings, buildByteProfile } from './profile.js';
import { analyzeJavaScript, analyzeHar, analyzeJson } from './source.js';
import { disassemble } from './code.js';
import { liftFunction, inferArgCount } from './lift.js';
import { hashAll, hex, fmtBytes, entropy, cstr, decodeBytes, printableRatio, readU32 } from './util.js';

const SEV_RANK = { high: 0, medium: 1, low: 2, info: 3 };

function mergeJs(parts) {
  const out = { source: null, lines: 0, bytes: 0, imports: [], exports: [], ipc: [], routes: [], endpoints: [], secrets: [], sinks: [], envVars: [], base64: [], functions: [], stats: { nonEmpty: 0, maxLine: 0, longLines: 0, commentLines: 0, hexEscapes: 0, evalCount: 0, urlCount: 0, sinkCount: 0, secretCount: 0, importCount: 0 }, sources: [] };
  for (const p of parts) {
    if (!p) continue;
    out.lines += p.lines; out.bytes += p.bytes;
    out.sources.push(p.source || '(inline)');
    for (const k of ['imports', 'exports', 'ipc', 'routes', 'endpoints', 'secrets', 'sinks', 'envVars', 'base64', 'functions']) out[k].push(...p[k]);
    for (const k of Object.keys(p.stats)) out.stats[k] = (out.stats[k] || 0) + p.stats[k];
    out.stats.maxLine = Math.max(out.stats.maxLine, p.stats.maxLine);
  }
  return out;
}

export async function analyzeArtifact(bytes, opts = {}) {
  const name = opts.name || 'artifact';
  const det = detectFormat(bytes, name);
  const format = det.format;
  let parsed;
  let limitations = [];
  const profile = buildByteProfile(bytes, 128);
  const strings = extractStrings(bytes, { minLen: 4, maxScan: 8 * 1024 * 1024, limit: 5000 });
  if (bytes.length > 8 * 1024 * 1024) limitations.push('String scan limited to the first 8 MB.');
  const hashes = await hashAll(bytes);

  let js = null, network = null, jsonInfo = null, archive = null;

  if (format === 'elf') parsed = parseElf(bytes);
  else if (format === 'pe') parsed = parsePe(bytes);
  else if (format === 'macho') parsed = parseMacho(bytes);
  else if (format === 'zip') {
    parsed = parseZip(bytes);
    archive = { ...parsed, ...(await analyzeArchive(bytes, parsed, limitations)) };
    if (archive.jsParts.length) js = mergeJs(archive.jsParts);
    if (archive.memberSignals.length) limitations.push(...[]);
  } else if (format === 'wasm') parsed = parseWasm(bytes);
  else if (format === 'har') {
    const text = decodeBytes(bytes);
    const har = JSON.parse(text);
    network = analyzeHar(har);
    parsed = { format: 'har', formatLabel: `HAR capture · ${network.summary.requests} requests · ${network.summary.hosts} hosts`, sections: [], segments: [], symbols: [], functions: [], imports: [], exports: [], libraries: [], mitigations: [] };
    jsonInfo = analyzeJson(text);
  } else if (format === 'json') {
    const text = decodeBytes(bytes);
    jsonInfo = analyzeJson(text);
    parsed = { format: 'json', formatLabel: `JSON document · ${jsonInfo.type} · ${jsonInfo.nodes} nodes`, sections: [], segments: [], symbols: [], functions: [], imports: [], exports: [], libraries: [], mitigations: [] };
  } else if (format === 'javascript') {
    const text = decodeBytes(bytes);
    js = analyzeJavaScript(text, { source: name });
    parsed = { format: 'javascript', formatLabel: `JavaScript source · ${js.lines} lines`, arch: null, bits: null, endian: null, sections: [], segments: [], symbols: [], functions: [], imports: [], exports: [], libraries: [], mitigations: [] };
  } else if (format === 'text') {
    const text = decodeBytes(bytes.subarray(0, Math.min(bytes.length, 512 * 1024)));
    parsed = { format: 'text', formatLabel: `UTF-8 text · ${bytes.length} bytes`, arch: null, bits: null, endian: null, sections: [], segments: [], symbols: [], functions: [], imports: [], exports: [], libraries: [], mitigations: [] };
    if (/https?:\/\//.test(text)) limitations.push('Text contains URLs; see Strings and Overview signals.');
  } else {
    parsed = parseSimpleContainer(format, bytes);
  }
  limitations = [...(limitations || []), ...(parsed.limitations || [])];
  parsed.format = parsed.format || format;
  parsed.libraries = parsed.libraries || [];

  // Map bytes to virtual addresses for string comments and markers
  const stringAtAddr = buildStringLookup(bytes, parsed, strings, format);
  const functions = parsed.functions || [];
  const symbolMap = new Map();
  for (const f of functions) symbolMap.set(f.address, f.name);
  for (const s of parsed.symbols || []) if (s.address && (s.type === 'FUNC' || s.name.includes('@'))) symbolMap.set(s.address, s.name);
  for (const [a, n] of Object.entries(parsed.pltMap || {})) symbolMap.set(Number(a), n);
  const ctx = {
    stringAt: (addr) => stringAtAddr.get(addr) ?? null,
    symbolAt: (addr) => symbolMap.get(addr) || null,
    pltMap: parsed.pltMap || {}
  };

  // Disassembly + heuristic lift
  let disasm = { arch: parsed.arch || null, supported: false, functions: [], totalInstructions: 0, truncated: false, note: '' };
  var resolvedFns = [];
  if (['elf', 'pe', 'macho'].includes(format) && parsed.arch && /aarch64|arm64|x86-64|x86_64|amd64|^x86$/i.test(parsed.arch)) {
    const arch = parsed.arch;
    const seenAddr = new Set();
    const rawFns = [];
    const consider = (f) => {
      if (seenAddr.has(f.address)) return;
      let offset = f.offset;
      if (offset == null && parsed._vaddrToOffset) offset = parsed._vaddrToOffset(f.address);
      if (offset == null || offset < 0 || offset >= bytes.length) return;
      seenAddr.add(f.address);
      rawFns.push({ ...f, offset });
    };
    for (const f of functions) consider(f);
    if (!rawFns.length && parsed.entry != null) {
      const off = parsed._vaddrToOffset ? parsed._vaddrToOffset(parsed.entry) : null;
      if (off != null) rawFns.push({ name: 'entry', address: parsed.entry, size: 512, offset: off });
    }
    const result = [];
    let totalIns = 0, truncated = false;
    for (const f of rawFns.slice(0, 60)) {
      if (totalIns > 7000) { truncated = true; break; }
      const size = Math.min(Math.max(f.size || 64, 4), 4096);
      let ins = disassemble(bytes, arch, f.offset, f.address, size, ctx);
      if (f.source === 'entry' && ins.length > 4) {
        const retIdx = ins.findIndex((x) => x.mnemonic === 'ret');
        if (retIdx >= 0 && retIdx < ins.length - 1) ins = ins.slice(0, retIdx + 1);
      }
      if (!ins.length) continue;
      totalIns += ins.length;
      const argCount = inferArgCount(ins, arch);
      const runtime = /^(?:_|__)|_tm_clones$|^frame_dummy$|^call_weak_fn$/.test(f.name);
      result.push({
        name: f.name, address: f.address, size: f.size || size, offset: f.offset, argCount, runtime,
        instructions: ins,
        calls: Array.from(new Set(ins.filter((i) => i.target != null).map((i) => i.targetName || symbolMap.get(i.target) || (parsed.pltMap || {})[i.target] || null).filter(Boolean))),
        stringRefs: Array.from(new Set(ins.filter((i) => i.stringRef != null).map((i) => i.stringRef)))
      });
    }
    const argCounts = {};
    for (const f of result) argCounts[f.name] = f.argCount;
    for (const f of result) {
      f.pseudocode = liftFunction(f, arch, { stringAt: ctx.stringAt, symbolAt: ctx.symbolAt, functions: result, argCounts });
    }
    result.sort((a, b) => (Number(a.runtime) - Number(b.runtime)) || (a.address - b.address));
    disasm = { arch, supported: true, functions: result, totalInstructions: totalIns, truncated, note: 'Built-in decoder supports a common integer/control-flow subset. Unrecognized instructions are shown as dc32/db.' };
  } else if (['elf', 'pe', 'macho'].includes(format)) {
    disasm.note = `No built-in decoder for ${parsed.arch || 'this architecture'}.`;
  }

  // Build call graph
  const callGraph = [];
  for (const f of disasm.functions) for (const callee of f.calls) callGraph.push({ from: f.name, to: callee });

  const indicators = buildIndicators({ format, parsed, profile, strings, js, network, archive, disasm, name, bytes, stringAtAddr, jsonInfo, callGraph });
  indicators.sort((a, b) => (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9));
  indicators.forEach((ind, i) => { ind.ref = i + 1; });

  const verdict = buildVerdict({ format, parsed, profile, strings, js, network, archive, disasm, indicators, jsonInfo, size: bytes.length });
  const stats = {
    functions: (parsed.functions || []).length, symbols: (parsed.symbols || []).length, imports: (parsed.imports || []).length,
    sections: (parsed.sections || []).length, strings: strings.total, blocks: profile.blocks.length
  };

  return {
    name, size: bytes.length, format, formatLabel: parsed.formatLabel || FORMAT_LABELS[format] || format, family: det.family,
    arch: parsed.arch || null, bits: parsed.bits || null, endian: parsed.endian || null, entry: parsed.entry ?? null,
    hashes, entropy: profile, strings, sections: parsed.sections || [], segments: parsed.segments || [], symbols: parsed.symbols || [],
    imports: parsed.imports || [], exports: parsed.exports || [], libraries: parsed.libraries || [], mitigations: parsed.mitigations || [],
    functions: parsed.functions || [], functionsRaw: undefined, disasm, callGraph, js, network, archive, json: jsonInfo, wasm: parsed.wasm || null,
    pdf: parsed.pdf || null, png: parsed.png || null, javaClass: parsed.javaClass || null, dex: parsed.dex || null, slices: parsed.slices || null,
    indicators, verdict, stats, limitations,
    _ctx: { stringAt: ctx.stringAt, symbolAt: ctx.symbolAt }
  };
}

function buildStringLookup(bytes, parsed, strings, format) {
  const map = new Map();
  if (!['elf', 'pe', 'macho'].includes(format)) return map;
  const secs = parsed.sections || [];
  for (const s of strings.all) {
    let addr = null;
    for (const sec of secs) {
      if (sec.offset == null || sec.size == null) continue;
      if (s.offset >= sec.offset && s.offset < sec.offset + sec.size) {
        if (sec.addr != null) addr = sec.addr + (s.offset - sec.offset);
        break;
      }
    }
    if (addr != null && !map.has(addr)) map.set(addr, s.value);
  }
  return map;
}

async function analyzeArchive(bytes, parsed, limitations) {
  const extracted = {};
  const jsParts = [];
  const memberSignals = [];
  const members = parsed.members || [];
  let extractedCount = 0;
  for (const m of members) {
    if (m.isDir || m.size > 300 * 1024) continue;
    const isTextName = /\.(js|mjs|cjs|json|xml|txt|mf|html|css|md|properties|yml|yaml)$/i.test(m.name) || /AndroidManifest\.xml$|MANIFEST\.MF$/.test(m.name);
    const isDex = /classes\d*\.dex$/i.test(m.name);
    if (!isTextName && !isDex) continue;
    if (extractedCount > 24) { limitations.push('Archive text extraction stopped after 24 members.'); break; }
    extractedCount++;
    const r = await extractZipMember(bytes, m);
    if (r.error) { extracted[m.name] = { error: r.error, size: m.size }; continue; }
    if (isDex) {
      const text = decodeBytes(r.bytes);
      const strs = text.split(/[^ -~]{2,}/).filter((s) => s.length >= 4);
      extracted[m.name] = { text: strs.slice(0, 80).join('\n'), binary: true, size: m.size };
      const urls = text.match(/https?:\/\/[^\s\x00-\x1f"'<>]+/g) || [];
      if (urls.length) memberSignals.push({ member: m.name, kind: 'endpoint', value: urls[0], count: urls.length });
      const sec = text.match(/[A-Za-z0-9_\-]*key[A-Za-z0-9_\-]*/gi) || [];
      if (sec.length) memberSignals.push({ member: m.name, kind: 'secret-shaped', value: sec[0], count: sec.length });
      continue;
    }
    if (/AndroidManifest\.xml$/.test(m.name)) {
      const manifestStrings = extractAndroidXmlStrings(r.bytes);
      if (manifestStrings.length) {
        extracted[m.name] = { text: manifestStrings.join('\n').slice(0, 40000), size: m.size, binary: true, axml: true };
        continue;
      }
    }
    const text = decodeBytes(r.bytes);
    const pr = printableRatio(r.bytes);
    if (pr < 0.6) { extracted[m.name] = { binary: true, size: m.size }; continue; }
    extracted[m.name] = { text: text.slice(0, 40000), size: m.size, truncated: text.length > 40000 };
    if (/\.(js|mjs|cjs)$/i.test(m.name) || /bridge\.js$/.test(m.name)) {
      jsParts.push(analyzeJavaScript(text, { source: m.name }));
    }
    const urls = text.match(/https?:\/\/[^\s"'<>)]+/g) || [];
    for (const u of Array.from(new Set(urls)).slice(0, 4)) memberSignals.push({ member: m.name, kind: 'endpoint', value: u });
    const keyHits = text.match(/(?:sk[_-](?:live[_-]|test[_-])?[A-Za-z0-9]{12,}|[A-Za-z0-9_]*(?:key|token|secret)[A-Za-z0-9_]*\s*[:=]\s*['"][^'"]{6,}['"])/gi) || [];
    for (const k of Array.from(new Set(keyHits)).slice(0, 4)) memberSignals.push({ member: m.name, kind: 'secret-shaped', value: k.slice(0, 100) });
  }
  // manifest hints
  const manifestText = extracted['AndroidManifest.xml']?.text || '';
  const perms = [];
  const permRe = /\bandroid\.permission\.([A-Z][A-Z0-9_]+)\b/g;
  let mm; while ((mm = permRe.exec(manifestText))) perms.push(mm[0]);
  const sigFiles = members.filter((m) => /^META-INF\/.*\.(RSA|DSA|EC|SF|MF)$/i.test(m.name)).map((m) => m.name);
  const dexFiles = members.filter((m) => /^classes\d*\.dex$/i.test(m.name)).map((m) => m.name);
  const webViews = members.filter((m) => /WebView/.test(extracted[m.name]?.text || '')).map((m) => m.name);
  return { extracted, jsParts, memberSignals, permissions: Array.from(new Set(perms)), sigFiles, dexFiles, webViews, kind: parsed.kind };
}

function firstIndicator(list, severity) { return list.find((i) => i.severity === severity); }

function buildIndicators({ format, parsed, profile, strings, js, network, archive, disasm, name, bytes, stringAtAddr, jsonInfo, callGraph }) {
  const ind = [];
  const push = (severity, title, detail, focus = {}) => ind.push({ severity, title, detail, tab: focus.tab || 'overview', focus });
  const urls = strings.all.filter((s) => s.kind === 'url');
  const flags = strings.all.filter((s) => s.kind === 'flag');
  const secrets = strings.all.filter((s) => s.kind === 'secret');
  const paths = strings.all.filter((s) => s.kind === 'path');

  if (format === 'elf' || format === 'pe' || format === 'macho') {
    const mits = parsed.mitigations || [];
    const disabled = mits.filter((m) => /disabled/.test(m.state));
    for (const m of disabled) push(m.name === 'NX stack' || m.name === 'DEP / NX' ? 'medium' : 'low', `${m.name} is disabled`, m.detail, { tab: 'overview' });
    const missingCanary = mits.find((m) => m.name === 'Stack canary' && m.state === 'not detected');
    if (missingCanary) push('low', 'No stack canary detected', 'No __stack_chk_fail / guard symbol in the symbol tables; stack buffers may be unprotected.', { tab: 'overview' });
    const present = mits.filter((m) => /enabled|present/.test(m.state)).map((m) => `${m.name} ${m.state.replace('enabled', '').trim()}`.trim());
    if (present.length) push('info', 'Hardening profile', present.join(' · '), { tab: 'overview' });

    if (profile.highRanges.length) {
      const covered = profile.highRanges.reduce((a, r) => a + (r.end - r.start), 0) / Math.max(1, bytes.length);
      push(covered > 0.25 ? 'medium' : 'low', 'High-entropy regions', `${profile.highRanges.length} region(s) with entropy ≥ 7.0 cover ${(covered * 100).toFixed(0)}% of the file. Packed, compressed, or encrypted data may be present.`, { tab: 'overview', offset: profile.highRanges[0].start });
    }
    if (flags.length) {
      push('medium', 'Embedded flag-like token', `${flags.length} flag-shaped string${flags.length > 1 ? 's' : ''}: ${flags.slice(0, 2).map((f) => `"${f.value}"`).join(', ')} at ${hex(flags[0].offset)} (file offset).`, { tab: 'strings', offset: flags[0].offset, query: flags[0].value });
    }
    if (secrets.length) {
      push('high', 'Credential-shaped string', `${secrets.length} secret-shaped string${secrets.length > 1 ? 's' : ''} found, e.g. "${secrets[0].value.slice(0, 48)}" at ${hex(secrets[0].offset)}.`, { tab: 'strings', offset: secrets[0].offset, query: secrets[0].value });
    }
    if (urls.length) {
      const uniq = Array.from(new Map(urls.map((u) => [u.value, u])).values());
      push('info', 'Embedded endpoints', `${uniq.length} URL string${uniq.length > 1 ? 's' : ''}: ${uniq.slice(0, 3).map((u) => u.value).join(' · ')}`, { tab: 'strings', offset: uniq[0].offset });
    }
    if (paths.length) {
      const uniq = Array.from(new Map(paths.map((u) => [u.value, u])).values());
      const suspicious = uniq.filter((p) => /^\/(?:etc|bin|usr\/bin|tmp|proc|dev)\/|\\Windows|cmd\.exe|powershell/i.test(p.value) || /^[A-Za-z]:\\/.test(p.value));
      if (suspicious.length) push('low', 'Filesystem or shell paths', `${suspicious.length} path string(s) reference system locations: ${suspicious.slice(0, 3).map((p) => p.value).join(', ')}`, { tab: 'strings', offset: suspicious[0].offset });
    }
    const sensitiveImports = (parsed.imports || []).filter((i) => /^(system|execve|execvp|popen|fork|ptrace|mprotect|dlopen|send|connect|recv|socket|VirtualAlloc|VirtualProtect|CreateProcess\w*|LoadLibrary\w*|WinExec|InternetOpen\w*|URLDownloadToFile\w*)$/i.test(i.name));
    if (sensitiveImports.length) push('medium', 'Sensitive imports', Array.from(new Set(sensitiveImports.map((i) => i.name))).slice(0, 12).join(', '), { tab: 'symbols' });
    const verifyFns = disasm.functions.filter((f) => /(verify|authn|authorize|login|license|unlock|validate|token)/i.test(f.name));
    for (const f of verifyFns.slice(0, 2)) {
      push('info', `Verification routine: ${f.name}()`, `Calls ${f.calls.slice(0, 6).join(', ') || 'no direct symbols'}; ${f.stringRefs.length} string reference${f.stringRefs.length === 1 ? '' : 's'}.`, { tab: 'disassembly', function: f.name });
    }
    if (disasm.functions.length) {
      const appFns = disasm.functions.filter((f) => !f.runtime);
      push('info', `Disassembled ${disasm.totalInstructions} instructions`, `${appFns.length} application function${appFns.length === 1 ? '' : 's'} and ${disasm.functions.length - appFns.length} runtime functions across ${parsed.sections?.length || 0} sections.`, { tab: 'disassembly', function: (appFns.find((f) => /^_?main$/.test(f.name)) || appFns[0] || disasm.functions[0])?.name });
    }
    const libs = parsed.libraries || [];
    if (libs.length) push('info', 'Linked libraries', libs.slice(0, 8).join(', '), { tab: 'symbols' });
  }

  if (format === 'javascript' || (js && format === 'zip')) {
    if (js) {
      if (js.secrets.length) push('high', 'Hardcoded credentials or tokens', `${js.secrets.length} assignment${js.secrets.length > 1 ? 's' : ''}: ${js.secrets.slice(0, 3).map((s) => `${s.name} = ${s.value.slice(0, 28)}${s.value.length > 28 ? '…' : ''}`).join('; ')}`, { tab: 'code', line: js.secrets[0].line, source: js.secrets[0].source });
      const evalSinks = js.sinks.filter((s) => /eval|Function/.test(s.name));
      if (evalSinks.length) push('high', 'Dynamic code evaluation', `${evalSinks.map((s) => `${s.name} at line ${s.line}`).join('; ')}. User-influenced input here becomes code execution.`, { tab: 'code', line: evalSinks[0].line, source: evalSinks[0].source });
      const cpSinks = js.sinks.filter((s) => /child_process|exec|spawn/.test(s.name));
      if (cpSinks.length) push('medium', 'Process execution APIs', `${Array.from(new Set(cpSinks.map((s) => s.name))).join(', ')} referenced; review arguments for injection.`, { tab: 'code', line: cpSinks[0].line, source: cpSinks[0].source });
      const domSinks = js.sinks.filter((s) => /innerHTML|document\.write|outerHTML|dangerouslySetInnerHTML/.test(s.name));
      if (domSinks.length) push('medium', 'HTML injection sinks', `${domSinks.length} DOM write${domSinks.length > 1 ? 's' : ''} (${Array.from(new Set(domSinks.map((s) => s.name))).join(', ')}); templating into innerHTML can turn data into markup.`, { tab: 'code', line: domSinks[0].line, source: domSinks[0].source });
      if (js.base64.length) push('medium', 'Encoded blobs', `${js.base64.length} base64-sized or Buffer.from(..., 'base64') blob${js.base64.length > 1 ? 's' : ''}; first at line ${js.base64[0].line} (${js.base64[0].length} chars).`, { tab: 'code', line: js.base64[0].line, source: js.base64[0].source });
      const sandboxOff = js.sinks.length ? null : null;
      if (/sandbox\s*:\s*false/.test(js.sources?.length ? '' : '')) { /* handled below for direct text */ }
      const epUrls = Array.from(new Set(js.endpoints.map((e) => e.url)));
      if (epUrls.length) push('info', 'Outbound endpoints', `${epUrls.length} URL string${epUrls.length > 1 ? 's' : ''}: ${epUrls.slice(0, 4).join(' · ')}`, { tab: 'code', line: js.endpoints[0].line, source: js.endpoints[0].source });
      if (js.ipc.length) push('info', 'IPC surface', `${js.ipc.length} IPC channel${js.ipc.length > 1 ? 's' : ''}: ${Array.from(new Set(js.ipc.map((i) => i.channel))).slice(0, 6).join(', ')}`, { tab: 'code', line: js.ipc[0].line, source: js.ipc[0].source });
      if (js.routes.length) push('info', 'Application routes', js.routes.slice(0, 6).map((r) => `${r.method} ${r.path}`).join(' · '), { tab: 'code', line: js.routes[0].line, source: js.routes[0].source });
      if (js.envVars.length) push('low', 'Environment dependencies', `${js.envVars.length} process.env lookup${js.envVars.length > 1 ? 's' : ''}: ${Array.from(new Set(js.envVars.map((e) => e.name))).slice(0, 6).join(', ')}`, { tab: 'code', source: js.envVars[0].source });
    }
  }

  if (archive) {
    if (archive.kind === 'apk') {
      push('info', 'Android package structure', `${parsed.members.length} entries · ${archive.dexFiles.join(', ') || 'no classes.dex'} · ABIs: ${parsed.abis.join(', ') || 'none'} · signature files: ${archive.sigFiles.length ? archive.sigFiles.join(', ') : 'none'}`, { tab: 'archive' });
      if (archive.permissions.length) {
        const sensitive = archive.permissions.filter((p) => /AUDIO|CONTACTS|LOCATION|CAMERA|SMS|PHONE|CALL_LOG|ACCOUNTS/.test(p));
        if (sensitive.length) push('low', 'Sensitive permissions in manifest metadata', sensitive.join(', '), { tab: 'archive' });
      }
      if (archive.webViews.length) push('low', 'WebView layout referenced', `${archive.webViews.join(', ')} references a WebView; check loaded URLs and JS bridges.`, { tab: 'archive' });
    }
    if (archive.memberSignals.length) {
      const eps = archive.memberSignals.filter((s) => s.kind === 'endpoint');
      if (eps.length) push('info', 'Endpoints inside archive', `${Array.from(new Set(eps.map((e) => e.value))).slice(0, 4).join(' · ')}`, { tab: 'archive' });
      const secs = archive.memberSignals.filter((s) => s.kind === 'secret-shaped');
      if (secs.length) push('medium', 'Secret-shaped values in members', `${Array.from(new Set(secs.map((s) => `${s.member}: ${s.value}`))).slice(0, 3).join(' · ')}`, { tab: 'archive' });
    }
    const sig = archive.sigFiles?.length ? 'DS/signature entries present' : 'No DS/signature entries listed';
    push('info', 'Archive signature entries', sig, { tab: 'archive' });
  }

  if (network) {
    const s = network.summary;
    const authGroups = network.entries.filter((e) => e.authHeaders.length);
    if (s.authCount) {
      const hosts = Array.from(new Set(authGroups.map((e) => e.host)));
      push('medium', 'Auth headers on captured requests', `${s.authCount} request${s.authCount > 1 ? 's' : ''} carry authorization, cookie, or key headers to ${hosts.join(', ')}. Treat tokens in the capture as live secrets.`, { tab: 'network', entry: authGroups[0]?.index });
    }
    const failed = network.entries.filter((e) => e.status >= 400);
    for (const f of failed.slice(0, 3)) push(f.status >= 500 ? 'high' : 'medium', `Request #${f.index} failed with ${f.status}`, `${f.method} ${f.host}${f.path}${f.responseText ? ' — ' + f.responseText.slice(0, 140) : ''}`, { tab: 'network', entry: f.index });
    const cors = network.entries.filter((e) => e.cors);
    if (cors.length) push('medium', 'CORS wildcard responses', `${cors.length} response${cors.length > 1 ? 's' : ''} return access-control-allow-origin: *. Any origin can read the response if credentials are not required.`, { tab: 'network', entry: cors[0].index });
    const debugPayloads = network.entries.filter((e) => /\bdebug\b|trace|verbose/i.test(e.postText || ''));
    if (debugPayloads.length) push('low', 'Debug-looking payload', `${debugPayloads.length} POST body${debugPayloads.length > 1 ? 's' : ''} include debug/trace fields, e.g. request #${debugPayloads[0].index}.`, { tab: 'network', entry: debugPayloads[0].index });
    const qCred = network.entries.filter((e) => e.query.some((q) => /token|key|secret|auth|session|password/i.test(q.name)));
    if (qCred.length) push('high', 'Credential-shaped query parameters', `${qCred.length} request${qCred.length > 1 ? 's' : ''} place token-like values in URLs (logged by proxies and servers).`, { tab: 'network', entry: qCred[0].index });
    push('info', 'Capture summary', `${s.requests} requests across ${s.hosts} hosts · ${s.failed} failed · ${(s.totalBytes / 1024).toFixed(1)} KB transferred · ${s.totalTime} ms total`, { tab: 'network' });
  }

  if (format === 'wasm' && parsed.wasm) {
    push('info', 'WebAssembly surface', `${parsed.wasm.exports.length} export(s) (${parsed.wasm.exports.map((e) => e.name).join(', ')}) · ${parsed.wasm.imports.length} import(s) · memory ${parsed.wasm.memory ? parsed.wasm.memory.min + ' page(s)' : 'none'}`, { tab: 'overview' });
  }

  if (format === 'json' && jsonInfo) {
    if (jsonInfo.urls?.length) push('info', 'URLs in JSON document', jsonInfo.urls.slice(0, 4).join(' · '), { tab: 'overview' });
    push('info', 'JSON document', `${jsonInfo.type} · ${jsonInfo.nodes} nodes · depth ${jsonInfo.depth} · keys: ${(jsonInfo.topKeys || []).slice(0, 8).join(', ')}`, { tab: 'overview' });
  }

  if (format === 'pdf' && parsed.pdf?.hints?.length) push('medium', 'Active content hints in PDF', parsed.pdf.hints.join(', '), { tab: 'overview' });

  if (!ind.length) push('info', 'Format identified', `${parsed.formatLabel} · ${profile.blocks.length} blocks · overall entropy ${profile.overall}`, { tab: 'overview' });
  return ind;
}

function buildVerdict({ format, parsed, profile, strings, js, network, archive, disasm, indicators, jsonInfo, size }) {
  const topSig = indicators.filter((i) => i.severity === 'high' || i.severity === 'medium');
  let headline, summary;
  const appFns = disasm.functions.filter((f) => !f.runtime);
  if (format === 'elf' || format === 'pe' || format === 'macho') {
    const feats = [];
    if (appFns.some((f) => /(verify|authn|authorize|login|license|unlock|validate|token)/i.test(f.name))) feats.push('a token check');
    if (appFns.some((f) => /(hash|checksum|crypt|sha|md5|encode|decode)/i.test(f.name))) feats.push('a hash routine');
    if (strings.all.some((s) => s.kind === 'url')) feats.push('embedded endpoints');
    if (strings.all.some((s) => /\/bin\/sh|cmd\.exe|powershell/i.test(s.value))) feats.push('shell references');
    const kind = format === 'elf' ? (parsed.bits === 64 ? 'ELF64' : 'ELF32') : format === 'pe' ? 'PE' : 'Mach-O';
    headline = `${parsed.arch} ${kind}${parsed.mitigations?.some((m) => m.name === 'PIE' && m.state === 'enabled') ? ' PIE' : ''}${feats.length ? ' with ' + feats.slice(0, 3).join(', ') : ''}`;
    const chain = disasm.functions.find((f) => /^_?main$/.test(f.name))?.calls || [];
    summary = `${parsed.formatLabel}. ${appFns.length} application function${appFns.length === 1 ? '' : 's'}${chain.length ? ` (main → ${chain.slice(0, 4).join(', ')}${chain.length > 4 ? ', …' : ''})` : ''}, ${parsed.imports?.length || 0} imports, ${strings.total} strings${topSig.length ? `, and ${topSig.length} signal${topSig.length > 1 ? 's' : ''} to review` : ''}. Overall entropy ${profile.overall}/8.0.`;
  } else if (format === 'javascript' || (format === 'zip' && js)) {
    const src = js || { stats: {}, secrets: [], sinks: [], endpoints: [], ipc: [], routes: [] };
    const hosts = Array.from(new Set(src.endpoints.map((e) => { try { return new URL(e.url).host; } catch { return e.url; } })));
    headline = format === 'zip' ? `${archive.kind.toUpperCase()} with embedded JavaScript and ${src.endpoints.length} endpoints` : `JavaScript source with ${src.ipc.length} IPC channel${src.ipc.length === 1 ? '' : 's'}, ${src.endpoints.length} URL${src.endpoints.length === 1 ? '' : 's'}${src.secrets.length ? `, and ${src.secrets.length} hardcoded credential${src.secrets.length === 1 ? '' : 's'}` : ''}`;
    summary = `${src.lines || 0} lines across ${(src.sources || []).length || 1} file${(src.sources || []).length === 1 ? '' : 's'}. ${src.functions.length} functions · ${src.imports.length} imports · ${src.ipc.length} IPC handlers · ${src.sinks.length} risky sink${src.sinks.length === 1 ? '' : 's'}${hosts.length ? ` · hosts: ${hosts.slice(0, 4).join(', ')}` : ''}.`;
  } else if (format === 'har' && network) {
    const s = network.summary;
    const f = network.entries.find((e) => e.status >= 400);
    headline = `Checkout capture: ${s.requests} requests across ${s.hosts} hosts${f ? `, ${s.failed} failed` : ''}${s.authCount ? `, ${s.authCount} carrying auth headers` : ''}`;
    summary = `HAR capture spanning ${s.totalTime} ms and ${(s.totalBytes / 1024).toFixed(1)} KB. ${network.hosts.slice(0, 4).map((h) => `${h.host} (${h.count})`).join(' · ')}.`;
  } else if (format === 'zip') {
    headline = `${parsed.kind.toUpperCase()} archive with ${parsed.members.length} entries`;
    summary = `${parsed.members.slice(0, 6).map((m) => m.name).join(' · ')}${parsed.members.length > 6 ? ' · …' : ''}.`;
  } else if (format === 'wasm' && parsed.wasm) {
    headline = `WebAssembly module exporting ${parsed.wasm.exports.map((e) => e.name).slice(0, 4).join(', ') || 'nothing'}`;
    summary = `WebAssembly version ${parsed.wasm.versions || parsed.version || 1}; ${parsed.wasm.imports.length} imports, ${parsed.wasm.exports.length} exports, ${parsed.wasm.funcCount} local functions, memory ${parsed.wasm.memory ? parsed.wasm.memory.min + ' page(s)' : 'not declared'}.`;
  } else if (format === 'json' && jsonInfo) {
    headline = `JSON ${jsonInfo.type} with ${jsonInfo.nodes} nodes`;
    summary = `Top-level keys: ${(jsonInfo.topKeys || []).join(', ') || '(array)'}. Depth ${jsonInfo.depth}, ${jsonInfo.strings} string leaves${jsonInfo.urls?.length ? `, ${jsonInfo.urls.length} URL(s)` : ''}.`;
  } else {
    headline = `${parsed.formatLabel}`;
    summary = `${fmtBytes(size || 0)} · ${profile.blocks.length} entropy blocks · ${strings.total} strings extracted. Hex, strings, and raw byte terrain remain available.`;
  }
  return { headline, summary, tone: topSig.some((i) => i.severity === 'high') ? 'alert' : topSig.length ? 'notable' : 'calm' };
}

function bytesLength(parsed) { return parsed.size || 0; }

export function emptyAnalysis() { return null; }
