import fs from 'node:fs';
import path from 'node:path';
import {
  VERSION, CliError, absPath, plain, analyzePath, targetInfo, summarizeAnalysis, buildEvidence,
  appFunctions, findFunction, findJsFunction, functionDossier, computeXrefs, analyzeJsTree,
  formatAnalyzeText, formatFunctionText, formatStringsText, formatSearchText, formatXrefsText,
  formatCompareText, formatArchiveText, formatHarText, formatJsText, fmtAddr,
} from './core.mjs';
import { diffAnalyses } from '../engine/diff.js';
import { analyzeJavaScript } from '../engine/source.js';
import { getProvider } from './providers/index.mjs';

function nextHints(analysis, abs) {
  const hints = [];
  const fns = appFunctions(analysis);
  if (fns.length) {
    const verify = fns.find((f) => /^(verify|auth|unlock|license|login|validate)/i.test(f.name)) || fns.find((f) => /(verify|auth|unlock|license|login|validate)/i.test(f.name)) || fns[0];
    hints.push(`rea function ${abs} ${verify.name}`);
    hints.push(`rea decompile ${abs} ${verify.name}`);
    hints.push(`rea xrefs ${abs} ${verify.name}`);
  }
  const url = (analysis.strings?.all || []).find((s) => s.kind === 'url');
  if (url) hints.push(`rea strings ${abs} --kind url`);
  if (analysis.js) hints.push(`rea analyze-javascript-application ${abs} --json`);
  if (analysis.network) hints.push(`rea analyze-har ${abs} --json`);
  if (analysis.archive) hints.push(`rea inspect-artifact ${abs} --json`);
  if (analysis.format === 'elf' || analysis.format === 'pe' || analysis.format === 'macho') {
    const other = analysis.name.includes('v2') ? 'vaultcheck.elf' : 'vaultcheck-v2.elf';
    if (analysis.name.startsWith('vaultcheck')) hints.push(`rea compare-artifacts ${abs} artifacts/${other} --json`);
  }
  hints.push(`rea analyze ${abs} --detail complete --evidence_output evidence.json --json`);
  return Array.from(new Set(hints)).slice(0, 6);
}

export async function analyzeCommand(targetPath, opts = {}) {
  if (opts.provider && opts.provider !== 'builtin' && opts.provider !== 'built-in') {
    return getProvider(opts.provider).analyze(targetPath, { ...opts, command: opts.command || 'analyze' });
  }
  const { analysis, absPath: abs } = await analyzePath(targetPath);
  const detail = opts.detail || 'summary';
  if (!['summary', 'complete'].includes(detail)) throw new CliError('--detail must be summary or complete');
  const summary = summarizeAnalysis(analysis);
  const result = detail === 'complete' ? { ...summary, analysis: plain(analysis) } : summary;
  const ev = buildEvidence({ command: opts.command || 'analyze', analysis, abs, params: { detail }, summary, result });
  ev.next = nextHints(analysis, abs);
  return { evidence: ev, text: formatAnalyzeText(ev) };
}

function jsIndicators(js) {
  const ind = [];
  if (js.secrets.length) ind.push({ severity: 'high', title: 'Hardcoded credentials or tokens', detail: `${js.secrets.length} secret-shaped assignment${js.secrets.length > 1 ? 's' : ''}: ${js.secrets.slice(0, 3).map((s) => s.name).join(', ')}` });
  const evalSinks = js.sinks.filter((s) => /eval|Function/.test(s.name));
  if (evalSinks.length) ind.push({ severity: 'high', title: 'Dynamic code execution sinks', detail: `${evalSinks.length} eval/Function sink${evalSinks.length > 1 ? 's' : ''}` });
  const htmlSinks = js.sinks.filter((s) => /innerHTML|outerHTML|document\.write|dangerouslySetInnerHTML/.test(s.name));
  if (htmlSinks.length) ind.push({ severity: 'medium', title: 'HTML injection sinks', detail: `${htmlSinks.length} HTML sink${htmlSinks.length > 1 ? 's' : ''}: ${Array.from(new Set(htmlSinks.map((s) => s.name))).join(', ')}` });
  if (js.ipc.length) ind.push({ severity: 'info', title: 'IPC surface', detail: `${js.ipc.length} IPC channel${js.ipc.length > 1 ? 's' : ''} across main/preload/renderer` });
  if (js.endpoints.length) ind.push({ severity: 'info', title: 'Outbound endpoints', detail: `${js.endpoints.length} URL${js.endpoints.length > 1 ? 's' : ''}` });
  return ind;
}

function jsSummaryFromMerged(js, files) {
  const i = jsIndicators(js);
  return {
    path: null,
    files,
    totals: {
      files: files ? files.length : (js.sources?.length || 1),
      lines: js.lines,
      bytes: js.bytes,
      functions: js.functions.length,
      imports: js.imports.length,
      exports: js.exports.length,
      ipc: js.ipc.length,
      routes: js.routes.length,
      endpoints: js.endpoints.length,
      secrets: js.secrets.length,
      sinks: js.sinks.length,
      env_vars: js.envVars.length,
      base64: js.base64.length,
    },
    imports: js.imports,
    exports: js.exports,
    ipc: js.ipc,
    routes: js.routes,
    endpoints: js.endpoints,
    secrets: js.secrets,
    sinks: js.sinks,
    envVars: js.envVars,
    base64: js.base64,
    functions: js.functions,
    stats: js.stats,
    indicators: i,
  };
}

export async function analyzeJsApplicationCommand(targetPath, opts = {}) {
  const abs = absPath(targetPath);
  let st;
  try { st = fs.statSync(abs); } catch { throw new CliError(`No such file or directory: ${abs}`, 'not_found'); }
  if (st.isDirectory()) {
    const tree = analyzeJsTree(abs, { includeSkipped: !!opts.includeSkipped });
    const result = jsSummaryFromMerged(tree.js, tree.files);
    result.path = abs;
    const signals = result.indicators;
    const evTarget = {
      path: abs, name: path.basename(abs), kind: 'directory', size: tree.totalBytes,
      format: 'javascript-directory', format_label: `JavaScript application · ${tree.files.length} files`, hashes: { sha256: null },
    };
    const ev = buildEvidence({
      command: 'analyze-javascript-application', params: { path: abs }, target: evTarget,
      summary: { format: 'javascript-directory', files: tree.files.length, totals: result.totals, indicators: signals },
      result, limitations: ['Static pattern analysis only; nothing is executed.', 'node_modules, .git, build and dist directories are skipped unless --include-skipped is set.'],
      next: ['rea inspect-artifact ' + abs + ' --json', 'rea analyze ' + abs + ' --json'],
    });
    ev.next = ['rea strings/JS views: run analyze-javascript-application on a single file for line-accurate detail'];
    return { evidence: ev, text: formatJsText(ev) };
  }
  const { analysis, absPath: abs2 } = await analyzePath(abs);
  if (!analysis.js) throw new CliError(`${abs2} is ${analysis.formatLabel || analysis.format}, not JavaScript or a directory`, 'invalid_input');
  const result = jsSummaryFromMerged(analysis.js, null);
  result.path = abs2;
  result.format = analysis.format;
  result.member_js_sources = analysis.js.sources || [];
  result.indicators = analysis.indicators;
  const ev = buildEvidence({
    command: 'analyze-javascript-application', analysis, abs: abs2, params: { path: abs2 },
    summary: { format: analysis.formatLabel, ...summarizeAnalysis(analysis) }, result,
  });
  ev.next = [`rea analyze ${abs2} --detail complete --json`];
  return { evidence: ev, text: formatJsText(ev) };
}

export async function analyzeHarCommand(targetPath, opts = {}) {
  const { analysis, absPath: abs } = await analyzePath(targetPath);
  if (analysis.format !== 'har' || !analysis.network) throw new CliError(`${abs} is not a HAR capture (detected ${analysis.formatLabel || analysis.format})`, 'invalid_input');
  const n = analysis.network;
  const result = {
    summary: n.summary, hosts: n.hosts, methods: n.methods, entries: n.entries, flags: n.flags,
  };
  const ev = buildEvidence({
    command: 'analyze-har', analysis, abs, params: { path: abs },
    summary: { ...summarizeAnalysis(analysis), network: n.summary },
    result,
  });
  ev.next = ['Inspect requests with auth headers or non-2xx statuses shown above.'];
  return { evidence: ev, text: formatHarText(ev) };
}

export async function analyzeAndroidCommand(targetPath, opts = {}) {
  const { analysis, absPath: abs } = await analyzePath(targetPath);
  if (analysis.format !== 'zip' || analysis.archive?.kind !== 'apk') throw new CliError(`${abs} is not an APK (detected ${analysis.formatLabel || analysis.format})`, 'invalid_input');
  const a = analysis.archive;
  const manifestText = a.extracted?.['AndroidManifest.xml']?.text || '';
  const lines = manifestText.split('\n').filter(Boolean);
  const pkg = lines.find((l) => /^[a-z][a-z0-9_]*(\.[a-z0-9_]+)+$/i.test(l) && !l.startsWith('android.')) || null;
  const result = {
    kind: a.kind, member_count: a.members.length, package_guess: pkg,
    permissions: a.permissions, abis: a.abis, signature_files: a.sigFiles, dex_files: a.dexFiles,
    manifest_strings: lines.slice(0, 120), member_signals: a.memberSignals, indicators: analysis.indicators,
    js: analysis.js ? jsSummaryFromMerged(analysis.js, null).totals : null,
    extracted_members: Object.keys(a.extracted || {}),
  };
  const ev = buildEvidence({
    command: 'analyze-android-application', analysis, abs, params: { path: abs },
    summary: summarizeAnalysis(analysis), result,
  });
  ev.next = [`rea inspect-artifact ${abs} --json`, `rea strings ${abs} --kind url`];
  return { evidence: ev, text: formatAnalyzeText(ev) + (pkg ? `\npackage   ${pkg}` : '') };
}

export async function inspectArtifactCommand(targetPath, opts = {}) {
  const { analysis, absPath: abs } = await analyzePath(targetPath);
  const detail = opts.detail || 'summary';
  let result;
  if (analysis.archive) {
    const a = analysis.archive;
    result = {
      format: analysis.format, kind: a.kind, member_count: a.members.length,
      members: a.members.map((m) => ({ name: m.name, size: m.size, comp_size: m.compSize, method: m.methodLabel, flags: m.flags, crc32: m.crc32, is_dir: m.isDir })),
      abis: a.abis, permissions: a.permissions, signature_files: a.sigFiles, dex_files: a.dexFiles,
      member_signals: a.memberSignals, extracted_members: Object.keys(a.extracted || {}),
      js: analysis.js ? jsSummaryFromMerged(analysis.js, null).totals : null,
    };
  } else if (analysis.wasm) {
    result = { format: 'wasm', ...analysis.wasm };
  } else if (analysis.network) {
    result = { format: 'har', summary: analysis.network.summary, hosts: analysis.network.hosts, methods: analysis.network.methods, entries: analysis.network.entries, flags: analysis.network.flags };
  } else if (analysis.js) {
    result = { format: 'javascript', ...jsSummaryFromMerged(analysis.js, null) };
  } else {
    result = {
      format: analysis.format, format_label: analysis.formatLabel, arch: analysis.arch, bits: analysis.bits, endian: analysis.endian, entry: analysis.entry,
      sections: (analysis.sections || []).map((s) => ({ name: s.name, address: s.addr, size: s.size, offset: s.offset, type: s.type })),
      segments: analysis.segments || [],
      symbols: (analysis.symbols || []).slice(0, 500),
      imports: analysis.imports || [], exports: analysis.exports || [], libraries: analysis.libraries || [],
      mitigations: analysis.mitigations || [],
      function_count: appFunctions(analysis).length,
    };
  }
  if (detail === 'complete') result.analysis = plain(analysis);
  const ev = buildEvidence({
    command: 'inspect-artifact', analysis, abs, params: { detail }, summary: summarizeAnalysis(analysis), result,
  });
  ev.next = [`rea analyze ${abs} --json`];
  let text;
  if (analysis.archive) text = formatArchiveText(ev);
  else if (analysis.network) text = formatHarText(ev);
  else if (analysis.js) text = formatJsText(ev);
  else text = formatAnalyzeText(ev);
  return { evidence: ev, text };
}

export async function functionCommand(targetPath, query, opts = {}) {
  if (opts.provider && opts.provider !== 'builtin' && opts.provider !== 'built-in') {
    const mod = getProvider(opts.provider);
    const method = opts.command === 'decompile' ? 'decompile' : opts.command === 'instructions' ? 'instructions' : 'function';
    return mod[method](targetPath, query, { ...opts });
  }
  const { analysis, absPath: abs } = await analyzePath(targetPath);
  const fn = findFunction(analysis, query);
  if (fn) {
    const dossier = functionDossier(analysis, fn, opts.instructions !== false);
    const ev = buildEvidence({
      command: opts.command || 'function', analysis, abs, params: { function: query, pseudocode: !!opts.pseudocode },
      summary: summarizeAnalysis(analysis), result: dossier,
    });
    ev.next = [`rea decompile ${abs} ${fn.name} --json`, `rea instructions ${abs} ${fn.name} --json`, `rea xrefs ${abs} ${fn.name} --json`];
    const text = formatFunctionText(ev, { pseudocode: !!opts.pseudocode || opts.command === 'decompile', instructions: !!opts.instructionsOnly });
    return { evidence: ev, text };
  }
  const jsFn = findJsFunction(analysis, query);
  if (jsFn) {
    const result = { kind: 'javascript', name: jsFn.name, line: jsFn.line, params: jsFn.params || [], type: jsFn.kind, source: jsFn.source || analysis.name };
    const ev = buildEvidence({ command: opts.command || 'function', analysis, abs, params: { function: query }, summary: summarizeAnalysis(analysis), result });
    ev.next = [`rea analyze-javascript-application ${abs} --json`];
    return { evidence: ev, text: `REA Workbench ${VERSION} · ${ev.command}\ntarget    ${abs}\nfunction  ${jsFn.name}(${(jsFn.params || []).join(', ')}) · ${jsFn.kind} · line ${jsFn.line} in ${jsFn.source || analysis.name}\n\nThis is a static JavaScript view; open the file at the reported line for the body.` };
  }
  const names = appFunctions(analysis).map((f) => f.name).slice(0, 12).join(', ');
  const jsNames = (analysis.js?.functions || []).map((f) => f.name).slice(0, 12).join(', ');
  throw new CliError(`Function not found: ${query}${names ? ' — available: ' + names : ''}${jsNames ? ' — JS: ' + jsNames : ''}`, 'not_found');
}

export async function decompileCommand(targetPath, query, opts = {}) {
  return functionCommand(targetPath, query, { ...opts, command: 'decompile', pseudocode: true, instructions: false });
}

export async function instructionsCommand(targetPath, query, opts = {}) {
  return functionCommand(targetPath, query, { ...opts, command: 'instructions', instructionsOnly: true });
}

export async function xrefsCommand(targetPath, query, opts = {}) {
  if (opts.provider && opts.provider !== 'builtin' && opts.provider !== 'built-in') {
    return getProvider(opts.provider).xrefs(targetPath, query, { ...opts });
  }
  const { analysis, absPath: abs } = await analyzePath(targetPath);
  const result = computeXrefs(analysis, query);
  const ev = buildEvidence({ command: 'xrefs', analysis, abs, params: { target: query }, summary: summarizeAnalysis(analysis), result });
  ev.next = [`rea function ${abs} ${query} --json`];
  return { evidence: ev, text: formatXrefsText(ev) };
}

export async function searchCommand(targetPath, query, opts = {}) {
  if (opts.provider && opts.provider !== 'builtin' && opts.provider !== 'built-in') {
    return getProvider(opts.provider).search(targetPath, query, { ...opts });
  }
  const { analysis, absPath: abs } = await analyzePath(targetPath);
  const q = String(query || '');
  if (!q) throw new CliError('search requires a query');
  const lower = q.toLowerCase();
  const functions = (analysis.disasm?.functions || []).filter((f) => f.name.toLowerCase().includes(lower)).map((f) => ({ name: f.name, address: f.address, runtime: !!f.runtime, calls: f.calls || [] }));
  const symbols = (analysis.symbols || []).filter((s) => s.name.toLowerCase().includes(lower)).map((s) => ({ name: s.name, address: s.address, type: s.type, size: s.size }));
  const strings = (analysis.strings?.all || []).filter((s) => s.value.toLowerCase().includes(lower)).slice(0, 100);
  const indicators = (analysis.indicators || []).filter((i) => (i.title + ' ' + i.detail).toLowerCase().includes(lower)).map((i) => ({ severity: i.severity, title: i.title, detail: i.detail }));
  const javascript = [];
  if (analysis.js) {
    for (const kind of ['endpoints', 'ipc', 'secrets', 'sinks', 'functions', 'imports', 'routes']) {
      for (const item of analysis.js[kind] || []) {
        if (JSON.stringify(item).toLowerCase().includes(lower)) javascript.push({ kind, line: item.line, item });
      }
    }
  }
  const result = { query: q, functions, symbols, strings, indicators, javascript: javascript.slice(0, 80) };
  const ev = buildEvidence({ command: 'search', analysis, abs, params: { query: q }, summary: summarizeAnalysis(analysis), result });
  ev.next = [`rea function ${abs} ${functions[0]?.name || '<name>'} --json`];
  return { evidence: ev, text: formatSearchText(ev) };
}

export async function stringsCommand(targetPath, query, opts = {}) {
  const { analysis, absPath: abs } = await analyzePath(targetPath);
  const all = analysis.strings?.all || [];
  const kind = opts.kind || null;
  const limit = Math.max(1, Math.min(1000, Number(opts.limit) || 100));
  const q = (query || '').toLowerCase();
  let rows = all;
  if (kind) rows = rows.filter((s) => s.kind === kind);
  if (q) rows = rows.filter((s) => s.value.toLowerCase().includes(q));
  const total = rows.length;
  rows = rows.slice(0, limit);
  const result = { query: query || null, kind: kind || null, total, total_in_artifact: all.length, items: rows.map((s) => ({ offset: s.offset, encoding: s.encoding, kind: s.kind, value: s.value })) };
  const ev = buildEvidence({ command: 'strings', analysis, abs, params: { query: query || null, kind, limit }, summary: summarizeAnalysis(analysis), result });
  ev.next = [];
  return { evidence: ev, text: formatStringsText(ev, result.items) };
}

export async function compareArtifactsCommand(leftPath, rightPath, opts = {}) {
  const left = await analyzePath(leftPath);
  const right = await analyzePath(rightPath);
  const diff = diffAnalyses(left.analysis, right.analysis);
  const result = {
    left: { path: left.absPath, name: left.analysis.name, sha256: left.analysis.hashes.sha256, format: left.analysis.format },
    right: { path: right.absPath, name: right.analysis.name, sha256: right.analysis.hashes.sha256, format: right.analysis.format },
    diff,
  };
  const target = { left: targetInfo(left.absPath, left.analysis), right: targetInfo(right.absPath, right.analysis) };
  const summary = {
    identical: diff.summary.identical,
    hashes: { left: left.analysis.hashes, right: right.analysis.hashes },
    diff_summary: diff.summary,
    added_functions: diff.functions.added.map((f) => f.name),
    removed_functions: diff.functions.removed.map((f) => f.name),
    changed_functions: diff.functions.changed.map((f) => f.name),
    endpoints_added: diff.endpoints.added,
    endpoints_removed: diff.endpoints.removed,
  };
  const ev = buildEvidence({
    command: 'compare-artifacts', params: { left: left.absPath, right: right.absPath }, target: target, summary, result,
    limitations: ['Comparison is structural and static; it does not prove behavioral equivalence.'],
    next: [`rea analyze ${left.absPath} --json`, `rea analyze ${right.absPath} --json`],
  });
  return { evidence: ev, text: formatCompareText(ev) };
}

export async function compareCommand(leftPath, rightPath, opts = {}) {
  // Accept raw artifacts or complete evidence bundles (with normalized_result.analysis).
  const load = async (p) => {
    const abs = absPath(p);
    let txt;
    try { txt = fs.readFileSync(abs, 'utf8'); } catch { throw new CliError(`No such file: ${abs}`, 'not_found'); }
    let parsed = null;
    try { parsed = JSON.parse(txt); } catch { /* not JSON */ }
    if (parsed && parsed.$rea === 'evidence/v1') {
      const a = parsed.normalized_result?.analysis || parsed.analysis;
      if (!a) throw new CliError(`${abs} is an evidence summary without embedded analysis; generate it with --detail complete`, 'invalid_input');
      return { analysis: a, absPath: abs, fromEvidence: true };
    }
    return analyzePath(abs);
  };
  const left = await load(leftPath);
  const right = await load(rightPath);
  const diff = diffAnalyses(left.analysis, right.analysis);
  const result = { left: { path: left.absPath, name: left.analysis.name, sha256: left.analysis.hashes.sha256, format: left.analysis.format }, right: { path: right.absPath, name: right.analysis.name, sha256: right.analysis.hashes.sha256, format: right.analysis.format }, diff };
  const target = { left: targetInfo(left.absPath, left.analysis), right: targetInfo(right.absPath, right.analysis) };
  const summary = { identical: diff.summary.identical, diff_summary: diff.summary, added_functions: diff.functions.added.map((f) => f.name), changed_functions: diff.functions.changed.map((f) => f.name), endpoints_added: diff.endpoints.added, endpoints_removed: diff.endpoints.removed };
  const ev = buildEvidence({ command: 'compare', params: { left: left.absPath, right: right.absPath }, target, summary, result });
  return { evidence: ev, text: formatCompareText(ev) };
}

export async function evidenceImportCommand(file) {
  const abs = absPath(file);
  let data;
  try { data = JSON.parse(fs.readFileSync(abs, 'utf8')); } catch (e) { throw new CliError(`Cannot read evidence bundle ${abs}: ${e.message}`, 'invalid_input'); }
  if (!data || data.$rea !== 'evidence/v1' || !data.evidence_id) throw new CliError(`${abs} is not a REA Workbench evidence bundle`, 'invalid_input');
  const result = {
    path: abs, evidence_id: data.evidence_id, command: data.command, generated_at: data.generated_at, ok: data.ok,
    target: data.target || null, limitations: data.limitations || [], summary: data.summary || null,
  };
  const ev = buildEvidence({ command: 'evidence-import', params: { path: abs }, target: data.target || null, summary: result, result });
  return { evidence: ev, text: `REA Workbench ${VERSION} · evidence-import\nfile        ${abs}\nevidence_id ${data.evidence_id}\ncommand     ${data.command}\ntarget      ${data.target?.path || data.target?.left?.path || '—'}\nstatus      valid${data.summary?.counts ? ' · functions ' + data.summary.counts.functions + ' · strings ' + data.summary.counts.strings : ''}` };
}

export async function listFunctionsCommand(targetPath, opts = {}) {
  const { analysis, absPath: abs } = await analyzePath(targetPath);
  const all = (analysis.disasm?.functions || []);
  const appFns = all.filter((f) => !f.runtime);
  const runtimeFns = all.filter((f) => f.runtime);
  const callersMap = new Map();
  for (const e of analysis.callGraph || []) {
    if (!callersMap.has(e.to)) callersMap.set(e.to, []);
    callersMap.get(e.to).push(e.from);
  }
  const row = (f) => ({
    name: f.name, address: f.address, size: f.size || 0, runtime: !!f.runtime,
    instruction_count: (f.instructions || []).length, calls: f.calls || [], callers: callersMap.get(f.name) || [],
  });
  const result = {
    format: analysis.format,
    application_functions: appFns.map(row),
    runtime_functions: runtimeFns.map(row),
    js_functions: (analysis.js?.functions || []).map((f) => ({ name: f.name, line: f.line, params: f.params || [], kind: f.kind, source: f.source })),
  };
  const ev = buildEvidence({ command: 'list-functions', analysis, abs, params: { path: abs }, summary: summarizeAnalysis(analysis), result });
  ev.next = appFns.length ? [`rea function ${abs} ${appFns[0].name} --json`] : [];
  const lines = [`REA Workbench ${VERSION} · list-functions · ${abs}`, `application functions: ${appFns.length} · runtime functions: ${runtimeFns.length}${analysis.js ? ' · javascript functions: ' + analysis.js.functions.length : ''}`, ''];
  for (const f of appFns) lines.push(`  ${fmtAddr(f.address).padEnd(10)} ${String(f.size || 0).padStart(5)} B  ${f.name}${f.calls?.length ? '  → ' + f.calls.join(', ') : ''}`);
  if (analysis.js?.functions?.length) {
    lines.push('', 'JAVASCRIPT FUNCTIONS');
    for (const f of analysis.js.functions.slice(0, 80)) lines.push(`  line ${String(f.line).padStart(5)}  ${f.name}(${(f.params || []).join(', ')})  ${f.kind || ''}`);
  }
  return { evidence: ev, text: lines.join('\n') };
}
