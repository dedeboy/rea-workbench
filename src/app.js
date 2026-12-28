import { SAMPLES, decodeSample } from './samples.js';
import { analyzeArtifact } from './engine/analyze.js';
import { diffAnalyses } from './engine/diff.js';
import { answerQuestion, nextProbes } from './engine/agent.js';
import { hex, fmtBytes, fmtTime, esc, truncate, bytesToHex, printableRatio } from './engine/util.js';
import { buildMarkdownReport, buildEvidenceBundle, reportFilename } from './engine/report.js';

const $ = (s) => document.querySelector(s);
const $$ = (s) => Array.from(document.querySelectorAll(s));
const SAMPLE_MAP = new Map(SAMPLES.map((s) => [s.id, s]));
const SNAP_KEY = 'rea.workbench.snapshots.v1';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const reducedMotion = () => window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

const TABS = [
  { id: 'overview', label: 'Overview', icon: 'target' },
  { id: 'strings', label: 'Strings', icon: 'strings', count: (a) => a.strings.total || null },
  { id: 'hex', label: 'Hex', icon: 'hex' },
  { id: 'disassembly', label: 'Disassembly', icon: 'disasm', count: (a) => (a.disasm?.functions || []).filter((f) => !f.runtime).length || null },
  { id: 'symbols', label: 'Symbols', icon: 'sections', count: (a) => (a.symbols?.length || (a.imports?.length + a.exports?.length)) || null },
  { id: 'code', label: 'Code', icon: 'code', count: (a) => a.js ? (a.js.sinks.length + a.js.endpoints.length + a.js.ipc.length) || null : null },
  { id: 'network', label: 'Network', icon: 'network', count: (a) => a.network?.summary.requests || null },
  { id: 'archive', label: 'Archive', icon: 'archive', count: (a) => a.archive?.members.length || null },
  { id: 'compare', label: 'Compare', icon: 'compare' },
  { id: 'graph', label: 'Evidence graph', icon: 'graph', count: (a, t) => t.evidence?.length || null }
];

const state = {
  targets: new Map(),
  activeId: null,
  evSeq: 0,
  findingSeq: 0,
  msgSeq: 0,
  fileSeq: 0,
  snapshots: loadSnapshots(),
  statusNote: '',
  terrainAnimated: new Set(),
  palette: { items: [], sel: 0 },
  dropDepth: 0,
  agentScrollToBottom: false
};

function loadSnapshots() {
  try {
    const raw = localStorage.getItem(SNAP_KEY);
    const arr = raw ? JSON.parse(raw) : [];
    return Array.isArray(arr) ? arr : [];
  } catch { return []; }
}
function persistSnapshots() {
  try { localStorage.setItem(SNAP_KEY, JSON.stringify(state.snapshots)); }
  catch { toast('Could not save snapshot: browser storage is full or unavailable.', 'err'); }
}

function icon(name, cls = '') {
  return `<svg class="ic ${cls}" aria-hidden="true"><use href="#i-${name}"/></svg>`;
}
function sevClass(sev) { return ['high', 'medium', 'low', 'info'].includes(sev) ? sev : 'info'; }
function sevLabel(sev) { return ({ high: 'HIGH', medium: 'MEDIUM', low: 'LOW', info: 'INFO' })[sev] || String(sev || 'NOTE').toUpperCase(); }
function tabLabel(tab) {
  return ({ overview: 'Overview', strings: 'Strings', hex: 'Hex', disassembly: 'Disassembly', symbols: 'Symbols', code: 'Code', network: 'Network', archive: 'Archive', compare: 'Compare', graph: 'Evidence graph' })[tab] || tab || 'Overview';
}
function fmtShortFormat(fmt) { return ({ elf: 'ELF', pe: 'PE', macho: 'MACHO', zip: 'ZIP', har: 'HAR', js: 'JS', javascript: 'JS', wasm: 'WASM', json: 'JSON', text: 'TXT', pdf: 'PDF', png: 'PNG', jpeg: 'JPG', gif: 'GIF', unknown: 'BIN' })[fmt] || String(fmt || 'FILE').toUpperCase().slice(0, 5); }
function nextEvId() { return `EV-${String(++state.evSeq).padStart(3, '0')}`; }
function activeTarget() { return state.activeId ? state.targets.get(state.activeId) || null : null; }

function getUI(t) {
  if (!t.ui) {
    t.ui = {
      tab: 'overview', fn: null, fnMode: 'asm', showRuntime: false,
      hexOffset: 0, hexSel: null, hexHighlight: null, stringsQuery: '', stringsKind: 'all',
      symbolFilter: 'all', symbolQuery: '', entry: null, member: null,
      compareId: null, diff: null, compareBusy: false, graphSel: null, codeFocus: null
    };
  }
  return t.ui;
}

function toast(message, kind = '') {
  const wrap = $('#toasts');
  const el = document.createElement('div');
  el.className = 'toast' + (kind === 'err' ? ' err' : '');
  el.textContent = message;
  wrap.appendChild(el);
  setTimeout(() => { el.style.opacity = '0'; el.style.transition = 'opacity .2s'; setTimeout(() => el.remove(), 240); }, kind === 'err' ? 4200 : 2600);
}

async function copyText(text, label = 'Copied') {
  try {
    await navigator.clipboard.writeText(text);
    toast(label);
  } catch {
    const ta = document.createElement('textarea');
    ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
    document.body.appendChild(ta); ta.select();
    try { document.execCommand('copy'); toast(label); } catch { toast('Copy failed', 'err'); }
    ta.remove();
  }
}

function newTarget({ id, name, bytes, isSample = false, bundled = false, description = '', kindHint = '', sampleId = null }) {
  return {
    id, name, bytes, isSample, bundled, description, kindHint, sampleId,
    status: 'idle', analysis: null, analysisErr: null, analysisPromise: null, error: null,
    plan: [], planRan: false, planRunning: false, runToken: 0, evidence: [], activity: [], askLog: [], findings: [], unknowns: [], agentBusy: false, ui: null
  };
}

function createSampleTarget(sampleId) {
  const s = SAMPLE_MAP.get(sampleId);
  if (!s) return null;
  const bytes = decodeSample(s);
  const t = newTarget({ id: s.id, name: s.name, bytes, isSample: true, bundled: true, description: s.description, kindHint: s.kindHint, sampleId: s.id });
  state.targets.set(t.id, t);
  return t;
}

function createFileTarget(file, bytes) {
  const t = newTarget({
    id: `local-${++state.fileSeq}-${Date.now().toString(36)}`, name: file.name, bytes, isSample: false, bundled: false,
    description: `Local file · ${fmtBytes(file.size)}`, kindHint: 'file'
  });
  state.targets.set(t.id, t);
  return t;
}

/* Analysis + investigation plan */

async function ensureAnalyzed(t) {
  if (t.analysis) return t.analysis;
  if (t.analysisPromise) return t.analysisPromise;
  t.status = 'analyzing';
  t.error = null;
  if (state.activeId === t.id) renderAll(); else renderRail();
  t.analysisPromise = analyzeArtifact(t.bytes, { name: t.name, isSample: !!t.bundled })
    .then((a) => {
      t.analysis = a; t.status = 'ready'; t.analysisErr = null;
      if (state.activeId === t.id) { renderTabs(); renderTargetHead(); renderRail(); }
      return a;
    })
    .catch((e) => {
      t.status = 'error'; t.error = e.message || String(e); t.analysisPromise = null;
      if (state.activeId === t.id) renderAll();
      throw e;
    });
  try { return await t.analysisPromise; } catch { return null; }
}

async function ensureLoaded(id) {
  let t = state.targets.get(id);
  if (t) { if (!t.analysis) await ensureAnalyzed(t); return t; }
  if (SAMPLE_MAP.has(id)) {
    t = createSampleTarget(id);
    try { await ensureAnalyzed(t); } catch { /* state carries the error */ }
    if (!state.activeId) state.activeId = id;
    renderRail();
    return t;
  }
  return null;
}

async function openTarget(id) {
  let t = state.targets.get(id);
  if (!t) {
    if (SAMPLE_MAP.has(id)) t = createSampleTarget(id);
    else return;
  }
  closeDrawers();
  state.activeId = id;
  renderAll();
  if (!t.analysis) {
    try { await ensureAnalyzed(t); } catch { renderAll(); return; }
  }
  if (t.analysis && !t.planRan && !t.planRunning) {
    await runPlan(t, { animate: true });
  } else if (state.activeId === id) {
    renderAll();
  }
  if (state.activeId === id) {
    const ui = getUI(t);
    if (ui.tab === 'compare' && t.analysis) ensureCompare(t);
  }
}

function buildPlanSteps(a) {
  const steps = [];
  const push = (key, label, tool, title, detail, focus) => steps.push({ key, label, tool, evidenceTitle: title, evidenceDetail: detail, focus: focus || { tab: 'overview' } });
  const stringsInteresting = (a.strings.all || []).filter((s) => ['url', 'flag', 'secret', 'path', 'domain', 'email'].includes(s.kind));
  push('identify', 'Identify format', 'inspect_artifact', `Format: ${a.formatLabel}`, `${a.size.toLocaleString()} bytes · SHA-256 ${a.hashes.sha256.slice(0, 16)}…`, { tab: 'overview' });
  push('profile', 'Hash and map entropy', 'profile_bytes', `Entropy profile ${a.entropy.overall}/8.0`, `Peak block ${a.entropy.max}/8.0 over ${a.entropy.blocks.length} blocks · high-entropy ranges: ${a.entropy.highRanges.length}`, { tab: 'hex', offset: 0 });
  push('strings', 'Extract strings', 'extract_strings', `${a.strings.total.toLocaleString()} strings extracted`, `${stringsInteresting.length} URL/flag/secret/path matches${a.strings.truncated ? ' · scan capped at 5,000' : ''}`, { tab: 'strings', query: '' });
  if (a.archive) {
    push('structure', 'List archive members', 'inspect_archive', `${a.archive.members.length} archive members`, `${a.archive.kind.toUpperCase()} · ABIs ${a.archive.abis.join(', ') || 'none'} · ${a.archive.dexFiles.length} DEX · ${a.archive.sigFiles.length} signature entries`, { tab: 'archive' });
  } else if (a.js && a.format !== 'javascript') {
    push('structure', 'Index archive and script surface', 'analyze_javascript', `${a.js.lines} JS lines across ${(a.js.sources || []).length || 1} file(s)`, `${a.js.functions.length} functions · ${a.js.imports.length} imports · ${a.js.ipc.length} IPC · ${a.js.routes.length} routes`, { tab: 'code' });
  } else if (a.js) {
    push('structure', 'Index JavaScript surface', 'analyze_javascript', `${a.js.lines} JS lines indexed`, `${a.js.functions.length} functions · ${a.js.imports.length} imports · ${a.js.ipc.length} IPC · ${a.js.routes.length} routes`, { tab: 'code' });
  } else if (a.network) {
    push('structure', 'Index captured requests', 'inspect_har', `${a.network.summary.requests} requests across ${a.network.summary.hosts} hosts`, `${a.network.summary.failed} failed · ${a.network.summary.authCount} carrying auth headers · ${(a.network.summary.totalBytes / 1024).toFixed(1)} KB`, { tab: 'network' });
  } else if (a.wasm) {
    push('structure', 'Map WebAssembly module', 'inspect_wasm', `${a.wasm.exports.length} exports · ${a.wasm.imports.length} imports`, `memory ${a.wasm.memory ? a.wasm.memory.min + ' page(s)' : 'none'} · ${a.wasm.funcCount} local functions`, { tab: 'overview' });
  } else {
    push('structure', 'Map sections, symbols, imports', 'inspect_artifact', `${a.sections.length} sections · ${a.symbols.length} symbols · ${a.imports.length} imports`, a.libraries.length ? `linked: ${a.libraries.join(', ')}` : `${a.sections.length} sections mapped to offsets`, { tab: 'overview' });
  }
  if (a.disasm?.functions?.length) {
    const app = a.disasm.functions.filter((f) => !f.runtime);
    const first = app.find((f) => /^_?main$/.test(f.name)) || app[0] || a.disasm.functions[0];
    push('code', 'Disassemble and lift', 'disassemble', `${app.length} application functions decoded`, `${a.disasm.totalInstructions} instructions · ${a.callGraph.length} call references · heuristic pseudocode`, { tab: 'disassembly', function: first.name });
  } else if (a.js) {
    const top = a.js.sinks[0];
    push('code', 'Review JavaScript surface', 'analyze_javascript', `${a.js.sinks.length} risky sinks · ${a.js.secrets.length} secrets`, top ? `${top.name} at line ${top.line}${a.js.endpoints.length ? ' · ' + a.js.endpoints.length + ' URLs' : ''}` : `${a.js.endpoints.length} endpoints · ${a.js.ipc.length} IPC entries`, { tab: 'code', line: top?.line, source: top?.source });
  } else if (a.network) {
    push('code', 'Assess captured traffic', 'analyze_network', `${a.network.flags.length} traffic flags`, a.network.flags.slice(0, 2).map((f) => f.title).join('; ') || 'No flags raised', { tab: 'network' });
  } else if (a.wasm) {
    push('code', 'Inspect module boundary', 'inspect_wasm', `exports: ${a.wasm.exports.map((e) => e.name).join(', ') || '—'}`, `imports: ${a.wasm.imports.map((i) => i.name).join(', ') || '—'}`, { tab: 'overview' });
  } else {
    push('code', 'Scan string references', 'extract_strings', `${stringsInteresting.length} notable strings`, stringsInteresting.slice(0, 3).map((s) => truncate(s.value, 36)).join(' · ') || 'No URL, path, or secret-shaped strings', { tab: 'strings' });
  }
  const high = a.indicators.filter((i) => i.severity === 'high').length;
  const med = a.indicators.filter((i) => i.severity === 'medium').length;
  const low = a.indicators.filter((i) => i.severity === 'low').length;
  push('signals', 'Assess signals', 'assess_signals', `${high + med + low} signals assessed`, `High ${high} · Medium ${med} · Low ${low} · Info ${a.indicators.filter((i) => i.severity === 'info').length}`, { tab: 'overview' });
  push('publish', 'Compile evidence bundle', 'compile_report', a.verdict.headline, `${steps.length + 1} evidence records ready for graph and export`, { tab: 'graph' });
  return steps;
}

function deriveUnknowns(a) {
  const out = [];
  if (a.disasm?.supported && a.disasm.functions.length) out.push('Pseudocode is heuristic with flat control flow; verify against the disassembly.');
  if (a.disasm?.supported) out.push('No dynamic execution, debugger session, or memory capture was loaded.');
  if (a.entropy.highRanges.length) out.push(`High-entropy region at 0x${a.entropy.highRanges[0].start.toString(16)} — compressed, encrypted, or padding?`);
  if (a.js) out.push('JavaScript was analyzed statically; runtime values and behavior are unobserved.');
  if (a.network) out.push('Captured credentials may be stale; no replay was attempted.');
  if (a.archive) out.push('Archive members were listed and text members previewed; binaries were not executed.');
  if (a.strings.all.some((s) => s.kind === 'secret' || s.kind === 'flag')) out.push('Pattern matches are leads, not proof of how a value is used.');
  if (!out.length) out.push('No dynamic runtime trace is loaded; behavior is inferred from static structure.');
  return out.slice(0, 4).map((text, i) => ({ id: `U-${i + 1}`, text, resolved: false }));
}

function briefItems(t) {
  return (t.analysis.indicators || []).slice(0, 4).map((ind) => ({
    label: `[${sevLabel(ind.severity)}] ${ind.title}`, value: ind.detail, focus: ind.focus, indRef: ind.ref,
    pin: { title: ind.title, detail: ind.detail, severity: ind.severity }
  }));
}
function briefEvidence(t) {
  const wanted = ['extract_strings', 'disassemble', 'analyze_javascript', 'inspect_har', 'assess_signals', 'inspect_archive'];
  const picks = [];
  for (const tool of wanted) { const ev = t.evidence.find((e) => e.tool === tool); if (ev) picks.push(ev.id); }
  if (!picks.length) picks.push(...t.evidence.slice(0, 3).map((e) => e.id));
  return picks.slice(0, 5);
}

async function runPlan(t, { animate = true } = {}) {
  if (!t.analysis) return;
  const token = ++t.runToken;
  t.planRunning = true;
  const oldPins = new Set(t.findings.filter((f) => f.indRef != null).map((f) => f.indRef));
  const oldResolved = new Set((t.unknowns || []).filter((u) => u.resolved).map((u) => u.text));
  t.plan = buildPlanSteps(t.analysis).map((s) => ({ ...s, status: 'pending', evidenceId: null }));
  t.evidence = []; t.activity = []; t.askLog = []; t.findings = []; t.unknowns = []; t.agentBusy = false;
  t.planRan = true;
  t.status = 'analyzing';
  const isActive = () => state.activeId === t.id;
  const delay = reducedMotion() || !animate ? 0 : (t.isSample ? 22 : 85);
  if (isActive()) renderAll(); else renderRail();
  for (let i = 0; i < t.plan.length; i++) {
    if (t.runToken !== token) return;
    const step = t.plan[i];
    step.status = 'running';
    t.activity.push({ tool: step.tool, label: step.label, status: 'running' });
    if (isActive()) { renderAgent(); renderRail(); renderView(); renderTargetHead(); renderStatus(); document.body.dataset.investigating = 'true'; }
    if (delay) await sleep(delay);
    if (t.runToken !== token) return;
    const ev = { id: nextEvId(), tool: step.tool, title: step.evidenceTitle, detail: step.evidenceDetail, focus: step.focus, time: Date.now(), targetId: t.id };
    t.evidence.push(ev);
    step.evidenceId = ev.id;
    step.status = 'done';
    const act = t.activity[t.activity.length - 1];
    act.status = 'done'; act.evidenceId = ev.id;
    if (isActive()) renderAll();
  }
  if (t.runToken !== token) return;
  t.status = 'ready';
  t.planRunning = false;
  t.unknowns = deriveUnknowns(t.analysis).map((u) => oldResolved.has(u.text) ? { ...u, resolved: true } : u);
  for (const ref of oldPins) {
    const ind = t.analysis.indicators.find((x) => x.ref === ref);
    if (ind) t.findings.push({ id: `F-${++state.findingSeq}`, indRef: ind.ref, title: ind.title, detail: ind.detail, severity: ind.severity, time: Date.now(), evidenceId: t.evidence.find((e) => e.focus?.tab === ind.focus?.tab)?.id || null });
  }
  t.askLog.push({ role: 'agent', id: `m-${++state.msgSeq}`, kind: 'brief', time: Date.now(), text: t.analysis.verdict.summary, items: briefItems(t), evidenceIds: briefEvidence(t) });
  if (isActive()) {
    delete document.body.dataset.investigating;
    renderAll();
  } else {
    renderRail();
  }
}

async function rerunPlan() {
  const t = activeTarget();
  if (!t || !t.analysis) return;
  if (t.status === 'analyzing') { toast('Investigation already running.'); return; }
  const ui = getUI(t);
  ui.hexSel = null; ui.hexHighlight = null; ui.stringsQuery = ''; ui.stringsKind = 'all'; ui.symbolFilter = 'all'; ui.symbolQuery = '';
  await runPlan(t, { animate: true });
  toast('Investigation re-run; plan steps and evidence refreshed.');
}

/* Rail */

function renderRail() {
  const t = activeTarget();
  const loadedSamples = SAMPLES.filter((s) => state.targets.has(s.id)).length;
  const sampleRows = SAMPLES.map((s, i) => {
    const loaded = state.targets.get(s.id);
    const active = state.activeId === s.id;
    const st = loaded?.status || 'idle';
    const desc = loaded?.analysis ? loaded.analysis.formatLabel : s.description;
    const fmt = loaded?.analysis ? fmtShortFormat(loaded.analysis.format) : fmtShortFormat(s.kindHint === 'js' ? 'js' : s.kindHint);
    return `<button class="target-row${active ? ' active' : ''}" type="button" data-action="open-target" data-target="${s.id}" data-state="${st}" aria-current="${active ? 'true' : 'false'}">
      <span class="t-index">${String(i + 1).padStart(2, '0')}</span>
      <span class="t-main"><span class="t-name">${esc(s.name)}</span><span class="t-desc">${esc(desc)}</span></span>
      <span class="t-side"><span class="t-fmt">${esc(fmt)}</span><span class="t-dot"></span></span>
    </button>`;
  }).join('');
  const files = Array.from(state.targets.values()).filter((x) => !x.isSample);
  const fileRows = files.map((f, i) => {
    const active = state.activeId === f.id;
    return `<button class="target-row${active ? ' active' : ''}" type="button" data-action="open-target" data-target="${esc(f.id)}" data-state="${f.status}" aria-current="${active ? 'true' : 'false'}">
      <span class="t-index">L${i + 1}</span>
      <span class="t-main"><span class="t-name">${esc(f.name)}</span><span class="t-desc">${esc(f.description || 'Local file')}</span></span>
      <span class="t-side"><span class="t-priv">LOCAL</span><span class="t-dot"></span></span>
    </button>`;
  }).join('');

  let planHtml = '<div class="side-empty">Select or drop a target to begin.</div>';
  if (t && t.plan.length) {
    planHtml = t.plan.map((p) => `<div class="plan-row" data-state="${p.status}">
      <span class="plan-icon">${p.status === 'done' ? icon('check') : ''}</span>
      <span class="plan-label" title="${esc(p.evidenceDetail || p.label)}">${esc(p.label)}</span>
      <span class="plan-tool">${esc(p.tool.replace(/_/g, ' '))}</span>
    </div>`).join('');
  } else if (t && t.status === 'analyzing') {
    planHtml = '<div class="side-empty">Parsing target…</div>';
  }
  const doneSteps = t ? t.plan.filter((p) => p.status === 'done').length : 0;
  const planTotal = t ? t.plan.length : 0;

  const findingsHtml = t?.findings?.length
    ? t.findings.map((f) => `<div class="finding-row">
        <span class="finding-dot ${sevClass(f.severity)}"></span>
        <button class="finding-title" type="button" data-action="focus-finding" data-fid="${esc(f.id)}">${esc(f.title)}<span class="finding-meta">${esc(f.severity || 'note')}${f.indRef ? ` · ref ${f.indRef}` : ''}</span></button>
        <button class="finding-x" type="button" data-action="remove-finding" data-fid="${esc(f.id)}" aria-label="Remove finding">${icon('x', 'sm')}</button>
      </div>`).join('')
    : '<div class="side-empty">Pin a signal from Overview to keep it in the report.</div>';

  const unknowns = t?.unknowns || [];
  const openUnknowns = unknowns.filter((u) => !u.resolved).length;
  const unknownsHtml = unknowns.length
    ? unknowns.map((u) => `<button class="unknown-row${u.resolved ? ' resolved' : ''}" type="button" data-action="toggle-unknown" data-uid="${esc(u.id)}" aria-pressed="${u.resolved ? 'true' : 'false'}">
        <span class="u-box">${icon('check')}</span><span class="unknown-text">${esc(u.text)}</span>
      </button>`).join('')
    : '<div class="side-empty">Open questions appear after analysis.</div>';

  $('#railScroll').innerHTML = `
    <section class="rail-section">
      <div class="rail-head"><span class="rail-heading">Targets</span><span class="rail-count">${loadedSamples + files.length} loaded · ${SAMPLES.length} bundled</span></div>
      <div class="target-list">${sampleRows}${fileRows}</div>
      <button class="rail-drop" type="button" data-action="pick-file">${icon('upload')}<strong>DROP A FILE TO INSPECT</strong><span>or click to browse — stays on this device</span></button>
    </section>
    <section class="rail-section">
      <div class="rail-head"><span class="rail-heading">Investigation</span><span class="rail-count">${doneSteps}/${planTotal} steps</span></div>
      <div class="plan-list">${planHtml}</div>
    </section>
    <section class="rail-section">
      <div class="rail-head"><span class="rail-heading">Findings</span><span class="rail-count">${t?.findings.length || 0} pinned</span></div>
      <div class="finding-list">${findingsHtml}</div>
    </section>
    <section class="rail-section">
      <div class="rail-head"><span class="rail-heading">Unknowns</span><span class="rail-count">${openUnknowns} open</span></div>
      <div class="unknown-list">${unknownsHtml}</div>
    </section>
    <div class="rail-foot-note">MAX 80 MB PER FILE · PARSED LOCALLY · NEVER UPLOADS</div>`;
}

/* Target header and tabs */

function renderTargetHead() {
  const t = activeTarget();
  const head = $('#targetHead');
  if (!t) { head.innerHTML = ''; return; }
  const a = t.analysis;
  let badges = '';
  if (t.bundled) badges += '<span class="badge bundled">BUNDLED ARTIFACT</span>';
  if (a) badges += `<span class="badge format">${esc(a.formatLabel)}</span>`;
  else badges += `<span class="badge">${t.status === 'analyzing' ? 'ANALYZING…' : 'UNKNOWN'}</span>`;
  const sha = a ? `<button class="th-sha copy-inline" type="button" data-action="copy-hash" title="Copy SHA-256">SHA-256 ${a.hashes.sha256.slice(0, 12)}… ${icon('copy', 'sm')}</button>` : '';
  let meta = '';
  if (a) {
    const bits = [];
    bits.push(`<span><b>${fmtBytes(a.size)}</b> ${a.size.toLocaleString()} bytes</span>`);
    bits.push(`<span>entropy <b>${a.entropy.overall}</b>/8.0</span>`);
    if (a.arch) bits.push(`<span>arch <b>${esc(a.arch)}</b></span>`);
    if (a.entry != null) bits.push(`<span>entry <b>0x${Number(a.entry).toString(16)}</b></span>`);
    const appFns = (a.disasm?.functions || []).filter((f) => !f.runtime).length;
    if (appFns) bits.push(`<span><b>${appFns}</b> functions</span>`);
    if (a.strings.total) bits.push(`<span><b>${a.strings.total.toLocaleString()}</b> strings</span>`);
    if (a.indicators.length) bits.push(`<span><b>${a.indicators.filter((i) => i.severity !== 'info').length}</b> signals</span>`);
    meta = bits.join('');
  } else if (t.status === 'analyzing') {
    meta = '<span>Parsing the artifact and indexing bytes…</span>';
  }
  head.innerHTML = `
    <div class="th-top">
      <div class="th-title-wrap">
        <div class="th-badges">${badges}</div>
        <h1 class="th-title">${esc(t.name)} ${sha}</h1>
      </div>
      <div class="th-actions">
        <button class="btn" type="button" data-action="rerun-plan" ${!a || t.status === 'analyzing' ? 'disabled' : ''}>${icon('retry')} Re-run plan</button>
        <button class="btn quiet" type="button" data-action="open-tab" data-tab="compare" ${!a ? 'disabled' : ''}>${icon('compare')} Compare</button>
      </div>
    </div>
    <div class="th-meta">${meta}</div>`;
}

function renderTabs() {
  const t = activeTarget();
  const a = t?.analysis;
  const ui = t ? getUI(t) : { tab: 'overview' };
  $('#tabs').innerHTML = TABS.map((tab) => {
    const cnt = a && tab.count ? tab.count(a, t) : null;
    const sel = (ui.tab || 'overview') === tab.id;
    return `<button class="tab" type="button" role="tab" aria-selected="${sel ? 'true' : 'false'}" data-action="open-tab" data-tab="${tab.id}" ${sel ? 'tabindex="0"' : 'tabindex="-1"'}>${icon(tab.icon, 'sm')}<span>${tab.label}</span>${cnt ? `<span class="count">${cnt}</span>` : ''}</button>`;
  }).join('');
}

/* View dispatch */

function renderView() {
  const el = $('#view');
  const t = activeTarget();
  if (!t) {
    el.innerHTML = `<div class="empty"><strong>No target loaded</strong><p>Pick a bundled target in the left rail or drop a local file. Parsing, disassembly, and scanning all happen in this tab.</p><div class="empty-actions"><button class="btn primary" type="button" data-action="pick-file">${icon('upload')} Choose a file</button></div></div>`;
    return;
  }
  if (!t.analysis) {
    if (t.status === 'error') {
      el.innerHTML = `<div class="empty"><strong>Could not analyze ${esc(t.name)}</strong><p>${esc(t.error || 'Unknown error')}</p><div class="empty-actions"><button class="btn" type="button" data-action="retry-analyze">${icon('retry')} Try again</button></div></div>`;
    } else {
      el.innerHTML = `<div class="loading-line" role="progressbar" aria-label="Parsing target"></div><div class="empty"><strong>Analyzing ${esc(t.name)}</strong><p>Identifying format, hashing bytes, extracting strings, and indexing structure…</p></div>`;
    }
    return;
  }
  const ui = getUI(t);
  let html = '';
  if (t.status === 'analyzing') html += `<div class="loading-line" role="progressbar" aria-label="Investigation running"></div>`;
  try {
    switch (ui.tab) {
      case 'strings': html += renderStrings(t); break;
      case 'hex': html += renderHex(t); break;
      case 'disassembly': html += renderDisasm(t); break;
      case 'symbols': html += renderSymbols(t); break;
      case 'code': html += renderCode(t); break;
      case 'network': html += renderNetwork(t); break;
      case 'archive': html += renderArchive(t); break;
      case 'compare': html += renderCompare(t); break;
      case 'graph': html += renderGraph(t); break;
      default: html += renderOverview(t);
    }
  } catch (err) {
    console.error(err);
    html += `<div class="empty"><strong>This view hit an error</strong><p>${esc(err.message || String(err))}</p></div>`;
  }
  el.innerHTML = html;
}

/* Overview */

function terrainSvg(t, a) {
  const W = 1000, H = 236, top = 20, bottom = 170, stripY = 194, stripH = 18;
  const blocks = a.entropy.blocks.length ? a.entropy.blocks : [{ offset: 0, size: 1, entropy: 0, cls: 'zero' }];
  const n = blocks.length;
  const bw = W / n;
  const yOf = (e) => bottom - (Math.max(0, Math.min(8, e)) / 8) * (bottom - top);
  const fillFor = (cls) => ({ packed: 'url(#t-pack)', code: 'url(#t-code)', text: 'url(#t-text)', dense: 'url(#t-dense)', zero: '#e7e9e2' }[cls] || '#e7e9e2');
  const defs = `<defs>
    <pattern id="t-pack" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect width="6" height="6" fill="#f7e5df"/><line x1="0" y1="0" x2="0" y2="6" stroke="#c3402a" stroke-width="1.35"/></pattern>
    <pattern id="t-code" width="7" height="7" patternUnits="userSpaceOnUse" patternTransform="rotate(-45)"><rect width="7" height="7" fill="#e3e9e1"/><line x1="0" y1="0" x2="0" y2="7" stroke="#73866f" stroke-width=".9"/></pattern>
    <pattern id="t-text" width="5" height="5" patternUnits="userSpaceOnUse"><rect width="5" height="5" fill="#e5eaf7"/><line x1="0" y1="5" x2="5" y2="0" stroke="#9aabe0" stroke-width=".75"/></pattern>
    <pattern id="t-dense" width="6" height="6" patternUnits="userSpaceOnUse"><rect width="6" height="6" fill="#efe6d2"/><line x1="0" y1="6" x2="6" y2="0" stroke="#d7c39c" stroke-width=".6"/></pattern>
  </defs>`;
  let grid = '';
  for (const e of [0, 2, 4, 6, 8]) {
    const yy = yOf(e);
    grid += `<line class="terrain-grid" x1="0" y1="${yy}" x2="${W}" y2="${yy}"/>`;
    if (e === 0 || e === 4 || e === 8) grid += `<text class="terrain-label" x="6" y="${yy - 4}">${e}</text>`;
  }
  for (let i = 0; i <= 10; i++) { const x = i * W / 10; grid += `<line class="terrain-grid" x1="${x}" y1="${top}" x2="${x}" y2="${bottom}"/>`; }
  let secLines = '', lastLabelX = -100;
  for (const s of (a.sections || []).slice(0, 28)) {
    if (!s.size || s.offset == null || s.offset <= 0 || s.offset >= a.size) continue;
    const x = (s.offset / a.size) * W;
    secLines += `<line class="terrain-sec" x1="${x.toFixed(2)}" y1="${top}" x2="${x.toFixed(2)}" y2="${stripY + stripH}"/>`;
    if (x - lastLabelX > 58 && /^\.(text|rodata|data|plt|dynamic|init|bss)$/.test(s.name) && s.offset < a.size * 0.9) {
      secLines += `<text class="terrain-label" x="${(x + 3).toFixed(2)}" y="${top - 6}">${esc(s.name.slice(0, 10))}</text>`;
      lastLabelX = x;
    }
  }
  let rects = '', strip = '', outline = `M0,${bottom}`;
  for (let i = 0; i < n; i++) {
    const b = blocks[i];
    const x = i * bw;
    const yy = yOf(b.entropy);
    rects += `<rect x="${x.toFixed(2)}" y="${yy.toFixed(2)}" width="${(bw + 0.35).toFixed(2)}" height="${(bottom - yy).toFixed(2)}" fill="${fillFor(b.cls)}"><title>0x${b.offset.toString(16)} · entropy ${b.entropy}/8 · ${b.cls}</title></rect>`;
    strip += `<rect x="${x.toFixed(2)}" y="${stripY}" width="${(bw + 0.3).toFixed(2)}" height="${stripH}" fill="${fillFor(b.cls)}"><title>0x${b.offset.toString(16)} · ${b.cls}</title></rect>`;
    outline += ` L${x.toFixed(2)},${yy.toFixed(2)} L${(x + bw).toFixed(2)},${yy.toFixed(2)}`;
  }
  outline += ` L${W},${bottom}`;
  const draw = state.terrainAnimated.has(t.id) ? '' : ' draw';
  state.terrainAnimated.add(t.id);
  let markers = '';
  (a.indicators || []).forEach((ind) => {
    if (ind.focus?.offset == null || typeof ind.focus.offset !== 'number') return;
    if (ind.focus.offset < 0 || ind.focus.offset >= a.size) return;
    const bi = Math.max(0, Math.min(n - 1, Math.floor(ind.focus.offset / a.entropy.blockSize)));
    const x = Math.max(16, Math.min(W - 16, (bi + 0.5) * bw));
    const yy = yOf(blocks[bi].entropy);
    const my = Math.max(top + 8, Math.min(bottom - 24, yy - 18));
    markers += `<g class="terrain-marker" tabindex="0" role="button" data-action="focus-indicator" data-ref="${ind.ref}" aria-label="Reference ${ind.ref}: ${esc(ind.title).replace(/"/g, '&quot;')}">
      <title>${esc(ind.ref + ' — ' + ind.title)}</title>
      <line class="terrain-anno" x1="${x.toFixed(1)}" y1="${(my + 11).toFixed(1)}" x2="${x.toFixed(1)}" y2="${bottom}"/>
      <circle class="marker-circle ${ind.severity === 'high' || ind.severity === 'medium' ? 'hi' : ''}" cx="${x.toFixed(1)}" cy="${my.toFixed(1)}" r="10.5"/>
      <text class="marker-text" x="${x.toFixed(1)}" y="${my.toFixed(1)}">${ind.ref}</text>
    </g>`;
  });
  return `<svg class="plate-drawing" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" role="img" aria-label="Byte terrain: entropy by file offset with numbered reference markers">
    ${defs}${grid}${rects}${strip}${secLines}${markers}
    <line class="terrain-base" x1="0" y1="${bottom}" x2="${W}" y2="${bottom}"/>
    <line class="terrain-base" x1="0" y1="${stripY + stripH}" x2="${W}" y2="${stripY + stripH}"/>
    <path class="terrain-line${draw}" d="${outline}"/>
    <text class="terrain-label" x="6" y="${stripY - 5}">BYTE CLASS STRIP · OFFSET 0 … ${a.size.toLocaleString()} B</text>
  </svg>`;
}

function factsFor(a) {
  const facts = [];
  const hash = a.hashes.sha256;
  const wideHash = { label: 'SHA-256', value: `${hash.slice(0, 26)}…`, wide: true, copyHash: true };
  facts.push({ label: 'Format', value: a.formatLabel, wide: true, sans: true });
  if (a.format === 'har' && a.network) {
    facts.push({ label: 'Requests', value: String(a.network.summary.requests) }, { label: 'Hosts', value: String(a.network.summary.hosts) }, { label: 'Failed', value: String(a.network.summary.failed) }, { label: 'With auth', value: String(a.network.summary.authCount) });
  } else if (a.js && !a.disasm?.functions?.length) {
    facts.push({ label: 'Lines', value: String(a.js.lines) }, { label: 'Files', value: String((a.js.sources || []).length || 1) }, { label: 'IPC', value: String(a.js.ipc.length) }, { label: 'Endpoints', value: String(a.js.endpoints.length) });
  } else if (a.archive) {
    facts.push({ label: 'Members', value: String(a.archive.members.length) }, { label: 'Kind', value: a.archive.kind.toUpperCase() }, { label: 'ABIs', value: a.archive.abis.join(', ') || '—' }, { label: 'Entropy', value: `${a.entropy.overall}/8.0` });
  } else if (a.wasm) {
    facts.push({ label: 'Exports', value: String(a.wasm.exports.length) }, { label: 'Imports', value: String(a.wasm.imports.length) }, { label: 'Memory', value: a.wasm.memory ? `${a.wasm.memory.min} page(s)` : 'none' }, { label: 'Entropy', value: `${a.entropy.overall}/8.0` });
  } else if (!a.sections.length && !a.disasm?.functions?.length) {
    facts.push({ label: 'Size', value: fmtBytes(a.size) }, { label: 'Entropy', value: `${a.entropy.overall}/8.0` }, { label: 'Strings', value: String(a.strings.total) }, { label: 'Blocks', value: String(a.entropy.blocks.length) });
  } else {
    facts.push({ label: 'Architecture', value: `${a.arch || '—'}${a.bits ? ' · ' + a.bits + '-bit' : ''}` }, { label: 'Entry', value: a.entry != null ? `0x${Number(a.entry).toString(16)}` : '—' }, { label: 'Size', value: fmtBytes(a.size) }, { label: 'Entropy', value: `${a.entropy.overall}/8.0` });
  }
  facts.push(wideHash);
  return facts;
}

function sectionTable(a, limit = 12) {
  if (!a.sections.length) return '';
  const rows = a.sections.slice(0, limit).map((s) => `<tr class="clickable" data-action="hex-jump" data-offset="${s.offset ?? 0}" title="Open in Hex view">
    <td class="name">${esc(s.name || '—')}</td>
    <td class="mono">${esc(s.type)}</td>
    <td class="mono">${s.addr != null ? '0x' + Number(s.addr).toString(16) : '—'}</td>
    <td class="mono">${s.offset != null ? '0x' + Number(s.offset).toString(16) : '—'}</td>
    <td class="mono right">${s.size != null ? s.size.toLocaleString() : '—'}</td>
    <td><span class="flags">${esc(s.flagsText || s.flags || '—')}</span></td>
    <td class="mono right">${s.entropy != null ? s.entropy : '—'}</td>
  </tr>`).join('');
  return `<div class="sec-bar"><span class="sec-title">Sections</span><span class="sec-meta">${a.sections.length} mapped · click to hex</span></div>
    <div class="table-scroll"><table class="data">
      <thead><tr><th>Name</th><th>Type</th><th>VAddr</th><th>Offset</th><th class="right">Size</th><th>Flags</th><th class="right">Entropy</th></tr></thead>
      <tbody>${rows}</tbody></table></div>`;
}

function hostBars(network) {
  const max = Math.max(1, ...network.hosts.map((h) => h.count));
  return network.hosts.map((h) => `<div class="host-row"><span class="host-name" title="${esc(h.host)}">${esc(h.host || '(relative)')}</span><span class="host-track"><span class="host-fill" style="width:${Math.max(6, Math.round(h.count / max * 100))}%;display:block"></span></span><span class="host-count">${h.count}</span></div>`).join('');
}

function renderOverviewPrimary(t, a) {
  if (a.network) {
    return `<div class="sec-bar"><span class="sec-title">Hosts and requests</span><span class="sec-meta">${a.network.summary.requests} requests · click to inspect</span></div>
      <div class="host-bars">${hostBars(a.network)}</div>
      <div class="table-scroll" style="margin-top:10px"><table class="data">
        <thead><tr><th>#</th><th>Method</th><th>Host / path</th><th>Status</th><th class="right">Time</th></tr></thead>
        <tbody>${a.network.entries.slice(0, 8).map((e) => `<tr class="clickable" data-action="open-entry" data-entry="${e.index}"><td class="mono">${e.index}</td><td><span class="method ${e.method.toLowerCase()}">${e.method}</span></td><td class="mono ellipsis" title="${esc(e.url)}">${esc(e.host)}${esc(e.path)}</td><td><span class="status-code ${e.status >= 400 ? 'bad' : 'ok'}">${e.status}</span></td><td class="mono right">${e.time} ms</td></tr>`).join('')}</tbody>
      </table></div>`;
  }
  if (a.archive) {
    return `<div class="sec-bar"><span class="sec-title">Archive members</span><span class="sec-meta">${a.archive.members.length} entries · click to preview</span></div>
      <div class="table-scroll"><table class="data"><thead><tr><th>Path</th><th class="right">Size</th><th>Method</th><th>CRC32</th></tr></thead>
      <tbody>${a.archive.members.slice(0, 9).map((m) => `<tr class="clickable" data-action="open-member" data-member="${esc(m.name)}"><td class="member-name">${esc(m.name)}</td><td class="mono right">${m.size.toLocaleString()}</td><td class="mono">${esc(m.methodLabel)}</td><td class="mono">${m.crc32}</td></tr>`).join('')}</tbody></table></div>`;
  }
  if (a.js && !a.disasm?.functions?.length) {
    const rows = a.js.endpoints.length
      ? a.js.endpoints.slice(0, 8).map((e) => `<tr class="clickable" data-action="focus-code" data-line="${e.line || ''}" data-source="${esc(e.source || '')}" data-query="${esc(e.url)}"><td class="mono">${e.source ? esc(e.source) + ':' : ''}${e.line || '—'}</td><td><span class="kind-tag url">URL</span></td><td class="string-val">${esc(e.url)}</td></tr>`).join('')
      : a.js.functions.slice(0, 8).map((f) => `<tr class="clickable" data-action="focus-code" data-line="${f.line}" data-source="${esc(f.source || '')}" data-query="${esc(f.name)}"><td class="mono">${f.source ? esc(f.source) + ':' : ''}${f.line}</td><td><span class="kind-tag">${esc(f.kind)}</span></td><td class="mono">${esc(f.name)}(${esc((f.params || []).join(', '))})</td></tr>`).join('');
    return `<div class="sec-bar"><span class="sec-title">${a.js.endpoints.length ? 'Indexed endpoints' : 'Indexed functions'}</span><span class="sec-meta">click to focus in Code view</span></div>
      <div class="table-scroll"><table class="data"><thead><tr><th>Location</th><th>Kind</th><th>Value</th></tr></thead><tbody>${rows || '<tr><td colspan="3" class="muted">No functions or endpoints matched.</td></tr>'}</tbody></table></div>`;
  }
  if (a.sections.length) return sectionTable(a, 12);
  if (a.wasm) {
    return `<div class="sec-bar"><span class="sec-title">Module boundary</span><span class="sec-meta">${a.wasm.exports.length} exports · ${a.wasm.imports.length} imports</span></div>
      <div class="table-scroll"><table class="data"><thead><tr><th>Direction</th><th>Name</th><th>Kind</th><th>Detail</th></tr></thead><tbody>
      ${a.wasm.imports.map((i) => `<tr><td><span class="kind-tag">import</span></td><td class="mono">${esc(i.name)}</td><td class="mono">${esc(i.kind)}</td><td class="mono">${esc(i.desc || '')}</td></tr>`).join('')}
      ${a.wasm.exports.map((e) => `<tr><td><span class="kind-tag url">export</span></td><td class="mono">${esc(e.name)}</td><td class="mono">${esc(e.kind)}</td><td class="mono">index ${e.index}</td></tr>`).join('')}
      </tbody></table></div>`;
  }
  const interesting = (a.strings.all || []).filter((s) => ['url', 'flag', 'secret', 'path', 'domain', 'email'].includes(s.kind)).slice(0, 8);
  return `<div class="sec-bar"><span class="sec-title">Notable strings</span><span class="sec-meta">${a.strings.total} extracted</span></div>
    <div class="table-scroll"><table class="data"><thead><tr><th>Offset</th><th>Kind</th><th>Value</th></tr></thead><tbody>
    ${interesting.map((s) => `<tr class="clickable" data-action="string-to-hex" data-offset="${s.offset}" data-len="${s.value.length}"><td class="mono">0x${s.offset.toString(16)}</td><td><span class="kind-tag ${esc(s.kind)}">${esc(s.kind)}</span></td><td class="string-val">${esc(truncate(s.value, 120))}</td></tr>`).join('') || '<tr><td colspan="3" class="muted">No standout strings in this target.</td></tr>'}
    </tbody></table></div>`;
}

function observationsHtml(t, a) {
  const pinned = new Set(t.findings.map((f) => f.indRef).filter((x) => x != null));
  return (a.indicators || []).map((ind) => `<div class="obs" id="obs-${ind.ref}">
    <button class="ref ${ind.severity === 'high' ? 'hi' : ind.severity === 'medium' ? 'med' : ''}" type="button" data-action="focus-indicator" data-ref="${ind.ref}" title="Open the evidence for this observation" aria-label="Reference ${ind.ref}: open evidence">${ind.ref}</button>
    <div class="obs-main">
      <button class="obs-title" type="button" data-action="focus-indicator" data-ref="${ind.ref}" style="background:none;border:0;padding:0;text-align:left;font:inherit;font-weight:600;color:inherit;cursor:pointer">${esc(ind.title)}</button>
      <div class="obs-detail">${esc(ind.detail)}</div>
      <div class="obs-meta"><span class="sev ${sevClass(ind.severity)}">${sevLabel(ind.severity)}</span><span class="kind-tag">${esc(tabLabel(ind.focus?.tab))}</span></div>
    </div>
    <div class="obs-side"><button class="pin-btn${pinned.has(ind.ref) ? ' pinned' : ''}" type="button" data-action="pin-indicator" data-ref="${ind.ref}" aria-pressed="${pinned.has(ind.ref) ? 'true' : 'false'}">${icon('pin', 'sm')}${pinned.has(ind.ref) ? 'Pinned' : 'Pin'}</button></div>
  </div>`).join('');
}

function renderOverview(t) {
  const a = t.analysis;
  const topSig = a.indicators.filter((i) => i.severity !== 'info');
  const facts = factsFor(a).map((f) => `<div class="fact${f.wide ? ' wide' : ''}"><dt>${esc(f.label)}</dt><dd class="${f.sans ? 'sans' : ''}">${f.copyHash ? `<button class="copy-inline" type="button" data-action="copy-hash" title="Copy full SHA-256">${esc(f.value)} ${icon('copy', 'sm')}</button>` : esc(f.value)}</dd></div>`).join('');
  const tone = a.verdict.tone;
  const toneLabel = tone === 'alert' ? 'ATTENTION' : tone === 'notable' ? 'NOTABLE' : 'CLEAR';
  const openTab = a.disasm?.functions?.length ? 'disassembly' : a.js ? 'code' : a.network ? 'network' : 'strings';
  return `
    <section class="verdict">
      <div class="verdict-main">
        <div class="verdict-tags"><span class="verdict-tag ${tone}">${toneLabel}</span><span class="verdict-tag">${topSig.length} signal${topSig.length === 1 ? '' : 's'}</span><span class="verdict-tag">${t.unknowns.length} open unknown${t.unknowns.length === 1 ? '' : 's'}</span></div>
        <h2>${esc(a.verdict.headline)}</h2>
        <p class="verdict-summary">${esc(a.verdict.summary)}</p>
        <div class="verdict-actions">
          <button class="btn primary" type="button" data-action="ask-suspicious">${icon('agent')} Ask what stands out</button>
          <button class="btn" type="button" data-action="open-tab" data-tab="${openTab}">${icon(openTab === 'disassembly' ? 'disasm' : openTab === 'code' ? 'code' : openTab === 'network' ? 'network' : 'strings')} Open ${openTab}</button>
          <span class="hint">${a.limitations.length ? esc(a.limitations[0]) : 'All observations cite local bytes or decoded instructions.'}</span>
        </div>
      </div>
      <dl class="fact-grid">${facts}</dl>
    </section>

    <section class="plate" aria-label="Byte terrain figure">
      ${terrainSvg(t, a)}
      <div class="plate-foot">
        <span><strong>FIG. 1</strong> — BYTE TERRAIN · BLOCK ${a.entropy.blockSize.toLocaleString()} B · ENTROPY 0–8</span>
        <span class="stamp">${t.bundled ? 'BUNDLED ARTIFACT' : 'LOCAL TARGET'}</span>
      </div>
    </section>

    <div class="overview-grid">
      <section aria-label="Artifact structure">${renderOverviewPrimary(t, a)}</section>
      <section aria-label="Numbered observations">
        <div class="sec-bar"><span class="sec-title">Observations</span><span class="sec-meta">${a.indicators.length} numbered · pin to report</span></div>
        <div class="obs-list">${observationsHtml(t, a)}</div>
      </section>
    </div>`;
}

/* Strings */

function stringGroup(kind) {
  if (kind === 'url' || kind === 'domain') return 'web';
  if (kind === 'secret' || kind === 'flag') return 'secret';
  if (kind === 'path') return 'path';
  return 'text';
}
function markMatch(value, query) {
  if (!query) return esc(value);
  const lower = value.toLowerCase(), q = query.toLowerCase();
  let out = '', i = 0;
  while (i < value.length) {
    const idx = lower.indexOf(q, i);
    if (idx < 0) { out += esc(value.slice(i)); break; }
    out += esc(value.slice(i, idx)) + '<mark>' + esc(value.slice(idx, idx + q.length)) + '</mark>';
    i = idx + q.length;
  }
  return out;
}
function stringCounts(a) {
  const c = { all: a.strings.all.length, web: 0, secret: 0, path: 0, text: 0 };
  for (const s of a.strings.all) c[stringGroup(s.kind)]++;
  return c;
}
function renderStringsResults(t) {
  const a = t.analysis, ui = getUI(t);
  const q = ui.stringsQuery.trim().toLowerCase();
  const kind = ui.stringsKind;
  const list = a.strings.all.filter((s) => (kind === 'all' || stringGroup(s.kind) === kind) && (!q || s.value.toLowerCase().includes(q)));
  const shown = list.slice(0, 300);
  const rowHtml = shown.map((s) => `<tr class="clickable" data-action="string-to-hex" data-offset="${s.offset}" data-len="${s.value.length}">
    <td class="mono"><button class="off-link" type="button" data-action="string-to-hex" data-offset="${s.offset}" data-len="${s.value.length}">0x${s.offset.toString(16)}</button></td>
    <td><span class="kind-tag ${esc(s.kind)}">${esc(s.kind)}</span></td>
    <td class="mono">${esc(s.encoding)}</td>
    <td class="string-val">${markMatch(truncate(s.value, 300), ui.stringsQuery.trim())}</td>
  </tr>`).join('');
  const empty = `<tr><td colspan="4"><div class="empty"><strong>No strings match</strong><p>Try a different term or clear the filter.</p><div class="empty-actions"><button class="btn small" type="button" data-action="clear-strings">Clear search</button></div></div></td></tr>`;
  return `<div class="table-scroll"><table class="data"><thead><tr><th>Offset</th><th>Kind</th><th>Enc</th><th>String</th></tr></thead><tbody>${rowHtml || empty}</tbody></table></div>
    <div class="count-label" style="margin-top:8px">SHOWING ${shown.length.toLocaleString()} OF ${list.length.toLocaleString()} MATCHING · ${a.strings.total.toLocaleString()} EXTRACTED${a.strings.truncated ? ' · SCAN CAPPED' : ''}</div>`;
}
function renderStrings(t) {
  const a = t.analysis, ui = getUI(t);
  const c = stringCounts(a);
  const segs = [['all', `All <span class="n">${c.all}</span>`], ['web', `Web <span class="n">${c.web}</span>`], ['secret', `Flags &amp; secrets <span class="n">${c.secret}</span>`], ['path', `Paths <span class="n">${c.path}</span>`], ['text', `Text <span class="n">${c.text}</span>`]];
  return `<div class="toolbar">
    <div class="search-field">${icon('search')}<input id="stringsSearch" type="search" placeholder="Filter strings…" value="${esc(ui.stringsQuery)}" aria-label="Filter strings" data-live="strings"></div>
    <div class="seg" role="group" aria-label="String kind filter">${segs.map(([k, l]) => `<button type="button" class="${ui.stringsKind === k ? 'on' : ''}" data-action="strings-kind" data-kind="${k}">${l}</button>`).join('')}</div>
    <div class="toolbar-right"><span class="count-label">CLICK A ROW → HEX</span></div>
  </div>
  <div id="stringsResults">${renderStringsResults(t)}</div>`;
}

/* Hex */

const HEX_PAGE = 4096;
function hexRows(t) {
  const ui = getUI(t);
  const bytes = t.bytes;
  const start = Math.max(0, Math.floor(ui.hexOffset / HEX_PAGE) * HEX_PAGE);
  const end = Math.min(bytes.length, start + HEX_PAGE);
  const sel = ui.hexSel, hi = ui.hexHighlight;
  const inSel = (o) => sel && o >= Math.min(sel.start, sel.end) && o <= Math.max(sel.start, sel.end);
  const inHi = (o) => hi && o >= hi.start && o <= hi.end;
  let html = '';
  for (let off = start; off < end; off += 16) {
    const rowLen = Math.min(16, end - off);
    let bytesHtml = '', asciiHtml = '';
    for (let i = 0; i < 16; i++) {
      if (i >= rowLen) { bytesHtml += '&nbsp;&nbsp;&nbsp;'; asciiHtml += ' '; continue; }
      const o = off + i, b = bytes[o];
      const cls = `hex-byte${inSel(o) ? ' sel' : ''}${inHi(o) ? ' hit' : ''}`;
      bytesHtml += `<span class="${cls}" data-action="hex-byte" data-offset="${o}">${b.toString(16).padStart(2, '0')}</span>${i === 7 ? '  ' : ' '}`;
      const ch = b >= 32 && b < 127 ? String.fromCharCode(b).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;') : '.';
      const ccls = `ch${inSel(o) ? ' sel' : ''}${inHi(o) ? ' hit' : ''}`;
      asciiHtml += `<span class="${ccls}" data-action="hex-byte" data-offset="${o}">${ch}</span>`;
    }
    html += `<div class="hex-row"><span class="hex-off">${off.toString(16).padStart(8, '0')}</span><span class="hex-bytes">${bytesHtml}</span><span class="hex-ascii">${asciiHtml}</span></div>`;
  }
  return html;
}
function hexPageRange(t) {
  const start = Math.max(0, Math.floor(getUI(t).hexOffset / HEX_PAGE) * HEX_PAGE);
  return { start, end: Math.min(t.bytes.length, start + HEX_PAGE), pages: Math.max(1, Math.ceil(t.bytes.length / HEX_PAGE)) };
}
function hexSideHtml(t) {
  const ui = getUI(t), bytes = t.bytes;
  const r = hexPageRange(t);
  const sel = ui.hexSel;
  let selHtml = '<div class="side-empty">Click a byte to select it. Shift-click extends the range.</div>';
  if (sel) {
    const s = Math.min(sel.start, sel.end), e = Math.max(sel.start, sel.end);
    const slice = bytes.subarray(s, Math.min(e + 1, s + 96));
    let ascii = '';
    for (const b of slice) ascii += b >= 32 && b < 127 ? String.fromCharCode(b) : '.';
    selHtml = `<dl class="side-kv">
        <dt>Range</dt><dd>0x${s.toString(16)} – 0x${e.toString(16)}</dd>
        <dt>Length</dt><dd>${e - s + 1} byte${e - s ? 's' : ''}</dd>
      </dl>
      <div class="sel-bytes" style="margin-top:6px">${esc(bytesToHex(slice))}${e - s + 1 > 96 ? ' …' : ''}</div>
      <div class="sel-ascii">${esc(ascii)}${e - s + 1 > 96 ? '…' : ''}</div>
      <div class="msg-actions" style="margin-top:8px">
        <button class="mini-btn" type="button" data-action="copy-sel">${icon('copy', 'sm')} Copy hex</button>
        <button class="mini-btn solid" type="button" data-action="save-sel">${icon('pin', 'sm')} Save as evidence</button>
      </div>`;
  }
  return `<div class="side-block"><h3>Selection</h3>${selHtml}</div>
    <div class="side-block"><h3>Page</h3>
      <dl class="side-kv"><dt>Range</dt><dd>0x${r.start.toString(16)} – 0x${Math.max(r.start, r.end - 1).toString(16)}</dd><dt>File</dt><dd>${t.bytes.length.toLocaleString()} bytes</dd></dl>
      <div class="pager" style="margin-top:8px">
        <button class="btn small" type="button" data-action="hex-page" data-dir="-1" ${r.start <= 0 ? 'disabled' : ''}>← Prev</button>
        <button class="btn small" type="button" data-action="hex-page" data-dir="1" ${r.end >= t.bytes.length ? 'disabled' : ''}>Next →</button>
        <span class="count-label">${Math.floor(r.start / HEX_PAGE) + 1}/${r.pages}</span>
      </div>
    </div>
    <div class="side-block"><h3>Legend</h3><div class="hex-legend"><span><i class="sw sel"></i> selected</span><span><i class="sw hit"></i> highlight</span></div>
      <p class="fine" style="margin-top:8px">Bytes are read-only. Selecting a range lets you copy it or attach it to the evidence log.</p></div>`;
}
function renderHex(t) {
  return `<div class="hex-wrap">
    <div class="hex-panel">
      <div class="hex-toolbar">
        <form class="hex-jump" id="hexJumpForm"><label for="hexJumpInput">JUMP</label><input id="hexJumpInput" type="text" placeholder="0xaa8" spellcheck="false" autocomplete="off"><button class="btn small" type="submit">Go</button></form>
        <form class="hex-jump" id="hexSearchForm"><label for="hexSearchInput">FIND TEXT</label><input id="hexSearchInput" type="text" placeholder="REA{…}" spellcheck="false" autocomplete="off"><button class="btn small" type="submit">Find</button></form>
        <span class="toolbar-right count-label">16 BYTES / ROW</span>
      </div>
      <div class="hex-scroll" id="hexScroll">${hexRows(t)}</div>
    </div>
    <aside class="hex-side" id="hexSide">${hexSideHtml(t)}</aside>
  </div>`;
}
function updateHexSelectionDom(t) {
  const ui = getUI(t); const sel = ui.hexSel;
  $$('.hex-byte, .hex-ascii .ch').forEach((el) => {
    const o = Number(el.dataset.offset);
    el.classList.toggle('sel', !!(sel && o >= Math.min(sel.start, sel.end) && o <= Math.max(sel.start, sel.end)));
  });
  const side = $('#hexSide'); if (side) side.innerHTML = hexSideHtml(t);
}
function jumpToHex(t, offset, len = 1) {
  const ui = getUI(t);
  const off = Math.max(0, Math.min(t.bytes.length - 1, Number(offset) || 0));
  ui.hexOffset = Math.floor(off / HEX_PAGE) * HEX_PAGE;
  ui.hexSel = null;
  if (len > 0) {
    const end = Math.min(t.bytes.length - 1, off + Math.max(0, len - 1));
    ui.hexHighlight = { start: off, end };
  }
  ui.tab = 'hex';
  state.statusNote = `Highlighted 0x${off.toString(16)} · ${len} byte${len === 1 ? '' : 's'}`;
  renderAll();
  const scroller = $('#hexScroll');
  if (scroller) {
    const row = scroller.querySelector(`.hex-byte[data-offset="${off}"]`);
    if (row) row.scrollIntoView({ block: 'center', inline: 'nearest' });
  }
}

/* Disassembly */

function renderDisasm(t) {
  const a = t.analysis, ui = getUI(t);
  const d = a.disasm;
  if (!d?.supported || !d.functions.length) {
    return `<div class="empty"><strong>No disassembly for this target</strong><p>${esc(d?.note || 'Disassembly is available for ELF, PE, and Mach-O binaries with a supported architecture.')}</p><div class="empty-actions"><button class="btn" type="button" data-action="open-sample" data-sample="sample-vaultcheck">${icon('disasm')} Load vaultcheck.elf</button></div></div>`;
  }
  const app = d.functions.filter((f) => !f.runtime);
  const runtime = d.functions.filter((f) => f.runtime);
  let fn = d.functions.find((f) => f.name === ui.fn);
  if (!fn) {
    fn = app.find((f) => /^_?main$/.test(f.name)) || app[0] || d.functions[0];
    ui.fn = fn.name;
  }
  const listFns = ui.showRuntime ? [...app, ...runtime] : (app.length ? app : runtime);
  const listHtml = listFns.map((f) => `<button class="fn-item${f.name === fn.name ? ' active' : ''}" type="button" data-action="select-fn" data-fn="${esc(f.name)}">
      <span class="fn-name">${esc(f.name)}</span>
      <span class="fn-meta"><span>0x${f.address.toString(16)}</span><span>${f.instructions.length} ins</span></span>
    </button>`).join('');
  const runtimeToggle = runtime.length ? `<button class="fn-runtime-toggle" type="button" data-action="toggle-runtime">${ui.showRuntime ? 'Hide' : 'Show'} ${runtime.length} runtime function${runtime.length === 1 ? '' : 's'}</button>` : '';
  const fnNameSet = new Set(d.functions.map((f) => f.name));
  const callsHtml = fn.calls.length ? fn.calls.map((c) => {
    const target = c.replace(/@plt$/, '');
    const inFns = fnNameSet.has(target);
    const nm = d.functions.find((x) => x.name === target)?.name || target;
    return inFns && nm !== fn.name ? `<button class="call-chip" type="button" data-action="select-fn" data-fn="${esc(nm)}">→ ${esc(c)}</button>` : `<span class="call-chip">→ ${esc(c)}</span>`;
  }).join('') : '<span class="fine">No direct symbol calls.</span>';
  let body = '';
  if (ui.fnMode === 'pseudo') {
    body = `<div class="pseudo-wrap"><pre>${esc(fn.pseudocode)}</pre></div>
      <div class="pseudo-note"><strong>Heuristic</strong><span>Reconstructed from ${fn.instructions.length} decoded instructions. Control flow is shown as labels and gotos, not structured loops; verify every claim against the disassembly and the cited bytes.</span></div>`;
  } else {
    const rows = fn.instructions.map((ins) => `<tr class="${ins.target != null ? 'jump' : ''}">
      <td class="a-addr">0x${ins.address.toString(16)}</td>
      <td class="a-bytes">${esc(ins.bytes)}</td>
      <td class="a-op"><span class="mn ${ins.unsupported ? 'unsupported' : ''}">${esc(ins.mnemonic)}</span> ${esc(ins.operands)}</td>
      <td class="a-comment">${ins.comment ? `<span class="str">${esc(ins.comment)}</span>` : ''}</td>
    </tr>`).join('');
    body = `<div class="asm-scroll"><table class="asm"><tbody>${rows}</tbody></table></div>`;
  }
  return `<div class="disasm-layout">
    <aside class="fn-list" aria-label="Functions">
      <div class="fn-list-head"><span>Functions</span><span>${app.length} app · ${runtime.length} rt</span></div>
      ${listHtml}
      ${runtimeToggle}
    </aside>
    <section class="fn-view" aria-label="Function view">
      <div class="fn-head">
        <div class="fn-head-title">
          <h3>${esc(fn.name)}</h3>
          <div class="fn-head-meta">0x${fn.address.toString(16)} · ${fn.size} bytes · ${fn.instructions.length} instructions · arg regs used ${fn.argCount}</div>
          <div class="fn-calls">${callsHtml}</div>
        </div>
        <div class="seg" role="group" aria-label="Disassembly mode">
          <button type="button" class="${ui.fnMode === 'asm' ? 'on' : ''}" data-action="fn-mode" data-mode="asm">Disassembly</button>
          <button type="button" class="${ui.fnMode === 'pseudo' ? 'on' : ''}" data-action="fn-mode" data-mode="pseudo">Pseudocode</button>
        </div>
      </div>
      ${body}
      <div class="disasm-limit">${esc(d.note || 'Built-in decoder.')}${d.truncated ? ' Output truncated at 7,000 instructions.' : ''}</div>
    </section>
  </div>`;
}

/* Symbols */

function renderSymbols(t) {
  const a = t.analysis, ui = getUI(t);
  if (a.format === 'wasm' && a.wasm) {
    return `<div class="stat-strip"><div class="stat"><span class="n">${a.wasm.exports.length}</span><span class="l">Exports</span></div><div class="stat"><span class="n">${a.wasm.imports.length}</span><span class="l">Imports</span></div><div class="stat"><span class="n">${a.wasm.funcCount}</span><span class="l">Local functions</span></div><div class="stat"><span class="n">${a.wasm.memory ? a.wasm.memory.min : 0}</span><span class="l">Memory pages</span></div></div>
      <div class="table-scroll"><table class="data"><thead><tr><th>Direction</th><th>Name</th><th>Kind</th><th>Detail</th></tr></thead><tbody>
      ${a.wasm.imports.map((i) => `<tr><td><span class="kind-tag">import</span></td><td class="mono">${esc(i.name)}</td><td class="mono">${esc(i.kind)}</td><td class="mono">${esc(i.desc || '')}</td></tr>`).join('')}
      ${a.wasm.exports.map((e) => `<tr><td><span class="kind-tag url">export</span></td><td class="mono">${esc(e.name)}</td><td class="mono">${esc(e.kind)}</td><td class="mono">index ${e.index}</td></tr>`).join('')}
      </tbody></table></div>`;
  }
  if (!a.symbols.length && !a.imports.length && !a.exports.length) {
    return `<div class="empty"><strong>No symbols or imports found</strong><p>Stripped or source-only targets have no symbol table. Try Disassembly, Strings, or Code views.</p></div>`;
  }
  const importNames = new Set((a.imports || []).map((i) => i.name));
  const exportNames = new Set((a.exports || []).map((e) => e.name));
  const rows = (a.symbols || []).map((s) => {
    const isImport = s.section === 'UND' || s.section === 'import' || importNames.has(s.name) && s.address === 0;
    const isExport = exportNames.has(s.name);
    let group = 'other';
    if (isImport) group = 'imports'; else if (isExport || /FUNC|IFUNC/.test(s.type)) group = 'functions'; else if (/OBJECT|NOTYPE|TLS|COMMON/.test(s.type)) group = 'data';
    return { ...s, group, isImport };
  });
  const q = ui.symbolQuery.trim().toLowerCase();
  const filtered = rows.filter((r) => (ui.symbolFilter === 'all' || r.group === ui.symbolFilter) && (!q || r.name.toLowerCase().includes(q) || String(r.section).toLowerCase().includes(q)));
  const shown = filtered.slice(0, 400);
  const segs = [['all', 'All'], ['functions', 'Functions'], ['imports', 'Imports'], ['data', 'Data'], ['other', 'Other']];
  const libs = (a.libraries || []).length ? `<div class="split-title"><h3>Linked libraries</h3><span>${a.libraries.length}</span></div><div class="msg-actions" style="margin-top:8px">${a.libraries.map((l) => `<span class="call-chip">${esc(l)}</span>`).join('')}</div>` : '';
  return `<div class="stat-strip"><div class="stat"><span class="n">${a.symbols.length}</span><span class="l">Symbols</span></div><div class="stat"><span class="n">${(a.imports || []).length}</span><span class="l">Imports</span></div><div class="stat"><span class="n">${(a.exports || []).length}</span><span class="l">Exports</span></div><div class="stat"><span class="n">${(a.libraries || []).length}</span><span class="l">Libraries</span></div></div>
    ${libs}
    <div class="toolbar" style="margin-top:14px">
      <div class="search-field">${icon('search')}<input id="symbolSearch" type="search" placeholder="Filter name or section…" value="${esc(ui.symbolQuery)}" aria-label="Filter symbols" data-live="symbols"></div>
      <div class="seg" role="group" aria-label="Symbol group">${segs.map(([k, l]) => `<button type="button" class="${ui.symbolFilter === k ? 'on' : ''}" data-action="symbol-filter" data-filter="${k}">${l}</button>`).join('')}</div>
      <div class="toolbar-right"><span class="count-label">${filtered.length.toLocaleString()} SHOWN OF ${rows.length.toLocaleString()}</span></div>
    </div>
    <div id="symbolResults">${renderSymbolResults(t, filtered, shown)}</div>`;
}
function renderSymbolResults(t, filtered, shown) {
  const list = shown || filtered.slice(0, 400);
  return `<div class="table-scroll"><table class="data"><thead><tr><th>Name</th><th>Type</th><th>Bind</th><th>Address</th><th class="right">Size</th><th>Section</th><th>Source</th></tr></thead><tbody>
    ${list.map((s) => `<tr><td class="name">${esc(s.name)}</td><td class="mono">${esc(s.type)}</td><td class="mono">${esc(s.bind)}</td><td class="mono">${s.address ? '0x' + Number(s.address).toString(16) : '—'}</td><td class="mono right">${s.size ? Number(s.size).toLocaleString() : '—'}</td><td class="mono">${esc(s.section || '—')}</td><td class="mono">${esc(s.source || '—')}</td></tr>`).join('') || '<tr><td colspan="7" class="muted">No symbols match this filter.</td></tr>'}
    </tbody></table></div>${filtered.length > 400 ? `<div class="count-label" style="margin-top:8px">OUTPUT CAPPED AT 400 ROWS · NARROW THE FILTER</div>` : ''}`;
}

/* Code analysis */

function codeGroups(js) {
  const groups = [];
  const mk = (key, title, note, rows) => { if (rows.length) groups.push({ key, title, note, rows }); };
  mk('secrets', 'Hardcoded credentials and tokens', 'Assignment-shaped values with key/token/secret names or inline token patterns.', js.secrets.map((s) => ({ loc: `${s.source || 'js'}:${s.line}`, value: s.value, label: s.name, line: s.line, source: s.source, q: s.value, snippet: s.snippet, sev: 'high' })));
  mk('sinks', 'Dangerous sinks', 'Calls that turn data into code, markup, or process execution.', js.sinks.map((s) => ({ loc: `${s.source || 'js'}:${s.line}`, value: s.name + (s.snippet ? ` — ${truncate(s.snippet, 110)}` : ''), label: s.severity || 'medium', line: s.line, source: s.source, q: s.name, snippet: '', sev: s.severity })));
  mk('endpoints', 'Outbound endpoints', 'URL strings found in source. Static only — nothing was requested.', js.endpoints.map((e) => ({ loc: `${e.source || 'js'}:${e.line}`, value: e.url, label: 'URL', line: e.line, source: e.source, q: e.url, snippet: e.snippet })));
  mk('ipc', 'IPC channels and bridges', 'Main, renderer, and preload boundaries.', js.ipc.map((c) => ({ loc: `${c.source || 'js'}:${c.line}`, value: c.channel, label: `${c.direction} · ${c.action}`, line: c.line, source: c.source, q: c.channel, snippet: c.snippet })));
  mk('routes', 'Application routes', 'Route registrations discovered statically.', js.routes.map((r) => ({ loc: `${r.source || 'js'}:${r.line}`, value: `${r.method} ${r.path}`, label: 'route', line: r.line, source: r.source, q: r.path, snippet: r.snippet })));
  mk('imports', 'Imports and requires', 'Modules loaded by the script.', js.imports.map((i) => ({ loc: `${i.source || 'js'}:${i.line}`, value: i.module, label: `${i.kind}${i.specifier ? ' · ' + i.specifier : ''}`, line: i.line, source: i.source, q: i.module, snippet: '' })));
  mk('functions', 'Functions', 'Named and arrow functions indexed by line.', js.functions.map((f) => ({ loc: `${f.source || 'js'}:${f.line}`, value: `${f.name}(${(f.params || []).join(', ')})`, label: f.kind, line: f.line, source: f.source, q: f.name, snippet: '' })));
  mk('env', 'Environment dependencies', 'Runtime configuration read from process.env.', js.envVars.map((e) => ({ loc: `${e.source || 'js'}:${e.line}`, value: e.name, label: 'process.env', line: e.line, source: e.source, q: e.name, snippet: e.snippet })));
  mk('base64', 'Encoded blobs', 'Base64-sized literals or decoders.', js.base64.map((b) => ({ loc: `${b.source || 'js'}:${b.line}`, value: truncate(b.value, 90), label: `${b.length} chars`, line: b.line, source: b.source, q: b.value.slice(0, 24), snippet: b.snippet })));
  return groups;
}
function rowMatchesFocus(row, focus) {
  if (!focus) return false;
  const lineOk = focus.line != null && row.line === focus.line && (!focus.source || !row.source || row.source === focus.source);
  const q = focus.query ? String(focus.query).toLowerCase() : '';
  const qOk = q && ((row.value || '') + ' ' + (row.label || '') + ' ' + (row.snippet || '')).toLowerCase().includes(q);
  return !!(lineOk || qOk);
}
function renderCode(t) {
  const a = t.analysis;
  if (!a.js) {
    return `<div class="empty"><strong>No JavaScript surface in this target</strong><p>Code analysis indexes imports, IPC channels, endpoints, hardcoded credentials, and dangerous sinks from JavaScript sources and archive members.</p><div class="empty-actions"><button class="btn" type="button" data-action="open-sample" data-sample="sample-courier">${icon('code')} Load courier-desktop.js</button><button class="btn" type="button" data-action="open-sample" data-sample="sample-apk">${icon('archive')} Load urlchecker.apk</button></div></div>`;
  }
  const js = a.js, ui = getUI(t);
  const groups = codeGroups(js);
  let focusRow = null;
  for (const g of groups) for (const r of g.rows) if (rowMatchesFocus(r, ui.codeFocus)) { focusRow = r; break; }
  const top = [`<div class="stat"><span class="n">${js.lines.toLocaleString()}</span><span class="l">Lines</span></div>`, `<div class="stat"><span class="n">${(js.sources || []).length || 1}</span><span class="l">Sources</span></div>`, `<div class="stat"><span class="n">${js.functions.length}</span><span class="l">Functions</span></div>`, `<div class="stat"><span class="n">${js.imports.length}</span><span class="l">Imports</span></div>`, `<div class="stat"><span class="n">${js.ipc.length}</span><span class="l">IPC</span></div>`, `<div class="stat"><span class="n">${js.endpoints.length}</span><span class="l">Endpoints</span></div>`, `<div class="stat"><span class="n">${js.secrets.length}</span><span class="l">Secrets</span></div>`, `<div class="stat"><span class="n">${js.sinks.length}</span><span class="l">Sinks</span></div>`].join('');
  const focusBanner = ui.codeFocus && focusRow ? `<div class="code-focus"><div class="code-focus-head"><span class="kind-tag url">FOCUSED</span><span class="mono">${esc(focusRow.loc)}</span><button class="mini-btn" type="button" data-action="clear-code-focus">Clear</button></div><div class="cg-val">${esc(focusRow.value)}</div>${focusRow.snippet ? `<div class="cg-val"><span class="snip">${esc(focusRow.snippet)}</span></div>` : ''}</div>` : '';
  const groupHtml = (g) => `<div class="code-group"><div class="cg-head"><span class="cg-title">${esc(g.title)}</span><span class="cg-count">${g.rows.length}</span></div>${g.note ? `<p class="code-note">${esc(g.note)}</p>` : ''}${g.rows.slice(0, 30).map((r) => `<div class="cg-row${rowMatchesFocus(r, ui.codeFocus) ? ' focus' : ''}" data-action="focus-code" data-line="${r.line}" data-source="${esc(r.source || '')}" data-query="${esc(r.q || '')}" role="button" tabindex="0">
      <span class="cg-loc">${esc(r.loc)}</span>
      <span class="cg-val"><span class="kind-tag ${r.sev === 'high' ? 'secret' : ''}">${esc(r.label || '')}</span> ${esc(r.value)}${r.snippet ? `<span class="snip">${esc(r.snippet)}</span>` : ''}</span>
      <span class="cg-side"><span class="off-link">open</span></span>
    </div>`).join('')}${g.rows.length > 30 ? `<div class="code-note" style="padding-top:6px">… ${g.rows.length - 30} more not shown; ask REA or use Strings to search.</div>` : ''}</div>`;
  const left = ['secrets', 'sinks', 'endpoints', 'ipc', 'routes'].map((k) => groups.find((g) => g.key === k)).filter(Boolean);
  const right = ['imports', 'functions', 'env', 'base64'].map((k) => groups.find((g) => g.key === k)).filter(Boolean);
  return `<div class="code-top">${top}</div>
    ${js.sources && js.sources.length > 1 ? `<div class="code-note">Sources: ${esc(js.sources.join(' · '))}. Analyzed statically; line numbers refer to each member.</div>` : ''}
    ${focusBanner}
    <div class="code-split"><div>${left.map(groupHtml).join('') || '<div class="empty"><strong>No high-signal JS findings</strong><p>No secrets, sinks, endpoints, IPC, or routes were matched in this source.</p></div>'}</div><div>${right.map(groupHtml).join('')}</div></div>`;
}
function focusCodeRecord(t, focus) {
  const ui = getUI(t);
  ui.tab = 'code';
  ui.codeFocus = focus;
  state.statusNote = focus?.query ? `Code focus: ${truncate(focus.query, 40)}` : (focus?.line ? `Code line ${focus.line}` : '');
  renderAll();
}

/* Network */

function renderNetDetail(t, entry) {
  if (!entry) return '<div class="req-detail"><div class="side-empty">Select a request to inspect headers, payloads, and query parameters.</div></div>';
  const flags = t.analysis.network.flags.filter((f) => f.entry === entry.index);
  const hdr = (h, kind) => {
    const sens = /^(authorization|cookie|set-cookie|x-api-key|x-.*(token|secret)|idempotency-key)$/i.test(h.name);
    return `<div class="hdr-row${sens ? ' sensitive' : ''}"><span class="hdr-name">${esc(h.name)}</span><span class="hdr-val">${esc(String(h.value))}</span></div>`;
  };
  return `<div class="req-detail">
    <h3>#${entry.index} ${esc(entry.method)} ${esc(entry.host)}</h3>
    <div class="url">${esc(entry.url)}</div>
    <div class="stat-strip" style="border-bottom:0;padding-bottom:0"><div class="stat"><span class="n">${entry.status}</span><span class="l">Status</span></div><div class="stat"><span class="n">${entry.time} ms</span><span class="l">Time</span></div><div class="stat"><span class="n">${(entry.resSize / 1024).toFixed(1)} KB</span><span class="l">Response</span></div></div>
    ${flags.length ? `<div class="msg-actions" style="margin:8px 0">${flags.map((f) => `<span class="sev ${sevClass(f.severity)}">${sevLabel(f.severity)}</span><span class="fine">${esc(f.title)}</span>`).join(' ')}</div>` : ''}
    ${entry.query.length ? `<div class="code-label">QUERY</div><div class="hdr-list">${entry.query.map((q) => `<div class="hdr-row${/token|key|secret|auth|session/i.test(q.name) ? ' sensitive' : ''}"><span class="hdr-name">${esc(q.name)}</span><span class="hdr-val">${esc(q.value)}</span></div>`).join('')}</div>` : ''}
    <div class="code-label" style="margin-top:10px">REQUEST HEADERS</div><div class="hdr-list">${entry.requestHeaders.map((h) => hdr(h)).join('') || '<div class="fine">No request headers recorded.</div>'}</div>
    <div class="code-label" style="margin-top:10px">RESPONSE HEADERS</div><div class="hdr-list">${entry.responseHeaders.map((h) => hdr(h)).join('') || '<div class="fine">No response headers recorded.</div>'}</div>
    ${entry.postText ? `<div class="code-label" style="margin-top:10px">REQUEST BODY</div><div class="pre-block">${esc(entry.postText)}</div>` : ''}
    ${entry.responseText ? `<div class="code-label" style="margin-top:10px">RESPONSE BODY</div><div class="pre-block">${esc(entry.responseText)}</div>` : ''}
    <div class="msg-actions" style="margin-top:10px"><button class="mini-btn" type="button" data-action="copy-request" data-entry="${entry.index}">${icon('copy', 'sm')} Copy URL + headers</button></div>
  </div>`;
}
function renderNetwork(t) {
  const a = t.analysis;
  if (!a.network) {
    return `<div class="empty"><strong>No network capture in this target</strong><p>Load a HAR capture to index requests, hosts, headers, payloads, auth exposure, and response anomalies.</p><div class="empty-actions"><button class="btn" type="button" data-action="open-sample" data-sample="sample-har">${icon('network')} Load browse-session.har</button></div></div>`;
  }
  const net = a.network, ui = getUI(t);
  if (!ui.entry || !net.entries.some((e) => e.index === ui.entry)) {
    const failed = net.entries.find((e) => e.status >= 400);
    ui.entry = failed ? failed.index : (net.entries[0]?.index || null);
  }
  const entry = net.entries.find((e) => e.index === ui.entry);
  const s = net.summary;
  const flagsHtml = net.flags.length ? net.flags.map((f) => `<div class="flag-row" data-action="open-entry" data-entry="${f.entry || ''}" role="button" tabindex="0"><span class="sev ${sevClass(f.severity)}">${sevLabel(f.severity)}</span><div><div style="font-weight:600">${esc(f.title)}</div><div class="fine">${esc(f.detail)}</div></div></div>`).join('') : '<div class="side-empty">No traffic flags raised.</div>';
  return `<div class="stat-strip">
      <div class="stat"><span class="n">${s.requests}</span><span class="l">Requests</span></div>
      <div class="stat"><span class="n">${s.hosts}</span><span class="l">Hosts</span></div>
      <div class="stat"><span class="n">${s.failed}</span><span class="l">Failed</span></div>
      <div class="stat"><span class="n">${s.authCount}</span><span class="l">With auth</span></div>
      <div class="stat"><span class="n">${(s.totalBytes / 1024).toFixed(1)} KB</span><span class="l">Transferred</span></div>
      <div class="stat"><span class="n">${s.totalTime} ms</span><span class="l">Total time</span></div>
    </div>
    <div class="net-layout">
      <section>
        <div class="sec-bar"><span class="sec-title">Hosts</span><span class="sec-meta">requests per host</span></div>
        <div class="host-bars" style="margin-bottom:14px">${hostBars(net)}</div>
        <div class="sec-bar"><span class="sec-title">Requests</span><span class="sec-meta">click a row to inspect</span></div>
        <div class="table-scroll"><table class="data"><thead><tr><th>#</th><th>Method</th><th>Host / path</th><th>Status</th><th class="right">Time</th><th class="right">Size</th></tr></thead><tbody>
          ${net.entries.map((e) => `<tr class="clickable${e.index === ui.entry ? ' selected' : ''}" data-action="open-entry" data-entry="${e.index}"><td class="mono">${e.index}</td><td><span class="method ${e.method.toLowerCase()}">${e.method}</span></td><td class="mono ellipsis" title="${esc(e.url)}">${esc(e.host)}${esc(e.path)}</td><td><span class="status-code ${e.status >= 400 ? 'bad' : 'ok'}">${e.status}</span></td><td class="mono right">${e.time} ms</td><td class="mono right">${(e.resSize / 1024).toFixed(1)} KB</td></tr>`).join('')}
        </tbody></table></div>
      </section>
      <section>
        ${renderNetDetail(t, entry)}
        <div class="sec-bar" style="margin-top:16px"><span class="sec-title">Traffic flags</span><span class="sec-meta">${net.flags.length} raised</span></div>
        <div class="flag-list">${flagsHtml}</div>
      </section>
    </div>`;
}

/* Archive */

function renderArchive(t) {
  const a = t.analysis;
  if (!a.archive) {
    return `<div class="empty"><strong>No archive in this target</strong><p>ZIP, JAR, WAR, and APK containers can be listed, previewed, and scanned for embedded scripts, endpoints, native libraries, and signature entries.</p><div class="empty-actions"><button class="btn" type="button" data-action="open-sample" data-sample="sample-apk">${icon('archive')} Load urlchecker.apk</button></div></div>`;
  }
  const arc = a.archive, ui = getUI(t);
  if (!ui.member || !arc.members.some((m) => m.name === ui.member)) {
    ui.member = Object.keys(arc.extracted || {})[0] || arc.members[0]?.name || null;
  }
  const member = arc.members.find((m) => m.name === ui.member);
  const extracted = arc.extracted?.[ui.member];
  const fmtDate = (dosTime, dosDate) => {
    try { return `${1980 + ((dosDate >> 9) & 0x7f)}-${String((dosDate >> 5) & 0x0f).padStart(2, '0')}-${String(dosDate & 0x1f).padStart(2, '0')} ${String((dosTime >> 11) & 0x1f).padStart(2, '0')}:${String((dosTime >> 5) & 0x3f).padStart(2, '0')}`; } catch { return '—'; }
  };
  let preview = '<div class="side-empty">Select an archive member to preview its extracted text or metadata.</div>';
  if (member) {
    if (extracted?.text) preview = `<div class="fine">Extracted preview${extracted.truncated ? ' · truncated to 40,000 characters' : ''}${extracted.binary ? ' · binary data shown as strings' : ''}</div><pre class="preview-pre">${esc(extracted.text)}</pre>`;
    else if (extracted?.error) preview = `<div class="side-empty">${esc(extracted.error)}</div>`;
    else if (extracted?.binary) preview = `<div class="side-empty">Binary member (${member.size.toLocaleString()} bytes) was not decoded.</div>`;
    else preview = `<div class="side-empty">No text preview for this member.</div>`;
  }
  const signals = [
    ...(arc.permissions || []).map((p) => ({ kind: 'permission', value: p, member: 'AndroidManifest.xml' })),
    ...(arc.memberSignals || []).map((s) => ({ kind: s.kind, value: s.value, member: s.member }))
  ];
  const sigHtml = signals.length ? `<div class="signal-list">${signals.map((s) => `<div class="signal-row"><span class="signal-kind">${esc(s.kind)}</span><span class="signal-val">${esc(s.value)}<span class="fine" style="display:block">${esc(s.member || '')}</span></span></div>`).join('')}</div>` : '<div class="side-empty">No embedded endpoints, permissions, or secret-shaped strings in extracted members.</div>';
  const facts = `<dl class="side-kv">
      <dt>Kind</dt><dd>${esc(arc.kind.toUpperCase())}</dd>
      <dt>Entries</dt><dd>${arc.members.length}</dd>
      <dt>ABIs</dt><dd>${esc(arc.abis.join(', ') || '—')}</dd>
      <dt>DEX</dt><dd>${esc(arc.dexFiles.join(', ') || '—')}</dd>
      <dt>Signatures</dt><dd>${esc(arc.sigFiles.join(', ') || '—')}</dd>
      <dt>WebView</dt><dd>${esc(arc.webViews.join(', ') || '—')}</dd>
    </dl>`;
  return `<div class="archive-layout">
    <section>
      <div class="sec-bar"><span class="sec-title">Members</span><span class="sec-meta">${arc.members.length} entries · click to preview</span></div>
      <div class="table-scroll"><table class="data"><thead><tr><th>Path</th><th class="right">Size</th><th class="right">Packed</th><th>Method</th><th>CRC32</th><th>Modified</th></tr></thead><tbody>
        ${arc.members.map((m) => `<tr class="clickable${m.name === ui.member ? ' selected' : ''}" data-action="open-member" data-member="${esc(m.name)}"><td class="member-name">${esc(m.name)}${m.encrypted ? ' <span class="kind-tag secret">encrypted</span>' : ''}</td><td class="mono right">${m.size.toLocaleString()}</td><td class="mono right">${m.compSize.toLocaleString()}</td><td class="mono">${esc(m.methodLabel)}</td><td class="mono">${m.crc32}</td><td class="mono">${fmtDate(m.modTime, m.modDate)}</td></tr>`).join('')}
      </tbody></table></div>
    </section>
    <section>
      <div class="sec-bar"><span class="sec-title">Member preview</span><span class="sec-meta">${member ? member.name : 'no selection'}</span></div>
      ${member ? `<div class="fine" style="margin-top:6px">${esc(member.name)} · ${member.size.toLocaleString()} bytes · ${esc(member.methodLabel)}${member.encrypted ? ' · encrypted' : ''}</div>` : ''}
      ${preview}
      <div class="sec-bar" style="margin-top:16px"><span class="sec-title">Archive signals</span><span class="sec-meta">${signals.length} found</span></div>
      <div style="margin-top:8px">${facts}</div>
      <div style="margin-top:10px">${sigHtml}</div>
    </section>
  </div>`;
}

/* Compare */

function compareOptions(t) {
  const out = [];
  for (const s of SAMPLES) if (s.id !== t.id) out.push({ id: s.id, name: s.name, note: 'bundled artifact' });
  for (const f of state.targets.values()) if (!f.isSample && f.id !== t.id) out.push({ id: f.id, name: f.name, note: 'local target' });
  return out;
}

function compareSuggestionId(t) {
  if (!t?.analysis) return null;
  if (t.id === 'sample-vaultcheck') return 'sample-vaultcheck-v2';
  if (t.id === 'sample-vaultcheck-v2') return 'sample-vaultcheck';
  const fmt = t.analysis.format;
  const loaded = [...state.targets.values()].find((x) => x.id !== t.id && x.analysis && x.analysis.format === fmt);
  if (loaded) return loaded.id;
  const kindMap = { elf: 'elf', pe: 'pe', macho: 'macho', zip: 'zip', har: 'har', wasm: 'wasm', javascript: 'js', js: 'js' };
  const s = SAMPLES.find((x) => x.id !== t.id && x.kindHint === kindMap[fmt]);
  return s?.id || null;
}

async function ensureCompare(t) {
  const ui = getUI(t);
  if (!t.analysis || ui.compareBusy) return;
  const existing = ui.compareId ? state.targets.get(ui.compareId) : null;
  if (existing?.analysis && ui.diff) return;
  ui.compareBusy = true;
  if (state.activeId === t.id) renderView();
  try {
    let cand = ui.compareId || compareSuggestionId(t);
    if (!cand) { ui.compareBusy = false; ui.diff = null; if (state.activeId === t.id) renderAll(); return; }
    ui.compareId = cand;
    const other = await ensureLoaded(cand);
    if (other?.analysis) {
      ui.diff = diffAnalyses(t.analysis, other.analysis);
    } else if (other) {
      ui.diff = null;
    }
  } catch (e) {
    toast('Compare failed: ' + (e.message || e), 'err');
  }
  ui.compareBusy = false;
  if (state.activeId === t.id) renderAll();
}

async function handleCompareSelect(id) {
  const t = activeTarget();
  if (!t || !t.analysis) return;
  const ui = getUI(t);
  ui.compareId = id || null;
  ui.diff = null;
  const other = ui.compareId ? await ensureLoaded(ui.compareId) : null;
  if (other?.analysis) ui.diff = diffAnalyses(t.analysis, other.analysis);
  renderAll();
}

function diffCol(title, cls, items, render) {
  const rows = items.length ? items.map(render).join('') : '<div class="diff-empty">No changes in this direction.</div>';
  return `<div class="diff-col"><h3 class="${cls}"><span>${esc(title)}</span><span class="cnt">${items.length}</span></h3><div class="diff-list ${cls}">${rows}</div></div>`;
}
function diffRow(sign, text) { return `<div class="diff-row"><span class="diff-sign">${sign}</span><span>${text}</span></div>`; }

function renderCompare(t) {
  const ui = getUI(t);
  const opts = compareOptions(t);
  const other = ui.compareId ? state.targets.get(ui.compareId) : null;
  const selectHtml = `<label class="lbl" for="compareSelect">Compare ${esc(t.name)} with</label><select class="control" id="compareSelect" aria-label="Compare with target"><option value="">Choose a target…</option>${opts.map((o) => `<option value="${esc(o.id)}" ${ui.compareId === o.id ? 'selected' : ''}>${esc(o.name)} — ${esc(o.note)}</option>`).join('')}</select>`;
  const bar = `<div class="compare-bar">${selectHtml}<button class="btn small" type="button" data-action="pick-compare-file">${icon('upload')} Choose local file</button>${other ? `<button class="btn small quiet" type="button" data-action="compare-swap">${icon('compare')} Swap sides</button>` : ''}</div>`;
  if (ui.compareBusy) {
    return `${bar}<div class="loading-line"></div><div class="empty"><strong>Preparing comparison</strong><p>Loading ${esc(ui.compareId || 'a second target')} and diffing metadata, sections, functions, strings, and endpoints.</p></div>`;
  }
  if (!ui.diff || !other?.analysis) {
    const sugId = compareSuggestionId(t);
    const sugName = sugId ? (state.targets.get(sugId)?.name || SAMPLE_MAP.get(sugId)?.name || sugId) : null;
    return `${bar}<div class="empty"><strong>Choose a second target to compare</strong><p>Diff metadata, sections, functions, strings, imports, and endpoints against another loaded target or bundled target.</p><div class="empty-actions">${sugId ? `<button class="btn primary" type="button" data-action="compare-default">${icon('compare')} Compare with ${esc(sugName)}</button>` : ''}<button class="btn" type="button" data-action="pick-compare-file">${icon('upload')} Choose local file</button></div><p class="fine" style="margin-top:10px">${t.analysis.format === 'elf' ? 'For vaultcheck.elf, vaultcheck-v2.elf is the intended baseline.' : 'No same-format sample is available for this target — pick another target above or use a local file.'}</p></div>`;
  }
  const d = ui.diff, a = t.analysis, b = other.analysis;
  const deltaTxt = (n) => n === 0 ? '0' : (n > 0 ? '+' + n : String(n));
  const stats = [
    ['Size Δ', `${d.summary.sizeDelta >= 0 ? '+' : ''}${d.summary.sizeDelta} B`, 'bytes'],
    ['Sections', `${d.summary.sectionsAdded}/${d.summary.sectionsChanged}/${d.summary.sectionsRemoved}`, 'added / changed / removed'],
    ['Functions', `${d.summary.functionsAdded + d.summary.functionsChanged}/${d.summary.functionsRemoved}`, 'added+changed / removed'],
    ['Strings', `+${d.summary.stringsAdded} −${d.summary.stringsRemoved}`, 'unique values'],
    ['Endpoints', `+${d.summary.endpointsAdded} −${d.summary.endpointsRemoved}`, 'URLs'],
    ['Identical', d.summary.identical ? 'YES' : 'NO', 'SHA-256']
  ].map(([l, n, sub]) => `<div class="stat"><span class="n">${esc(n)}</span><span class="l">${esc(l)} · ${esc(sub)}</span></div>`).join('');
  const metaRows = d.meta.map((m) => {
    const av = m.hash ? `${String(m.a).slice(0, 20)}…` : String(m.a);
    const bv = m.hash ? `${String(m.b).slice(0, 20)}…` : String(m.b);
    const note = m.delta != null ? (m.delta === 0 ? 'unchanged' : (m.delta > 0 ? '+' : '') + m.delta) : (m.same === true ? 'same' : m.same === false ? 'changed' : '—');
    return `<tr><td class="mono">${esc(m.label)}</td><td class="mono wrap-any">${esc(av)}</td><td class="mono wrap-any">${esc(bv)}</td><td class="mono">${esc(note)}</td></tr>`;
  }).join('');
  const fnLeft = [
    ...d.functions.added.map((f) => ({ sign: '+', text: `<strong>${esc(f.name)}</strong> · 0x${f.address.toString(16)} · ${f.instructions} instructions` })),
    ...d.functions.changed.map((f) => ({ sign: '~', text: `<strong>${esc(f.name)}</strong> · ${f.from.instructions} → ${f.to.instructions} instructions` }))
  ];
  const fnRight = d.functions.removed.map((f) => ({ sign: '−', text: `<strong>${esc(f.name)}</strong> · 0x${f.address.toString(16)} · ${f.instructions} instructions` }));
  const strLeft = d.strings.added.slice(0, 14).map((s) => ({ sign: '+', text: `<span class="kind-tag ${esc(s.kind)}">${esc(s.kind)}</span> ${esc(truncate(s.value, 100))}` }));
  const strRight = d.strings.removed.slice(0, 14).map((s) => ({ sign: '−', text: `<span class="kind-tag ${esc(s.kind)}">${esc(s.kind)}</span> ${esc(truncate(s.value, 100))}` }));
  const secLeft = [
    ...d.sections.added.map((s) => ({ sign: '+', text: `${esc(s.name)} · ${s.size.toLocaleString()} B` })),
    ...d.sections.changed.map((s) => ({ sign: '~', text: `${esc(s.name)} · ${s.from.size.toLocaleString()} → ${s.to.size.toLocaleString()} B · entropy ${s.from.entropy ?? '—'} → ${s.to.entropy ?? '—'}` }))
  ];
  const secRight = d.sections.removed.map((s) => ({ sign: '−', text: `${esc(s.name)} · ${s.size.toLocaleString()} B` }));
  const impLeft = [...d.imports.added.map((n) => ({ sign: '+', text: esc(n) })), ...d.libraries.added.map((n) => ({ sign: '+', text: esc(n) }))];
  const impRight = [...d.imports.removed.map((n) => ({ sign: '−', text: esc(n) })), ...d.libraries.removed.map((n) => ({ sign: '−', text: esc(n) }))];
  const block = (title, lTitle, rTitle, left, right, note = '') => `<section style="margin-top:18px"><div class="sec-bar"><span class="sec-title">${esc(title)}</span><span class="sec-meta">${esc(note)}</span></div>${left.length || right.length ? `<div class="diff-grid">${diffCol(lTitle, 'add', left, (x) => diffRow(x.sign, x.text))}${diffCol(rTitle, 'del', right, (x) => diffRow(x.sign, x.text))}</div>` : '<div class="diff-empty">No differences in this category.</div>'}</section>`;
  return `${bar}
    <div class="compare-title"><h2>${esc(t.name)} <span class="vs">Δ vs</span> ${esc(other.name)}</h2></div>
    <p class="verdict-summary" style="margin-top:0">${d.summary.identical ? 'Byte-identical artifacts: SHA-256 matches.' : `Different artifacts. Size delta ${deltaTxt(d.summary.sizeDelta)} bytes, ${d.summary.functionsAdded + d.summary.functionsChanged + d.summary.functionsRemoved} function change(s), ${d.summary.stringsAdded + d.summary.stringsRemoved} string delta(s), ${d.summary.endpointsAdded + d.summary.endpointsRemoved} endpoint delta(s).`}</p>
    <div class="stat-strip" style="margin-top:12px">${stats}</div>
    <div class="table-scroll" style="margin-top:6px"><table class="data"><thead><tr><th>Field</th><th>${esc(t.name)}</th><th>${esc(other.name)}</th><th>Change</th></tr></thead><tbody>${metaRows}</tbody></table></div>
    ${block('Functions', 'Added or changed', 'Removed', fnLeft, fnRight, `${fnLeft.length + fnRight.length} differences`)}
    ${block('Endpoints', 'Added', 'Removed', d.endpoints.added.map((u) => ({ sign: '+', text: esc(u) })), d.endpoints.removed.map((u) => ({ sign: '−', text: esc(u) })), `${d.endpoints.added.length + d.endpoints.removed.length} URL changes`)}
    ${block('Strings', `Added · ${d.strings.added.length}`, `Removed · ${d.strings.removed.length}`, strLeft, strRight, `${d.strings.added.length + d.strings.removed.length} unique values changed${d.strings.added.length > 14 || d.strings.removed.length > 14 ? ' · showing first 14 per side' : ''}`)}
    ${block('Sections', 'Added or changed', 'Removed', secLeft, secRight, `${secLeft.length + secRight.length} section changes`)}
    ${block('Imports and libraries', 'Added', 'Removed', impLeft, impRight, `${impLeft.length + impRight.length} dependencies changed`)}`;
}

/* Evidence graph */

function renderGraph(t) {
  const a = t.analysis, ui = getUI(t);
  const ev = t.evidence || [], fnd = t.findings || [], unk = t.unknowns || [];
  if (!ui.graphSel) ui.graphSel = ev[0] ? { kind: 'evidence', id: ev[0].id } : { kind: 'target', id: t.id };
  const sel = ui.graphSel;
  const rowH = 46;
  const W = 960;
  const maxRows = Math.max(ev.length, fnd.length + unk.length, 1);
  const H = Math.max(340, 64 + maxRows * rowH + 24);
  const targetY = Math.max(40, H / 2 - 36);
  const evX = 250, evW = 356, rightX = 652, rightW = 292;
  const evPos = new Map();
  ev.forEach((e, i) => evPos.set(e.id, { x: evX, y: 26 + i * rowH, w: evW, h: 36 }));
  const rightPos = new Map();
  fnd.forEach((f, i) => rightPos.set(f.id, { x: rightX, y: 26 + i * rowH, w: rightW, h: 36 }));
  unk.forEach((u, i) => rightPos.set(u.id, { x: rightX, y: 26 + (fnd.length + i) * rowH, w: rightW, h: 36 }));
  let edges = '', nodes = '';
  const edgeKey = (a1, b1) => `${a1}|${b1}`;
  const selectedEvidenceId = sel.kind === 'evidence' ? sel.id : (sel.kind === 'finding' ? (fnd.find((f) => f.id === sel.id)?.evidenceId || null) : (sel.kind === 'unknown' ? (fnd.length ? null : null) : null));
  const targetRight = { x: 206, y: targetY + 18 };
  ev.forEach((e) => {
    const p = evPos.get(e.id);
    const hi = selectedEvidenceId === e.id || sel.kind === 'evidence' && sel.id === e.id;
    edges += `<path class="g-edge${hi ? ' hi' : ''}" d="M ${targetRight.x} ${targetRight.y} C ${targetRight.x + 24} ${targetRight.y}, ${p.x - 24} ${p.y + 18}, ${p.x} ${p.y + 18}"/>`;
  });
  fnd.forEach((f) => {
    const p = rightPos.get(f.id);
    const fromEv = f.evidenceId && evPos.get(f.evidenceId);
    const sx = fromEv ? fromEv.x + fromEv.w : targetRight.x + 24;
    const sy = fromEv ? fromEv.y + 18 : targetRight.y;
    const hi = sel.kind === 'finding' && sel.id === f.id;
    edges += `<path class="g-edge${hi ? ' hi' : ''}" d="M ${sx} ${sy} C ${sx + 34} ${sy}, ${p.x - 34} ${p.y + 18}, ${p.x} ${p.y + 18}"/>`;
  });
  unk.forEach((u) => {
    const p = rightPos.get(u.id);
    const hi = sel.kind === 'unknown' && sel.id === u.id;
    edges += `<path class="g-edge${hi ? ' hi' : ''}" stroke-dasharray="3 3" d="M ${targetRight.x} ${targetRight.y} C ${targetRight.x + 160} ${p.y + 18}, ${p.x - 180} ${p.y + 18}, ${p.x} ${p.y + 18}"/>`;
  });
  nodes += `<g class="g-node${sel.kind === 'target' ? ' active' : ''}" data-action="graph-node" data-kind="target" data-id="${esc(t.id)}" tabindex="0" role="button">
    <rect x="16" y="${targetY}" width="190" height="60"/>
    <text x="28" y="${targetY + 25}" style="font-weight:600">${esc(truncate(t.name, 22))}</text>
    <text class="g-sub" x="28" y="${targetY + 41}">${esc(truncate(a.formatLabel, 28))}</text>
    <text class="g-sub" x="28" y="${targetY + 53}">${esc(a.hashes.sha256.slice(0, 16))}…</text>
  </g>`;
  ev.forEach((e) => {
    const p = evPos.get(e.id);
    const active = sel.kind === 'evidence' && sel.id === e.id;
    nodes += `<g class="g-node${active ? ' active' : ''}" data-action="graph-node" data-kind="evidence" data-id="${esc(e.id)}" tabindex="0" role="button">
      <rect x="${p.x}" y="${p.y}" width="${p.w}" height="${p.h}"/>
      <circle cx="${p.x + 18}" cy="${p.y + 18}" r="10" fill="var(--paper-3)" stroke="${e.id === selectedEvidenceId ? 'var(--cobalt)' : 'var(--ink)'}" stroke-width="1.2"/>
      <text x="${p.x + 18}" y="${p.y + 18}" text-anchor="middle" dominant-baseline="central" style="font-weight:700;font-size:9px">${esc(e.id.replace('EV-0', '').replace('EV-', '').slice(-2))}</text>
      <text x="${p.x + 36}" y="${p.y + 16}">${esc(truncate(e.title, 34))}</text>
      <text class="g-sub" x="${p.x + 36}" y="${p.y + 28}">${esc(e.tool)} · ${esc(fmtTime(e.time))}</text>
    </g>`;
  });
  fnd.forEach((f) => {
    const p = rightPos.get(f.id);
    const active = sel.kind === 'finding' && sel.id === f.id;
    nodes += `<g class="g-node finding${active ? ' active' : ''}" data-action="graph-node" data-kind="finding" data-id="${esc(f.id)}" tabindex="0" role="button">
      <rect x="${p.x}" y="${p.y}" width="${p.w}" height="${p.h}"/>
      <text x="${p.x + 12}" y="${p.y + 16}" style="fill:var(--vermilion);font-weight:700">${esc(f.id)}</text>
      <text x="${p.x + 46}" y="${p.y + 16}">${esc(truncate(f.title, 28))}</text>
      <text class="g-sub" x="${p.x + 46}" y="${p.y + 28}">pinned finding · ${esc(f.severity || 'note')}</text>
    </g>`;
  });
  unk.forEach((u) => {
    const p = rightPos.get(u.id);
    const active = sel.kind === 'unknown' && sel.id === u.id;
    nodes += `<g class="g-node unknown${active ? ' active' : ''}" data-action="graph-node" data-kind="unknown" data-id="${esc(u.id)}" tabindex="0" role="button">
      <rect x="${p.x}" y="${p.y}" width="${p.w}" height="${p.h}"/>
      <text x="${p.x + 12}" y="${p.y + 16}" style="font-weight:700">${esc(u.id)}${u.resolved ? ' ✓' : ''}</text>
      <text x="${p.x + 42}" y="${p.y + 16}">${esc(truncate(u.text, 30))}</text>
      <text class="g-sub" x="${p.x + 42}" y="${p.y + 28}">${u.resolved ? 'resolved' : 'open unknown'}</text>
    </g>`;
  });
  if (!ev.length && !fnd.length && !unk.length) {
    nodes += `<text x="250" y="120" class="g-sub">No evidence yet — run the investigation plan.</text>`;
  }
  let detail = '<div class="graph-detail">Select a node to inspect it. Evidence nodes open the linked view; findings and unknowns are analyst-maintained.</div>';
  if (sel.kind === 'evidence') {
    const e = ev.find((x) => x.id === sel.id);
    if (e) detail = `<div class="graph-detail"><strong>${esc(e.id)} · ${esc(e.title)}</strong> · <span class="mono">${esc(e.tool)}</span> · ${esc(fmtTime(e.time))}<div style="margin-top:3px">${esc(e.detail)}</div><div class="msg-actions" style="margin-top:7px"><button class="mini-btn solid" type="button" data-action="open-evidence" data-ev="${esc(e.id)}">Open linked view → ${esc(tabLabel(e.focus?.tab))}</button></div></div>`;
  } else if (sel.kind === 'finding') {
    const f = fnd.find((x) => x.id === sel.id);
    if (f) detail = `<div class="graph-detail"><strong>${esc(f.id)} · ${esc(f.title)}</strong> · ${esc(f.severity || 'note')}<div style="margin-top:3px">${esc(f.detail)}</div><div class="msg-actions" style="margin-top:7px">${f.evidenceId ? `<button class="mini-btn solid" type="button" data-action="open-evidence" data-ev="${esc(f.evidenceId)}">Open evidence ${esc(f.evidenceId)}</button>` : ''}<button class="mini-btn" type="button" data-action="focus-finding" data-fid="${esc(f.id)}">Focus</button></div></div>`;
  } else if (sel.kind === 'unknown') {
    const u = unk.find((x) => x.id === sel.id);
    if (u) detail = `<div class="graph-detail"><strong>${esc(u.id)} · ${u.resolved ? 'resolved' : 'open'}</strong><div style="margin-top:3px">${esc(u.text)}</div><div class="msg-actions" style="margin-top:7px"><button class="mini-btn" type="button" data-action="toggle-unknown" data-uid="${esc(u.id)}">${u.resolved ? 'Reopen' : 'Mark resolved'}</button></div></div>`;
  } else if (sel.kind === 'target') {
    detail = `<div class="graph-detail"><strong>${esc(t.name)}</strong> · ${esc(a.formatLabel)}<div style="margin-top:3px">${esc(a.verdict.summary)}</div></div>`;
  }
  return `<div class="plate" style="margin-top:0">
      <div class="graph-wrap"><svg class="graph-svg" viewBox="0 0 ${W} ${H}" role="img" aria-label="Evidence graph: target, tool evidence, findings and unknowns">${edges}${nodes}</svg></div>
    </div>
    <div class="graph-legend"><span><i class="sw" style="border-color:var(--ink)"></i> target</span><span><i class="sw" style="border-color:var(--cobalt);background:var(--cobalt-soft)"></i> evidence node (tool)</span><span><i class="sw" style="border-color:var(--vermilion);background:var(--vermilion-soft)"></i> pinned finding</span><span><i class="sw" style="border-style:dashed"></i> open unknown</span></div>
    ${detail}`;
}

/* Agent panel */

function isItemPinned(t, item) {
  if (item.indRef != null) return t.findings.some((f) => f.indRef === item.indRef);
  if (item.pin) return t.findings.some((f) => f.title === item.pin.title && f.detail === item.pin.detail);
  return false;
}
function findMsg(t, id) { return t.askLog.find((m) => m.id === id) || null; }
function findEvidence(t, id) { return (t.evidence || []).find((e) => e.id === id) || null; }

function agentMessageHtml(t, msg) {
  if (msg.role === 'user') return `<div class="msg user">${esc(msg.text)}</div>`;
  const items = msg.items || [];
  const itemsHtml = items.length ? `<div class="msg-items">${items.map((item, i) => {
    const pinned = isItemPinned(t, item);
    const focusable = !!item.focus;
    const actions = [
      item.pin ? `<button class="mini-btn" type="button" data-action="agent-item-pin" data-msg="${esc(msg.id)}" data-i="${i}">${icon('pin', 'sm')} ${pinned ? 'Pinned' : 'Pin finding'}</button>` : '',
      item.action ? `<button class="mini-btn solid" type="button" data-action="agent-action" data-msg="${esc(msg.id)}" data-i="${i}">${esc(item.action.label || 'Open')}</button>` : ''
    ].filter(Boolean).join('');
    return `<div class="msg-item">
      <div class="msg-item-click${focusable ? ' clickable' : ''}" ${focusable ? `data-action="agent-item-focus" data-msg="${esc(msg.id)}" data-i="${i}" role="button" tabindex="0"` : ''}>
        <span class="mi-label">${esc(item.label || '')}</span>
        <div class="mi-value${item.mono ? ' mono' : ''}${item.code ? ' code' : ''}">${esc(item.value || '')}</div>
      </div>
      ${actions ? `<div class="msg-actions" style="margin-top:5px">${actions}</div>` : ''}
    </div>`;
  }).join('')}</div>` : '';
  const evIds = (msg.evidenceIds || []).filter((id) => findEvidence(t, id) || true);
  const evHtml = evIds.length ? `<div class="msg-actions">${evIds.map((id) => `<button class="ev-chip" type="button" data-action="open-evidence" data-ev="${esc(id)}">${icon('file', 'sm')} ${esc(id)}</button>`).join('')}</div>` : '';
  return `<div class="msg agent">
    <div class="msg-agent-head"><span class="ref">REA</span><span class="msg-agent-label">${esc(msg.kind === 'brief' ? 'INVESTIGATION BRIEF' : 'ANSWER' + (msg.intent ? ' · ' + msg.intent : ''))}</span>${msg.time ? `<span class="fine" style="margin-left:auto">${esc(fmtTime(msg.time))}</span>` : ''}</div>
    <div class="msg-text">${esc(msg.text)}</div>
    ${itemsHtml}${evHtml}
  </div>`;
}

function renderAgent() {
  const t = activeTarget();
  const head = $('#agentHead'), body = $('#agentScroll');
  const prevTarget = body.dataset.target || '';
  const prevScroll = body.scrollTop;
  const busy = !!t?.agentBusy || t?.status === 'analyzing';
  let statusText = 'idle';
  if (t?.agentBusy) statusText = 'working on your question…';
  else if (t?.status === 'analyzing') statusText = t.analysis ? 'investigating target…' : 'parsing target…';
  else if (t?.analysis) statusText = `ready · ${t.name}`;
  head.innerHTML = `<span class="agent-mark">R</span><div class="agent-head-main"><div class="agent-title">REA Agent · offline</div><div class="agent-status${busy ? ' busy' : ''}"><span class="st-dot"></span>${esc(statusText)}</div></div><button class="icon-btn dark agent-close" type="button" data-action="close-agent" aria-label="Close agent panel">${icon('x')}</button>`;
  let html = '';
  if (!t) html = '<div class="side-empty">Select a target to start an investigation.</div>';
  else {
    if (t.activity?.length) {
      const running = t.activity.some((a) => a.status === 'running');
      const doneCount = t.activity.filter((a) => a.status === 'done').length;
      html += `<div class="act-block"><div class="act-head"><span>Investigation log</span><span class="${running ? 'live' : ''}">${running ? '● running' : doneCount + ' ' + (doneCount === 1 ? 'step' : 'steps')}</span></div><div class="act-list">${t.activity.map((a) => `<div class="act-row ${a.status}"><span class="act-ic">${a.status === 'done' ? icon('check', 'sm') : ''}</span><span class="act-label">${esc(a.label)}</span><span class="act-tool">${esc(a.tool)}</span></div>`).join('')}</div></div>`;
    }
    if (t.status === 'analyzing' && !t.analysis) html += `<div class="msg agent"><div class="msg-agent-head"><span class="ref">REA</span><span class="msg-agent-label">PARSING</span></div><div class="msg-text">Reading ${esc(t.name)} locally — identifying format, hashing, extracting strings, and indexing structure.</div></div>`;
    if (t.status === 'error') html += `<div class="msg agent"><div class="msg-agent-head"><span class="ref">REA</span><span class="msg-agent-label">ERROR</span></div><div class="msg-text">${esc(t.error || 'Analysis failed.')}</div></div>`;
    for (const msg of t.askLog || []) html += agentMessageHtml(t, msg);
    if (t.agentBusy) html += `<div class="msg agent"><div class="msg-agent-head"><span class="ref">REA</span><span class="msg-agent-label">WORKING</span></div><div class="msg-text">Checking the artifact with local tools…</div></div>`;
    if (!html && t.analysis) html = '<div class="side-empty">No messages yet.</div>';
  }
  body.innerHTML = html;
  body.dataset.target = t ? t.id : '';
  if (state.agentScrollToBottom) { body.scrollTop = body.scrollHeight; state.agentScrollToBottom = false; }
  else if (prevTarget !== (t ? t.id : '')) body.scrollTop = 0;
  else body.scrollTop = prevScroll;

  const sug = [];
  if (t?.analysis) {
    const fixed = ['What looks suspicious?', 'Summarize this artifact', 'Find secrets', 'Show endpoints', 'What should I check next?'];
    for (const s of fixed) if (sug.length < 4) sug.push(s);
    const probes = nextProbes(t.analysis);
    if (probes[0]) sug.push(truncate(probes[0].replace(/\.$/, ''), 56));
  }
  $('#suggestions').innerHTML = sug.map((s) => `<button class="chip" type="button" data-action="ask-suggestion" data-q="${esc(s)}">${esc(s)}</button>`).join('');
  const input = $('#askInput'), send = $('#askSend');
  const disabled = !t || !t.analysis || t.status === 'analyzing' || t.agentBusy;
  input.disabled = disabled; send.disabled = disabled;
  input.placeholder = !t ? 'Select a target first' : t.agentBusy ? 'REA is working…' : !t.analysis ? 'Parsing target…' : 'Ask REA about this artifact…';
  $('#agentBadge').hidden = !(t?.findings?.length || t?.evidence?.length);
}

/* Status */

function renderStatus() {
  const t = activeTarget();
  const bar = $('#statusbar');
  if (!t) { bar.innerHTML = '<span class="sb-group"><span class="sb-dot"></span>REA WORKBENCH</span><span class="grow"></span><span class="sb-right"><span>LOCAL ONLY</span></span>'; return; }
  const a = t.analysis;
  const ui = getUI(t);
  const evCount = t.evidence.length;
  const sigCount = a ? a.indicators.filter((i) => i.severity !== 'info').length : 0;
  let note = state.statusNote;
  if (!note) {
    if (ui.tab === 'hex' && ui.hexHighlight) note = `Highlighted 0x${ui.hexHighlight.start.toString(16)} · ${ui.hexHighlight.end - ui.hexHighlight.start + 1} byte(s)`;
    else if (ui.tab === 'disassembly' && ui.fn) note = `Function ${ui.fn}`;
    else note = a ? `${appFunctions(a).length} application functions · ${a.strings.total.toLocaleString()} strings` : 'Analyzing…';
  }
  bar.innerHTML = `<span class="sb-group"><span class="sb-dot"></span><span class="sb-hide-sm">${evCount} EVIDENCE</span><span>${sigCount} SIGNALS</span><span class="sb-hide-sm">${t.findings.length} FINDINGS</span></span><span class="grow">${esc(note)}</span><span class="sb-right"><span class="sb-hide-sm">${esc(t.bundled ? 'BUNDLED' : 'LOCAL')} · ${fmtBytes(t.bytes.length).toUpperCase()}</span><span>SHA-256 LOCAL · NO NETWORK CALLS</span></span>`;
}

function renderAll() {
  renderRail();
  renderTargetHead();
  renderTabs();
  renderView();
  renderAgent();
  renderStatus();
}

function appFunctions(a) {
  return (a.disasm?.functions || []).filter((f) => !f.runtime);
}

/* Actions and focus */

function applyFocus(t, focus) {
  if (!focus) return;
  const ui = getUI(t);
  if (focus.tab) ui.tab = focus.tab;
  if (focus.function) { ui.fn = focus.function; ui.fnMode = ui.fnMode || 'asm'; }
  if (focus.tab === 'code' || focus.line != null || focus.query != null && focus.tab === 'code') {
    ui.codeFocus = { line: focus.line ?? null, source: focus.source ?? null, query: focus.query ?? null };
  }
  if (focus.entry != null) ui.entry = Number(focus.entry);
  if (focus.member) ui.member = focus.member;
  if (focus.tab === 'symbols') { ui.symbolQuery = focus.query || ''; ui.symbolFilter = 'all'; }
  if (focus.tab === 'strings' && focus.query) { ui.stringsQuery = focus.query; ui.stringsKind = 'all'; }
  if (focus.offset != null) {
    const end = focus.offset + Math.max(0, (focus.query ? String(focus.query).length : 1) - 1);
    ui.hexHighlight = { start: focus.offset, end };
    if (focus.tab === 'hex') { ui.hexOffset = Math.floor(focus.offset / HEX_PAGE) * HEX_PAGE; ui.hexSel = null; }
  }
  if (focus.tab === 'network' && focus.entry == null) ui.entry = ui.entry || null;
  state.statusNote = focus.tab ? `Focused · ${tabLabel(focus.tab)}` : '';
}

function setTab(tab) {
  const t = activeTarget();
  if (!t) return;
  const ui = getUI(t);
  ui.tab = tab;
  state.statusNote = '';
  closeDrawers();
  renderAll();
  if (tab === 'compare' && t.analysis && (!ui.diff || !ui.compareId || !state.targets.get(ui.compareId)?.analysis)) ensureCompare(t);
}

function focusIndicator(ref) {
  const t = activeTarget(); if (!t?.analysis) return;
  const ind = t.analysis.indicators.find((i) => i.ref === Number(ref));
  if (!ind) return;
  applyFocus(t, ind.focus || { tab: 'overview' });
  state.statusNote = `Reference ${ind.ref} · ${ind.title}`;
  renderAll();
}

function openEvidence(id) {
  let t = activeTarget();
  let ev = t ? findEvidence(t, id) : null;
  if (!ev) {
    for (const cand of state.targets.values()) { const found = cand.evidence.find((e) => e.id === id); if (found) { t = cand; ev = found; break; } }
  }
  if (!ev || !t) { toast('Evidence record not found in this session.', 'err'); return; }
  if (state.activeId !== t.id) { state.activeId = t.id; }
  applyFocus(t, ev.focus || { tab: 'overview' });
  state.statusNote = `Evidence ${ev.id} · ${ev.title}`;
  renderAll();
}

function makeFinding(t, data) {
  const f = {
    id: `F-${++state.findingSeq}`, title: data.title, detail: data.detail, severity: data.severity || 'note',
    indRef: data.indRef ?? null, evidenceId: data.evidenceId ?? null, time: Date.now()
  };
  t.findings.push(f);
  return f;
}
function togglePin(t, item) {
  if (!t) return;
  if (item.indRef != null) {
    const idx = t.findings.findIndex((f) => f.indRef === item.indRef);
    if (idx >= 0) { t.findings.splice(idx, 1); toast('Finding unpinned.'); }
    else {
      const ind = t.analysis.indicators.find((i) => i.ref === item.indRef);
      const evId = t.evidence.find((e) => e.focus?.tab === item.focus?.tab)?.id || null;
      makeFinding(t, { ...(item.pin || { title: ind?.title, detail: ind?.detail, severity: ind?.severity }), indRef: item.indRef, evidenceId: evId });
      toast('Pinned to findings.');
    }
  } else if (item.pin) {
    const idx = t.findings.findIndex((f) => f.title === item.pin.title && f.detail === item.pin.detail);
    if (idx >= 0) { t.findings.splice(idx, 1); toast('Finding unpinned.'); }
    else { makeFinding(t, { ...item.pin, evidenceId: t.evidence[t.evidence.length - 1]?.id || null }); toast('Pinned to findings.'); }
  }
}

function focusFinding(fid) {
  const t = activeTarget(); if (!t) return;
  const f = t.findings.find((x) => x.id === fid);
  if (!f) return;
  if (f.indRef != null) {
    const ind = t.analysis.indicators.find((i) => i.ref === f.indRef);
    if (ind) { applyFocus(t, ind.focus || { tab: 'overview' }); state.statusNote = `Pinned finding · ${f.title}`; renderAll(); return; }
  }
  if (f.evidenceId) { openEvidence(f.evidenceId); return; }
  setTab('overview');
}

function removeFinding(fid) {
  const t = activeTarget(); if (!t) return;
  const idx = t.findings.findIndex((x) => x.id === fid);
  if (idx >= 0) { t.findings.splice(idx, 1); toast('Finding removed.'); renderAll(); }
}

function toggleUnknown(uid) {
  const t = activeTarget(); if (!t) return;
  const u = t.unknowns.find((x) => x.id === uid);
  if (!u) return;
  u.resolved = !u.resolved;
  renderAll();
}

async function askAgent(query) {
  const t = activeTarget();
  const q = String(query || '').trim();
  if (!q) return;
  if (!t || !t.analysis) { toast('Load a target before asking REA.'); return; }
  if (t.agentBusy) return;
  if (t.status === 'analyzing') { toast('The investigation plan is still running.'); return; }
  if (window.matchMedia && window.matchMedia('(max-width: 1180px)').matches) openDrawer('agent');
  const ui = getUI(t);
  t.askLog.push({ role: 'user', id: `m-${++state.msgSeq}`, text: q, time: Date.now() });
  t.agentBusy = true;
  $('#askInput').value = '';
  const actRow = { tool: 'ask_rea', label: `Question: ${truncate(q, 46)}`, status: 'running' };
  t.activity.push(actRow);
  state.agentScrollToBottom = true;
  renderAgent(); renderStatus();
  try {
    await sleep(reducedMotion() ? 0 : 300);
    const other = ui.compareId ? state.targets.get(ui.compareId) : null;
    const ans = answerQuestion(q, t.analysis, { compareName: other?.analysis ? other.name : null }) || {};
    const answerText = (ans.text && String(ans.text).trim())
      ? String(ans.text)
      : `I could not map "${truncate(q, 60)}" to a tool result. Try asking about signals, secrets, endpoints, functions, strings, entropy, imports, archive members, or next probes.`;
    const ev = { id: nextEvId(), tool: 'ask_rea', title: `Answer: ${ans.intent || 'search'}`, detail: truncate(answerText, 160), focus: ans.focus || { tab: 'overview' }, time: Date.now(), targetId: t.id };
    t.evidence.push(ev);
    actRow.status = 'done'; actRow.evidenceId = ev.id;
    const related = t.evidence.filter((e) => e.tool !== 'ask_rea' && e.focus?.tab === ans.focus?.tab).slice(-2).map((e) => e.id);
    t.askLog.push({ role: 'agent', id: `m-${++state.msgSeq}`, kind: 'answer', intent: ans.intent || 'search', time: Date.now(), text: answerText, items: ans.items || [], evidenceIds: [ev.id, ...related] });
  } catch (err) {
    actRow.status = 'error';
    const message = err && err.message ? err.message : String(err);
    t.askLog.push({ role: 'agent', id: `m-${++state.msgSeq}`, kind: 'error', intent: 'error', time: Date.now(), text: `I could not answer that question: ${message}. The artifact is still loaded; try a simpler question or use the CLI/MCP tools.`, items: [], evidenceIds: [] });
  } finally {
    t.agentBusy = false;
    state.agentScrollToBottom = true;
    if (state.activeId === t.id) renderAll();
  }
}

function focusAgentItem(msgId, idx) {
  const t = activeTarget(); if (!t) return;
  const msg = findMsg(t, msgId); const item = msg?.items?.[idx];
  if (!item) return;
  if (item.focus) {
    applyFocus(t, item.focus);
    state.statusNote = `Asked REA · ${truncate(item.label, 40)}`;
    renderAll();
  } else if (item.action) {
    handleAgentAction(item);
  }
}
function pinAgentItem(msgId, idx) {
  const t = activeTarget(); if (!t) return;
  const msg = findMsg(t, msgId); const item = msg?.items?.[idx];
  if (!item) return;
  togglePin(t, item);
  renderAll();
}
function handleAgentAction(item) {
  const a = item.action;
  if (!a) return;
  if (a.tab) { setTab(a.tab); return; }
  if (a.dialog) { openDialog(a.dialog); return; }
}

/* File intake */

async function ingestFiles(fileList, { compare = false } = {}) {
  const files = Array.from(fileList || []);
  if (!files.length) return;
  let first = true;
  for (const file of files) {
    if (file.size > 80 * 1024 * 1024) { toast(`${file.name} exceeds the 80 MB local limit.`, 'err'); continue; }
    let bytes;
    try { bytes = new Uint8Array(await file.arrayBuffer()); }
    catch { toast(`Could not read ${file.name}.`, 'err'); continue; }
    const t = createFileTarget(file, bytes);
    if (compare) {
      const active = activeTarget();
      try { await ensureAnalyzed(t); } catch { toast(`Could not analyze ${file.name}.`, 'err'); continue; }
      if (active?.analysis) {
        const ui = getUI(active);
        ui.compareId = t.id; ui.diff = diffAnalyses(active.analysis, t.analysis); ui.compareBusy = false; ui.tab = 'compare';
        closeDialog('export'); closeDialog('snapshots');
        renderAll();
      } else { toast(`Loaded ${file.name}. Open Compare to diff it.`); renderAll(); }
      return;
    }
    if (first) {
      first = false;
      state.activeId = t.id;
      closeDrawers();
      renderAll();
      try { await ensureAnalyzed(t); } catch { renderAll(); continue; }
      if (!t.planRan) await runPlan(t, { animate: true });
    } else {
      try { await ensureAnalyzed(t); } catch { /* error shown when opened */ }
      renderRail();
      toast(`Loaded ${file.name}. Pick it in Targets.`);
    }
  }
}

/* Dialogs, export, snapshots, palette */

function openDialog(which) {
  closeDrawers();
  if (which === 'export') {
    updateExportDialog();
    const d = $('#dlgExport'); if (d && !d.open) d.showModal();
  } else if (which === 'snapshots') {
    renderSnapList();
    const d = $('#dlgSnapshots'); if (d && !d.open) d.showModal();
    setTimeout(() => { const n = $('#snapName'); if (n) n.focus(); }, 30);
  }
}
function closeDialog(which) {
  const d = $(which === 'export' ? '#dlgExport' : which === 'snapshots' ? '#dlgSnapshots' : which === 'palette' ? '#dlgPalette' : '');
  if (d && d.open) d.close();
}
function updateExportDialog() {
  const t = activeTarget();
  const sub = $('#exportSub'), prev = $('#exportPreview');
  if (!t || !t.analysis) {
    sub.textContent = 'Load a target to build a report.';
    prev.textContent = 'No target loaded.';
    state.exportMd = '';
    return;
  }
  const md = buildMarkdownReport(t);
  state.exportMd = md;
  sub.textContent = `${t.name} · ${t.evidence.length} evidence records · ${t.findings.length} findings · ${t.unknowns.length} unknowns`;
  prev.textContent = md.length > 5200 ? md.slice(0, 5200) + '\n\n… preview truncated — download for the full report' : md;
}
function download(filename, content, mime) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = filename;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1600);
}
function exportMarkdown() {
  const t = activeTarget();
  if (!t?.analysis) { toast('Load a target before exporting.', 'err'); return; }
  const md = buildMarkdownReport(t);
  download(reportFilename(t, '.md'), md, 'text/markdown;charset=utf-8');
  toast('Markdown report downloaded.');
}
function exportJson() {
  const t = activeTarget();
  if (!t?.analysis) { toast('Load a target before exporting.', 'err'); return; }
  const bundle = buildEvidenceBundle(t);
  download(reportFilename(t, '.evidence.json'), JSON.stringify(bundle, null, 2), 'application/json');
  toast('Evidence bundle downloaded.');
}
function copyExport() {
  const t = activeTarget();
  if (!t?.analysis) { toast('Load a target before copying.', 'err'); return; }
  copyText(buildMarkdownReport(t), 'Markdown report copied.');
}

function renderSnapList() {
  const list = $('#snapList');
  if (!state.snapshots.length) { list.innerHTML = '<div class="snap-empty">No saved snapshots yet. Save the current investigation to keep findings, unknowns, and the Q&amp;A log in this browser.</div>'; return; }
  list.innerHTML = state.snapshots.slice().sort((a, b) => (b.createdAt || 0) - (a.createdAt || 0)).map((s) => `<div class="snap-row">
    <div class="snap-main"><div class="snap-name">${esc(s.name)}</div><div class="snap-meta">${esc(s.targetName || '')} · ${esc(s.formatLabel || '')} · ${new Date(s.createdAt).toLocaleString()} · ${(s.findings || []).length} findings · ${(s.evidenceCount ?? 0)} evidence</div></div>
    <div class="snap-actions"><button class="btn small" type="button" data-action="snap-restore" data-id="${esc(s.id)}">Restore</button><button class="icon-btn sm" type="button" data-action="snap-delete" data-id="${esc(s.id)}" aria-label="Delete snapshot">${icon('trash', 'sm')}</button></div>
  </div>`).join('');
}
function saveSnapshot() {
  const t = activeTarget();
  if (!t?.analysis) { toast('Load a target before saving a snapshot.', 'err'); return; }
  const nameInput = $('#snapName');
  const name = (nameInput.value || '').trim() || `${t.name} · ${new Date().toLocaleString()}`;
  const snap = {
    id: `snap-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`, name, createdAt: Date.now(),
    targetName: t.name, targetId: t.id, sampleId: t.sampleId || null, isSample: !!t.isSample,
    formatLabel: t.analysis.formatLabel, evidenceCount: t.evidence.length,
    findings: JSON.parse(JSON.stringify(t.findings)), unknowns: JSON.parse(JSON.stringify(t.unknowns)),
    askLog: JSON.parse(JSON.stringify(t.askLog)), tab: getUI(t).tab
  };
  state.snapshots.push(snap);
  if (state.snapshots.length > 24) state.snapshots = state.snapshots.slice(-24);
  persistSnapshots();
  nameInput.value = '';
  renderSnapList();
  toast('Snapshot saved locally.');
}
async function restoreSnapshot(id) {
  const snap = state.snapshots.find((s) => s.id === id);
  if (!snap) return;
  let t = null;
  if (snap.sampleId && SAMPLE_MAP.has(snap.sampleId)) {
    await openTarget(snap.sampleId);
    t = state.targets.get(snap.sampleId) || null;
  } else {
    t = state.targets.get(snap.targetId) || [...state.targets.values()].find((x) => x.name === snap.targetName);
    if (t && !t.analysis) { try { await ensureAnalyzed(t); } catch { /* ignore */ } if (t.analysis && !t.planRan) await runPlan(t, { animate: false }); }
  }
  if (!t || !t.analysis) {
    toast(`Drop ${snap.targetName} again to restore this snapshot; its bytes were never stored.`, 'err');
    return;
  }
  state.activeId = t.id;
  t.findings = JSON.parse(JSON.stringify(snap.findings || []));
  t.unknowns = JSON.parse(JSON.stringify(snap.unknowns || []));
  if (Array.isArray(snap.askLog) && snap.askLog.length) t.askLog = JSON.parse(JSON.stringify(snap.askLog));
  const fmax = Math.max(0, ...t.findings.map((f) => parseInt(String(f.id).replace(/\D/g, ''), 10) || 0));
  state.findingSeq = Math.max(state.findingSeq, fmax);
  const mmax = Math.max(0, ...t.askLog.map((m) => parseInt(String(m.id || '').replace(/\D/g, ''), 10) || 0));
  state.msgSeq = Math.max(state.msgSeq, mmax);
  if (snap.tab && TABS.some((x) => x.id === snap.tab)) getUI(t).tab = snap.tab;
  closeDialog('snapshots');
  renderAll();
  toast('Snapshot restored.');
}
function deleteSnapshot(id) {
  state.snapshots = state.snapshots.filter((s) => s.id !== id);
  persistSnapshots();
  renderSnapList();
  toast('Snapshot deleted.');
}

function buildPaletteCommands() {
  const cmds = [];
  for (const s of SAMPLES) cmds.push({ cat: 'Targets', label: `Open ${s.name}`, hint: s.description, icon: 'file', run: () => openTarget(s.id) });
  for (const f of state.targets.values()) if (!f.isSample) cmds.push({ cat: 'Targets', label: `Open ${f.name}`, hint: f.description || 'local file', icon: 'file', run: () => openTarget(f.id) });
  for (const tab of TABS) cmds.push({ cat: 'Views', label: `Go to ${tab.label}`, hint: 'View', icon: tab.icon, run: () => setTab(tab.id) });
  cmds.push(
    { cat: 'Tools', label: 'Re-run investigation plan', hint: 'Restarts plan and evidence', icon: 'retry', run: () => rerunPlan() },
    { cat: 'Tools', label: 'Ask REA: what looks suspicious?', hint: 'Agent question', icon: 'agent', run: () => askAgent('What looks suspicious?') },
    { cat: 'Tools', label: 'Ask REA: summarize this artifact', hint: 'Agent question', icon: 'agent', run: () => askAgent('Summarize this artifact') },
    { cat: 'Tools', label: 'Ask REA: find secrets', hint: 'Agent question', icon: 'agent', run: () => askAgent('Find secrets') },
    { cat: 'Tools', label: 'Ask REA: show endpoints', hint: 'Agent question', icon: 'agent', run: () => askAgent('Show endpoints') },
    { cat: 'Tools', label: 'Ask REA: explain main', hint: 'Function dossier', icon: 'agent', run: () => askAgent('Explain main') },
    { cat: 'Tools', label: 'Compare with vaultcheck-v2.elf', hint: 'Loads sample and diffs', icon: 'compare', run: () => runCompareWith('sample-vaultcheck-v2') },
    { cat: 'Tools', label: 'Compare with vaultcheck.elf', hint: 'Loads sample and diffs', icon: 'compare', run: () => runCompareWith('sample-vaultcheck') }
  );
  cmds.push(
    { cat: 'Actions', label: 'Save snapshot', hint: 'Local storage', icon: 'save', run: () => openDialog('snapshots') },
    { cat: 'Actions', label: 'Export Markdown report', hint: 'Download', icon: 'download', run: () => { openDialog('export'); } },
    { cat: 'Actions', label: 'Download evidence bundle (JSON)', hint: 'Download', icon: 'download', run: () => exportJson() },
    { cat: 'Actions', label: 'Copy Markdown report', hint: 'Clipboard', icon: 'copy', run: () => copyExport() },
    { cat: 'Actions', label: 'Add local file…', hint: 'Stays on device', icon: 'upload', run: () => $('#fileInput').click() },
    { cat: 'Actions', label: 'Open snapshots', hint: 'Restore saved work', icon: 'bookmark', run: () => openDialog('snapshots') }
  );
  return cmds;
}
function openPalette() {
  closeDrawers();
  state.palette.all = buildPaletteCommands();
  state.palette.query = '';
  state.palette.sel = 0;
  const input = $('#paletteInput');
  input.value = '';
  renderPalette();
  const dlg = $('#dlgPalette');
  if (!dlg.open) dlg.showModal();
  setTimeout(() => input.focus(), 20);
}
function renderPalette() {
  const q = (state.palette.query || '').trim().toLowerCase();
  const all = state.palette.all || [];
  const filtered = all.filter((c) => !q || (c.label + ' ' + c.hint + ' ' + c.cat).toLowerCase().includes(q));
  state.palette.items = filtered;
  if (state.palette.sel >= filtered.length) state.palette.sel = Math.max(0, filtered.length - 1);
  const cats = ['Targets', 'Views', 'Tools', 'Actions'];
  let idx = -1, html = '';
  if (!filtered.length) html = '<div class="snap-empty" style="padding:18px 16px">No commands match that search.</div>';
  for (const cat of cats) {
    const rows = filtered.filter((c) => c.cat === cat);
    if (!rows.length) continue;
    html += `<div class="pal-group-label">${cat}</div>`;
    for (const c of rows) {
      idx++;
      const selected = idx === state.palette.sel;
      html += `<button class="pal-item${selected ? ' sel' : ''}" type="button" role="option" aria-selected="${selected ? 'true' : 'false'}" data-action="palette-run" data-index="${idx}">${icon(c.icon || 'chevron', 'sm')}<span class="pal-label">${esc(c.label)}</span><span class="pal-hint">${esc(c.hint || '')}</span></button>`;
    }
  }
  const list = $('#paletteList');
  list.innerHTML = html;
  const selEl = list.querySelector('.pal-item.sel');
  if (selEl) selEl.scrollIntoView({ block: 'nearest' });
}
async function runPalette(index) {
  const item = (state.palette.items || [])[index];
  if (!item) return;
  closeDialog('palette');
  try { await item.run(); } catch (e) { toast(e.message || String(e), 'err'); }
}
async function runCompareWith(sampleId) {
  const t = activeTarget();
  if (!t?.analysis) { toast('Load a target before comparing.', 'err'); return; }
  const ui = getUI(t);
  ui.tab = 'compare';
  ui.compareId = null; ui.diff = null;
  renderAll();
  const other = await ensureLoaded(sampleId);
  if (other?.analysis) {
    ui.compareId = sampleId;
    ui.diff = diffAnalyses(t.analysis, other.analysis);
  }
  ui.compareBusy = false;
  renderAll();
}

function openDrawer(which) {
  closeDrawers();
  if (which === 'rail') {
    $('#rail')?.classList.add('open');
    const b = $('#railBackdrop'); if (b) { b.hidden = false; b.classList.add('show'); }
  } else if (which === 'agent') {
    $('#agentPanel')?.classList.add('open');
    const b = $('#agentBackdrop'); if (b) { b.hidden = false; b.classList.add('show'); }
    renderAgent();
  }
}
function closeDrawers() {
  $('#rail')?.classList.remove('open');
  $('#agentPanel')?.classList.remove('open');
  for (const id of ['railBackdrop', 'agentBackdrop']) {
    const b = document.getElementById(id);
    if (b) { b.classList.remove('show'); b.hidden = true; }
  }
}

/* Event helpers */

function symbolFilterList(t) {
  const a = t.analysis, ui = getUI(t);
  if (!a.symbols?.length) return [];
  const importNames = new Set((a.imports || []).map((i) => i.name));
  const exportNames = new Set((a.exports || []).map((e) => e.name));
  const rows = a.symbols.map((s) => {
    const isImport = s.section === 'UND' || s.section === 'import' || (importNames.has(s.name) && s.address === 0);
    const isExport = exportNames.has(s.name);
    let group = 'other';
    if (isImport) group = 'imports'; else if (isExport || /FUNC|IFUNC/.test(s.type)) group = 'functions'; else if (/OBJECT|NOTYPE|TLS|COMMON/.test(s.type)) group = 'data';
    return { ...s, group };
  });
  const q = ui.symbolQuery.trim().toLowerCase();
  return rows.filter((r) => (ui.symbolFilter === 'all' || r.group === ui.symbolFilter) && (!q || r.name.toLowerCase().includes(q) || String(r.section).toLowerCase().includes(q)));
}
function updateSymbolResults(t) {
  const filtered = symbolFilterList(t);
  const res = $('#symbolResults');
  if (res) res.innerHTML = renderSymbolResults(t, filtered, filtered.slice(0, 400));
}

async function retryAnalyze() {
  const t = activeTarget();
  if (!t) return;
  t.analysisPromise = null; t.status = 'idle'; t.error = null;
  renderAll();
  try {
    await ensureAnalyzed(t);
    if (t.analysis && !t.planRan) await runPlan(t, { animate: true });
    else renderAll();
  } catch { renderAll(); }
}

function saveHexSelection() {
  const t = activeTarget(); if (!t) return;
  const ui = getUI(t); const sel = ui.hexSel; if (!sel) return;
  const s = Math.min(sel.start, sel.end), e = Math.max(sel.start, sel.end);
  const slice = t.bytes.subarray(s, Math.min(e + 1, s + 256));
  const ev = {
    id: nextEvId(), tool: 'hex.select', title: `Selection at 0x${s.toString(16)}`,
    detail: `${e - s + 1} byte${e - s ? 's' : ''} · ${bytesToHex(slice, ' ')}${e - s + 1 > 256 ? ' …' : ''}`,
    focus: { tab: 'hex', offset: s }, time: Date.now(), targetId: t.id
  };
  t.evidence.push(ev);
  state.statusNote = `Saved ${ev.id} · 0x${s.toString(16)}`;
  renderAll();
  toast(`${ev.id} saved to evidence.`);
}

async function swapCompare() {
  const t = activeTarget(); if (!t) return;
  const ui = getUI(t);
  const otherId = ui.compareId; if (!otherId) return;
  const oldId = t.id;
  await openTarget(otherId);
  const other = state.targets.get(otherId);
  if (!other?.analysis) return;
  if (!t.analysis) { try { await ensureAnalyzed(t); } catch { return; } }
  const ui2 = getUI(other);
  ui2.tab = 'compare'; ui2.compareId = oldId; ui2.compareBusy = false;
  ui2.diff = diffAnalyses(other.analysis, t.analysis);
  renderAll();
}

async function copyRequest(entryIndex) {
  const t = activeTarget(); if (!t?.analysis?.network) return;
  const e = t.analysis.network.entries.find((x) => x.index === Number(entryIndex));
  if (!e) return;
  const text = `${e.method} ${e.url}\n${e.requestHeaders.map((h) => `${h.name}: ${h.value}`).join('\n')}${e.postText ? '\n\n' + e.postText : ''}`;
  await copyText(text, `Copied request #${e.index}`);
}

function symbolResultHtmlPlaceholder() { return ''; }

/* Init */

function showDropOverlay(show) {
  let ov = $('#dropOverlay');
  if (!ov) {
    ov = document.createElement('div');
    ov.id = 'dropOverlay'; ov.className = 'drop-overlay';
    ov.innerHTML = '<div class="drop-card"><strong>Drop files to inspect</strong><span>Parsed locally · never uploaded · up to 80 MB each</span></div>';
    document.body.appendChild(ov);
  }
  ov.classList.toggle('show', !!show);
}

function bindEvents() {
  document.addEventListener('click', async (e) => {
    const closeEl = e.target.closest('[data-close]');
    if (closeEl) { const dlg = closeEl.closest('dialog'); if (dlg) dlg.close(); return; }
    const el = e.target.closest('[data-action]');
    if (!el) return;
    const action = el.dataset.action;
    const t = activeTarget();
    const ui = t ? getUI(t) : null;
    switch (action) {
      case 'open-target': await openTarget(el.dataset.target); break;
      case 'open-sample': await openTarget(el.dataset.sample); break;
      case 'pick-file': $('#fileInput').click(); break;
      case 'pick-compare-file': $('#compareFileInput').click(); break;
      case 'rerun-plan': await rerunPlan(); break;
      case 'retry-analyze': await retryAnalyze(); break;
      case 'open-tab': setTab(el.dataset.tab); break;
      case 'ask-suspicious': await askAgent('What looks suspicious?'); break;
      case 'ask-suggestion': await askAgent(el.dataset.q); break;
      case 'focus-indicator': focusIndicator(el.dataset.ref); break;
      case 'pin-indicator': {
        if (!t?.analysis) break;
        const ind = t.analysis.indicators.find((i) => i.ref === Number(el.dataset.ref));
        if (ind) { togglePin(t, { indRef: ind.ref, focus: ind.focus, pin: { title: ind.title, detail: ind.detail, severity: ind.severity } }); renderAll(); }
        break;
      }
      case 'focus-finding': focusFinding(el.dataset.fid); break;
      case 'remove-finding': removeFinding(el.dataset.fid); break;
      case 'toggle-unknown': toggleUnknown(el.dataset.uid); break;
      case 'string-to-hex': if (t) jumpToHex(t, Number(el.dataset.offset), Number(el.dataset.len) || 1); break;
      case 'hex-byte': {
        if (!t) break;
        const off = Number(el.dataset.offset);
        if (e.shiftKey && ui.hexSel) ui.hexSel = { start: ui.hexSel.start, end: off };
        else ui.hexSel = { start: off, end: off };
        updateHexSelectionDom(t);
        state.statusNote = `Selection 0x${off.toString(16)}`;
        renderStatus();
        break;
      }
      case 'hex-jump': if (t) jumpToHex(t, Number(el.dataset.offset), 1); break;
      case 'hex-page': {
        if (!t) break;
        const dir = Number(el.dataset.dir) || 0;
        ui.hexOffset = Math.max(0, Math.floor(ui.hexOffset / HEX_PAGE) * HEX_PAGE + dir * HEX_PAGE);
        ui.hexSel = null; state.statusNote = ''; renderAll();
        break;
      }
      case 'copy-sel': {
        if (!t || !ui.hexSel) break;
        const s = Math.min(ui.hexSel.start, ui.hexSel.end), e2 = Math.max(ui.hexSel.start, ui.hexSel.end);
        await copyText(bytesToHex(t.bytes.subarray(s, e2 + 1)), `Copied ${e2 - s + 1} bytes`);
        break;
      }
      case 'save-sel': saveHexSelection(); break;
      case 'select-fn': if (t) { ui.fn = el.dataset.fn; state.statusNote = `Function ${ui.fn}`; renderView(); renderStatus(); } break;
      case 'fn-mode': if (t) { ui.fnMode = el.dataset.mode; renderView(); } break;
      case 'toggle-runtime': if (t) { ui.showRuntime = !ui.showRuntime; renderView(); } break;
      case 'symbol-filter': if (t) { ui.symbolFilter = el.dataset.filter; renderView(); } break;
      case 'focus-code': if (t) focusCodeRecord(t, { line: el.dataset.line ? Number(el.dataset.line) : null, source: el.dataset.source || null, query: el.dataset.query || null }); break;
      case 'clear-code-focus': if (t) { ui.codeFocus = null; renderView(); } break;
      case 'open-entry': if (t) { ui.entry = Number(el.dataset.entry); ui.tab = 'network'; state.statusNote = `Request #${ui.entry}`; renderAll(); } break;
      case 'copy-request': await copyRequest(el.dataset.entry); break;
      case 'open-member': if (t) { ui.member = el.dataset.member; ui.tab = 'archive'; state.statusNote = `Member ${ui.member}`; renderAll(); } break;
      case 'graph-node': if (t) { ui.graphSel = { kind: el.dataset.kind, id: el.dataset.id }; renderView(); } break;
      case 'open-evidence': openEvidence(el.dataset.ev); break;
      case 'agent-item-focus': focusAgentItem(el.dataset.msg, Number(el.dataset.i)); break;
      case 'agent-item-pin': pinAgentItem(el.dataset.msg, Number(el.dataset.i)); break;
      case 'agent-action': {
        if (!t) break;
        const msg = findMsg(t, el.dataset.msg); const item = msg?.items?.[Number(el.dataset.i)];
        if (item) handleAgentAction(item);
        break;
      }
      case 'close-agent': closeDrawers(); break;
      case 'compare-default': if (t) { ui.compareId = compareSuggestionId(t); ui.diff = null; ensureCompare(t); } break;
      case 'compare-swap': await swapCompare(); break;
      case 'clear-strings': if (t) { ui.stringsQuery = ''; renderAll(); setTimeout(() => $('#stringsSearch')?.focus(), 20); } break;
      case 'strings-kind': if (t) { ui.stringsKind = el.dataset.kind; renderAll(); } break;
      case 'palette-run': await runPalette(Number(el.dataset.index)); break;
      case 'snap-restore': await restoreSnapshot(el.dataset.id); break;
      case 'snap-delete': deleteSnapshot(el.dataset.id); break;
      case 'open-dialog': openDialog(el.dataset.dialog); break;
      default: break;
    }
  });

  document.addEventListener('input', (e) => {
    const t = activeTarget(); if (!t) return;
    const live = e.target.dataset?.live;
    if (!live) return;
    const ui = getUI(t);
    if (live === 'strings') {
      ui.stringsQuery = e.target.value;
      const res = $('#stringsResults'); if (res) res.innerHTML = renderStringsResults(t);
    } else if (live === 'symbols') {
      ui.symbolQuery = e.target.value;
      updateSymbolResults(t);
    }
  });

  document.addEventListener('change', async (e) => {
    if (e.target.id === 'compareSelect') await handleCompareSelect(e.target.value);
  });

  document.addEventListener('submit', async (e) => {
    const t = activeTarget();
    if (e.target.id === 'askForm') {
      e.preventDefault();
      const v = $('#askInput').value;
      if (v.trim()) await askAgent(v);
      return;
    }
    if (e.target.id === 'hexJumpForm') {
      e.preventDefault();
      if (!t) return;
      const raw = $('#hexJumpInput').value.trim();
      const n = parseInt(raw.replace(/^0x/i, ''), 16);
      if (Number.isFinite(n)) { jumpToHex(t, n, 1); $('#hexJumpInput').value = ''; }
      else toast('Enter a hex offset such as 0xaa8.', 'err');
      return;
    }
    if (e.target.id === 'hexSearchForm') {
      e.preventDefault();
      if (!t) return;
      const q = $('#hexSearchInput').value;
      if (!q) return;
      const needle = new TextEncoder().encode(q);
      const limit = Math.min(t.bytes.length - needle.length, 8 * 1024 * 1024);
      let found = -1;
      outer: for (let i = 0; i <= limit; i++) {
        for (let j = 0; j < needle.length; j++) if (t.bytes[i + j] !== needle[j]) continue outer;
        found = i; break;
      }
      if (found < 0) toast(`"${truncate(q, 30)}" not found in the first 8 MB.`, 'err');
      else { jumpToHex(t, found, needle.length); toast(`Found at 0x${found.toString(16)}.`); }
    }
  });

  document.addEventListener('keydown', (e) => {
    const key = e.key;
    if ((e.metaKey || e.ctrlKey) && key.toLowerCase() === 'k') { e.preventDefault(); openPalette(); return; }
    if (key === 'Escape') { closeDrawers(); return; }
    if (key === 'Enter' || key === ' ') {
      const el = e.target.closest?.('[role="button"][data-action]');
      if (el && !['INPUT', 'TEXTAREA', 'BUTTON'].includes(e.target.tagName)) { e.preventDefault(); el.click(); }
    }
  });

  $('#btnTargets').addEventListener('click', () => { $('#rail').classList.contains('open') ? closeDrawers() : openDrawer('rail'); });
  $('#btnAgent').addEventListener('click', () => { $('#agentPanel').classList.contains('open') ? closeDrawers() : openDrawer('agent'); });
  $('#btnPalette').addEventListener('click', openPalette);
  $('#btnSnapshots').addEventListener('click', () => openDialog('snapshots'));
  $('#btnExport').addEventListener('click', () => openDialog('export'));
  $('#btnExportMd').addEventListener('click', exportMarkdown);
  $('#btnExportJson').addEventListener('click', exportJson);
  $('#btnExportCopy').addEventListener('click', copyExport);
  $('#btnSaveSnapshot').addEventListener('click', saveSnapshot);
  $('#snapName').addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); saveSnapshot(); } });
  $('#railBackdrop').addEventListener('click', closeDrawers);
  $('#agentBackdrop').addEventListener('click', closeDrawers);
  $('#fileInput').addEventListener('change', async (e) => { const files = Array.from(e.target.files || []); e.target.value = ''; await ingestFiles(files); });
  $('#compareFileInput').addEventListener('change', async (e) => { const files = Array.from(e.target.files || []); e.target.value = ''; await ingestFiles(files, { compare: true }); });

  const palInput = $('#paletteInput');
  palInput.addEventListener('input', () => { state.palette.query = palInput.value; state.palette.sel = 0; renderPalette(); });
  palInput.addEventListener('keydown', (e) => {
    const n = (state.palette.items || []).length;
    if (e.key === 'ArrowDown') { e.preventDefault(); state.palette.sel = (state.palette.sel + 1) % Math.max(1, n); renderPalette(); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); state.palette.sel = (state.palette.sel - 1 + Math.max(1, n)) % Math.max(1, n); renderPalette(); }
    else if (e.key === 'Enter') { e.preventDefault(); runPalette(state.palette.sel); }
  });
  for (const id of ['dlgPalette', 'dlgExport', 'dlgSnapshots']) {
    const dlg = document.getElementById(id);
    dlg.addEventListener('click', (e) => { if (e.target === dlg) dlg.close(); });
  }

  window.addEventListener('dragenter', (e) => {
    if (!e.dataTransfer || !Array.from(e.dataTransfer.types || []).includes('Files')) return;
    e.preventDefault(); state.dropDepth++; showDropOverlay(true);
  });
  window.addEventListener('dragover', (e) => {
    if (e.dataTransfer && Array.from(e.dataTransfer.types || []).includes('Files')) { e.preventDefault(); e.dataTransfer.dropEffect = 'copy'; }
  });
  window.addEventListener('dragleave', (e) => {
    state.dropDepth = Math.max(0, state.dropDepth - 1);
    if (state.dropDepth === 0) showDropOverlay(false);
  });
  window.addEventListener('drop', async (e) => {
    state.dropDepth = 0; showDropOverlay(false);
    if (e.dataTransfer?.files?.length) { e.preventDefault(); await ingestFiles(e.dataTransfer.files); }
  });
}

async function init() {
  bindEvents();
  renderAll();
  await openTarget('sample-vaultcheck');
}

init();
