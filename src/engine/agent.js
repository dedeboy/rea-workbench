export function appFunctions(analysis) {
  return (analysis.disasm?.functions || []).filter((f) => !f.runtime);
}

export function nextProbes(analysis) {
  const out = [];
  const fmt = analysis.format;
  const fns = appFunctions(analysis);
  if (analysis.js) {
    if (analysis.js.secrets.length) out.push(`Review the ${analysis.js.secrets.length} hardcoded credential${analysis.js.secrets.length > 1 ? 's' : ''} and where they are used.`);
    if (analysis.js.sinks.some((s) => /eval|Function/.test(s.name))) out.push('Trace the eval() sink: which values can reach it?');
    if (analysis.js.ipc.length) out.push('Map IPC channels to preload bridges and renderer callers.');
    if (analysis.js.endpoints.length) out.push('List outbound endpoints and compare them with the network capture.');
  }
  if (fmt === 'har') {
    out.push('Inspect requests that carry authorization or cookie headers.');
    out.push('Follow the 4xx/5xx requests and compare payloads against the client code.');
    out.push('Check wildcard CORS responses against the endpoints that authenticate.');
  }
  if (fmt === 'elf' || fmt === 'pe' || fmt === 'macho') {
    const verify = fns.find((f) => /(verify|auth|unlock|license|login|validate)/i.test(f.name));
    if (verify) out.push(`Decompile ${verify.name} and trace its checks against string references.`);
    if (analysis.strings.all.some((s) => s.kind === 'flag')) out.push('Follow the embedded flag-like token to the code that references it.');
    if (analysis.entropy.highRanges.length) out.push('Inspect the high-entropy ranges for compressed or encrypted content.');
    if (analysis.mitigations?.some((m) => m.state === 'disabled')) out.push('Review disabled hardening flags before reasoning about exploitability.');
    out.push('Compare this build with vaultcheck-v2.elf to isolate changed logic.');
  }
  if (fmt === 'zip' || analysis.archive) {
    out.push('Preview archive members and check embedded scripts for endpoints or secrets.');
    if (analysis.archive?.members?.some((m) => /classes\d*\.dex$/.test(m.name) || /\.so$/.test(m.name))) out.push('Inspect native libraries and DEX strings for additional capabilities.');
  }
  if (fmt === 'wasm') {
    out.push('Review imports and exports to understand the module boundary.');
    out.push('Load a WASM build that includes a names section for symbol names.');
  }
  if (!out.length) out.push('Extract strings and search for endpoints, keys, and paths.');
  return out.slice(0, 4);
}

function findFunction(analysis, query) {
  const fns = analysis.disasm?.functions || [];
  const lower = query.toLowerCase();
  let best = null;
  for (const f of fns) {
    const nm = f.name.toLowerCase();
    if (nm.length >= 3 && lower.includes(nm)) { if (!best || nm.length > best.name.length) best = f; }
  }
  if (!best) {
    const m = lower.match(/\b([a-z_][a-z0-9_]{2,})\b/);
    if (m) best = fns.find((f) => f.name.toLowerCase() === m[1]) || null;
  }
  if (!best && /\bmain\b/.test(lower)) best = fns.find((f) => /^_?main$/.test(f.name)) || null;
  return best;
}

function fnSummary(f, analysis) {
  if (!f) return null;
  const lines = f.pseudocode.split('\n');
  const sig = lines[0];
  const body = lines.slice(1, 10).join('\n');
  return {
    f,
    items: [
      { label: 'Address', value: `0x${f.address.toString(16)} · ${f.instructions.length} instructions${f.size ? ' · ' + f.size + ' bytes' : ''}`, mono: true },
      { label: 'Calls', value: f.calls.length ? f.calls.join(', ') : 'no direct symbol calls', mono: true },
      { label: 'String refs', value: f.stringRefs.length ? f.stringRefs.map((a) => `"${(analysis._ctx?.stringAt?.(a) || '0x' + a.toString(16)).slice(0, 48)}"`).join(', ') : 'none', mono: false },
      { label: 'Heuristic pseudocode', value: sig + '\n' + body + (lines.length > 10 ? '\n  …' : ''), code: true }
    ],
    focus: { tab: 'disassembly', function: f.name },
    pin: { title: `Function ${f.name}`, detail: `0x${f.address.toString(16)} · calls ${f.calls.join(', ') || 'none'} · heuristic pseudocode available` }
  };
}

function summarizeItems(analysis, predicate) {
  return (analysis.indicators || []).filter(predicate);
}

export function answerQuestion(query, analysis, opts = {}) {
  const q = String(query || '').trim();
  const lower = q.toLowerCase();
  const target = analysis.name;
  const fmt = (analysis.formatLabel || analysis.format || '').toString();
  const fns = appFunctions(analysis);
  const items = [];
  let text = '';
  let intent = 'search';
  let focus = { tab: 'overview' };
  let pin = null;

  const reply = (textValue) => ({ intent, text: textValue, items, focus, pin, suggestions: nextProbes(analysis) });

  if (!q || /^(hi|hello|hey|help|what can you do)\b/.test(lower)) {
    intent = 'help';
    return reply(`I investigate ${target} locally. I read the bytes already loaded, run built-in tools, and cite what I find. Try asking about signals, endpoints, secrets, functions, strings, entropy, imports, or what to check next. Everything stays in this browser tab.`);
  }

  // function question
  const fn = findFunction(analysis, q);
  if (!fn && analysis.js?.functions?.length) {
    const jsFn = analysis.js.functions.find((f) => lower.includes(f.name.toLowerCase()));
    if (jsFn && /(function|decompile|explain|what does|show|inspect|code|do\b)/.test(lower)) {
      intent = 'function';
      items.push({ label: 'JavaScript function', value: `${jsFn.name}(${(jsFn.params || []).join(', ')}) · line ${jsFn.line} · ${jsFn.kind}`, mono: true, focus: { tab: 'code', line: jsFn.line, query: jsFn.name } });
      const refs = [...(analysis.js.endpoints || []), ...(analysis.js.ipc || [])].filter((r) => r.line && Math.abs(r.line - jsFn.line) <= 12).slice(0, 4);
      for (const r of refs) items.push({ label: 'Nearby reference', value: r.url || r.channel || r.snippet || '', mono: true, focus: { tab: 'code', line: r.line } });
      text = `${jsFn.name} is a ${jsFn.kind} in ${jsFn.source || target} at line ${jsFn.line}. This static view does not evaluate it; open the Code tab for the surrounding lines.`;
      focus = { tab: 'code', line: jsFn.line, query: jsFn.name };
      pin = { title: `Function ${jsFn.name}`, detail: `${jsFn.source || target}:${jsFn.line}` };
      return reply(text);
    }
  }
  const mentionsFnName = !!(fn && fn.name && fn.name.length >= 3 && lower.includes(fn.name.toLowerCase()));
  if (fn && (mentionsFnName || /(function|decompile|explain|what does|show|inspect|pseudo|disassemble|call|do\b)/.test(lower))) {
    intent = 'function';
    const s = fnSummary(fn, analysis);
    items.push(...s.items);
    focus = s.focus; pin = s.pin;
    text = `${fn.name}() at ${'0x' + fn.address.toString(16)} is a ${fn.runtime ? 'runtime' : 'application'} function with ${fn.instructions.length} decoded instructions. ${fn.calls.length ? `It calls ${fn.calls.join(', ')}.` : 'It makes no direct symbol calls.'} ${fn.stringRefs.length ? 'It references ' + fn.stringRefs.map((a) => '“' + (analysis._ctx?.stringAt?.(a) || '0x' + a.toString(16)).slice(0, 40) + '”').join(', ') + '.' : ''} Pseudocode is heuristic; verify against the disassembly.`;
    return reply(text);
  }

  if (/(how (do|to)|how can i|what can i ask|usage|tutorial|help me use|how does this (app|tool|workbench)|how do i use)/.test(lower) && !fn) {
    intent = 'help';
    text = `I am the offline REA assistant inside the app. Ask me about this loaded artifact: "Summarize this artifact", "What looks suspicious?", "Find secrets", "Show endpoints", "Explain verify_token", "Search for 'REA{'", "Check entropy", "What imports are used?", or "What should I check next?". I only read the artifact already in the tab and cite evidence; I do not use a network. For open-ended investigation or other files use the text CLI (rea analyze <file>, rea decompile <file> <function>, rea --help) or the MCP server (rea setup --write, rea mcp) with a coding agent.`;
    return reply(text);
  }

  if (/(hash|sha|md5|fingerprint|integrity|checksum)/.test(lower) && !/checksum\(\)|function/.test(lower)) {
    intent = 'hashes';
    items.push(
      { label: 'SHA-256', value: analysis.hashes.sha256, mono: true, copy: true },
      { label: 'SHA-1', value: analysis.hashes.sha1, mono: true },
      { label: 'CRC32', value: analysis.hashes.crc32, mono: true }
    );
    text = `Fingerprints for ${target} (${analysis.size.toLocaleString()} bytes):`;
    return reply(text);
  }

  if (/(entropy|packed|encrypt|compress|obfuscat)/.test(lower)) {
    intent = 'entropy';
    const hr = analysis.entropy.highRanges || [];
    items.push({ label: 'Overall entropy', value: `${analysis.entropy.overall} / 8.0 bits per byte` });
    items.push({ label: 'Peak block entropy', value: `${analysis.entropy.max} / 8.0` });
    if (hr.length) {
      for (const r of hr.slice(0, 5)) items.push({ label: `High-entropy range`, value: `0x${r.start.toString(16)} – 0x${r.end.toString(16)} (${r.end - r.start} bytes)`, mono: true, focus: { tab: 'hex', offset: r.start } });
      text = `Yes — ${hr.length} region${hr.length > 1 ? 's' : ''} exceed 7.0 bits/byte. That is consistent with compressed, encrypted, or packed data, but entropy alone cannot distinguish them. Peak is ${analysis.entropy.max}/8.0; overall ${analysis.entropy.overall}/8.0.`;
    } else {
      text = `No sustained high-entropy region was found. Overall entropy is ${analysis.entropy.overall}/8.0 and the peak block is ${analysis.entropy.max}/8.0, so this does not look packed or encrypted at the container level.`;
    }
    focus = { tab: 'overview' };
    return reply(text);
  }

  if (/(secret|token|key|password|credential|api[_-]?key)/.test(lower)) {
    intent = 'secrets';
    const binSecrets = (analysis.strings?.all || []).filter((s) => s.kind === 'secret' || s.kind === 'flag');
    const jsSecrets = analysis.js?.secrets || [];
    const netAuth = analysis.network?.entries?.filter((e) => e.authHeaders.length) || [];
    if (jsSecrets.length) {
      for (const s of jsSecrets.slice(0, 12)) items.push({ label: `${s.name}${s.source ? ' · ' + s.source : ''} · line ${s.line}`, value: s.value, mono: true, focus: { tab: 'code', line: s.line, source: s.source, query: s.value }, pin: { title: `Hardcoded ${s.name}`, detail: `${s.value} at ${s.source || target}:${s.line}` } });
      text = `Found ${jsSecrets.length} hardcoded credential-shaped assignment${jsSecrets.length > 1 ? 's' : ''} in the JavaScript. Treat any value shown here as exposed if the artifact ships.`;
    } else if (binSecrets.length) {
      for (const s of binSecrets.slice(0, 8)) items.push({ label: `0x${s.offset.toString(16)} · ${s.encoding} · ${s.kind}`, value: s.value, mono: true, focus: { tab: 'strings', offset: s.offset, query: s.value }, pin: { title: `${s.kind === 'flag' ? 'Embedded flag' : 'Secret-shaped string'}`, detail: `"${s.value}" at file offset 0x${s.offset.toString(16)}` } });
      text = `Found ${binSecrets.length} secret- or flag-shaped string${binSecrets.length > 1 ? 's' : ''} in the artifact strings.`;
    } else if (netAuth.length) {
      for (const e of netAuth.slice(0, 8)) items.push({ label: `Request #${e.index} · ${e.method} ${e.host}`, value: e.authHeaders.map((h) => `${h.name}: ${h.value}`).join(' · '), mono: true, focus: { tab: 'network', entry: e.index } });
      text = `${netAuth.length} captured requests carry authorization or cookie headers. They are live values from the capture.`;
    } else if (analysis.archive?.memberSignals?.some((s) => s.kind === 'secret-shaped')) {
      for (const s of analysis.archive.memberSignals.filter((x) => x.kind === 'secret-shaped')) items.push({ label: s.member, value: s.value, mono: true, focus: { tab: 'archive', member: s.member } });
      text = `Archive members contain ${analysis.archive.memberSignals.filter((x) => x.kind === 'secret-shaped').length} secret-shaped value(s).`;
    } else {
      text = `No secret-shaped string was detected in ${target}. I checked ${(analysis.strings?.total || 0)} extracted strings${analysis.js ? ', ' + (analysis.js.sources || []).length + ' JavaScript source(s)' : ''}${analysis.network ? ', and ' + analysis.network.summary.authCount + ' auth-bearing requests' : ''}. That is a pattern match, not proof that no credential exists.`;
    }
    focus = items[0]?.focus || { tab: 'strings' };
    return reply(text);
  }

  if (/(endpoint|url|http|request|network|host|api\b|domain|exfil)/.test(lower)) {
    intent = 'endpoints';
    const jsEps = analysis.js?.endpoints || [];
    const urls = (analysis.strings?.all || []).filter((s) => s.kind === 'url');
    const entries = analysis.network?.entries || [];
    if (entries.length) {
      for (const e of entries.slice(0, 12)) items.push({ label: `#${e.index} ${e.method} ${e.host}`, value: `${e.status} · ${e.time} ms · ${e.path}`, mono: true, focus: { tab: 'network', entry: e.index } });
      text = `The capture has ${entries.length} requests across ${analysis.network.summary.hosts} hosts, ${analysis.network.summary.failed} failed, ${analysis.network.summary.authCount} with auth headers.`;
    } else if (jsEps.length || urls.length) {
      const list = jsEps.length ? jsEps : urls.map((u) => ({ url: u.value, line: null, offset: u.offset, source: null }));
      for (const e of list.slice(0, 12)) items.push({ label: e.source ? `${e.source}${e.line ? ':' + e.line : ''}` : 'string', value: e.url, mono: true, focus: { tab: e.source ? 'code' : 'strings', line: e.line, offset: e.offset, query: e.url } });
      text = `Found ${list.length} URL${list.length > 1 ? 's' : ''}: ${Array.from(new Set(list.map((x) => x.url))).slice(0, 4).join(', ')}${list.length > 4 ? ', …' : ''}. These are static strings; nothing was contacted.`;
    } else {
      text = `No URL or network endpoint strings were found in ${target}.`;
    }
    focus = items[0]?.focus || { tab: 'network' };
    return reply(text);
  }

  if (/(import|symbol|function|library|libs|export)/.test(lower)) {
    intent = 'symbols';
    const syms = analysis.imports || [];
    if (syms.length) {
      for (const s of syms.slice(0, 14)) items.push({ label: s.library ? s.library : s.source || 'import', value: s.name, mono: true, focus: { tab: 'symbols', query: s.name } });
      text = `${analysis.imports.length} imported symbols${analysis.libraries?.length ? ' from ' + analysis.libraries.join(', ') : ''}.${fns.length ? ' Application functions: ' + fns.map((f) => f.name).join(', ') + '.' : ''}`;
    } else if (analysis.symbols?.length) {
      for (const s of analysis.symbols.slice(0, 14)) items.push({ label: s.type, value: s.name, mono: true, focus: { tab: 'symbols', query: s.name } });
      text = `${analysis.symbols.length} symbols in the table.`;
    } else {
      text = `No symbol table is present in ${target}.${fns.length ? ' Functions found: ' + fns.map((f) => f.name).join(', ') + '.' : ''}`;
    }
    focus = { tab: 'symbols' };
    return reply(text);
  }

  if (/\b(ipc|electron|channel|preload|bridge)\b/.test(lower)) {
    intent = 'ipc';
    if (analysis.js?.ipc?.length) {
      for (const c of analysis.js.ipc.slice(0, 16)) items.push({ label: `${c.direction} · ${c.action}`, value: c.channel, mono: true, focus: { tab: 'code', line: c.line, source: c.source, query: c.channel } });
      text = `${analysis.js.ipc.length} IPC/preload bridge entries. Channels: ${Array.from(new Set(analysis.js.ipc.map((c) => c.channel))).join(', ')}.`;
    } else text = `No IPC channels were detected in ${target}.`;
    focus = { tab: 'code' };
    return reply(text);
  }

  if (/(section|header|mitigation|harden|pie|nx|relro|aslr|security)/.test(lower)) {
    intent = 'structure';
    for (const s of (analysis.sections || []).slice(0, 12)) items.push({ label: `${s.name} · ${s.type}`, value: `${s.flagsText || s.flags || '—'} · ${s.size} bytes · entropy ${s.entropy ?? '—'}`, mono: true, focus: { tab: 'overview' } });
    for (const m of analysis.mitigations || []) items.push({ label: `Mitigation · ${m.name}`, value: `${m.state} — ${m.detail}` });
    text = `${analysis.formatLabel} has ${analysis.sections?.length || 0} sections. ${(analysis.mitigations || []).map((m) => `${m.name}: ${m.state}`).join('; ')}.`;
    return reply(text);
  }

  if (/(suspicious|risk|malware|flag|notable|signal|finding|wrong|bad)/.test(lower)) {
    intent = 'signals';
    const sigs = (analysis.indicators || []).filter((i) => i.severity !== 'info');
    const list = sigs.length ? sigs : (analysis.indicators || []).slice(0, 4);
    for (const s of list.slice(0, 8)) items.push({ label: `[${s.severity.toUpperCase()}] ${s.title}`, value: s.detail, focus: s.focus, pin: { title: s.title, detail: s.detail, severity: s.severity } });
    text = sigs.length ? `${sigs.length} signal${sigs.length > 1 ? 's' : ''} stand out in ${target}. Highest: ${sigs[0].title}.` : `No high or medium risk signals were detected. Here is the current picture:`;
    focus = { tab: 'overview' };
    return reply(text);
  }

  if (/(compare|diff|change|version)/.test(lower)) {
    intent = 'compare';
    text = opts.compareName ? `Compare is ready against ${opts.compareName}. Open the Compare tab to see metadata, section, function, and string deltas.` : `Open the Compare tab and pick a second target. For the built-in binary, vaultcheck-v2.elf is a useful baseline.`;
    focus = { tab: 'compare' };
    items.push({ label: 'Open Compare', value: 'Diff metadata, sections, functions, strings and endpoints', action: { tab: 'compare' } });
    return reply(text);
  }

  if (/(next|check|advice|should i|probe|where do i start|what now)/.test(lower)) {
    intent = 'next';
    const probes = nextProbes(analysis);
    for (const p of probes.slice(0, 6)) items.push({ label: 'Next probe', value: p });
    text = `For ${target}, I would start with these probes:`;
    return reply(text);
  }

  if (/(string|search|find|locate|contain|show me)/.test(lower)) {
    intent = 'strings';
    let term = '';
    const quoted = q.match(/['"“](.+?)['"”]/);
    if (quoted) term = quoted[1];
    else {
      const m = q.match(/(?:for|about|containing|contains|with|matching|find|search)\s+(.+)$/i);
      if (m) term = m[1].replace(/[?.!]+$/, '').trim();
    }
    const pool = analysis.strings?.all || [];
    const hits = term ? pool.filter((s) => s.value.toLowerCase().includes(term.toLowerCase())) : pool.filter((s) => ['url', 'flag', 'secret', 'path', 'domain', 'email'].includes(s.kind));
    for (const s of hits.slice(0, 16)) items.push({ label: `0x${s.offset.toString(16)} · ${s.kind}`, value: s.value, mono: true, focus: { tab: 'strings', offset: s.offset, query: s.value } });
    text = term ? `${hits.length} string${hits.length === 1 ? '' : 's'} match “${term}”.` : `No search term was given; here are ${Math.min(hits.length, 16)} notable strings. Ask with a quoted term to filter all ${pool.length}.`;
    focus = { tab: 'strings', query: term };
    return reply(text);
  }

  if (/(archive|apk|jar|member|zip|dex|manifest|abi)/.test(lower)) {
    intent = 'archive';
    if (analysis.archive) {
      for (const m of analysis.archive.members.slice(0, 16)) items.push({ label: `${m.name}`, value: `${m.size} B · ${m.methodLabel}${m.encrypted ? ' · encrypted' : ''}`, mono: true, focus: { tab: 'archive', member: m.name } });
      text = `${analysis.formatLabel}. ${analysis.archive.members.length} members; ${analysis.archive.dexFiles?.length || 0} DEX file(s); ABIs: ${(analysis.archive.abis || []).join(', ') || 'none'}.`;
    } else text = `${target} is not an archive.`;
    focus = { tab: 'archive' };
    return reply(text);
  }

  if (/(report|export|snapshot|save|download)/.test(lower)) {
    intent = 'export';
    text = `Use Export in the top bar for a Markdown report or an evidence bundle (JSON). Use Snapshots to save the investigation locally; target bytes stay in memory and are never uploaded.`;
    items.push({ label: 'Export', value: 'Markdown report or evidence JSON', action: { dialog: 'export' } });
    return reply(text);
  }

  if (/(overview|summary|summarize|what is|what's this|whats this|explain|tell me about|analy[sz]e)/.test(lower) || lower.length < 4) {
    intent = 'summary';
    const top = (analysis.indicators || []).slice(0, 4);
    for (const s of top) items.push({ label: `[${s.severity.toUpperCase()}] ${s.title}`, value: s.detail, focus: s.focus, pin: { title: s.title, detail: s.detail, severity: s.severity } });
    items.unshift({ label: 'Verdict', value: analysis.verdict.headline });
    text = analysis.verdict.summary;
    return reply(text);
  }

  // fallback keyword search across functions, strings, sections
  const words = lower.split(/[^a-z0-9_]+/).filter((w) => w.length >= 3 && !['the', 'what', 'does', 'this', 'that', 'how', 'why', 'are', 'for'].includes(w));
  const hitsFn = fns.filter((f) => words.some((w) => f.name.toLowerCase().includes(w)));
  const hitsStr = (analysis.strings?.all || []).filter((s) => words.some((w) => s.value.toLowerCase().includes(w))).slice(0, 8);
  if (hitsFn.length) { intent = 'function'; for (const f of hitsFn.slice(0, 6)) items.push({ label: `function · 0x${f.address.toString(16)}`, value: f.name, mono: true, focus: { tab: 'disassembly', function: f.name } }); text = `${hitsFn.length} function${hitsFn.length > 1 ? 's' : ''} match your words: ${hitsFn.map((f) => f.name).join(', ')}.`; focus = { tab: 'disassembly', function: hitsFn[0].name }; return reply(text); }
  if (hitsStr.length) { intent = 'strings'; for (const s of hitsStr) items.push({ label: `0x${s.offset.toString(16)} · ${s.kind}`, value: s.value, mono: true, focus: { tab: 'strings', offset: s.offset, query: s.value } }); text = `${hitsStr.length} string${hitsStr.length > 1 ? 's' : ''} matched.`; focus = { tab: 'strings' }; return reply(text); }

  intent = 'fallback';
  text = `I could not map that to a tool result yet. On ${target} I can summarize signals, find secrets or endpoints, inspect a named function, search strings, explain entropy, list imports, or suggest next probes. Try one of the suggestions below.`;
  return reply(text);
}
