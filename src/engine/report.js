import { hex, fmtBytes } from './util.js';

function slug(s) {
  return String(s || 'report').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 48) || 'report';
}

export function reportFilename(target, ext) {
  return `rea-${slug(target.name)}${ext}`;
}

export function buildMarkdownReport(target) {
  const a = target.analysis;
  const lines = [];
  const date = new Date().toISOString();
  const bundled = !!(target.bundled || target.isSample);
  lines.push(`# REA Workbench report — ${target.name}`);
  lines.push('');
  lines.push(`_Generated ${date} · ${bundled ? 'bundled reference artifact' : 'local artifact'} · all analysis ran client-side_`);
  lines.push('');
  lines.push('## Verdict');
  lines.push('');
  lines.push(`**${a.verdict.headline}**`);
  lines.push('');
  lines.push(a.verdict.summary);
  lines.push('');
  lines.push('## Target');
  lines.push('');
  lines.push(`- Format: ${a.formatLabel}`);
  lines.push(`- Size: ${fmtBytes(a.size)} (${a.size.toLocaleString()} bytes)`);
  lines.push(`- SHA-256: \`${a.hashes.sha256}\``);
  lines.push(`- SHA-1: \`${a.hashes.sha1}\``);
  lines.push(`- CRC32: \`${a.hashes.crc32}\``);
  lines.push(`- Overall entropy: ${a.entropy.overall} / 8.0 (peak block ${a.entropy.max})`);
  if (a.arch) lines.push(`- Architecture: ${a.arch}${a.bits ? ' · ' + a.bits + '-bit' : ''}${a.endian ? ' · ' + a.endian + '-endian' : ''}`);
  if (a.entry != null) lines.push(`- Entry: \`0x${Number(a.entry).toString(16)}\``);
  if (a.libraries?.length) lines.push(`- Libraries: ${a.libraries.join(', ')}`);
  lines.push('');

  lines.push('## Signals');
  lines.push('');
  for (const ind of a.indicators || []) {
    lines.push(`${ind.ref}. **${ind.severity.toUpperCase()} — ${ind.title}.** ${ind.detail}`);
  }
  lines.push('');

  lines.push('## Findings (pinned by analyst)');
  lines.push('');
  if (!target.findings.length) lines.push('_No findings pinned yet._');
  for (const f of target.findings) {
    lines.push(`- **[${(f.severity || 'note').toUpperCase()}] ${f.title}** — ${f.detail}`);
  }
  lines.push('');

  lines.push('## Unknowns');
  lines.push('');
  if (!target.unknowns.length) lines.push('_No tracked unknowns._');
  for (const u of target.unknowns) lines.push(`- [${u.resolved ? 'x' : ' '}] ${u.text}`);
  lines.push('');

  lines.push('## Evidence');
  lines.push('');
  lines.push('| ID | Tool | Observation | Target | Time |');
  lines.push('|---|---|---|---|---|');
  for (const ev of target.evidence) {
    lines.push(`| ${ev.id} | \`${ev.tool}\` | ${ev.title} — ${String(ev.detail).replace(/\|/g, '\\|').replace(/\n/g, ' ')} | ${target.name} | ${new Date(ev.time).toISOString()} |`);
  }
  lines.push('');

  if (a.mitigations?.length) {
    lines.push('## Mitigations');
    lines.push('');
    for (const m of a.mitigations) lines.push(`- ${m.name}: ${m.state} — ${m.detail}`);
    lines.push('');
  }
  if (a.sections?.length) {
    lines.push('## Sections');
    lines.push('');
    lines.push('| Name | Type | Address | Offset | Size | Flags | Entropy |');
    lines.push('|---|---|---|---|---|---|---|');
    for (const s of a.sections.slice(0, 60)) {
      lines.push(`| ${s.name} | ${s.type} | ${s.addr != null ? '0x' + Number(s.addr).toString(16) : '—'} | ${s.offset != null ? '0x' + Number(s.offset).toString(16) : '—'} | ${s.size} | ${s.flagsText || s.flags || ''} | ${s.entropy ?? '—'} |`);
    }
    lines.push('');
  }
  if (a.libraries?.length || a.imports?.length) {
    lines.push('## Imports');
    lines.push('');
    if (a.libraries?.length) lines.push(`Libraries: ${a.libraries.join(', ')}`);
    lines.push('');
    lines.push((a.imports || []).slice(0, 60).map((i) => `- ${i.name}${i.library ? ' (' + i.library + ')' : ''}`).join('\n') || '_None._');
    lines.push('');
  }
  const appFns = (a.disasm?.functions || []).filter((f) => !f.runtime);
  if (appFns.length) {
    lines.push('## Functions');
    lines.push('');
    for (const f of appFns) {
      lines.push(`### ${f.name} · 0x${f.address.toString(16)}`);
      lines.push('');
      lines.push(`- ${f.instructions.length} decoded instructions${f.calls.length ? ' · calls ' + f.calls.join(', ') : ''}`);
      if (f.stringRefs.length) lines.push(`- String references: ${f.stringRefs.map((addr) => '`' + (a._ctx?.stringAt?.(addr) || '0x' + addr.toString(16)) + '`').join(', ')}`);
      lines.push('');
      lines.push('```c');
      lines.push(f.pseudocode || '// no heuristic pseudocode');
      lines.push('```');
      lines.push('');
    }
  }
  if (a.js) {
    lines.push('## JavaScript surface');
    lines.push('');
    lines.push(`- ${a.js.lines} lines across ${(a.js.sources || []).length || 1} source file(s)`);
    if (a.js.endpoints.length) lines.push(`- Endpoints: ${Array.from(new Set(a.js.endpoints.map((e) => e.url))).join(', ')}`);
    if (a.js.secrets.length) lines.push(`- Hardcoded credential-shaped values: ${a.js.secrets.map((s) => `${s.name}=${s.value}`).join('; ')}`);
    if (a.js.sinks.length) lines.push(`- Risky sinks: ${Array.from(new Set(a.js.sinks.map((s) => `${s.name} (line ${s.line})`))).join('; ')}`);
    if (a.js.ipc.length) lines.push(`- IPC channels: ${Array.from(new Set(a.js.ipc.map((i) => i.channel))).join(', ')}`);
    lines.push('');
  }
  if (a.network) {
    lines.push('## Network capture');
    lines.push('');
    lines.push(`- ${a.network.summary.requests} requests, ${a.network.summary.hosts} hosts, ${a.network.summary.failed} failed, ${a.network.summary.authCount} with auth headers`);
    for (const f of a.network.flags.slice(0, 20)) lines.push(`- [${f.severity}] ${f.title} — ${f.detail}`);
    lines.push('');
  }
  if (a.archive) {
    lines.push('## Archive');
    lines.push('');
    lines.push(`${a.formatLabel}. Members: ${a.archive.members.map((m) => m.name).join(', ')}`);
    lines.push('');
  }
  lines.push('## Limits and method');
  lines.push('');
  lines.push('- All parsing, disassembly, scanning, and hashing ran in the browser on the supplied bytes; nothing was uploaded or sent over the network.');
  lines.push('- Disassembly uses a built-in decoder for a common instruction subset; unrecognized instructions are shown as `dc32`/`db`. Pseudocode is a heuristic reconstruction, not a compiler-grade decompilation.');
  lines.push('- Static string and pattern matches are leads, not proof. No dynamic execution, memory capture, or network replay was performed.');
  for (const lim of a.limitations || []) lines.push(`- ${lim}`);
  lines.push('');
  lines.push('_REA Workbench — evidence over claims._');
  lines.push('');
  return lines.join('\n');
}

export function buildEvidenceBundle(target) {
  const a = target.analysis;
  const bundled = !!(target.bundled || target.isSample);
  return {
    schema: 'rea-workbench/evidence-bundle/1',
    generatedAt: new Date().toISOString(),
    generator: 'REA Workbench 1.0 (browser, local-only)',
    target: {
      id: target.id,
      name: target.name,
      bundled: bundled,
      source: target.isSample ? 'bundled artifact' : 'user-supplied local file',
      size: a.size,
      format: a.format,
      formatLabel: a.formatLabel,
      arch: a.arch,
      bits: a.bits,
      endian: a.endian,
      entry: a.entry,
      hashes: a.hashes,
      entropy: { overall: a.entropy.overall, max: a.entropy.max, highRanges: a.entropy.highRanges },
      limitations: a.limitations
    },
    verdict: a.verdict,
    indicators: (a.indicators || []).map((i) => ({ ref: i.ref, severity: i.severity, title: i.title, detail: i.detail, tab: i.tab, focus: i.focus })),
    findings: target.findings.map((f) => ({ id: f.id, title: f.title, detail: f.detail, severity: f.severity, indicatorRef: f.indRef ?? null, createdAt: new Date(f.time).toISOString() })),
    unknowns: target.unknowns.map((u) => ({ id: u.id, text: u.text, resolved: !!u.resolved })),
    evidence: target.evidence.map((ev) => ({
      id: ev.id, tool: ev.tool, title: ev.title, detail: ev.detail, time: new Date(ev.time).toISOString(), focus: ev.focus,
      target: target.name, targetSha256: a.hashes.sha256
    })),
    sections: a.sections,
    segments: a.segments,
    imports: a.imports,
    exports: a.exports,
    functions: (a.disasm?.functions || []).map((f) => ({
      name: f.name, address: f.address, size: f.size, runtime: f.runtime, instructions: f.instructions.length, calls: f.calls,
      stringRefs: f.stringRefs, pseudocode: f.pseudocode
    })),
    mitigations: a.mitigations,
    js: a.js ? {
      lines: a.js.lines, sources: a.js.sources, endpoints: a.js.endpoints, secrets: a.js.secrets, sinks: a.js.sinks, ipc: a.js.ipc,
      routes: a.js.routes, imports: a.js.imports, functions: a.js.functions, stats: a.js.stats
    } : null,
    network: a.network ? { summary: a.network.summary, hosts: a.network.hosts, methods: a.network.methods, flags: a.network.flags, entries: a.network.entries } : null,
    archive: a.archive ? { kind: a.archive.kind, members: a.archive.members, abis: a.archive.abis, permissions: a.archive.permissions, memberSignals: a.archive.memberSignals } : null
  };
}
