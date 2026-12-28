export function diffAnalyses(a, b) {
  const out = {
    meta: [], sections: { added: [], removed: [], changed: [] }, imports: { added: [], removed: [] },
    functions: { added: [], removed: [], changed: [] }, strings: { added: [], removed: [], totalA: 0, totalB: 0 },
    endpoints: { added: [], removed: [] }, secrets: { added: [], removed: [] }, libraries: { added: [], removed: [] },
    summary: {}
  };
  const sizeA = a.size, sizeB = b.size;
  out.meta.push(
    { label: 'Size', a: sizeA, b: sizeB, delta: sizeB - sizeA },
    { label: 'Format', a: a.formatLabel, b: b.formatLabel, same: a.formatLabel === b.formatLabel },
    { label: 'Architecture', a: a.arch || '—', b: b.arch || '—', same: a.arch === b.arch },
    { label: 'Entry', a: a.entry != null ? '0x' + Number(a.entry).toString(16) : '—', b: b.entry != null ? '0x' + Number(b.entry).toString(16) : '—', same: a.entry === b.entry },
    { label: 'SHA-256', a: a.hashes.sha256, b: b.hashes.sha256, same: a.hashes.sha256 === b.hashes.sha256, hash: true },
    { label: 'Entropy', a: a.entropy.overall, b: b.entropy.overall, delta: Math.round((b.entropy.overall - a.entropy.overall) * 100) / 100 }
  );

  const setMap = (arr, keyFn) => { const m = new Map(); for (const x of arr || []) m.set(keyFn(x), x); return m; };
  // sections
  const secA = setMap(a.sections, (s) => s.name), secB = setMap(b.sections, (s) => s.name);
  for (const [name, s] of secB) if (!secA.has(name)) out.sections.added.push({ name, size: s.size, addr: s.addr, offset: s.offset, entropy: s.entropy });
  for (const [name, s] of secA) if (!secB.has(name)) out.sections.removed.push({ name, size: s.size, addr: s.addr, offset: s.offset, entropy: s.entropy });
  for (const [name, sa] of secA) {
    const sb = secB.get(name);
    if (!sb) continue;
    if (sa.size !== sb.size || sa.offset !== sb.offset || sa.addr !== sb.addr || sa.flags !== sb.flags || Math.abs((sa.entropy || 0) - (sb.entropy || 0)) >= 0.4) {
      out.sections.changed.push({ name, from: { size: sa.size, offset: sa.offset, addr: sa.addr, entropy: sa.entropy }, to: { size: sb.size, offset: sb.offset, addr: sb.addr, entropy: sb.entropy } });
    }
  }
  // imports & libraries
  const impA = new Set((a.imports || []).map((i) => i.name)), impB = new Set((b.imports || []).map((i) => i.name));
  for (const n of impB) if (!impA.has(n)) out.imports.added.push(n);
  for (const n of impA) if (!impB.has(n)) out.imports.removed.push(n);
  const libA = new Set(a.libraries || []), libB = new Set(b.libraries || []);
  for (const n of libB) if (!libA.has(n)) out.libraries.added.push(n);
  for (const n of libA) if (!libB.has(n)) out.libraries.removed.push(n);
  // functions (named)
  const fnA = new Map(), fnB = new Map();
  for (const f of (a.disasm?.functions || []).filter((x) => !x.runtime)) fnA.set(f.name, f);
  for (const f of (b.disasm?.functions || []).filter((x) => !x.runtime)) fnB.set(f.name, f);
  for (const [name, f] of fnB) {
    if (!fnA.has(name)) out.functions.added.push({ name, address: f.address, size: f.size, instructions: f.instructions.length });
    else if (fnA.get(name).instructions.length !== f.instructions.length || fnA.get(name).size !== f.size) {
      const fa = fnA.get(name);
      out.functions.changed.push({ name, from: { size: fa.size, instructions: fa.instructions.length, address: fa.address }, to: { size: f.size, instructions: f.instructions.length, address: f.address } });
    }
  }
  for (const [name, f] of fnA) if (!fnB.has(name)) out.functions.removed.push({ name, address: f.address, size: f.size, instructions: f.instructions.length });

  // strings by value (ignore offsets)
  const strA = new Map(), strB = new Map();
  for (const s of a.strings?.all || []) if (s.value.length >= 4) strA.set(s.value, s);
  for (const s of b.strings?.all || []) if (s.value.length >= 4) strB.set(s.value, s);
  out.strings.totalA = strA.size; out.strings.totalB = strB.size;
  const interesting = (s) => ['url', 'flag', 'secret', 'path', 'domain', 'email'].includes(s.kind);
  for (const [v, s] of strB) if (!strA.has(v)) out.strings.added.push({ value: v, offset: s.offset, kind: s.kind });
  for (const [v, s] of strA) if (!strB.has(v)) out.strings.removed.push({ value: v, offset: s.offset, kind: s.kind });
  out.strings.added.sort((x, y) => Number(interesting(y)) - Number(interesting(x)) || x.value.localeCompare(y.value));
  out.strings.removed.sort((x, y) => Number(interesting(y)) - Number(interesting(x)) || x.value.localeCompare(y.value));

  // endpoints
  const eA = new Set([...(a.js?.endpoints || []).map((e) => e.url), ...(a.network?.entries || []).map((e) => e.url), ...(a.strings?.all || []).filter((s) => s.kind === 'url').map((s) => s.value)]);
  const eB = new Set([...(b.js?.endpoints || []).map((e) => e.url), ...(b.network?.entries || []).map((e) => e.url), ...(b.strings?.all || []).filter((s) => s.kind === 'url').map((s) => s.value)]);
  for (const u of eB) if (!eA.has(u)) out.endpoints.added.push(u);
  for (const u of eA) if (!eB.has(u)) out.endpoints.removed.push(u);

  // secrets
  const sA = new Set([...(a.js?.secrets || []).map((s) => s.value), ...(a.strings?.all || []).filter((s) => s.kind === 'secret' || s.kind === 'flag').map((s) => s.value)]);
  const sB = new Set([...(b.js?.secrets || []).map((s) => s.value), ...(b.strings?.all || []).filter((s) => s.kind === 'secret' || s.kind === 'flag').map((s) => s.value)]);
  for (const v of sB) if (!sA.has(v)) out.secrets.added.push(v);
  for (const v of sA) if (!sB.has(v)) out.secrets.removed.push(v);

  out.summary = {
    identical: a.hashes.sha256 === b.hashes.sha256,
    sectionsAdded: out.sections.added.length, sectionsRemoved: out.sections.removed.length, sectionsChanged: out.sections.changed.length,
    functionsAdded: out.functions.added.length, functionsRemoved: out.functions.removed.length, functionsChanged: out.functions.changed.length,
    stringsAdded: out.strings.added.length, stringsRemoved: out.strings.removed.length,
    importsAdded: out.imports.added.length, importsRemoved: out.imports.removed.length,
    endpointsAdded: out.endpoints.added.length, endpointsRemoved: out.endpoints.removed.length,
    sizeDelta: sizeB - sizeA
  };
  return out;
}
