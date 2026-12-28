import {
  cstr, decodeBytes, entropy, hex, padHex, printableRatio, readI32, readU16, readU32, readU64, readU64Num,
  uleb, sleb
} from './util.js';

export const FORMAT_LABELS = {
  elf: 'ELF', pe: 'PE', macho: 'Mach-O', wasm: 'WebAssembly', zip: 'ZIP', pdf: 'PDF', png: 'PNG', jpeg: 'JPEG',
  gif: 'GIF', gzip: 'GZIP', bzip2: 'BZIP2', xz: 'XZ', '7z': '7-Zip', rar: 'RAR', class: 'Java class', dex: 'DEX',
  sqlite: 'SQLite', javascript: 'JavaScript', json: 'JSON', har: 'HAR', text: 'Text', unknown: 'Unknown',
  lua: 'Lua bytecode'
};

export function detectFormat(bytes, name = '') {
  const b = bytes;
  const ext = (name.match(/\.([a-z0-9]+)$/i) || [])[1]?.toLowerCase() || '';
  const magic = (sig, off = 0) => sig.every((v, i) => b[off + i] === v);

  if (magic([0x7f, 0x45, 0x4c, 0x46])) return { format: 'elf', family: 'native' };
  if (magic([0x4d, 0x5a]) && b.length > 0x40) {
    const pe = readU32(b, 0x3c, true);
    if (pe + 4 <= b.length && b[pe] === 0x50 && b[pe + 1] === 0x45 && b[pe + 2] === 0 && b[pe + 3] === 0) return { format: 'pe', family: 'native' };
  }
  if (magic([0xfe, 0xed, 0xfa, 0xce]) || magic([0xfe, 0xed, 0xfa, 0xcf]) || magic([0xce, 0xfa, 0xed, 0xfe]) || magic([0xcf, 0xfa, 0xed, 0xfe])) return { format: 'macho', family: 'native' };
  if (magic([0xca, 0xfe, 0xba, 0xbe])) {
    const n = readU32(b, 4, false);
    if (n >= 1 && n <= 20) return { format: 'macho', family: 'native' };
    return { format: 'class', family: 'native' };
  }
  if (magic([0xca, 0xfe, 0xd0, 0x0d]) || magic([0xbe, 0xba, 0xfe, 0xca])) return { format: 'macho', family: 'native' };
  if (magic([0, 0x61, 0x73, 0x6d])) return { format: 'wasm', family: 'wasm' };
  if (magic([0x50, 0x4b, 0x03, 0x04]) || magic([0x50, 0x4b, 0x05, 0x06]) || magic([0x50, 0x4b, 0x07, 0x08])) return { format: 'zip', family: 'archive' };
  if (magic([0x25, 0x50, 0x44, 0x46]) || ext === 'pdf') return { format: 'pdf', family: 'document' };
  if (magic([0x89, 0x50, 0x4e, 0x47])) return { format: 'png', family: 'image' };
  if (magic([0xff, 0xd8, 0xff])) return { format: 'jpeg', family: 'image' };
  if (magic([0x47, 0x49, 0x46, 0x38])) return { format: 'gif', family: 'image' };
  if (magic([0x1f, 0x8b])) return { format: 'gzip', family: 'archive' };
  if (magic([0x42, 0x5a, 0x68])) return { format: 'bzip2', family: 'archive' };
  if (magic([0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00])) return { format: 'xz', family: 'archive' };
  if (magic([0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])) return { format: '7z', family: 'archive' };
  if (magic([0x52, 0x61, 0x72, 0x21, 0x1a, 0x07])) return { format: 'rar', family: 'archive' };
  if (magic([0x64, 0x65, 0x78, 0x0a])) return { format: 'dex', family: 'native' };
  if (magic([0x53, 0x51, 0x4c, 0x69, 0x74, 0x65, 0x20, 0x66, 0x6f, 0x72, 0x6d, 0x61, 0x74, 0x20, 0x33])) return { format: 'sqlite', family: 'data' };
  if (magic([0x1b, 0x4c, 0x75, 0x61])) return { format: 'lua', family: 'native' };

  // text-like
  const sampleLen = Math.min(b.length, 8192);
  const pr = printableRatio(b, 0, sampleLen);
  const hasNul = b.subarray(0, Math.min(b.length, 4096)).includes(0);
  if (pr > 0.86 && !hasNul) {
    const text = decodeBytes(b.subarray(0, Math.min(b.length, 2 * 1024 * 1024)));
    const trimmed = text.trimStart();
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try {
        const j = JSON.parse(text);
        if (j && typeof j === 'object' && (j.log?.entries || j.entries) && (Array.isArray(j.log?.entries) || Array.isArray(j.entries))) {
          return { format: 'har', family: 'network' };
        }
        return { format: 'json', family: 'data' };
      } catch { /* fallthrough */ }
    }
    const jsExt = ['js', 'mjs', 'cjs', 'jsx', 'ts', 'tsx'].includes(ext);
    const jsLike = /(?:\brequire\s*\(|\bimport\s+[\w{*]|\bexport\s+(?:default|const|function|class)|\bmodule\.exports\b|\bfunction\s+\w+\s*\(|=>|<script\b)/.test(text.slice(0, 20000));
    if (jsExt || jsLike) return { format: 'javascript', family: 'code' };
    return { format: 'text', family: 'data' };
  }
  return { format: 'unknown', family: 'unknown' };
}

const ELF_MACHINE = {
  0x00: 'None', 0x02: 'SPARC', 0x03: 'x86', 0x08: 'MIPS', 0x14: 'PowerPC', 0x15: 'PowerPC64', 0x16: 'S390',
  0x28: 'ARM', 0x32: 'IA-64', 0x3e: 'x86-64', 0xb7: 'AArch64', 0xf3: 'RISC-V', 0xf7: 'BPF', 0x102: 'LoongArch'
};
const ELF_TYPE = { 1: 'relocatable object', 2: 'executable', 3: 'shared object / PIE', 4: 'core dump' };
const ELF_PT = {
  0: 'NULL', 1: 'LOAD', 2: 'DYNAMIC', 3: 'INTERP', 4: 'NOTE', 5: 'SHLIB', 6: 'PHDR', 7: 'TLS',
  0x6474e550: 'GNU_EH_FRAME', 0x6474e551: 'GNU_STACK', 0x6474e552: 'GNU_RELRO', 0x6474e553: 'GNU_PROPERTY'
};
const ELF_SHT = {
  0: 'NULL', 1: 'PROGBITS', 2: 'SYMTAB', 3: 'STRTAB', 4: 'RELA', 5: 'HASH', 6: 'DYNAMIC', 7: 'NOTE', 8: 'NOBITS',
  9: 'REL', 11: 'DYNSYM', 14: 'INIT_ARRAY', 15: 'FINI_ARRAY', 16: 'PREINIT_ARRAY', 17: 'GROUP', 18: 'SYMTAB_SHNDX',
  0x6ffffff6: 'GNU_HASH', 0x6ffffffe: 'VERNEED', 0x6fffffff: 'VERSYM'
};
const SH_FLAGS = [[0x1, 'W'], [0x2, 'A'], [0x4, 'X'], [0x10, 'M'], [0x20, 'S'], [0x40, 'I'], [0x80, 'L'], [0x100, 'O'], [0x200, 'G'], [0x400, 'T']];
const P_FLAGS = [[4, 'R'], [2, 'W'], [1, 'X']];

function flagLetters(v, table) {
  return table.filter(([bit]) => v & bit).map(([, ch]) => ch).join('');
}

export function parseElf(bytes) {
  const b = bytes;
  const is64 = b[4] === 2;
  const le = b[5] !== 2;
  const u16 = (o) => readU16(b, o, le);
  const u32 = (o) => readU32(b, o, le);
  const u64 = (o) => (is64 ? readU64Num(b, o, le) : u32(o));

  const eType = u16(16);
  const eMachine = u16(18);
  const arch = ELF_MACHINE[eMachine] || `machine 0x${eMachine.toString(16)}`;
  let entry, phoff, shoff, phentsize, phnum, shentsize, shnum, shstrndx, ehsize;
  if (is64) {
    entry = readU64Num(b, 24, le); phoff = readU64Num(b, 32, le); shoff = readU64Num(b, 40, le);
    ehsize = u16(52); phentsize = u16(54); phnum = u16(56); shentsize = u16(58); shnum = u16(60); shstrndx = u16(62);
  } else {
    entry = u32(24); phoff = u32(28); shoff = u32(32);
    ehsize = u16(40); phentsize = u16(42); phnum = u16(44); shentsize = u16(46); shnum = u16(48); shstrndx = u16(50);
  }

  const segments = [];
  for (let i = 0; i < phnum; i++) {
    const o = phoff + i * phentsize;
    if (o + phentsize > b.length) break;
    let p = {};
    if (is64) {
      p = { type: u32(o), flags: u32(o + 4), offset: u64(o + 8), vaddr: u64(o + 16), paddr: u64(o + 24), filesz: u64(o + 32), memsz: u64(o + 40), align: u64(o + 48) };
    } else {
      p = { type: u32(o), offset: u32(o + 4), vaddr: u32(o + 8), paddr: u32(o + 12), filesz: u32(o + 16), memsz: u32(o + 20), flags: u32(o + 24), align: u32(o + 28) };
    }
    segments.push({
      name: ELF_PT[p.type] || `PT_${hex(p.type, 4)}`,
      type: ELF_PT[p.type] || hex(p.type, 4),
      flags: flagLetters(p.flags, P_FLAGS),
      offset: p.offset, size: p.filesz, memsz: p.memsz, vaddr: p.vaddr,
      align: p.align, _raw: p
    });
  }

  const sections = [];
  for (let i = 0; i < shnum; i++) {
    const o = shoff + i * shentsize;
    if (o + shentsize > b.length) break;
    let s = {};
    if (is64) {
      s = { nameOff: u32(o), type: u32(o + 4), flags: u64(o + 8), addr: u64(o + 16), offset: u64(o + 24), size: u64(o + 32), link: u32(o + 40), info: u32(o + 44), align: u64(o + 48), entsize: u64(o + 56) };
    } else {
      s = { nameOff: u32(o), type: u32(o + 4), flags: u32(o + 8), addr: u32(o + 12), offset: u32(o + 16), size: u32(o + 20), link: u32(o + 24), info: u32(o + 28), align: u32(o + 32), entsize: u32(o + 36) };
    }
    sections.push(s);
  }
  const shstr = sections[shstrndx];
  for (const s of sections) {
    s.name = shstr && shstr.offset + s.nameOff < b.length ? cstr(b, shstr.offset + s.nameOff, 128) : '';
  }

  const fileSections = sections.filter((s) => s.type !== 8 && s.offset < b.length && s.size > 0 && s.offset + s.size <= b.length);
  const normalizedSections = sections.filter((s) => s.type !== 0).map((s) => ({
    name: s.name || `sec_${s.type}`,
    type: ELF_SHT[s.type] || hex(s.type, 4),
    flags: flagLetters(s.flags, SH_FLAGS),
    addr: s.addr,
    offset: s.offset,
    size: s.size,
    entsize: s.entsize,
    entropy: s.type === 8 ? null : (s.offset + s.size <= b.length ? Math.round(entropy(b, s.offset, s.offset + s.size) * 100) / 100 : null),
    flagsText: flagLetters(s.flags, SH_FLAGS)
  }));

  const execSections = sections.filter((s) => (s.flags & 0x4) && s.type !== 8 && s.size > 0 && s.offset + s.size <= b.length);
  const vaddrToOffset = (addr) => {
    for (const s of sections) {
      if (s.type !== 8 && addr >= s.addr && addr < s.addr + s.size) return s.offset + (addr - s.addr);
    }
    for (const seg of segments) {
      const raw = seg._raw;
      if (addr >= raw.vaddr && addr < raw.vaddr + raw.filesz) return raw.offset + (addr - raw.vaddr);
    }
    return null;
  };
  const inExec = (addr) => execSections.some((s) => addr >= s.addr && addr < s.addr + s.size);

  const symbols = [];
  const functions = [];
  const imports = [];
  const exports = [];
  const libraries = [];
  let dynsym = null, dynstr = null;
  const symbolSections = sections.filter((s) => s.type === 2 || s.type === 11);
  let hasSymtab = false;
  for (const ss of symbolSections) {
    const strtab = sections[ss.link];
    if (!strtab) continue;
    if (ss.type === 2) hasSymtab = true;
    if (ss.type === 11) { dynsym = ss; dynstr = strtab; }
    const entSize = is64 ? 24 : 16;
    const count = Math.floor(ss.size / (ss.entsize || entSize));
    for (let i = 0; i < count; i++) {
      const o = ss.offset + i * (ss.entsize || entSize);
      if (o + entSize > b.length) break;
      let nameOff, info, other, shndx, value, size;
      if (is64) {
        nameOff = u32(o); info = b[o + 4]; other = b[o + 5]; shndx = u16(o + 6); value = readU64Num(b, o + 8, le); size = readU64Num(b, o + 16, le);
      } else {
        nameOff = u32(o); value = u32(o + 4); size = u32(o + 8); info = b[o + 12]; other = b[o + 13]; shndx = u16(o + 14);
      }
      if (!nameOff) continue;
      const name = cstr(b, strtab.offset + nameOff, 512);
      if (!name) continue;
      const bindBits = info >> 4;
      const typeBits = info & 0xf;
      const typeName = ['NOTYPE', 'OBJECT', 'FUNC', 'SECTION', 'FILE', 'COMMON', 'TLS', 'IFUNC'][typeBits] || `TYPE_${typeBits}`;
      const bindName = ['LOCAL', 'GLOBAL', 'WEAK', 'GNU_UNIQUE'][bindBits] || `BIND_${bindBits}`;
      const sym = { name, address: value, size, type: typeName, bind: bindName, section: shndx === 0 ? 'UND' : (sections[shndx]?.name || String(shndx)), source: ss.type === 2 ? 'symtab' : 'dynsym' };
      symbols.push(sym);
      if (shndx === 0) {
        imports.push({ name, library: null, kind: typeBits === 2 ? 'function' : typeBits === 1 ? 'object' : typeName.toLowerCase(), source: 'dynsym' });
      } else if (typeBits === 2 && value && inExec(value) && ss.type === 2) {
        functions.push({ name, address: value, size, source: 'symtab' });
      } else if (typeBits === 2 && value && inExec(value) && ss.type === 11 && !functions.some((f) => f.address === value)) {
        exports.push({ name, address: value, kind: 'function' });
      }
    }
  }

  // dynamic entries
  let bindNow = false, flags1 = 0;
  const dynSec = sections.find((s) => s.type === 6 && s.size > 0 && s.offset + s.size <= b.length);
  if (dynSec) {
    const ent = is64 ? 16 : 8;
    const strtab = sections[dynSec.link] || dynstr;
    for (let o = dynSec.offset; o + ent <= dynSec.offset + dynSec.size; o += ent) {
      const tag = is64 ? readU64Num(b, o, le) : u32(o);
      const val = is64 ? readU64Num(b, o + 8, le) : u32(o + 4);
      if (tag === 0) break;
      if (tag === 1 && strtab) {
        const lib = cstr(b, strtab.offset + val, 256);
        if (lib) libraries.push(lib);
      } else if (tag === 30) { if (val & 0x8) bindNow = true; }
      else if (tag === 0x6ffffffb) { flags1 = val; if (val & 0x1) bindNow = true; }
    }
  }

  // PLT symbol map (AArch64 little-endian 64-bit): match relocations to PLT stubs
  const pltMap = {};
  if (arch === 'AArch64' && is64 && le) {
    const relaPlt = sections.find((s) => s.name === '.rela.plt' && s.type === 4) || sections.find((s) => s.name === '.rela.dyn' && s.type === 4);
    const plt = sections.find((s) => s.name === '.plt' && s.size > 0);
    if (relaPlt && plt && dynsym && dynstr) {
      const gotToName = {};
      const nrel = Math.floor(relaPlt.size / 24);
      for (let i = 0; i < nrel; i++) {
        const o = relaPlt.offset + i * 24;
        const rOffset = readU64Num(b, o, le);
        const rInfo = readU64(b, o + 8, le);
        const symIdx = Number(rInfo >> 32n);
        const so = dynsym.offset + symIdx * 24;
        const nameOff = readU32(b, so, le);
        if (nameOff && dynstr.offset + nameOff < b.length) {
          const nm = cstr(b, dynstr.offset + nameOff, 256);
          if (nm) gotToName[rOffset] = nm;
        }
      }
      const bodyStart = plt.offset + 0x20;
      for (let p = bodyStart; p + 16 <= plt.offset + plt.size; p += 16) {
        const insn1 = readU32(b, p, true), insn2 = readU32(b, p + 4, true);
        if (((insn1 & 0x9f00001f) >>> 0) === 0x90000010 && ((insn2 & 0xffc003ff) >>> 0) === 0xf9400211) {
          const immlo = (insn1 >>> 29) & 3; const immhi = (insn1 >>> 5) & 0x7ffff;
          let imm = (immhi << 2) | immlo; if (imm & 0x100000) imm -= 0x200000;
          const page = ((plt.addr + (p - plt.offset)) & ~0xfff) + imm * 4096;
          const off = ((insn2 >>> 10) & 0xfff) * 8;
          const got = page + off;
          if (gotToName[got]) pltMap[plt.addr + (p - plt.offset)] = gotToName[got] + '@plt';
        }
      }
    }
  }

  // for symbols in plt, add names
  for (const [addrStr, nm] of Object.entries(pltMap)) {
    const addr = Number(addrStr);
    if (!symbols.some((s) => s.address === addr)) {
      symbols.push({ name: nm, address: addr, size: 0, type: 'FUNC', bind: 'LOCAL', section: '.plt', source: 'plt' });
    }
  }

  const interp = segments.find((s) => s.type === 'INTERP');
  let interpreter = null;
  if (interp) interpreter = cstr(b, interp.offset, 256);
  const gnuStack = segments.find((s) => s.type === 'GNU_STACK');
  const relro = segments.find((s) => s.type === 'GNU_RELRO');
  const hasCanary = symbols.some((s) => s.name === '__stack_chk_fail' || s.name === '__stack_chk_guard');
  const hasFortify = symbols.some((s) => /_chk$/.test(s.name) || s.name === '__fortify_fail');
  const pie = eType === 3 ? (interp || (flags1 & 0x08000000) ? 'enabled' : 'shared') : 'disabled';
  const nx = gnuStack ? ((gnuStack._raw.flags & 1) ? 'disabled' : 'enabled') : 'unknown';
  const relroState = relro ? (bindNow ? 'enabled (full)' : 'enabled (partial)') : 'disabled';

  functions.sort((a, c) => a.address - c.address);
  // add sizes for zero-size functions from neighbours
  for (let i = 0; i < functions.length; i++) {
    if (!functions[i].size) {
      const next = functions.slice(i + 1).find((f) => f.address > functions[i].address);
      const sec = execSections.find((s) => functions[i].address >= s.addr && functions[i].address < s.addr + s.size);
      const limit = sec ? sec.addr + sec.size : 0;
      functions[i].size = Math.max(4, Math.min(next ? next.address - functions[i].address : (limit ? limit - functions[i].address : 64), 8192));
    }
  }

  const bits = is64 ? 64 : 32;
  let typeLabel = ELF_TYPE[eType] || `type ${eType}`;
  if (eType === 3 && interpreter) typeLabel = 'PIE executable';
  else if (eType === 3) typeLabel = 'shared object';
  return {
    format: 'elf', formatLabel: `ELF${bits} · ${arch} · ${typeLabel}`,
    arch, bits, endian: le ? 'little' : 'big',
    entry, imageBase: null, interpreter, libraries: [...new Set(libraries)],
    sections: normalizedSections, segments: segments.map(({ _raw, ...s }) => s),
    symbols, functions, imports, exports, pltMap,
    mitigations: [
      { name: 'PIE', state: pie, detail: pie === 'disabled' ? 'Fixed load address (ET_EXEC)' : pie === 'shared' ? 'Shared object, position independent' : 'Position-independent executable' },
      { name: 'NX stack', state: nx, detail: gnuStack ? (nx === 'enabled' ? 'GNU_STACK is non-executable' : 'GNU_STACK is executable') : 'No GNU_STACK segment' },
      { name: 'RELRO', state: relroState, detail: relro ? (bindNow ? 'PT_GNU_RELRO + BIND_NOW' : 'PT_GNU_RELRO without BIND_NOW') : 'No PT_GNU_RELRO segment' },
      { name: 'Stack canary', state: hasCanary ? 'enabled' : 'not detected', detail: hasCanary ? '__stack_chk_fail imported' : 'No canary symbol in symbol tables' },
      { name: 'FORTIFY', state: hasFortify ? 'enabled' : 'not detected', detail: hasFortify ? '*_chk functions present' : 'No fortified wrappers found' },
      { name: 'Symbols', state: hasSymtab ? 'present' : 'stripped', detail: hasSymtab ? '.symtab retained' : 'No .symtab section' }
    ],
    _elfSections: sections,
    _vaddrToOffset: vaddrToOffset,
    _execSections: execSections
  };
}

const PE_MACHINE = {
  0x14c: 'x86', 0x8664: 'x86-64', 0x1c0: 'ARM', 0x1c4: 'ARMNT', 0xaa64: 'ARM64', 0x200: 'IA-64', 0x5032: 'RISC-V 32', 0x5064: 'RISC-V 64'
};
const PE_TYPE = { 0x10b: 'PE32', 0x20b: 'PE32+' };

export function parsePe(bytes) {
  const b = bytes;
  const peOff = readU32(b, 0x3c, true);
  const machine = readU16(b, peOff + 4, true);
  const numSections = readU16(b, peOff + 6, true);
  const timeDateStamp = readU32(b, peOff + 8, true);
  const sizeOfOptional = readU16(b, peOff + 20, true);
  const characteristics = readU16(b, peOff + 22, true);
  const opt = peOff + 24;
  const magic = readU16(b, opt, true);
  const is64 = magic === 0x20b;
  const arch = PE_MACHINE[machine] || `machine 0x${machine.toString(16)}`;
  const entryRva = readU32(b, opt + 16, true);
  const imageBase = is64 ? readU64Num(b, opt + 24, true) : readU32(b, opt + 28, true);
  const sectionAlignment = readU32(b, opt + 32, true);
  const fileAlignment = readU32(b, opt + 36, true);
  const sizeOfImage = readU32(b, opt + 56, true);
  const subsystem = readU16(b, opt + 68, true);
  const dllChar = readU16(b, opt + 70, true);
  const numDirs = readU32(b, is64 ? opt + 108 : opt + 92, true);
  const dirStart = opt + (is64 ? 112 : 96);
  const dirs = [];
  for (let i = 0; i < Math.min(numDirs, 16); i++) {
    dirs.push({ rva: readU32(b, dirStart + i * 8, true), size: readU32(b, dirStart + i * 8 + 4, true) });
  }
  const secStart = opt + sizeOfOptional;
  const sections = [];
  for (let i = 0; i < numSections; i++) {
    const o = secStart + i * 40;
    if (o + 40 > b.length) break;
    const nm = cstr(b, o, 8, 'latin1');
    const vsize = readU32(b, o + 8, true);
    const va = readU32(b, o + 12, true);
    const rawSize = readU32(b, o + 16, true);
    const rawPtr = readU32(b, o + 20, true);
    const ch = readU32(b, o + 36, true);
    let flags = '';
    if (ch & 0x20) flags += 'CODE ';
    if (ch & 0x40) flags += 'INIT_DATA ';
    if (ch & 0x80) flags += 'UNINIT_DATA ';
    if (ch & 0x20000000) flags += 'X ';
    if (ch & 0x40000000) flags += 'R ';
    if (ch & 0x80000000) flags += 'W ';
    sections.push({
      name: nm, type: ch & 0x20 ? 'CODE' : 'DATA', flags: flags.trim(), flagsText: flags.trim(),
      addr: imageBase + va, rva: va, vaddr: va, offset: rawPtr, size: rawSize, vsize,
      entropy: rawSize > 0 && rawPtr + rawSize <= b.length ? Math.round(entropy(b, rawPtr, rawPtr + rawSize) * 100) / 100 : null,
      _ch: ch, _rawSize: rawSize, _rawPtr: rawPtr
    });
  }
  const rvaToOffset = (rva) => {
    for (const s of sections) {
      if (rva >= s.rva && rva < s.rva + Math.max(s.vsize, s.size)) return s.offset + (rva - s.rva);
    }
    if (rva < (dirs[0]?.size || 0x1000)) return rva;
    return null;
  };
  const readCstrRva = (rva, max = 256) => {
    const o = rvaToOffset(rva);
    return o == null ? '' : cstr(b, o, max);
  };

  const imports = [];
  const impDir = dirs[1];
  if (impDir && impDir.rva) {
    let o = rvaToOffset(impDir.rva);
    if (o != null) {
      for (let k = 0; k < 256 && o + 20 <= b.length; k++, o += 20) {
        const oft = readU32(b, o, true), ts = readU32(b, o + 4, true), fwd = readU32(b, o + 8, true), nameRva = readU32(b, o + 12, true), ft = readU32(b, o + 16, true);
        if (!oft && !nameRva && !ft) break;
        const dll = readCstrRva(nameRva) || '(unnamed)';
        const thunkRva = oft || ft;
        let to = rvaToOffset(thunkRva);
        if (to == null) continue;
        for (let t = 0; t < 4096; t++) {
          let thunk, step = is64 ? 8 : 4;
          if (to + step > b.length) break;
          thunk = is64 ? readU64Num(b, to, true) : readU32(b, to, true);
          if (!thunk) break;
          if (is64 && thunk > Number.MAX_SAFE_INTEGER) { to += step; continue; }
          const ordBit = is64 ? 0x8000000000000000 : 0x80000000;
          if (is64 ? (readU64(b, to, true) & 0x8000000000000000n) : (thunk & 0x80000000)) {
            imports.push({ name: `ordinal_${is64 ? Number(readU64(b, to, true) & 0xffffn) : (thunk & 0xffff)}`, library: dll, kind: 'ordinal' });
          } else {
            const nameOff = rvaToOffset(thunk & (is64 ? 0x7fffffff : 0x7fffffff));
            if (nameOff != null) {
              const nm = cstr(b, nameOff + 2, 256);
              if (nm) imports.push({ name: nm, library: dll, kind: 'function', hint: readU16(b, nameOff, true) });
            }
          }
          to += step;
        }
      }
    }
  }

  const exports = [];
  const expDir = dirs[0];
  if (expDir && expDir.rva) {
    const eo = rvaToOffset(expDir.rva);
    if (eo != null && eo + 40 <= b.length) {
      const base = readU32(b, eo + 16, true);
      const numFuncs = readU32(b, eo + 20, true);
      const numNames = readU32(b, eo + 24, true);
      const funcsRva = readU32(b, eo + 28, true);
      const namesRva = readU32(b, eo + 32, true);
      const ordsRva = readU32(b, eo + 36, true);
      const fo = rvaToOffset(funcsRva), no = rvaToOffset(namesRva), oo = rvaToOffset(ordsRva);
      if (fo != null && no != null && oo != null) {
        for (let i = 0; i < Math.min(numNames, 1024); i++) {
          const nameRva = readU32(b, no + i * 4, true);
          const ord = readU16(b, oo + i * 2, true);
          if (ord >= numFuncs) continue;
          const frva = readU32(b, fo + ord * 4, true);
          const nm = readCstrRva(nameRva, 512);
          exports.push({ name: nm || `ordinal_${base + ord}`, address: imageBase + frva, rva: frva, kind: 'function' });
        }
      }
    }
  }

  const functions = [];
  const entryOff = rvaToOffset(entryRva);
  if (entryOff != null) functions.push({ name: 'entry', address: imageBase + entryRva, offset: entryOff, size: 512, source: 'entry' });
  for (const e of exports) {
    const off = rvaToOffset(e.rva);
    if (off != null && !functions.some((f) => f.address === e.address)) functions.push({ name: e.name, address: e.address, offset: off, size: 256, source: 'export' });
  }
  const symbols = [];
  for (const e of exports) symbols.push({ name: e.name, address: e.address, size: 0, type: 'FUNC', bind: 'GLOBAL', section: '(export)', source: 'export' });
  for (const imp of imports) symbols.push({ name: imp.name, address: 0, size: 0, type: 'FUNC', bind: 'GLOBAL', section: imp.library || 'import', source: 'import' });

  const dllNames = [...new Set(imports.map((i) => i.library).filter(Boolean))];
  const subsystemName = { 1: 'native', 2: 'GUI', 3: 'console', 10: 'EFI' }[subsystem] || String(subsystem || '—');
  return {
    format: 'pe', formatLabel: `${PE_TYPE[magic] || 'PE'} · ${arch} · ${subsystemName}`,
    arch, bits: is64 ? 64 : 32, endian: 'little',
    entry: imageBase + entryRva, imageBase, subsystem: subsystemName, timeDateStamp,
    sections, segments: [],
    symbols, functions, imports, exports, libraries: dllNames,
    mitigations: [
      { name: 'ASLR', state: dllChar & 0x40 ? 'enabled' : 'disabled', detail: 'DYNAMIC_BASE (0x40)' },
      { name: 'DEP / NX', state: dllChar & 0x100 ? 'enabled' : 'disabled', detail: 'NX_COMPAT (0x100)' },
      { name: 'CFG', state: dllChar & 0x4000 ? 'enabled' : 'not detected', detail: 'GUARD_CF (0x4000)' },
      { name: 'High entropy VA', state: dllChar & 0x20 ? 'enabled' : 'disabled', detail: 'HIGH_ENTROPY_VA (0x20)' },
      { name: 'Force integrity', state: dllChar & 0x80 ? 'enabled' : 'disabled', detail: 'FORCE_INTEGRITY (0x80)' },
      { name: 'Symbols', state: readU32(b, peOff + 12, true) ? 'present' : 'stripped', detail: readU32(b, peOff + 12, true) ? 'COFF symbol table present' : 'No COFF symbol table' }
    ],
    _rvaToOffset: rvaToOffset,
    _dirs: dirs
  };
}

const MACHO_CPU = { 0x0100000c: 'arm64', 0x01000007: 'x86-64', 7: 'x86', 12: 'ARM', 0x12: 'PowerPC', 0x01000012: 'PowerPC64' };
const MACHO_FILETYPE = { 1: 'object', 2: 'execute', 6: 'dylib', 8: 'bundle', 10: 'dSYM', 11: 'kext' };

export function parseMacho(bytes) {
  const b = bytes;
  const le = b[0] === 0xcf || b[0] === 0xce;
  const u32 = (o) => readU32(b, o, le);
  const u64 = (o) => readU64Num(b, o, le);
  const beMagic = readU32(b, 0, false);
  if (beMagic === 0xcafebabe) {
    const n = readU32(b, 4, false);
    const slices = [];
    for (let i = 0; i < n && 8 + i * 20 + 20 <= b.length; i++) {
      const o = 8 + i * 20;
      const cpu = readU32(b, o, false), sub = readU32(b, o + 4, false), off = readU32(b, o + 8, false), size = readU32(b, o + 12, false);
      slices.push({ cputype: cpu, cpusubtype: sub, offset: off, size, arch: MACHO_CPU[cpu] || `cpu 0x${cpu.toString(16)}` });
    }
    // parse first slice for detail
    const first = slices[0];
    const inner = first && first.offset + first.size <= b.length ? parseMacho(b.subarray(first.offset, first.offset + first.size)) : null;
    return {
      ...(inner || {}), format: 'macho', formatLabel: `Mach-O universal · ${slices.map((s) => s.arch).join(', ')}`,
      slices, limitations: ['Universal binary: details shown for the first slice.'],
      sections: inner?.sections || [], symbols: inner?.symbols || [], functions: inner?.functions || [], imports: inner?.imports || [], libraries: inner?.libraries || [],
      mitigations: inner?.mitigations || []
    };
  }
  if (b.length < 28) throw new Error('Truncated Mach-O header');
  const is64 = (le ? readU32(b, 0, true) : beMagic) === 0xfeedfacf;
  const leCheck = le;
  // use explicit endianness determined by magic bytes
  const e = leCheck;
  const u32x = (o) => readU32(b, o, e);
  const u64x = (o) => readU64Num(b, o, e);
  const magic = readU32(b, 0, false);
  const cpu = u32x(4);
  const filetype = u32x(12);
  const ncmds = u32x(16);
  const sizeofcmds = u32x(20);
  const flags = u32x(24);
  const arch = MACHO_CPU[cpu] || `cpu 0x${cpu.toString(16)}`;
  const headerSize = is64 ? 32 : 28;
  let cp = headerSize;
  const sections = [];
  const segments = [];
  const libraries = [];
  const symbols = [];
  const functions = [];
  const imports = [];
  const exports = [];
  let entry = null, symtab = null, uuid = null, codeSig = false, hasMain = false, platform = null;

  for (let i = 0; i < ncmds && cp + 8 <= b.length; i++) {
    const cmd = u32x(cp), cmdsize = u32x(cp + 4);
    if (cmdsize < 8 || cp + cmdsize > b.length) break;
    if (is64 && cmd === 0x19) {
      const segname = cstr(b, cp + 8, 16);
      const vmaddr = u64x(cp + 24), vmsize = u64x(cp + 32), fileoff = u64x(cp + 40), filesize = u64x(cp + 48);
      const maxprot = readI32(b, cp + 56, e), initprot = readI32(b, cp + 60, e), nsects = u32x(cp + 64), segflags = u32x(cp + 68);
      segments.push({ name: segname, offset: fileoff, size: filesize, vaddr: vmaddr, memsz: vmsize, flags: protStr(initprot) });
      let sp = cp + 72;
      for (let s = 0; s < nsects && sp + 80 <= cp + cmdsize; s++, sp += 80) {
        const sectname = cstr(b, sp, 16), sgname = cstr(b, sp + 16, 16);
        const addr = u64x(sp + 32), size = u64x(sp + 40), offset = u32x(sp + 48), sflags = u32x(sp + 64);
        sections.push({
          name: `${sgname}.${sectname}`, type: (sflags & 0xff) === 0x0 ? 'code' : 'data', flags: secFlags(sflags), flagsText: secFlags(sflags),
          addr, offset, size, entropy: size > 0 && offset + size <= b.length ? Math.round(entropy(b, offset, offset + size) * 100) / 100 : null
        });
      }
    } else if (cmd === 0x19 && !is64) {
      // ignore 32-bit segments for brevity
    } else if (cmd === 0x2) {
      symtab = { symoff: u32x(cp + 8), nsyms: u32x(cp + 12), stroff: u32x(cp + 16), strsize: u32x(cp + 20) };
    } else if (cmd === 0xc || cmd === 0x80000018 || cmd === 0x8000001f) {
      const nameOff = u32x(cp + 8);
      const nm = cstr(b, cp + nameOff, 256);
      if (nm) libraries.push(nm);
    } else if (cmd === 0x80000028) {
      const entryoff = u64x(cp + 8);
      const textSeg = segments.find((sg) => sg.name === '__TEXT');
      entry = (textSeg ? textSeg.vaddr : 0) + entryoff;
      hasMain = true;
    } else if (cmd === 0x28) { // LC_MAIN on some
      entry = null;
    } else if (cmd === 0x1b) {
      uuid = Array.from(b.subarray(cp + 8, cp + 24)).map((x) => x.toString(16).padStart(2, '0')).join('');
    } else if (cmd === 0x1d) {
      codeSig = true;
    } else if (cmd === 0x32) {
      platform = u32x(cp + 8);
    } else if (cmd === 0x26) {
      // LC_FUNCTION_STARTS: skip decoding; symbols suffice
    }
    cp += cmdsize;
  }

  const textSec = sections.find((s) => s.name === '__TEXT.__text');
  const vaddrToOffset = (addr) => {
    for (const s of sections) if (addr >= s.addr && addr < s.addr + s.size) return s.offset + (addr - s.addr);
    return null;
  };
  if (symtab && symtab.stroff + symtab.strsize <= b.length) {
    const ent = is64 ? 16 : 12;
    for (let i = 0; i < symtab.nsyms; i++) {
      const o = symtab.symoff + i * ent;
      if (o + ent > b.length) break;
      const strx = u32x(o), ntype = b[o + 4], nsect = b[o + 5], nvalue = is64 ? u64x(o + 8) : u32x(o + 8);
      if (strx === 0) continue;
      const name = cstr(b, symtab.stroff + strx, 512);
      if (!name || (ntype & 0xe0)) continue;
      const sectName = nsect > 0 ? sections[nsect - 1]?.name : 'UND';
      const isDef = (ntype & 0x0e) === 0x0e;
      symbols.push({ name, address: nvalue, size: 0, type: isDef && sectName?.includes('__text') ? 'FUNC' : 'DATA', bind: (ntype & 0x01) ? 'GLOBAL' : 'LOCAL', section: sectName || 'UND', source: 'symtab' });
      if (!isDef) imports.push({ name, library: null, kind: 'symbol', source: 'dynsym' });
      else if (sectName?.includes('__text')) functions.push({ name, address: nvalue, size: 0, source: 'symtab' });
    }
  }
  if (!entry) {
    // fallback: start symbol or entry in LC_UNIXTHREAD not parsed
    const start = functions.find((f) => /^_?start$|^_?main$/.test(f.name));
    entry = start ? start.address : null;
  }
  functions.sort((a, c) => a.address - c.address);
  for (let i = 0; i < functions.length; i++) {
    if (!functions[i].size) {
      const next = functions.slice(i + 1).find((f) => f.address > functions[i].address);
      const lim = textSec ? textSec.addr + textSec.size : 0;
      functions[i].size = Math.max(4, Math.min(next ? next.address - functions[i].address : (lim ? lim - functions[i].address : 64), 8192));
    }
  }
  const pie = (flags & 0x200000) ? 'enabled' : 'disabled';
  const nx = 'enabled';
  return {
    format: 'macho', formatLabel: `Mach-O ${is64 ? '64' : '32'} · ${arch} · ${MACHO_FILETYPE[filetype] || 'file'}`,
    arch, bits: is64 ? 64 : 32, endian: e ? 'little' : 'big', entry, uuid, platform,
    libraries: [...new Set(libraries)], sections: sections.filter((s) => s.type !== 'code' || true), segments,
    symbols, functions, imports, exports,
    mitigations: [
      { name: 'PIE', state: pie, detail: 'MH_PIE flag' },
      { name: 'NX stack', state: nx, detail: 'No executable stack segment observed' },
      { name: 'Code signature', state: codeSig ? 'present' : 'not detected', detail: codeSig ? 'LC_CODE_SIGNATURE' : 'No LC_CODE_SIGNATURE' },
      { name: 'Symbols', state: symbols.length ? 'present' : 'stripped', detail: symbols.length ? 'LC_SYMTAB retained' : 'No symbols' }
    ],
    _vaddrToOffset: vaddrToOffset,
    _textSec: textSec
  };
}

function protStr(p) {
  let s = '';
  if (p & 1) s += 'R'; if (p & 2) s += 'W'; if (p & 4) s += 'X';
  return s;
}
function secFlags(f) {
  const t = f & 0xff;
  let s = t === 0 ? '' : `type=${t} `;
  if (f & 0x80000000) s += 'PURE '; if (f & 0x40000000) s += 'NO_DEAD '; if (f & 0x00000400) s += 'NORELOC ';
  return s.trim() || '—';
}

export function parseZip(bytes) {
  const b = bytes;
  let eocd = -1;
  const start = Math.max(0, b.length - 65557);
  for (let i = b.length - 22; i >= start; i--) {
    if (b[i] === 0x50 && b[i + 1] === 0x4b && b[i + 2] === 0x05 && b[i + 3] === 0x06) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error('ZIP end-of-central-directory record not found');
  const entriesTotal = readU16(b, eocd + 10, true);
  const cdSize = readU32(b, eocd + 12, true);
  const cdOffset = readU32(b, eocd + 16, true);
  const members = [];
  let o = cdOffset;
  let zip64 = false;
  for (let i = 0; i < entriesTotal; i++) {
    if (o + 46 > b.length || readU32(b, o, true) !== 0x02014b50) break;
    const flags = readU16(b, o + 8, true);
    const method = readU16(b, o + 10, true);
    const modTime = readU16(b, o + 12, true);
    const modDate = readU16(b, o + 14, true);
    const crc = readU32(b, o + 16, true);
    let compSize = readU32(b, o + 20, true);
    let size = readU32(b, o + 24, true);
    const nameLen = readU16(b, o + 28, true);
    const extraLen = readU16(b, o + 30, true);
    const commentLen = readU16(b, o + 32, true);
    const localOff = readU32(b, o + 42, true);
    const nameBytes = b.subarray(o + 46, o + 46 + nameLen);
    const name = flags & 0x800 ? decodeBytes(nameBytes) : decodeBytes(nameBytes, 'latin1');
    if (compSize === 0xffffffff || size === 0xffffffff || localOff === 0xffffffff) zip64 = true;
    let dataOffset = null;
    if (localOff + 30 <= b.length && readU32(b, localOff, true) === 0x04034b50) {
      const lnLen = readU16(b, localOff + 26, true), leLen = readU16(b, localOff + 28, true);
      dataOffset = localOff + 30 + lnLen + leLen;
    }
    members.push({
      name, method, methodLabel: { 0: 'stored', 8: 'deflate', 12: 'bzip2', 14: 'lzma', 93: 'zstd' }[method] || `method ${method}`,
      flags, encrypted: !!(flags & 1), crc32: crc.toString(16).padStart(8, '0'),
      compSize, size, offset: localOff, dataOffset, modTime, modDate, isDir: name.endsWith('/')
    });
    o += 46 + nameLen + extraLen + commentLen;
  }
  const names = members.map((m) => m.name);
  const has = (re) => names.some((n) => re.test(n));
  let kind = 'zip';
  if (has(/^AndroidManifest\.xml$/i) || has(/^classes\d*\.dex$/i)) kind = 'apk';
  else if (has(/^META-INF\/MANIFEST\.MF$/i) || has(/\.class$/i)) kind = 'jar';
  else if (has(/^WEB-INF\//)) kind = 'war';
  else if (has(/^[^/]+\/AndroidManifest\.xml$/)) kind = 'jar';
  const families = {};
  for (const m of members) {
    const head = m.name.includes('/') ? m.name.split('/').slice(0, 2).join('/') : m.name;
    families[head] = (families[head] || 0) + 1;
  }
  const abis = [...new Set(members.filter((m) => m.name.startsWith('lib/')).map((m) => m.name.split('/')[1]).filter(Boolean))];
  return {
    format: 'zip', formatLabel: `${kind.toUpperCase()} archive · ${members.length} entries`,
    kind, members, abis, families, zip64,
    sections: [], segments: [], symbols: [], functions: [], imports: [], exports: [], libraries: [],
    mitigations: [{ name: 'Signed entries', state: has(/^META-INF\/.*\.(RSA|DSA|EC|SF)$/i) ? 'present' : 'not detected', detail: 'Signature files inside archive are listed, not verified' }],
    limitations: zip64 ? ['ZIP64 sizes present; large entry sizes may be displayed as placeholders.'] : []
  };
}

export async function extractZipMember(bytes, member) {
  if (!member || member.encrypted) return { error: 'Member is encrypted or unavailable' };
  if (member.dataOffset == null || member.dataOffset + member.compSize > bytes.length) return { error: 'Member data is outside the file bounds' };
  const raw = bytes.subarray(member.dataOffset, member.dataOffset + member.compSize);
  if (member.method === 0) return { bytes: raw };
  if (member.method === 8) {
    try {
      if (typeof DecompressionStream === 'undefined') return { error: 'This browser cannot inflate deflate entries' };
      const ds = new DecompressionStream('deflate-raw');
      const writer = ds.writable.getWriter();
      writer.write(raw); writer.close();
      const buf = await new Response(ds.readable).arrayBuffer();
      return { bytes: new Uint8Array(buf) };
    } catch (e) {
      return { error: 'Inflate failed: ' + e.message };
    }
  }
  return { error: `Compression method ${member.method} (${member.methodLabel}) is not supported in the browser` };
}

export function parseWasm(bytes) {
  const b = bytes;
  if (!(b[0] === 0 && b[1] === 0x61 && b[2] === 0x73 && b[3] === 0x6d)) throw new Error('Not a WebAssembly module');
  const version = readU32(b, 4, true);
  const state = { pos: 8 };
  const sections = [];
  const imports = [];
  const exports = [];
  const types = [];
  let funcCount = 0, memory = null, start = null, globals = 0, dataSegments = 0, tableCount = 0;
  const kindNames = { 0: 'func', 1: 'table', 2: 'memory', 3: 'global' };
  const readName = () => {
    const n = uleb(b, state);
    const s = decodeBytes(b.subarray(state.pos, state.pos + n));
    state.pos += n;
    return s;
  };
  const valTypes = { 0x7f: 'i32', 0x7e: 'i64', 0x7d: 'f32', 0x7c: 'f64', 0x7b: 'v128', 0x70: 'funcref', 0x6f: 'externref' };
  while (state.pos < b.length) {
    const id = b[state.pos++];
    const size = uleb(b, state);
    const secStart = state.pos;
    const secEnd = Math.min(b.length, secStart + size);
    let name = { 0: 'custom', 1: 'type', 2: 'import', 3: 'function', 4: 'table', 5: 'memory', 6: 'global', 7: 'export', 8: 'start', 9: 'element', 10: 'code', 11: 'data', 12: 'datacount' }[id] || `section_${id}`;
    let count = 0;
    try {
      if (id === 0) { name = `custom:${readName()}`; count = 0; state.pos = secEnd; }
      else if (id === 1) {
        count = uleb(b, state);
        for (let i = 0; i < count; i++) {
          const form = b[state.pos++];
          const np = uleb(b, state); const params = []; for (let j = 0; j < np; j++) params.push(valTypes[b[state.pos++]] || '?');
          const nr = uleb(b, state); const results = []; for (let j = 0; j < nr; j++) results.push(valTypes[b[state.pos++]] || '?');
          types.push({ params, results, form });
        }
      } else if (id === 2) {
        count = uleb(b, state);
        for (let i = 0; i < count; i++) {
          const module = readName(), field = readName(), kind = b[state.pos++];
          let desc = kindNames[kind] || String(kind);
          if (kind === 0) desc += ` type ${uleb(b, state)}`;
          else if (kind === 1) { const elem = valTypes[b[state.pos++]] || '?'; const flags = b[state.pos++]; state.pos--; uleb(b, state); if (flags & 1) { uleb(b, state); } desc += ` ${elem}`; }
          else if (kind === 2) { const fl = b[state.pos++]; const min = uleb(b, state); let max = null; if (fl & 1) max = uleb(b, state); desc = `memory min ${min}${max != null ? ' max ' + max : ''}`; }
          else if (kind === 3) { desc += ` ${valTypes[b[state.pos++]] || '?'} ${b[state.pos++] ? 'mut' : 'const'}`; }
          imports.push({ name: `${module}.${field}`, module, field, kind: kindNames[kind] || String(kind), desc });
        }
      } else if (id === 3) {
        count = uleb(b, state); funcCount = count;
      } else if (id === 4) {
        count = uleb(b, state); tableCount = count;
      } else if (id === 5) {
        count = uleb(b, state);
        if (count) {
          const fl = b[state.pos++]; const min = uleb(b, state); let max = null; if (fl & 1) max = uleb(b, state);
          memory = { min, max, flags: fl };
        }
      } else if (id === 6) {
        count = uleb(b, state); globals = count;
        for (let i = 0; i < count; i++) { state.pos += 2; }
      } else if (id === 7) {
        count = uleb(b, state);
        for (let i = 0; i < count; i++) {
          const nm = readName(), kind = b[state.pos++], idx = uleb(b, state);
          exports.push({ name: nm, kind: kindNames[kind] || String(kind), index: idx });
        }
      } else if (id === 8) {
        count = 1; start = uleb(b, state);
      } else if (id === 10) {
        count = uleb(b, state);
      } else if (id === 11) {
        count = uleb(b, state);
      } else {
        count = 0;
      }
    } catch (e) {
      // keep parsing other sections
    }
    sections.push({ name, id, offset: secStart, size, count });
    state.pos = secEnd;
  }
  return {
    format: 'wasm', formatLabel: `WebAssembly ${version === 1 ? 'MVP' : 'v' + version} · ${funcCount} functions · ${exports.length} exports`,
    arch: 'wasm', bits: 32, endian: 'little', entry: start, version,
    sections: sections.map((s) => ({ name: s.name, type: 'wasm', flags: '', flagsText: '', addr: null, offset: s.offset, size: s.size, entropy: Math.round(entropy(b, s.offset, Math.min(b.length, s.offset + s.size)) * 100) / 100 })),
    segments: [], symbols: [], functions: [], libraries: [],
    imports, exports: exports.map((e) => ({ ...e, address: e.index, kind: e.kind })),
    wasm: { sections, imports, exports, types, memory, start, funcCount, globals, dataSegments, tableCount },
    mitigations: [{ name: 'Memory model', state: 'enabled', detail: 'Linear memory with bounds checks (structured control flow)' }]
  };
}

export function parseSimpleContainer(format, bytes) {
  const b = bytes;
  if (format === 'pdf') {
    const text = decodeBytes(b.subarray(0, Math.min(b.length, 200000)));
    const version = (text.match(/%PDF-(\d\.\d)/) || [])[1] || '?';
    const hints = [];
    if (/\/JavaScript|\/JS\b/.test(text)) hints.push('Embedded JavaScript');
    if (/\/Launch\b/.test(text)) hints.push('Launch action');
    if (/\/OpenAction\b/.test(text)) hints.push('OpenAction');
    if (/\/EmbeddedFile\b/.test(text)) hints.push('Embedded file');
    if (/\/Encrypt\b/.test(text)) hints.push('Encrypted');
    return { format, formatLabel: `PDF ${version}`, sections: [], segments: [], symbols: [], functions: [], imports: [], exports: [], libraries: [], pdf: { version, hints } };
  }
  if (format === 'png') {
    const width = readU32(b, 16, false), height = readU32(b, 20, false);
    let o = 8; const chunks = [];
    while (o + 12 <= b.length && chunks.length < 64) {
      const len = readU32(b, o, false), type = decodeBytes(b.subarray(o + 4, o + 8));
      if (!/^[A-Za-z]{4}$/.test(type)) break;
      chunks.push({ type, length: len, offset: o });
      o += 12 + len;
      if (type === 'IEND') break;
    }
    return { format, formatLabel: `PNG · ${width}×${height}`, sections: [], symbols: [], functions: [], imports: [], exports: [], libraries: [], png: { width, height, chunks } };
  }
  if (format === 'jpeg' || format === 'gif') {
    return { format, formatLabel: format.toUpperCase(), sections: [], symbols: [], functions: [], imports: [], exports: [], libraries: [] };
  }
  if (format === 'gzip') {
    const mtime = readU32(b, 4, true);
    return { format, formatLabel: `GZIP compressed · ${new Date(mtime * 1000).toISOString ? new Date(mtime * 1000).toISOString() : ''}`, sections: [], symbols: [], functions: [], imports: [], exports: [], libraries: [] };
  }
  if (format === 'class') {
    const minor = readU16(b, 4, false), major = readU16(b, 6, false);
    const cpCount = readU16(b, 8, false);
    return { format, formatLabel: `Java class · version ${major}.${minor} · ${cpCount} constant-pool entries`, sections: [], symbols: [], functions: [], imports: [], exports: [], libraries: [], javaClass: { major, minor, cpCount } };
  }
  if (format === 'dex') {
    const version = decodeBytes(b.subarray(4, 7));
    return { format, formatLabel: `DEX ${version} · Dalvik executable`, sections: [], symbols: [], functions: [], imports: [], exports: [], libraries: [], dex: { version } };
  }
  return { format, formatLabel: FORMAT_LABELS[format] || format, sections: [], symbols: [], functions: [], imports: [], exports: [], libraries: [] };
}

// Android binary XML (AXML) keeps every manifest string — permissions, package,
// activity names — in a ResStringPool chunk. Decode that pool directly so real
// APK manifests are readable even though they are binary, not UTF-8 text.
export function extractAndroidXmlStrings(bytes) {
  const out = [];
  if (!bytes || bytes.length < 8) return out;
  const xmlType = readU16(bytes, 0, true);
  if (xmlType !== 0x0003) return out;
  const xmlHeader = readU16(bytes, 2, true);
  let off = xmlHeader;
  const end = Math.min(bytes.length, readU32(bytes, 4, true));
  while (off + 28 <= end) {
    const type = readU16(bytes, off, true);
    const headerSize = readU16(bytes, off + 2, true);
    const chunkSize = readU32(bytes, off + 4, true);
    if (chunkSize < 8 || off + chunkSize > end) break;
    if (type === 0x0001) {
      const stringCount = readU32(bytes, off + 8, true);
      const flags = readU32(bytes, off + 16, true);
      const stringsStart = readU32(bytes, off + 20, true);
      const utf8 = (flags & 0x100) !== 0;
      const offsetsBase = off + headerSize;
      const dataBase = off + stringsStart;
      for (let i = 0; i < stringCount; i++) {
        const so = readU32(bytes, offsetsBase + i * 4, true);
        let p = dataBase + so;
        if (p < 0 || p >= off + chunkSize) continue;
        try {
          if (utf8) {
            let u16len = bytes[p++];
            if (u16len & 0x80) u16len = ((u16len & 0x7f) << 8) | bytes[p++];
            let byteLen = bytes[p++];
            if (byteLen & 0x80) byteLen = ((byteLen & 0x7f) << 8) | bytes[p++];
            if (byteLen < 0 || p + byteLen > bytes.length) continue;
            out.push(decodeBytes(bytes.subarray(p, p + byteLen)));
          } else {
            let len = readU16(bytes, p, true); p += 2;
            if (len & 0x8000) { len = ((len & 0x7fff) << 16) | readU16(bytes, p, true); p += 2; }
            if (len < 0 || p + len * 2 > bytes.length) continue;
            let s = '';
            for (let j = 0; j < len; j++) s += String.fromCharCode(readU16(bytes, p + j * 2, true));
            out.push(s);
          }
        } catch { /* skip malformed entry */ }
      }
      break;
    }
    off += chunkSize;
  }
  return out;
}
