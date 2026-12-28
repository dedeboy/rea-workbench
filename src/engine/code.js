import { readU32, readU64Num, hex, padHex, decodeBytes } from './util.js';

/* ------------------------------------------------------------------ */
/* AArch64 decoder (integer/common subset, enough for ELF analysis)    */
/* ------------------------------------------------------------------ */

const CC = ['eq', 'ne', 'cs', 'cc', 'mi', 'pl', 'vs', 'vc', 'hi', 'ls', 'ge', 'lt', 'gt', 'le', 'al', 'nv'];
const CC_INV = { eq: 'ne', ne: 'eq', cs: 'cc', cc: 'cs', mi: 'pl', pl: 'mi', vs: 'vc', vc: 'vs', hi: 'ls', ls: 'hi', ge: 'lt', lt: 'ge', gt: 'le', le: 'gt', al: 'nv', nv: 'al' };
const SHIFT_NAMES = ['lsl', 'lsr', 'asr', 'ror'];
const EXTEND_NAMES = ['uxtb', 'uxth', 'uxtw', 'uxtx', 'sxtb', 'sxth', 'sxtw', 'sxtx'];
const HINTS = {
  0xd503201f: 'nop', 0xd503233f: 'paciasp', 0xd50323bf: 'autiasp', 0xd503237f: 'pacibsp', 0xd50323ff: 'autibsp',
  0xd503245f: 'bti', 0xd503241f: 'bti', 0xd503243f: 'bti', 0xd503249f: 'bti', 0xd503203f: 'yield', 0xd503205f: 'wfe',
  0xd503207f: 'wfi', 0xd503209f: 'sev', 0xd50320bf: 'sevl', 0xd503223f: 'paciaz'
};

function sx(v, bits) {
  const m = 1n << BigInt(bits - 1);
  let x = BigInt(v) & ((1n << BigInt(bits)) - 1n);
  if (x & m) x -= 1n << BigInt(bits);
  return Number(x);
}
function regName(n, bits, sp = false) {
  if (n === 31) return sp ? (bits === 64 ? 'sp' : 'wsp') : (bits === 64 ? 'xzr' : 'wzr');
  return (bits === 64 ? 'x' : 'w') + n;
}
function decodeBitMasks(N, imms, immr, sf) {
  const combined = (N << 6) | ((~imms) & 0x3f);
  let len = 0;
  for (let i = 6; i >= 0; i--) if ((combined >> i) & 1) { len = i; break; }
  if (len < 1) return null;
  const esize = 1 << len;
  const levels = esize - 1;
  const S = imms & levels;
  const R = immr & levels;
  if (S === levels) return null;
  const datasize = sf ? 64 : 32;
  if (len > (sf ? 6 : 5)) return null;
  // build element: S+1 ones in esize, rotated right by R
  let elem = 0n;
  const mask = (1n << BigInt(esize)) - 1n;
  for (let i = 0; i <= S; i++) elem |= 1n << BigInt(i);
  let rotated = 0n;
  for (let i = 0; i < esize; i++) {
    const src = (i + R) % esize;
    if ((elem >> BigInt(src)) & 1n) rotated |= 1n << BigInt(i);
  }
  let result = 0n;
  for (let off = 0; off < datasize; off += esize) result |= rotated << BigInt(off);
  result &= (1n << BigInt(datasize)) - 1n;
  return result;
}

function m32(word, mask, value) {
  return ((word & mask) >>> 0) === (value >>> 0);
}
export function decodeAArch64(word, pc, ctx = {}) {
  word = word >>> 0;
  const pcNum = Number(pc);
  const sf = (word >>> 31) & 1;
  const bits = sf ? 64 : 32;

  if (HINTS[word] !== undefined) {
    let mn = HINTS[word];
    if (mn === 'bti') {
      const op = (word >>> 5) & 7;
      return { mnemonic: 'bti', operands: op === 2 ? 'c' : op === 3 ? 'jc' : op === 4 ? 'j' : '', size: 4 };
    }
    return { mnemonic: mn, operands: '', size: 4 };
  }
  // PAC/AUT with explicit registers, ret
  if (m32(word, 0xfffff01f, 0xd503201f)) {
    const hint = (word >>> 5) & 0x7f;
    return { mnemonic: 'hint', operands: `#${hint}`, size: 4 };
  }
  if (m32(word, 0xfffffc1f, 0xd65f0000)) {
    const rn = (word >>> 5) & 31;
    return { mnemonic: 'ret', operands: rn === 30 ? '' : regName(rn, 64), size: 4 };
  }
  if (m32(word, 0xfffffc1f, 0xd61f0000)) { const rn = (word >>> 5) & 31; return { mnemonic: 'br', operands: regName(rn, 64), size: 4 }; }
  if (m32(word, 0xfffffc1f, 0xd63f0000)) { const rn = (word >>> 5) & 31; return { mnemonic: 'blr', operands: regName(rn, 64), size: 4 }; }
  if (word === 0xd69f03e0) return { mnemonic: 'eret', operands: '', size: 4 };
  if (m32(word, 0xffe0001f, 0xd4000001)) return { mnemonic: 'svc', operands: `#${(word >>> 5) & 0xffff}`, size: 4 };

  // B / BL
  if (m32(word, 0xfc000000, 0x14000000)) {
    const imm = sx(word & 0x3ffffff, 26) * 4;
    return { mnemonic: 'b', operands: hex(pcNum + imm), target: pcNum + imm, size: 4, branch: true };
  }
  if (m32(word, 0xfc000000, 0x94000000)) {
    const imm = sx(word & 0x3ffffff, 26) * 4;
    return { mnemonic: 'bl', operands: hex(pcNum + imm), target: pcNum + imm, size: 4, branch: true, call: true };
  }
  // B.cond
  if ((word & 0xff000010) === 0x54000000) {
    const imm = sx((word >>> 5) & 0x7ffff, 19) * 4;
    const cc = CC[word & 0xf];
    return { mnemonic: 'b.' + cc, operands: hex(pcNum + imm), target: pcNum + imm, size: 4, branch: true, cond: cc };
  }
  // CBZ / CBNZ
  if ((word & 0x7e000000) === 0x34000000) {
    const imm = sx((word >>> 5) & 0x7ffff, 19) * 4;
    const op = (word >>> 24) & 1;
    const rt = word & 31;
    return { mnemonic: op ? 'cbnz' : 'cbz', operands: `${regName(rt, bits)}, ${hex(pcNum + imm)}`, target: pcNum + imm, size: 4, branch: true, cond: op ? 'nz' : 'z', reg: rt, bits };
  }
  // TBZ / TBNZ
  if ((word & 0x7e000000) === 0x36000000) {
    const imm = sx((word >>> 5) & 0x3fff, 14) * 4;
    const op = (word >>> 24) & 1;
    const b5 = (word >>> 31) & 1;
    const b40 = (word >>> 19) & 0x1f;
    const bit = (b5 << 5) | b40;
    const rt = word & 31;
    return { mnemonic: op ? 'tbnz' : 'tbz', operands: `${regName(rt, bits)}, #${bit}, ${hex(pcNum + imm)}`, target: pcNum + imm, size: 4, branch: true };
  }
  // ADR / ADRP
  if (m32(word, 0x9f000000, 0x10000000) || m32(word, 0x9f000000, 0x90000000)) {
    const op = (word >>> 31) & 1;
    const immlo = (word >>> 29) & 3;
    const immhi = (word >>> 5) & 0x7ffff;
    const imm = sx((immhi << 2) | immlo, 21);
    const rd = word & 31;
    const target = op ? ((pcNum & ~0xfff) + imm * 4096) : (pcNum + imm);
    return { mnemonic: op ? 'adrp' : 'adr', operands: `${regName(rd, 64)}, ${hex(target)}`, size: 4, adrp: op ? target : null, rd, resolved: target };
  }
  // ADD/ADDS/SUB/SUBS immediate
  if ((word & 0x1f000000) === 0x11000000) {
    const op = (word >>> 30) & 1, S = (word >>> 29) & 1;
    const shift = (word >>> 22) & 3, imm = (word >>> 10) & 0xfff;
    const rn = (word >>> 5) & 31, rd = word & 31;
    const val = shift === 1 ? imm << 12 : imm;
    const base = op ? (S ? 'subs' : 'sub') : (S ? 'adds' : 'add');
    if (S && rd === 31) {
      return { mnemonic: op ? 'cmp' : 'cmn', operands: `${regName(rn, bits, sf)}, #0x${val.toString(16)}`, size: 4, op: base, imm: val, rn, rd, bits, flags: true, immediate: true };
    }
    return { mnemonic: base, operands: `${regName(rd, bits, !S && rd === 31)}, ${regName(rn, bits, true)}, #0x${val.toString(16)}`, size: 4, op: base, imm: val, rn, rd, bits, flags: !!(S || op), immediate: true };
  }
  // ADD/SUB shifted register
  if ((word & 0x1f200000) === 0x0b000000) {
    const op = (word >>> 30) & 1, S = (word >>> 29) & 1;
    const shift = (word >>> 22) & 3, imm6 = (word >>> 10) & 63;
    const rm = (word >>> 16) & 31, rn = (word >>> 5) & 31, rd = word & 31;
    const base = op ? (S ? 'subs' : 'sub') : (S ? 'adds' : 'add');
    let ops = `${regName(rd, bits, !S && rd === 31)}, ${regName(rn, bits, S && rn === 31)}, ${regName(rm, bits)}`;
    if (shift || imm6) ops += `, ${SHIFT_NAMES[shift].toUpperCase()} #${imm6}`;
    if (S && rd === 31) {
      let cop = `${regName(rn, bits, sf)}, ${regName(rm, bits)}`;
      if (shift || imm6) cop += `, ${SHIFT_NAMES[shift].toUpperCase()} #${imm6}`;
      return { mnemonic: op ? 'cmp' : 'cmn', operands: cop, size: 4, op: base, rm, rn, rd, bits, shift: { type: SHIFT_NAMES[shift], amount: imm6 }, register: true, flags: true };
    }
    return { mnemonic: base, operands: ops, size: 4, op: base, rm, rn, rd, bits, shift: { type: SHIFT_NAMES[shift], amount: imm6 }, register: true, flags: !!(S || op) };
  }
  // ADD/SUB extended register
  if ((word & 0x1f200000) === 0x0b200000) {
    const op = (word >>> 30) & 1, S = (word >>> 29) & 1;
    const option = (word >>> 13) & 7, imm3 = (word >>> 10) & 7;
    const rm = (word >>> 16) & 31, rn = (word >>> 5) & 31, rd = word & 31;
    const base = op ? (S ? 'subs' : 'sub') : (S ? 'adds' : 'add');
    let ops = `${regName(rd, bits, !S && rd === 31)}, ${regName(rn, bits, S && rn === 31)}, ${regName(rm, (option & 3) === 3 ? 64 : 32)}, ${EXTEND_NAMES[option].toUpperCase()}`;
    if (imm3) ops += ` #${imm3}`;
    if (S && rd === 31) {
      let cop = `${regName(rn, bits, sf)}, ${regName(rm, (option & 3) === 3 ? 64 : 32)}, ${EXTEND_NAMES[option].toUpperCase()}`;
      if (imm3) cop += ` #${imm3}`;
      return { mnemonic: op ? 'cmp' : 'cmn', operands: cop, size: 4, op: base, rm, rn, rd, bits, extend: EXTEND_NAMES[option], imm: imm3, register: true, flags: true };
    }
    return { mnemonic: base, operands: ops, size: 4, op: base, rm, rn, rd, bits, extend: EXTEND_NAMES[option], imm: imm3, register: true, flags: !!(S || op) };
  }
  // Logical shifted register
  if ((word & 0x1f000000) === 0x0a000000) {
    const opc = (word >>> 29) & 3;
    const shift = (word >>> 22) & 3, N = (word >>> 21) & 1, imm6 = (word >>> 10) & 63;
    const rm = (word >>> 16) & 31, rn = (word >>> 5) & 31, rd = word & 31;
    const names = N ? ['bic', 'orn', 'eon', 'bics'] : ['and', 'orr', 'eor', 'ands'];
    const mn = names[opc];
    if (mn === 'orr' && rn === 31 && imm6 === 0 && shift === 0) {
      return { mnemonic: 'mov', operands: `${regName(rd, bits)}, ${regName(rm, bits)}`, size: 4, op: 'mov', rm, rd, bits, register: true };
    }
    let ops = `${regName(rd, bits)}, ${regName(rn, bits)}, ${regName(rm, bits)}`;
    if (shift || imm6) ops += `, ${SHIFT_NAMES[shift].toUpperCase()} #${imm6}`;
    return { mnemonic: mn, operands: ops, size: 4, op: mn, rm, rn, rd, bits, shift: { type: SHIFT_NAMES[shift], amount: imm6 }, register: true };
  }
  // Logical immediate
  if ((word & 0x1f800000) === 0x12000000) {
    const opc = (word >>> 29) & 3;
    const N = (word >>> 22) & 1, immr = (word >>> 16) & 63, imms = (word >>> 10) & 63;
    const rn = (word >>> 5) & 31, rd = word & 31;
    const names = ['and', 'orr', 'eor', 'ands'];
    const val = decodeBitMasks(N, imms, immr, sf);
    if (val == null) return { mnemonic: 'dc32', operands: hex(word), size: 4, unsupported: true };
    if (names[opc] === 'orr' && rn === 31) {
      return { mnemonic: 'mov', operands: `${regName(rd, bits)}, #0x${val.toString(16)}`, size: 4, op: 'mov', imm: Number(val), rd, bits, immediate: true };
    }
    return { mnemonic: names[opc], operands: `${regName(rd, bits)}, ${regName(rn, bits)}, #0x${val.toString(16)}`, size: 4, op: names[opc], imm: Number(val), rd, rn, bits, immediate: true };
  }
  // MOVN / MOVZ / MOVK
  if ((word & 0x1f800000) === 0x12800000) {
    const opc = (word >>> 29) & 3;
    const hw = (word >>> 21) & 3, imm16 = (word >>> 5) & 0xffff, rd = word & 31;
    const shift = hw * 16;
    const mn = opc === 0 ? 'movn' : opc === 2 ? 'movz' : 'movk';
    let ops = `${regName(rd, bits)}, #0x${imm16.toString(16)}`;
    if (shift) ops += `, lsl #${shift}`;
    return { mnemonic: mn, operands: ops, size: 4, op: mn, imm: imm16, shift, rd, bits, immediate: true };
  }
  // Loads and stores: unsigned offset
  if ((word & 0x3b000000) === 0x39000000) {
    const size = (word >>> 30) & 3, opc = (word >>> 22) & 3;
    const imm12 = (word >>> 10) & 0xfff, rn = (word >>> 5) & 31, rt = word & 31;
    const off = imm12 << size;
    const { mn, signed } = memOpName('unsigned', size, opc);
    return { mnemonic: mn, operands: `${regName(rt, signed ? 64 : (size === 3 ? 64 : 32))}, [${regName(rn, 64, true)}${off ? `, #0x${off.toString(16)}` : ''}]`, size: 4, mem: { kind: opc <= 1 ? (opc === 0 ? 'store' : 'load') : 'load', width: 1 << size, base: rn, offset: off, index: null, pre: false, post: false }, rt };
  }
  // Load/store unscaled, pre/post index
  if ((word & 0x3b200000) === 0x38000000) {
    const size = (word >>> 30) & 3, opc = (word >>> 22) & 3;
    const modeBits = (word >>> 10) & 3;
    const imm9 = sx((word >>> 12) & 0x1ff, 9);
    const rn = (word >>> 5) & 31, rt = word & 31;
    const writeback = modeBits === 1 ? 'post' : modeBits === 3 ? 'pre' : 'unscaled';
    const { mn, signed } = memOpName(writeback, size, opc);
    let addr;
    if (modeBits === 1) addr = `[${regName(rn, 64, true)}], #${imm9}`;
    else if (modeBits === 3) addr = `[${regName(rn, 64, true)}, #${imm9}]!`;
    else addr = `[${regName(rn, 64, true)}${imm9 ? `, #${imm9}` : ''}]`;
    return { mnemonic: mn, operands: `${regName(rt, signed ? 64 : (size === 3 ? 64 : 32))}, ${addr}`, size: 4, rt, mem: { kind: opc <= 1 ? (opc === 0 ? 'store' : 'load') : 'load', width: 1 << size, base: rn, offset: imm9, index: null, pre: modeBits === 3, post: modeBits === 1 } };
  }
  // Load/store register offset
  if ((word & 0x3b200c00) === 0x38200800) {
    const size = (word >>> 30) & 3, opc = (word >>> 22) & 3;
    const rm = (word >>> 16) & 31, option = (word >>> 13) & 7, S = (word >>> 12) & 1;
    const rn = (word >>> 5) & 31, rt = word & 31;
    const { mn, signed } = memOpName('register', size, opc);
    const scale = S ? size : 0;
    const ops = `${regName(rt, signed ? 64 : (size === 3 ? 64 : 32))}, [${regName(rn, 64, true)}, ${regName(rm, 64)}, ${EXTEND_NAMES[option].toUpperCase()}${scale ? ` #${scale}` : ''}]`;
    return { mnemonic: mn, operands: ops, size: 4, rt, mem: { kind: opc <= 1 ? (opc === 0 ? 'store' : 'load') : 'load', width: 1 << size, base: rn, index: rm, extend: EXTEND_NAMES[option], scale, offset: 0 } };
  }
  // LDR literal
  if ((word & 0x3b000000) === 0x18000000) {
    const opc = (word >>> 30) & 3;
    const imm = sx((word >>> 5) & 0x7ffff, 19) * 4;
    const rt = word & 31;
    const mn = opc === 0 ? 'ldr' : opc === 1 ? 'ldrsw' : 'ldr';
    return { mnemonic: mn, operands: `${regName(rt, opc === 1 ? 32 : 64)}, ${hex(pcNum + imm)}`, size: 4, rt, mem: { kind: 'load', width: opc === 0 ? 4 : 8, literal: pcNum + imm } };
  }
  // LDP/STP
  if ((word & 0x3e000000) === 0x28000000) {
    const opc = (word >>> 30) & 3;
    const L = (word >>> 22) & 1;
    const mode = (word >>> 23) & 3;
    const imm7 = sx((word >>> 15) & 0x7f, 7);
    const rt2 = (word >>> 10) & 31, rn = (word >>> 5) & 31, rt = word & 31;
    const size = opc === 2 ? 8 : 4;
    const off = imm7 * size;
    const mn = L ? 'ldp' : 'stp';
    let addr;
    if (mode === 1) addr = `[${regName(rn, 64, true)}], #${off}`;
    else if (mode === 3) addr = `[${regName(rn, 64, true)}, #${off}]!`;
    else addr = `[${regName(rn, 64, true)}${off ? `, #${off}` : ''}]`;
    return { mnemonic: mn, operands: `${regName(rt, 64)}, ${regName(rt2, 64)}, ${addr}`, size: 4, mem: { kind: L ? 'load' : 'store', width: size, base: rn, offset: off, pre: mode === 3, post: mode === 1, pair: [rt, rt2] } };
  }
  // MADD / MSUB
  if ((word & 0x7fe00000) === 0x1b000000) {
    const rm = (word >>> 16) & 31, o0 = (word >>> 15) & 1, ra = (word >>> 10) & 31, rn = (word >>> 5) & 31, rd = word & 31;
    if (ra === 31 && o0 === 0) return { mnemonic: 'mul', operands: `${regName(rd, bits)}, ${regName(rn, bits)}, ${regName(rm, bits)}`, size: 4, op: 'mul', rd, rn, rm, bits };
    return { mnemonic: o0 ? 'msub' : 'madd', operands: `${regName(rd, bits)}, ${regName(rn, bits)}, ${regName(rm, bits)}, ${regName(ra, bits)}`, size: 4, op: o0 ? 'msub' : 'madd', rd, rn, rm, ra, bits };
  }
  // UDIV / SDIV
  if ((word & 0x7fe0f800) === 0x1ac00800) {
    const op = (word >>> 10) & 1;
    const rm = (word >>> 16) & 31, rn = (word >>> 5) & 31, rd = word & 31;
    return { mnemonic: op ? 'sdiv' : 'udiv', operands: `${regName(rd, bits)}, ${regName(rn, bits)}, ${regName(rm, bits)}`, size: 4, op: op ? 'sdiv' : 'udiv', rd, rn, rm, bits };
  }
  // Conditional select family
  if ((word & 0x1fe00800) === 0x1a800000) {
    const op = (word >>> 30) & 1, op2 = (word >>> 10) & 3;
    const rm = (word >>> 16) & 31, cond = (word >>> 12) & 0xf, rn = (word >>> 5) & 31, rd = word & 31;
    const names = ['csel', 'csinc', 'csinv', 'csneg'];
    if (op === 0 && op2 === 1 && rn === 31 && rm === 31) {
      return { mnemonic: 'cset', operands: `${regName(rd, bits)}, ${CC[cond ^ 1]}`, size: 4, op: 'cset', rd, cond: CC[cond ^ 1], ccNum: cond ^ 1, bits };
    }
    return { mnemonic: names[(op << 1) | (op2 >> 1)] || 'csel', operands: `${regName(rd, bits)}, ${regName(rn, bits)}, ${regName(rm, bits)}, ${CC[cond]}`, size: 4, op: 'csel', rd, rn, rm, cond: CC[cond], ccNum: cond, bits };
  }
  // CCMP/CCMN
  if ((word & 0x3fe00400) === 0x3a400000) {
    const rm = (word >>> 16) & 31, cond = (word >>> 12) & 0xf, rn = (word >>> 5) & 31, nzcv = word & 0xf, op = (word >>> 29) & 1;
    return { mnemonic: op ? 'ccmn' : 'ccmp', operands: `${regName(rn, bits)}, ${regName(rm, bits)}, #0x${nzcv.toString(16)}, ${CC[cond]}`, size: 4 };
  }
  // REV, CLZ, etc (data processing 1 source)
  if ((word & 0x7ffff000) === 0x5ac00000) {
    const opcode = (word >>> 10) & 0x3f, rn = (word >>> 5) & 31, rd = word & 31;
    const names = { 0: 'rbit', 1: 'rev16', 2: 'rev32', 3: 'rev', 4: 'clz', 5: 'cls' };
    if (names[opcode]) return { mnemonic: names[opcode], operands: `${regName(rd, bits)}, ${regName(rn, bits)}`, size: 4 };
  }
  // Bitfield: SBFM / BFM / UBFM with LSL/LSR/ASR aliases
  if ((word & 0x1f800000) === 0x13000000) {
    const opc = (word >>> 29) & 3;
    const N = (word >>> 22) & 1;
    const immr = (word >>> 16) & 63, imms = (word >>> 10) & 63;
    const rn = (word >>> 5) & 31, rd = word & 31;
    const width = sf ? 64 : 32;
    let mn = opc === 0 ? 'sbfm' : opc === 1 ? 'bfm' : 'ubfm';
    let ops = `${regName(rd, bits)}, ${regName(rn, bits)}, #${immr}, #${imms}`;
    let alias = null;
    if (opc === 2 && imms === width - 1) { mn = 'lsr'; ops = `${regName(rd, bits)}, ${regName(rn, bits)}, #${immr}`; alias = 'lsr'; }
    else if (opc === 2 && imms + 1 === immr) { mn = 'lsl'; ops = `${regName(rd, bits)}, ${regName(rn, bits)}, #${width - immr}`; alias = 'lsl'; }
    else if (opc === 0 && imms === width - 1) { mn = 'asr'; ops = `${regName(rd, bits)}, ${regName(rn, bits)}, #${immr}`; alias = 'asr'; }
    return { mnemonic: mn, operands: ops, size: 4, op: alias || mn, rd, rn, imm: immr, imm2: imms, bits };
  }
  return { mnemonic: 'dc32', operands: hex(word), size: 4, unsupported: true };
}

function memOpName(mode, size, opc) {
  const sz = size === 0 ? 'b' : size === 1 ? 'h' : '';
  const unchanged = mode !== 'unscaled';
  if (opc === 0) return { mn: (unchanged ? 'str' : 'stur') + sz, signed: false };
  if (opc === 1) return { mn: (unchanged ? 'ldr' : 'ldur') + sz, signed: false };
  if (opc === 2) {
    if (size === 3) return { mn: unchanged ? 'prfm' : 'ldr', signed: false };
    return { mn: (unchanged ? 'ldrs' : 'ldurs') + (size === 0 ? 'b' : size === 1 ? 'h' : 'w'), signed: true };
  }
  return { mn: unchanged ? 'ldrsw' : 'ldursw', signed: true };
}

export function disassembleAArch64(bytes, startOffset, address, size, ctx = {}) {
  const out = [];
  const n = Math.min(size, bytes.length - startOffset);
  let pageReg = {};
  for (let i = 0; i + 4 <= n && out.length < 4000; i += 4) {
    const pc = address + i;
    const word = readU32(bytes, startOffset + i, true);
    const d = decodeAArch64(word, pc, ctx);
    const ins = { address: pc, offset: startOffset + i, raw: word, bytes: padHex((word >>> 24) & 0xff, 2) + padHex((word >>> 16) & 0xff, 2) + padHex((word >>> 8) & 0xff, 2) + padHex(word & 0xff, 2), mnemonic: d.mnemonic, operands: d.operands };
    if (d.adrp != null) pageReg[d.rd] = d.adrp;
    // resolve adrp+add / mov string refs
    if (d.op === 'add' && d.immediate && d.rd === d.rn && pageReg[d.rd] != null && !d.register) {
      const target = pageReg[d.rd] + d.imm;
      const s = ctx.stringAt ? ctx.stringAt(target) : null;
      if (s != null) {
        ins.comment = JSON.stringify(s.length > 60 ? s.slice(0, 57) + '…' : s);
        ins.stringRef = target;
        ins.resolved = target;
      } else if (ctx.symbolAt?.(target)) {
        ins.comment = ctx.symbolAt(target);
        ins.resolved = target;
      }
    } else if (d.resolved != null) {
      const s = ctx.stringAt ? ctx.stringAt(d.resolved) : null;
      if (s != null) { ins.comment = JSON.stringify(s.length > 60 ? s.slice(0, 57) + '…' : s); ins.stringRef = d.resolved; }
    }
    if (d.call || (d.target != null && (d.mnemonic === 'b' || d.mnemonic.startsWith('b.')))) {
      const nm = ctx.symbolAt?.(d.target) || (ctx.pltMap && ctx.pltMap[d.target]);
      if (nm) ins.comment = (d.mnemonic === 'b' || d.mnemonic === 'bl' ? nm : ins.comment || nm);
      if (d.target != null) { ins.target = d.target; if (nm) ins.targetName = nm; }
    }
    if (d.mnemonic.startsWith('ldr') && d.mem?.literal != null) {
      const s = ctx.stringAt?.(d.mem.literal);
      if (s != null) { ins.comment = JSON.stringify(s.slice(0, 60)); ins.stringRef = d.mem.literal; }
    }
    out.push(ins);
    if (d.unsupported) ins.unsupported = true;
  }
  return out;
}

/* ------------------------------------------------------------------ */
/* x86-64 decoder (integer/control subset)                             */
/* ------------------------------------------------------------------ */

const R8 = ['al', 'cl', 'dl', 'bl', 'spl', 'bpl', 'sil', 'dil'];
const R8_NOREX = ['al', 'cl', 'dl', 'bl', 'ah', 'ch', 'dh', 'bh'];
const R16 = ['ax', 'cx', 'dx', 'bx', 'sp', 'bp', 'si', 'di'];
const R32 = ['eax', 'ecx', 'edx', 'ebx', 'esp', 'ebp', 'esi', 'edi'];
const R64 = ['rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi'];

function x86Reg(n, bits, rex) {
  if (bits === 8) return rex ? (R8[n & 7] && (n >= 8 ? 'r' + (n & 7) + 'b' : R8[n & 7])) || R8_NOREX[n & 7] : R8_NOREX[n];
  const base = bits === 16 ? R16 : bits === 32 ? R32 : R64;
  if (n >= 8) return 'r' + (n & 7) + (bits === 16 ? 'w' : bits === 32 ? 'd' : '');
  return base[n];
}

function x86Decode(bytes, off, addr) {
  const b = bytes;
  let p = off;
  let rex = 0, operandSizeOverride = false, addrSizeOverride = false, rep = null;
  const start = p;
  for (let guard = 0; guard < 8 && p < b.length; guard++) {
    const c = b[p];
    if (c === 0x66) { operandSizeOverride = true; p++; }
    else if (c === 0x67) { addrSizeOverride = true; p++; }
    else if (c === 0xf2 || c === 0xf3) { rep = c; p++; }
    else if (c === 0x26 || c === 0x2e || c === 0x36 || c === 0x3e || c === 0x64 || c === 0x65) { p++; }
    else if (c >= 0x40 && c <= 0x4f) { rex = c; p++; }
    else break;
  }
  const rexW = (rex & 8) !== 0, rexR = (rex & 4) !== 0, rexX = (rex & 2) !== 0, rexB = (rex & 1) !== 0;
  const bits = rexW ? 64 : (operandSizeOverride ? 16 : 32);
  const rexPresent = rex !== 0;
  if (p >= b.length) return null;
  const op = b[p++];
  const ins = { address: addr, offset: start, size: 0, mnemonic: '', operands: '' };
  const finalize = (mn, ops, extra = {}) => {
    ins.mnemonic = mn; ins.operands = ops; ins.size = p - start;
    ins.bytes = Array.from(b.subarray(start, p)).map((x) => x.toString(16).padStart(2, '0')).join('');
    Object.assign(ins, extra);
    return ins;
  };
  const read8 = () => { const v = b[p++]; return v; };
  const read16 = () => { const v = b[p] | (b[p + 1] << 8); p += 2; return v; };
  const read32 = () => { const v = readU32(b, p, true); p += 4; return v; };
  const read64 = () => { const v = readU64Num(b, p, true); p += 8; return v; };
  const imm = (sz) => sz === 8 ? read8() : sz === 16 ? read16() : sz === 32 ? read32() : read64();
  const szLabel = (sz) => sz === 1 ? 'byte ptr' : sz === 2 ? 'word ptr' : sz === 4 ? 'dword ptr' : 'qword ptr';

  function decodeModRM(opBits, opSizeBytes) {
    if (p >= b.length) throw new Error('truncated');
    const modrm = b[p++];
    const mod = modrm >> 6, regField = ((modrm >> 3) & 7) | (rexR ? 8 : 0), rmLow = modrm & 7, rm = rmLow | (rexB ? 8 : 0);
    let isMem = mod !== 3, memStr = '', disp = 0, ripRel = false, regFieldFull = regField;
    if (isMem) {
      if (rmLow === 4) { // SIB
        const sib = b[p++];
        const scale = 1 << (sib >> 6);
        const indexLow = (sib >> 3) & 7, baseLow = sib & 7;
        const index = indexLow | (rexX ? 8 : 0), base = baseLow | (rexB ? 8 : 0);
        let baseName = null, idxName = null, baseIsRip = false;
        if (baseLow === 5 && mod === 0) { baseName = null; } else baseName = x86Reg(base, 64, true);
        if (indexLow === 4 && !rexX) idxName = null; else idxName = x86Reg(index, 64, true);
        let basePart = baseName || '';
        const parts = [];
        if (basePart) parts.push(basePart);
        if (idxName) parts.push(idxName + (scale > 1 ? `*${scale}` : ''));
        if (mod === 0 && baseLow === 5) { disp = read32(); disp = (disp << 32) >> 32; parts.unshift(hex(disp, 8)); }
        else if (mod === 1) { disp = read8(); disp = disp > 127 ? disp - 256 : disp; parts.push(disp >= 0 ? `+ ${disp}` : `- ${-disp}`); }
        else if (mod === 2) { disp = read32(); disp = (disp << 32) >> 32; parts.push(disp >= 0 ? `+ 0x${disp.toString(16)}` : `- 0x${(-disp).toString(16)}`); }
        memStr = `[${parts.join(' + ').replace(/\+ -/g, '- ')}]`;
      } else if (mod === 0 && rmLow === 5) {
        disp = read32(); disp = (disp << 32) >> 32; ripRel = true;
        memStr = `[rip ${disp >= 0 ? '+' : '-'} 0x${Math.abs(disp).toString(16)}]`;
      } else {
        const regn = x86Reg(rm, 64, true);
        if (mod === 0) memStr = `[${regn}]`;
        else if (mod === 1) { disp = read8(); disp = disp > 127 ? disp - 256 : disp; memStr = `[${regn} ${disp >= 0 ? '+' : '-'} 0x${Math.abs(disp).toString(16)}]`; }
        else { disp = read32(); disp = (disp << 32) >> 32; memStr = `[${regn} ${disp >= 0 ? '+' : '-'} 0x${Math.abs(disp).toString(16)}]`; }
      }
    }
    return { mod, regField: regFieldFull, rm, rmLow, isMem, memStr, disp, ripRel, rmName: x86Reg(rm, opBits || 64, rexPresent) };
  }
  const memOperand = (m, sizeBytes) => szLabel(sizeBytes) + ' ' + m.memStr;
  const rmOperand = (m, sizeBytes, bitsOverride) => m.isMem ? memOperand(m, sizeBytes) : x86Reg(m.rm, bitsOverride || sizeBytes * 8, rexPresent);

  try {
    // Single-byte simple
    if (op >= 0x50 && op <= 0x57) return finalize('push', x86Reg((op - 0x50) | (rexB ? 8 : 0), 64, true));
    if (op >= 0x58 && op <= 0x5f) return finalize('pop', x86Reg((op - 0x58) | (rexB ? 8 : 0), 64, true));
    if (op === 0x90 && !rexB) return finalize('nop', '');
    if (op === 0x98) return finalize(rexW ? 'cdqe' : 'cwde', '');
    if (op === 0x99) return finalize(rexW ? 'cqo' : 'cdq', '');
    if (op === 0xc3) return finalize('ret', '');
    if (op === 0xc2) return finalize('ret', `#${read16()}`);
    if (op === 0xc9) return finalize('leave', '');
    if (op === 0xcc) return finalize('int3', '');
    if (op === 0xf4) return finalize('hlt', '');
    if (op === 0xe8) { const rel = read32(); const t = addr + ins.size + (rel << 32 >> 32); return finalize('call', hex(t), { call: true, target: t }); }
    if (op === 0xe9) { const rel = read32(); const t = addr + (p - start) + (rel << 32 >> 32); return finalize('jmp', hex(t), { branch: true, target: t }); }
    if (op === 0xeb) { const rel = read8(); const r = rel > 127 ? rel - 256 : rel; const t = addr + (p - start) + r; return finalize('jmp', hex(t), { branch: true, target: t }); }
    if (op >= 0x70 && op <= 0x7f) {
      const rel = read8(); const r = rel > 127 ? rel - 256 : rel; const t = addr + (p - start) + r;
      const cc = ['jo', 'jno', 'jb', 'jae', 'je', 'jne', 'jbe', 'ja', 'js', 'jns', 'jp', 'jnp', 'jl', 'jge', 'jle', 'jg'][op - 0x70];
      return finalize(cc, hex(t), { branch: true, target: t, condition: cc });
    }
    if (op >= 0xb8 && op <= 0xbf) {
      const r = x86Reg((op - 0xb8) | (rexB ? 8 : 0), bits, rexPresent);
      const v = imm(bits);
      return finalize('mov', `${r}, #0x${v.toString(16)}`, { opName: 'mov', rd: (op - 0xb8) | (rexB ? 8 : 0), imm: v });
    }
    if (op === 0x6a) { const v = read8(); const s = v > 127 ? v - 256 : v; return finalize('push', `#${s}`); }
    if (op === 0x68) { const v = read32(); const s = (v << 32) >> 32; return finalize('push', `#0x${(s >>> 0).toString(16)}`); }
    if (op === 0x0f) {
      const op2 = b[p++];
      if (op2 === 0x05) return finalize('syscall', '');
      if (op2 === 0x1f) { decodeModRM(32, 1); return finalize('nop', 'multi-byte'); }
      if ((op2 & 0xf0) === 0x80) {
        const rel = read32(); const t = addr + (p - start) + (rel << 32 >> 32);
        const cc = ['jo', 'jno', 'jb', 'jae', 'je', 'jne', 'jbe', 'ja', 'js', 'jns', 'jp', 'jnp', 'jl', 'jge', 'jle', 'jg'][op2 & 0xf];
        return finalize(cc, hex(t), { branch: true, target: t, condition: cc });
      }
      if (op2 === 0xaf) { const m = decodeModRM(bits, bits / 8); return finalize('imul', `${x86Reg(m.regField, bits, rexPresent)}, ${rmOperand(m, bits / 8, bits)}`, { opName: 'imul' }); }
      if (op2 === 0x10 || op2 === 0x11 || op2 === 0x28 || op2 === 0x29 || op2 === 0x6f || op2 === 0x7f || op2 === 0xef || op2 === 0x57 || op2 === 0x54 || op2 === 0x58) {
        const m = decodeModRM(128, 16);
        const names = { 0x10: 'movups', 0x11: 'movups', 0x28: 'movaps', 0x29: 'movaps', 0x6f: 'movdqa', 0x7f: 'movdqa', 0xef: 'pxor', 0x57: 'xorps', 0x54: 'andps', 0x58: 'addps' };
        return finalize((rep === 0xf3 ? 'movss ' : '') + names[op2], `${x86Reg(m.regField, 128, true)}, ${m.isMem ? m.memStr : x86Reg(m.rm, 128, true)}`);
      }
      if (op2 === 0x1e && rep === 0xf3) return finalize('endbr64', '');
      return finalize('db', `0x0f 0x${op2.toString(16).padStart(2, '0')}`, { unsupported: true });
    }
    if (op === 0x8d) {
      const m = decodeModRM(bits, bits / 8);
      const target = m.ripRel ? addr + (p - start) + m.disp : null;
      return finalize('lea', `${x86Reg(m.regField, bits, rexPresent)}, ${m.memStr}`, { opName: 'lea', leaTarget: target, reg: m.regField, ripRel: m.ripRel, disp: m.disp });
    }
    const binOps = {
      0x88: ['mov', 1, 0], 0x89: ['mov', bits / 8, bits, 0], 0x8a: ['mov', 1, 1], 0x8b: ['mov', bits / 8, bits, 1],
      0x30: ['xor', 1, 0], 0x31: ['xor', bits / 8, bits, 0], 0x32: ['xor', 1, 1], 0x33: ['xor', bits / 8, bits, 1],
      0x28: ['sub', 1, 0], 0x29: ['sub', bits / 8, bits, 0], 0x2a: ['sub', 1, 1], 0x2b: ['sub', bits / 8, bits, 1],
      0x00: ['add', 1, 0], 0x01: ['add', bits / 8, bits, 0], 0x02: ['add', 1, 1], 0x03: ['add', bits / 8, bits, 1],
      0x20: ['and', 1, 0], 0x21: ['and', bits / 8, bits, 0], 0x22: ['and', 1, 1], 0x23: ['and', bits / 8, bits, 1],
      0x08: ['or', 1, 0], 0x09: ['or', bits / 8, bits, 0], 0x0a: ['or', 1, 1], 0x0b: ['or', bits / 8, bits, 1],
      0x38: ['cmp', 1, 0], 0x39: ['cmp', bits / 8, bits, 0], 0x3a: ['cmp', 1, 1], 0x3b: ['cmp', bits / 8, bits, 1],
      0x84: ['test', 1, 0], 0x85: ['test', bits / 8, bits, 0]
    };
    if (binOps[op]) {
      const [mn, sz, bitsOverride, dir] = binOps[op];
      const m = decodeModRM(bitsOverride || bits, sz);
      const reg = x86Reg(m.regField, sz === 1 && !rexPresent && m.regField >= 4 && m.regField < 8 ? 8 : (bitsOverride || bits), rexPresent);
      // For 8-bit legacy high registers use x86Reg mapping; good enough for common usage
      let ops, dst, src;
      if (dir) { dst = x86Reg(m.regField, bitsOverride || bits, rexPresent); src = rmOperand(m, sz, bitsOverride || bits); ops = `${dst}, ${src}`; }
      else { dst = rmOperand(m, sz, bitsOverride || bits); src = x86Reg(m.regField, bitsOverride || bits, rexPresent); ops = `${dst}, ${src}`; }
      return finalize(mn, ops, { opName: mn, rmField: m.rm, isMem: m.isMem, mem: m.memStr, disp: m.disp, ripRel: m.ripRel });
    }
    if (op === 0x83 || op === 0x81 || op === 0x80) {
      const sz = op === 0x80 ? 1 : bits / 8;
      const m = decodeModRM(bits, sz);
      const names = ['add', 'or', 'adc', 'sbb', 'and', 'sub', 'xor', 'cmp'];
      let v = op === 0x81 ? read32() : read8();
      if (op === 0x83 && v > 127) v -= 256;
      if (op === 0x81) v = v << 32 >> 32;
      return finalize(names[m.regField & 7], `${rmOperand(m, sz, op === 0x80 ? 8 : bits)}, #${op === 0x81 ? '0x' + (v >>> 0).toString(16) : v}`, { opName: names[m.regField & 7], imm: v, rmField: m.rm, isMem: m.isMem });
    }
    if (op === 0xc7 || op === 0xc6) {
      const sz = op === 0xc6 ? 1 : bits / 8;
      const m = decodeModRM(bits, sz);
      const v = op === 0xc6 ? read8() : read32();
      if ((m.regField & 7) !== 0) return finalize('db', `0x${op.toString(16)}`, { unsupported: true });
      return finalize('mov', `${rmOperand(m, sz, op === 0xc6 ? 8 : bits)}, #0x${(v >>> 0).toString(16)}`, { opName: 'mov' });
    }
    if (op === 0xff) {
      const m = decodeModRM(bits, bits / 8);
      const k = m.regField & 7;
      const names = ['inc', 'dec', 'call', 'callf', 'jmp', 'jmpf', 'push'];
      const mn = names[k] || 'db';
      return finalize(mn, rmOperand(m, bits / 8, bits), { call: k === 2, branch: k === 4, indirect: true, opName: mn });
    }
    if (op === 0xf7 || op === 0xf6) {
      const sz = op === 0xf6 ? 1 : bits / 8;
      const m = decodeModRM(bits, sz);
      const k = m.regField & 7;
      const names = ['test', 'test', 'not', 'neg', 'mul', 'imul', 'div', 'idiv'];
      const mn = names[k];
      let ops = rmOperand(m, sz, op === 0xf6 ? 8 : bits);
      if (k <= 1) { const v = op === 0xf6 ? read8() : read32(); ops += `, #0x${(v >>> 0).toString(16)}`; }
      return finalize(mn, ops, { opName: mn });
    }
    if (op === 0x63) {
      const m = decodeModRM(bits, bits / 8);
      return finalize('movsxd', `${x86Reg(m.regField, bits, rexPresent)}, ${rmOperand(m, bits / 8, 32)}`, { opName: 'movsxd' });
    }
    if (op === 0x69 || op === 0x6b) {
      const m = decodeModRM(bits, bits / 8);
      const v = op === 0x6b ? read8() : read32();
      return finalize('imul', `${x86Reg(m.regField, bits, rexPresent)}, ${rmOperand(m, bits / 8, bits)}, #${op === 0x6b ? (v > 127 ? v - 256 : v) : '0x' + (v >>> 0).toString(16)}`, { opName: 'imul' });
    }
    if (op === 0xfe) { const m = decodeModRM(32, 1); return finalize((m.regField & 7) === 0 ? 'inc' : 'dec', rmOperand(m, 1, 8)); }
    return finalize('db', `0x${op.toString(16).padStart(2, '0')}`, { unsupported: true });
  } catch (e) {
    ins.size = Math.max(1, p - start);
    ins.bytes = Array.from(b.subarray(start, Math.min(b.length, start + ins.size))).map((x) => x.toString(16).padStart(2, '0')).join('');
    return { ...ins, mnemonic: 'db', operands: `0x${(b[start] || 0).toString(16).padStart(2, '0')}`, unsupported: true };
  }
}

export function disassembleX86(bytes, startOffset, address, size, ctx = {}) {
  const out = [];
  const end = Math.min(bytes.length, startOffset + size);
  let p = startOffset, addr = address;
  let guard = 0;
  while (p < end && guard++ < 4000) {
    const d = x86Decode(bytes, p, addr);
    if (!d || !d.size) break;
    const ins = { address: addr, offset: p, bytes: d.bytes, mnemonic: d.mnemonic, operands: d.operands };
    if (d.call || d.branch || d.target != null) {
      if (d.target != null) {
        ins.target = d.target;
        const nm = ctx.symbolAt?.(d.target);
        if (nm) { ins.comment = nm; ins.targetName = nm; }
      }
    } else if (d.ripRel) {
      const target = addr + d.size + d.disp;
      const s = ctx.stringAt?.(target);
      if (s != null) { ins.comment = JSON.stringify(s.slice(0, 60)); ins.stringRef = target; }
      else {
        const nm = ctx.symbolAt?.(target);
        if (nm) ins.comment = nm;
      }
      ins.resolved = target;
    }
    out.push(ins);
    p += d.size; addr += d.size;
  }
  return out;
}

export function disassemble(bytes, arch, startOffset, address, size, ctx = {}) {
  if (/aarch64|arm64/i.test(arch || '')) return disassembleAArch64(bytes, startOffset, address, size, ctx);
  if (/x86-64|x86_64|amd64/i.test(arch || '')) return disassembleX86(bytes, startOffset, address, size, ctx);
  if (/^x86$/i.test(arch || '')) return disassembleX86(bytes, startOffset, address, size, ctx);
  return [];
}
