import { decodeAArch64 } from './code.js';
import { hex } from './util.js';

function indent(lines) {
  return lines.map((l) => (l.startsWith('L_') || l.startsWith('}') ? l : '  ' + l));
}

const KNOWN_VOID = new Set(['print_report', 'free', 'abort', 'exit', 'perror']);
const KNOWN_NAME = {
  puts: { ret: false, arity: 1 }, printf: { ret: false, arity: 3 }, strlen: { ret: true, arity: 1 }, strcmp: { ret: true, arity: 2 },
  memset: { ret: false, arity: 3 }, memcpy: { ret: false, arity: 3 }, malloc: { ret: true, arity: 1 }, calloc: { ret: true, arity: 2 },
  free: { ret: false, arity: 1 }, abort: { ret: false, arity: 0 }, exit: { ret: false, arity: 1 }, strncmp: { ret: true, arity: 3 },
  strchr: { ret: true, arity: 2 }, strstr: { ret: true, arity: 2 }
};

export function inferArgCount(instructions, arch) {
  if (!/aarch64|arm64/i.test(arch)) return 0;
  const written = new Set();
  const read = new Set();
  const srcReg = (r) => { if (r != null && r <= 7 && !written.has(r)) read.add(r); };
  const dstReg = (r) => { if (r != null && r <= 7) written.add(r); };
  for (const ins of instructions) {
    if (ins.raw == null) continue;
    const d = decodeAArch64(ins.raw, ins.address);
    if (d.mem) {
      const m = d.mem;
      srcReg(m.base);
      if (m.index != null) srcReg(m.index);
      if (m.pair) {
        if (m.kind === 'store') m.pair.forEach(srcReg);
        else m.pair.forEach(dstReg);
      } else if (m.kind === 'store') srcReg(d.rt);
      else dstReg(d.rt);
      continue;
    }
    if (d.op === 'mov') { srcReg(d.rm); dstReg(d.rd); continue; }
    if (d.op === 'adrp' || d.op === 'adr') { dstReg(d.rd); continue; }
    if (['movz', 'movn', 'movk'].includes(d.mnemonic)) { dstReg(d.rd); continue; }
    if (['cset'].includes(d.mnemonic)) { dstReg(d.rd); continue; }
    if (['cmp', 'cmn', 'cbz', 'cbnz', 'tbz', 'tbnz'].includes(d.mnemonic)) { srcReg(d.rn ?? d.reg); if (d.rm != null) srcReg(d.rm); continue; }
    if (d.mnemonic === 'bl' || d.mnemonic === 'b' || d.mnemonic?.startsWith('b.') || d.mnemonic === 'ret' || d.mnemonic === 'br') { continue; }
    if (d.rn != null) srcReg(d.rn);
    if (d.rm != null) srcReg(d.rm);
    if (d.ra != null) srcReg(d.ra);
    if (d.rd != null) dstReg(d.rd);
  }
  return read.size ? Math.max(...read) + 1 : 0;
}

export function liftFunction(fn, arch, opts = {}) {
  if (/aarch64|arm64/i.test(arch || '')) return liftAArch64(fn, opts);
  if (/x86-64|x86_64|amd64/i.test(arch || '')) return liftX86(fn, opts);
  return '/* No heuristic lifter for this architecture. Use the disassembly view. */';
}

function liftAArch64(fn, opts) {
  const name = fn.name || 'sub';
  const isMain = /^_?main$/.test(name);
  const argCount = fn.argCount ?? 2;
  const lines = [];
  const labels = new Set();
  for (const ins of fn.instructions || []) {
    if (ins.target != null && ins.target >= fn.address && ins.target < fn.address + fn.size && ins.target > ins.address) labels.add(ins.target);
  }
  const pages = new Map();
  const consts = new Map();
  let lastCmp = null;
  const touched = new Set();
  const vname = (n) => {
    if (isMain && n === 0) return 'argc';
    if (isMain && n === 1) return 'argv';
    if (n <= 7) return 'a' + n;
    if (n === 29) return 'fp';
    if (n === 30) return 'lr';
    return 'x' + n;
  };
  const markTouch = (n) => { if (n != null && n <= 7) touched.add(n); };
  const literalFor = (addr) => opts.stringAt?.(addr);
  const symName = (ins) => {
    if (ins.targetName) return ins.targetName.replace(/@plt$/, '');
    if (ins.target != null) {
      const nm = opts.symbolAt?.(ins.target);
      if (nm) return String(nm).replace(/@plt$/, '');
      const f = opts.functions?.find((x) => x.address === ins.target);
      if (f) return f.name;
      return 'sub_' + hex(ins.target, 4, false);
    }
    return null;
  };
  const argList = (n) => { const a = []; for (let i = 0; i < n; i++) a.push(vname(i)); return a.join(', '); };

  let stopped = false;
  for (const ins of fn.instructions || []) {
    if (stopped) break;
    if (labels.has(ins.address)) lines.push(`L_${hex(ins.address, 4, false)}:`);
    if (ins.raw == null) continue;
    const d = decodeAArch64(ins.raw, ins.address);
    const mn = d.mnemonic;
    if (['bti', 'paciasp', 'autiasp', 'pacibsp', 'autibsp', 'nop', 'hint'].includes(mn)) continue;
    if (d.mem && (d.mem.base === 29 || d.mem.base === 31)) continue; // frame/stack traffic is prologue noise here

    if (mn === 'adrp' || mn === 'adr') {
      pages.set(d.rd, d.resolved);
      if (mn === 'adr') {
        const s = literalFor(d.resolved);
        lines.push(`${vname(d.rd)} = ${quoteString(s) || hex(d.resolved)};`);
        markTouch(d.rd);
      }
      continue;
    }
    if (d.op === 'add' && d.immediate && d.rd === d.rn && pages.has(d.rd)) {
      const target = pages.get(d.rd) + d.imm;
      const s = literalFor(target);
      lines.push(`${vname(d.rd)} = ${quoteString(s) || hex(target)};`);
      markTouch(d.rd);
      continue;
    }
    if (d.op === 'add' && d.immediate && d.rd === 29 && d.rn === 31) continue; // mov x29, sp
    if (d.op === 'add' && d.immediate && d.rd === 31 && d.rn === 31) continue; // sp adjust
    if (mn === 'mov' && d.rd === 31 && d.rm === 29) continue; // mov sp, x29
    if (mn === 'mov' && d.rd === 29 && d.rm === 31) continue; // mov x29, sp

    if (mn === 'movz' || mn === 'movn' || mn === 'movk') {
      const shift = d.shift || 0;
      if (mn === 'movz') {
        const v = (d.imm << shift) >>> 0;
        consts.set(d.rd, v);
        lines.push(`${vname(d.rd)} = 0x${v.toString(16)};`);
        markTouch(d.rd);
      } else if (mn === 'movn') {
        const v = (~(d.imm << shift)) >>> 0;
        consts.set(d.rd, v);
        lines.push(`${vname(d.rd)} = 0x${v.toString(16)};`);
        markTouch(d.rd);
      } else {
        const prev = consts.get(d.rd);
        if (prev != null) {
          const v = (((prev & ~(0xffff << shift)) | (d.imm << shift)) >>> 0);
          consts.set(d.rd, v);
          lines.push(`${vname(d.rd)} = 0x${v.toString(16)};`);
        } else {
          lines.push(`${vname(d.rd)} = ((${vname(d.rd)} & ~0x${(0xffff << shift).toString(16)}) | 0x${((d.imm << shift) >>> 0).toString(16)});`);
        }
        markTouch(d.rd);
      }
      continue;
    }
    if (mn === 'mov' && !d.immediate) {
      lines.push(`${vname(d.rd)} = ${vname(d.rm)};`);
      if (consts.has(d.rm)) consts.set(d.rd, consts.get(d.rm)); else consts.delete(d.rd);
      markTouch(d.rd);
      continue;
    }
    if (mn === 'lsl' || mn === 'lsr' || mn === 'asr') {
      const shift = mn === 'lsl' ? (d.bits - d.imm) : d.imm;
      lines.push(`${vname(d.rd)} = (${vname(d.rn)} ${mn === 'lsl' ? '<<' : '>>'} ${shift});`);
      consts.delete(d.rd); markTouch(d.rd);
      continue;
    }
    if (['mul', 'madd', 'msub', 'udiv', 'sdiv', 'and', 'orr', 'eor', 'bic', 'orn', 'eon'].includes(mn) || (mn === 'and' && d.immediate)) {
      const opMap = { mul: '*', madd: '*', msub: '*', udiv: '/', sdiv: '/', and: '&', orr: '|', eor: '^', bic: '& ~', orn: '| ~', eon: '^ ~' };
      let rhs;
      if (mn === 'and' && d.immediate) rhs = `(${vname(d.rn)} & 0x${d.imm.toString(16)})`;
      else if (mn === 'madd' || mn === 'msub') rhs = `(${vname(d.rn)} * ${vname(d.rm)} ${mn === 'madd' ? '+' : '-'} ${vname(d.ra)})`;
      else rhs = `(${vname(d.rn)} ${opMap[mn] || '?'} ${vname(d.rm)})`;
      lines.push(`${vname(d.rd)} = ${rhs};`);
      consts.delete(d.rd); markTouch(d.rd);
      continue;
    }
    if (mn === 'add' || mn === 'sub') {
      if (d.rd === 31 || d.rd === 29) continue;
      let rhs;
      if (mn === 'add' && d.register) rhs = `(${vname(d.rn)} + ${vname(d.rm)})${d.extend ? ' /* ' + d.extend + ' */' : ''}`;
      else if (mn === 'add' && d.immediate) rhs = d.imm ? `(${vname(d.rn)} + 0x${d.imm.toString(16)})` : vname(d.rn);
      else if (mn === 'sub' && d.immediate) rhs = d.imm ? `(${vname(d.rn)} - 0x${d.imm.toString(16)})` : vname(d.rn);
      else if (mn === 'sub' && d.register) rhs = `(${vname(d.rn)} - ${vname(d.rm)})`;
      else rhs = vname(d.rd);
      lines.push(`${vname(d.rd)} = ${rhs};`);
      consts.delete(d.rd); markTouch(d.rd);
      continue;
    }
    if (mn === 'cmp' || mn === 'cmn' || mn === 'subs' || mn === 'adds') {
      const isSub = mn !== 'adds' && mn !== 'cmn';
      const left = vname(d.rn);
      const right = d.register ? vname(d.rm) : '0x' + d.imm.toString(16);
      lastCmp = { left, right };
      if (d.rd != null && d.rd !== 31) {
        lines.push(`${vname(d.rd)} = (${left} ${isSub ? '-' : '+'} ${right});`);
        consts.delete(d.rd); markTouch(d.rd);
      }
      continue;
    }
    if (mn === 'cset') {
      lines.push(`${vname(d.rd)} = (${condExpr(d.cond, lastCmp)}) ? 1 : 0;`);
      consts.delete(d.rd); markTouch(d.rd);
      continue;
    }
    if (mn.startsWith('b.') || mn === 'cbz' || mn === 'cbnz' || mn === 'tbz' || mn === 'tbnz') {
      const tgt = `L_${hex(ins.target, 4, false)}`;
      if (mn === 'cbz' || mn === 'cbnz') lines.push(`if (${vname(d.reg)} ${mn === 'cbz' ? '==' : '!='} 0) goto ${tgt};`);
      else if (mn === 'tbz' || mn === 'tbnz') {
        const bit = ((ins.raw >>> 19) & 0x1f) | (((ins.raw >>> 31) & 1) << 5);
        const rt = ins.raw & 31;
        lines.push(`if (((${vname(rt)} >> ${bit}) & 1) ${mn === 'tbz' ? '==' : '!='} 0) goto ${tgt};`);
      } else lines.push(`if (${condExpr(mn.slice(2), lastCmp)}) goto ${tgt};`);
      continue;
    }
    if (mn === 'b') { lines.push(`goto L_${hex(ins.target, 4, false)};`); continue; }
    if (mn === 'bl') {
      const callee = symName(ins);
      if (!callee) { lines.push(`sub_${hex(ins.target, 4, false)}();`); continue; }
      const known = KNOWN_NAME[callee];
      let n;
      if (known) {
        n = touched.size ? Math.max(...touched) + 1 : 1;
        n = Math.max(1, Math.min(n, known.arity));
      } else {
        n = opts.argCounts?.[callee] ?? Math.max(1, Math.min(3, touched.size ? Math.max(...touched) + 1 : 2));
      }
      const call = `${callee}(${argList(n)});`;
      if (KNOWN_VOID.has(callee) || known?.ret === false) lines.push(call);
      else lines.push(`${vname(0)} = ${call}`);
      touched.clear();
      if (!(KNOWN_VOID.has(callee) || known?.ret === false)) { /* result in a0, not an incoming arg */ }
      continue;
    }
    if (mn === 'ret') { lines.push(`return ${vname(0)};`); continue; }
    if (d.mem) {
      const m = d.mem;
      let addr;
      if (m.literal != null) addr = hex(m.literal);
      else if (m.index != null) addr = `(${vname(m.base)} + (${vname(m.index)} << ${m.scale || 0}))`;
      else if (m.post) addr = vname(m.base);
      else if (m.offset) addr = `(${vname(m.base)} + ${m.offset})`;
      else addr = vname(m.base);
      const ctype = `uint${m.width * 8}_t`;
      if (m.pair) {
        const [r1, r2] = m.pair;
        if (m.kind === 'load') {
          lines.push(`${vname(r1)} = *(${ctype} *)(${addr});`);
          lines.push(`${vname(r2)} = *(${ctype} *)(${addr} + ${m.width});`);
          consts.delete(r1); consts.delete(r2); markTouch(r1); markTouch(r2);
        } else {
          lines.push(`*(${ctype} *)(${addr}) = ${vname(r1)};`);
          lines.push(`*(${ctype} *)(${addr} + ${m.width}) = ${vname(r2)};`);
        }
      } else if (m.kind === 'load') {
        const lit = m.literal != null || ins.stringRef != null ? quoteString(literalFor(m.literal ?? ins.stringRef)) : null;
        lines.push(`${vname(d.rt)} = ${lit || `*(${ctype} *)(${addr})`};`);
        consts.delete(d.rt); markTouch(d.rt);
      } else {
        lines.push(`*(${ctype} *)(${addr}) = ${vname(d.rt)};`);
      }
      if ((m.post || m.pre) && m.base !== 29 && m.base !== 31 && m.offset) {
        lines.push(`${vname(m.base)} = (${vname(m.base)} ${m.offset >= 0 ? '+' : '-'} ${Math.abs(m.offset)});`);
      }
      continue;
    }
    if (mn === 'br') { lines.push(`return ${vname((ins.raw >>> 5) & 31)};`); continue; }
    if (mn === 'svc') { lines.push('svc(0);'); continue; }
    if (mn.startsWith('dc')) { lines.push(`/* undecoded 0x${(ins.raw >>> 0).toString(16).padStart(8, '0')} */`); continue; }
    lines.push(`/* ${mn} ${d.operands} */`);
  }
  const params = isMain ? 'int argc, char **argv' : Array.from({ length: Math.max(0, Math.min(argCount, 6)) }, (_, i) => 'uint64_t a' + i).join(', ');
  const header = isMain ? `int main(${params}) {` : `uint64_t ${name}(${params}) {`;
  return `${header}\n${indent(lines).join('\n')}\n}`;
}

function pageRegExists(pages, rd) { return pages.has(rd); }
function quoteString(s) {
  if (s == null) return null;
  const trimmed = s.length > 64 ? s.slice(0, 61) + '…' : s;
  return JSON.stringify(trimmed);
}
function condExpr(cc, lastCmp) {
  if (!lastCmp) return cc === 'eq' ? 'true' : cc === 'ne' ? 'false' : cc;
  const { left, right } = lastCmp;
  const map = { eq: '==', ne: '!=', lt: '<', le: '<=', gt: '>', ge: '>=', hi: '>', ls: '<=', cs: '>=', cc: '<' };
  const op = map[cc];
  return op ? `${left} ${op} ${right}` : `${left} /* ${cc} */ ${right}`;
}

function liftX86(fn, opts) {
  const name = fn.name || 'sub';
  const isMain = /^_?main$/.test(name);
  const lines = [];
  const labels = new Set();
  for (const ins of fn.instructions || []) {
    if (ins.target != null && ins.target > fn.address && ins.target < fn.address + fn.size) labels.add(ins.target);
  }
  const argRegs = ['rdi', 'rsi', 'rdx', 'rcx', 'r8', 'r9'];
  const regAlias = (r) => {
    const map = {
      rdi: isMain ? 'argc' : 'a0', edi: isMain ? 'argc' : 'a0', rsi: isMain ? 'argv' : 'a1', esi: isMain ? 'argv' : 'a1',
      rdx: 'a2', edx: 'a2', rcx: 'a3', ecx: 'a3', r8: 'a4', r9: 'a5', r8d: 'a4', r9d: 'a5'
    };
    if (map[r]) return map[r];
    if (['rax', 'eax', 'al', 'ax'].includes(r)) return 'ret';
    const m = r.match(/^(?:r|e)?(\d+)(?:d|w|b)?$/);
    if (m && ['r10', 'r11', 'r12', 'r13', 'r14', 'r15', 'r8', 'r9'].includes(r)) return 'v' + m[1];
    const map2 = { rbx: 'v3', ebx: 'v3', rbp: 'fp', ebp: 'fp', rsp: 'sp', esp: 'sp', r12: 'v12', r13: 'v13', r14: 'v14', r15: 'v15' };
    return map2[r] || r;
  };
  const norm = (r) => regAlias(r.split(' ')[0]);
  let lastCmp = null;
  for (const ins of fn.instructions || []) {
    if (labels.has(ins.address)) lines.push(`L_${hex(ins.address, 4, false)}:`);
    const mn = ins.mnemonic, ops = ins.operands || '';
    if (['nop', 'endbr64', 'int3', 'leave'].includes(mn)) continue;
    if (mn === 'push' || mn === 'pop') continue;
    if (mn === 'ret') { lines.push('return ret;'); continue; }
    if (mn === 'lea') {
      const [dst, src] = ops.split(', ');
      const lit = ins.stringRef != null ? quoteString(opts.stringAt?.(ins.stringRef)) : null;
      lines.push(`${norm(dst)} = ${lit || (src ? `&(${src.replace(/^qword ptr /, '')})` : '0')};`);
      continue;
    }
    if (mn === 'mov' || mn === 'movsxd') {
      const [dst, src] = ops.split(/,\s*/, 2);
      if (!dst || !src) continue;
      if (src.startsWith('#0x') || src.startsWith('#')) {
        const val = src.replace(/^#/, '');
        lines.push(`${norm(dst)} = ${val};`);
      } else if (!dst.includes('[')) {
        lines.push(`${norm(dst)} = ${norm(src)};`);
      }
      continue;
    }
    if (['xor', 'add', 'sub', 'and', 'or', 'imul'].includes(mn)) {
      const [dst, src] = ops.split(/,\s*/, 2);
      if (!dst || !src) continue;
      if (dst.includes('[') || src.includes('[')) {
        const memSide = dst.includes('[') ? dst : src;
        const other = (dst.includes('[') ? src : dst).split(/[ ,]/)[0];
        const memOps = { add: '+=', sub: '-=', xor: '^=', and: '&=', or: '|=', imul: '*=' };
        lines.push(`*${memSide.replace(/^(?:qword|dword|word|byte) ptr /, '')} ${memOps[mn] || '='} ${norm(other)};`);
        continue;
      }
      const opMap = { add: '+', sub: '-', xor: '^', and: '&', or: '|', imul: '*' };
      if (mn === 'xor' && norm(dst) === norm(src)) { lines.push(`${norm(dst)} = 0;`); continue; }
      lines.push(`${norm(dst)} = (${norm(dst)} ${opMap[mn]} ${norm(src)});`);
      continue;
    }
    if (mn === 'cmp' || mn === 'test') {
      const [a, b] = ops.split(/,\s*/, 2);
      lastCmp = { left: norm(a || 'ret'), right: b ? (b.startsWith('#') || b.startsWith('0x') ? b.replace(/^#/, '') : norm(b)) : '0' };
      continue;
    }
    if (mn === 'call') {
      const callee = ins.targetName || (ins.target != null ? (opts.symbolAt?.(ins.target) || 'sub_' + hex(ins.target, 4, false)) : 'indirect');
      const base = callee.replace(/@plt$/, '');
      const argN = opts.argCounts?.[base] ?? 3;
      const args = argRegs.slice(0, Math.max(0, Math.min(argN, 4))).map(regAlias);
      if (KNOWN_VOID.has(base) || KNOWN_NAME[base]?.ret === false) lines.push(`${base}(${args.join(', ')});`);
      else lines.push(`ret = ${base}(${args.join(', ')});`);
      continue;
    }
    if (mn.startsWith('j') && mn !== 'jmp') {
      const tgt = ins.target != null ? `L_${hex(ins.target, 4, false)}` : ops;
      const ccMap = { je: '==', jne: '!=', jl: '<', jle: '<=', jg: '>', jge: '>=', jb: '<', jbe: '<=', ja: '>', jae: '>=', js: '<', jns: '>=', jz: '==', jnz: '!=' };
      const op = ccMap[mn] || '==';
      lines.push(lastCmp ? `if (${lastCmp.left} ${op} ${lastCmp.right}) goto ${tgt};` : `if (${mn.slice(1)}) goto ${tgt};`);
      continue;
    }
    if (mn === 'jmp') { lines.push(`goto ${ins.target != null ? 'L_' + hex(ins.target, 4, false) : ops};`); continue; }
    if (mn === 'syscall') { lines.push('syscall();'); continue; }
    lines.push(`/* ${mn} ${ops} */`);
  }
  const params = isMain ? 'int argc, char **argv' : argRegs.slice(0, 4).map((_, i) => 'uint64_t a' + i).join(', ');
  return `${isMain ? 'int' : 'uint64_t'} ${name}(${params}) {\n${indent(lines).join('\n')}\n}`;
}
