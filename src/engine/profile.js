import { entropy, histogram, printableRatio } from './util.js';

const URL_RE = /^(?:https?|wss?|ftp|file|data):\/\/[^\s"'<>]+/i;
const DOMAIN_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|dev|app|invalid|example|local|internal|co|gov|edu|info|xyz|cloud|site|ru|cn|de|uk|jp)(?::\d{1,5})?(?:\/[^\s"'<>]*)?$/i;
const PATH_RE = /^(?:\/|\.\/|\.\.\/|[A-Za-z]:\\)[^\s"'<>]{2,}$/;
const SECRET_VALUE_RE = /(?:api[_-]?key|secret|token|password|passwd|pwd|bearer|authorization|private[_-]?key|credential|session[_-]?id)\s*[:=]\s*['"]?[A-Za-z0-9_\-\.]{6,}/i;
const SECRET_INLINE_RE = /(?:sk[_-](?:live[_-]|test[_-])?[A-Za-z0-9]{12,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)/;
const FLAG_RE = /\b(?:flag|ctf|rea|htb|picoctf|DUCTF)\{[^}]{4,80}\}/i;
const EMAIL_RE = /^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/;
const FORMAT_RE = /^(?:%[-+ #0-9.*hlzjt]*[diouxXeEfFgGcspn]|\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4})+$/;

export function classifyString(s) {
  if (URL_RE.test(s)) return 'url';
  if (FLAG_RE.test(s)) return 'flag';
  if (SECRET_INLINE_RE.test(s) || (SECRET_VALUE_RE.test(s) && s.length < 160)) return 'secret';
  if (EMAIL_RE.test(s)) return 'email';
  if (PATH_RE.test(s)) return 'path';
  if (FORMAT_RE.test(s)) return 'format';
  if (DOMAIN_RE.test(s) && s.includes('.')) return 'domain';
  return 'text';
}

function isAsciiPrintable(c) {
  return (c >= 32 && c <= 126) || c === 9 || c === 10 || c === 13;
}

export function extractStrings(bytes, opts = {}) {
  const minLen = opts.minLen ?? 4;
  const maxScan = opts.maxScan ?? 8 * 1024 * 1024;
  const limit = opts.limit ?? 6000;
  const end = Math.min(bytes.length, maxScan);
  const found = [];

  let start = -1;
  for (let i = 0; i <= end; i++) {
    const c = i < end ? bytes[i] : 0;
    const ok = isAsciiPrintable(c) && c !== 9 && c !== 10 && c !== 13;
    if (ok) {
      if (start < 0) start = i;
    } else if (start >= 0) {
      const len = i - start;
      if (len >= minLen && len < 4096) {
        let s = '';
        for (let j = start; j < i; j++) s += String.fromCharCode(bytes[j]);
        found.push({ offset: start, encoding: 'ascii', value: s, kind: classifyString(s) });
      }
      start = -1;
    }
  }

  // UTF-16LE printable runs (ASCII range only, enough for embedded wide strings)
  let wstart = -1;
  for (let i = 0; i + 1 < end; i += 2) {
    const c = bytes[i], hi = bytes[i + 1];
    const ok = hi === 0 && c >= 32 && c <= 126;
    if (ok) {
      if (wstart < 0) wstart = i;
    } else if (wstart >= 0) {
      const chars = (i - wstart) / 2;
      if (chars >= minLen) {
        let s = '';
        for (let j = wstart; j < i; j += 2) s += String.fromCharCode(bytes[j]);
        found.push({ offset: wstart, encoding: 'utf-16le', value: s, kind: classifyString(s) });
      }
      wstart = -1;
    }
  }

  found.sort((a, b) => a.offset - b.offset);
  const truncated = found.length > limit;
  return { all: found.slice(0, limit), total: found.length, truncated, scanned: end };
}

function blockClass(bytes, start, end, ent, printable) {
  let zero = 0;
  for (let i = start; i < end; i++) if (bytes[i] === 0) zero++;
  const zeroRatio = zero / Math.max(1, end - start);
  if (zeroRatio >= 0.82) return 'zero';
  if (ent >= 7.2) return 'packed';
  if (printable >= 0.82) return 'text';
  if (ent >= 5.8) return 'dense';
  return 'code';
}

export function buildByteProfile(bytes, blockCount = 128) {
  const n = bytes.length || 1;
  const blocks = Math.max(1, Math.min(blockCount, n));
  const blockSize = Math.max(1, Math.ceil(n / blocks));
  const out = [];
  let maxEntropy = 0, sumEntropy = 0;
  for (let off = 0; off < n; off += blockSize) {
    const end = Math.min(n, off + blockSize);
    const ent = entropy(bytes, off, end);
    const pr = printableRatio(bytes, off, end);
    maxEntropy = Math.max(maxEntropy, ent);
    sumEntropy += ent;
    out.push({
      offset: off,
      size: end - off,
      entropy: Math.round(ent * 100) / 100,
      printable: Math.round(pr * 100) / 100,
      cls: blockClass(bytes, off, end, ent, pr),
    });
  }
  const overall = entropy(bytes);
  const highRanges = [];
  let cur = null;
  for (const b of out) {
    if (b.entropy >= 7.0) {
      if (!cur) cur = { start: b.offset, end: b.offset + b.size };
      else cur.end = b.offset + b.size;
    } else if (cur) {
      if (cur.end - cur.start >= Math.max(256, blockSize * 2)) highRanges.push(cur);
      cur = null;
    }
  }
  if (cur && cur.end - cur.start >= Math.max(256, blockSize * 2)) highRanges.push(cur);

  return {
    overall: Math.round(overall * 100) / 100,
    max: Math.round(maxEntropy * 100) / 100,
    blocks: out,
    blockSize,
    histogram: Array.from(histogram(bytes)),
    highRanges,
    packedEvidence: highRanges.length > 0,
  };
}
