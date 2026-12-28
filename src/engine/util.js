export function hex(n, width = 8, prefix = true) {
  let v = typeof n === 'bigint' ? n : BigInt(Math.max(0, Number(n) || 0));
  if (v < 0n) v = -v;
  const s = v.toString(16).padStart(width, '0');
  return prefix ? '0x' + s : s;
}

export function padHex(n, width = 2) {
  return Number(n).toString(16).padStart(width, '0');
}

export function bytesToHex(bytes, sep = ' ') {
  const out = [];
  for (let i = 0; i < bytes.length; i++) out.push(bytes[i].toString(16).padStart(2, '0'));
  return out.join(sep);
}

export function readU16(bytes, o, le = true) {
  if (o + 2 > bytes.length) return 0;
  return le ? bytes[o] | (bytes[o + 1] << 8) : (bytes[o] << 8) | bytes[o + 1];
}
export function readU32(bytes, o, le = true) {
  if (o + 4 > bytes.length) return 0;
  if (le) return (bytes[o] | (bytes[o + 1] << 8) | (bytes[o + 2] << 16) | (bytes[o + 3] << 24)) >>> 0;
  return ((bytes[o] << 24) | (bytes[o + 1] << 16) | (bytes[o + 2] << 8) | bytes[o + 3]) >>> 0;
}
export function readI32(bytes, o, le = true) {
  return readU32(bytes, o, le) | 0;
}
export function readU64(bytes, o, le = true) {
  if (o + 8 > bytes.length) return 0n;
  let v = 0n;
  if (le) {
    for (let i = 7; i >= 0; i--) v = (v << 8n) | BigInt(bytes[o + i]);
  } else {
    for (let i = 0; i < 8; i++) v = (v << 8n) | BigInt(bytes[o + i]);
  }
  return v;
}
export function readU64Num(bytes, o, le = true) {
  const v = readU64(bytes, o, le);
  return v <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(v) : Number.MAX_SAFE_INTEGER;
}
export function readU32Big(bytes, o, le = true) {
  return BigInt(readU32(bytes, o, le));
}

export function toHexBytes(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, '0');
  return s;
}

export function cstr(bytes, off, max = 512, encoding = 'utf8') {
  if (off < 0 || off >= bytes.length) return '';
  let end = off;
  const limit = Math.min(bytes.length, off + max);
  while (end < limit && bytes[end] !== 0) end++;
  return decodeBytes(bytes.subarray(off, end), encoding);
}

export function decodeBytes(bytes, encoding = 'utf8') {
  try {
    if (encoding === 'utf16le') {
      let s = '';
      for (let i = 0; i + 1 < bytes.length; i += 2) {
        const c = bytes[i] | (bytes[i + 1] << 8);
        if (c === 0) break;
        s += String.fromCharCode(c);
      }
      return s;
    }
    return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  } catch {
    return '';
  }
}

export function printableRatio(bytes, start = 0, end = bytes.length) {
  let p = 0, t = 0;
  for (let i = start; i < end; i++) {
    const c = bytes[i]; t++;
    if ((c >= 32 && c < 127) || c === 9 || c === 10 || c === 13) p++;
  }
  return t ? p / t : 0;
}

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

export function crc32(bytes, start = 0, end = bytes.length) {
  let c = 0xffffffff;
  for (let i = start; i < end; i++) c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

export function entropy(bytes, start = 0, end = bytes.length) {
  const n = end - start;
  if (n <= 0) return 0;
  const counts = new Uint32Array(256);
  for (let i = start; i < end; i++) counts[bytes[i]]++;
  let h = 0;
  for (let i = 0; i < 256; i++) {
    if (!counts[i]) continue;
    const p = counts[i] / n;
    h -= p * Math.log2(p);
  }
  return h;
}

export function histogram(bytes, start = 0, end = bytes.length) {
  const counts = new Uint32Array(256);
  for (let i = start; i < end; i++) counts[bytes[i]]++;
  return counts;
}

async function digest(algo, bytes) {
  const buf = await crypto.subtle.digest(algo, bytes);
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export async function hashAll(bytes) {
  const [sha256, sha1] = await Promise.all([digest('SHA-256', bytes), digest('SHA-1', bytes)]);
  return { sha256, sha1, crc32: crc32(bytes).toString(16).padStart(8, '0') };
}

export function basename(name = '') {
  const parts = name.split(/[\\/]/);
  return parts[parts.length - 1] || name;
}

export function clamp(v, lo, hi) {
  return Math.max(lo, Math.min(hi, v));
}

export function fmtBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(n < 10240 ? 2 : 1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

export function fmtTime(ts) {
  const d = new Date(ts);
  return d.toTimeString().slice(0, 8);
}

export function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

export function truncate(s, n = 80) {
  s = String(s ?? '');
  return s.length > n ? s.slice(0, n - 1) + '…' : s;
}

export function uleb(bytes, state) {
  let result = 0, shift = 0, b;
  do {
    b = bytes[state.pos++];
    result |= (b & 0x7f) << shift;
    shift += 7;
  } while (b & 0x80 && state.pos < bytes.length && shift < 35);
  return result >>> 0;
}

export function sleb(bytes, state) {
  let result = 0, shift = 0, b;
  do {
    b = bytes[state.pos++];
    result |= (b & 0x7f) << shift;
    shift += 7;
  } while (b & 0x80 && state.pos < bytes.length && shift < 35);
  if (shift < 32 && (b & 0x40)) result |= -1 << shift;
  return result | 0;
}
