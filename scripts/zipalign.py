#!/usr/bin/env python3
"""Minimal Android-compatible zipalign: rewrite a ZIP so stored entry data is
4-byte aligned (4096 for uncompressed .so files), preserving compression."""
import struct, sys, zlib, zipfile

def dos_datetime(dt):
    y, mo, d, h, mi, s = dt
    if y < 1980: y, mo, d, h, mi, s = 1980, 1, 1, 0, 0, 0
    return ((h << 11) | (mi << 5) | (s // 2)), (((y - 1980) << 9) | (mo << 5) | d)

def main(src, dst):
    with zipfile.ZipFile(src) as zin:
        entries = []
        for info in zin.infolist():
            data = zin.read(info.filename)
            method = zipfile.ZIP_STORED if info.compress_type == zipfile.ZIP_STORED else zipfile.ZIP_DEFLATED
            name = info.filename.encode('utf-8')
            if method == zipfile.ZIP_STORED:
                comp = data
            else:
                c = zlib.compressobj(9, zlib.DEFLATED, -15)
                comp = c.compress(data) + c.flush()
            entries.append({
                'name': name, 'data': data, 'comp': comp, 'method': method,
                'date_time': info.date_time, 'external_attr': info.external_attr,
                'crc': zlib.crc32(data) & 0xffffffff,
            })

    out = bytearray()
    central = []
    for e in entries:
        offset = len(out)
        stored = e['method'] == zipfile.ZIP_STORED
        align = 4096 if stored and e['name'].lower().endswith(b'.so') else 4
        flags = 0x0800  # UTF-8 names
        base = offset + 30 + len(e['name']) + 4
        pad = (-base) % align
        extra = struct.pack('<HH', 0xD935, pad) + b'\x00' * pad if pad else b''
        dtime, ddate = dos_datetime(e['date_time'])
        out += struct.pack('<IHHHHHIIIHH', 0x04034b50, 20, flags, e['method'], dtime, ddate,
                           e['crc'], len(e['comp']), len(e['data']), len(e['name']), len(extra))
        out += e['name'] + extra + e['comp']
        central.append((e, offset, flags, dtime, ddate))

    cd_offset = len(out)
    for e, offset, flags, dtime, ddate in central:
        out += struct.pack('<IHHHHHHIIIHHHHHII', 0x02014b50, 0x031e, 20, flags, e['method'], dtime, ddate,
                           e['crc'], len(e['comp']), len(e['data']), len(e['name']), 0, 0, 0, 0,
                           e['external_attr'], offset)
        out += e['name']
    cd_size = len(out) - cd_offset
    out += struct.pack('<IHHHHIIH', 0x06054b50, 0, 0, len(entries), len(entries), cd_size, cd_offset, 0)
    with open(dst, 'wb') as f:
        f.write(out)
    print(f'zipalign: {len(entries)} entries -> {dst} ({len(out)} bytes)')

if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2])
