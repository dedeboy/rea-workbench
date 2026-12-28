#!/usr/bin/env python3
# Generate the REA Workbench app icon (ink target mark on cream paper) as PNGs
# using only the Python standard library. Run: python3 scripts/make-icons.py
import os, struct, zlib

CREAM = (244, 239, 228)
INK = (30, 26, 20)
VERMILION = (195, 64, 42)

def lerp(a, b, t):
    return tuple(round(a[i] + (b[i] - a[i]) * t) for i in range(3))

def sample(nx, ny):
    # coordinates in [0,1] centered at 0
    x = nx * 2 - 1
    y = ny * 2 - 1
    d = (x * x + y * y) ** 0.5
    # paper background with a thin ink frame
    if abs(x) > 0.955 or abs(y) > 0.955:
        return None  # transparent outside rounded-ish frame corners handled below
    if max(abs(x), abs(y)) > 0.92:
        return INK
    # outer ink ring
    if 0.56 < d <= 0.66:
        return INK
    # vermilion field
    if 0.30 < d <= 0.56:
        return VERMILION
    # inner ink ring / bullseye
    if 0.14 < d <= 0.30:
        return CREAM
    if d <= 0.14:
        return INK
    return CREAM

def render(size, ss=4):
    rows = []
    for py in range(size):
        row = bytearray()
        for px in range(size):
            acc = [0.0, 0.0, 0.0]
            alpha = 0.0
            for sy in range(ss):
                for sx in range(ss):
                    nx = (px + (sx + 0.5) / ss) / size
                    ny = (py + (sy + 0.5) / ss) / size
                    c = sample(nx, ny)
                    if c is not None:
                        acc[0] += c[0]; acc[1] += c[1]; acc[2] += c[2]; alpha += 1.0
            n = ss * ss
            if alpha == 0:
                row += bytes((0, 0, 0, 0))
            else:
                row += bytes((round(acc[0] / alpha), round(acc[1] / alpha), round(acc[2] / alpha), round(255 * alpha / n)))
        rows.append(bytes(row))
    return rows

def write_png(path, size, rows):
    raw = b''.join(b'\x00' + r for r in rows)
    def chunk(tag, data):
        return struct.pack('>I', len(data)) + tag + data + struct.pack('>I', zlib.crc32(tag + data) & 0xffffffff)
    png = b'\x89PNG\r\n\x1a\n'
    png += chunk(b'IHDR', struct.pack('>IIBBBBB', size, size, 8, 6, 0, 0, 0))
    png += chunk(b'IDAT', zlib.compress(raw, 9))
    png += chunk(b'IEND', b'')
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'wb') as f:
        f.write(png)

root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
targets = [
    ('android/res/mipmap-mdpi/ic_launcher.png', 48),
    ('android/res/mipmap-hdpi/ic_launcher.png', 72),
    ('android/res/mipmap-xhdpi/ic_launcher.png', 96),
    ('android/res/mipmap-xxhdpi/ic_launcher.png', 144),
    ('android/res/mipmap-xxxhdpi/ic_launcher.png', 192),
    ('desktop/icon.png', 256),
]
rendered = {}
for rel, size in targets:
    rows = render(size, 3 if size <= 192 else 2)
    rendered[size] = rows
    write_png(os.path.join(root, rel), size, rows)
    print('wrote', rel, size)

def png_bytes(size, rows):
    raw = b''.join(b'\x00' + r for r in rows)
    def chunk(tag, data):
        return struct.pack('>I', len(data)) + tag + data + struct.pack('>I', zlib.crc32(tag + data) & 0xffffffff)
    return (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', size, size, 8, 6, 0, 0, 0))
            + chunk(b'IDAT', zlib.compress(raw, 9)) + chunk(b'IEND', b''))

# Windows multi-size ICO (PNG-compressed images)
sizes = [48, 256]
ico = bytearray(struct.pack('<HHH', 0, 1, len(sizes)))
images = []
offset = 6 + 16 * len(sizes)
for sz in sizes:
    data = png_bytes(sz, rendered[sz] if sz in rendered else render(sz, 3))
    images.append(data)
    ico += struct.pack('<BBBBHHII', sz if sz < 256 else 0, sz if sz < 256 else 0, 0, 0, 1, 32, len(data), offset)
    offset += len(data)
for data in images:
    ico += data
open(os.path.join(root, 'desktop', 'icon.ico'), 'wb').write(ico)
print('wrote desktop/icon.ico')

# macOS ICNS (PNG chunks ic08 = 256, ic09 = 512)
def icns_chunk(tag, data):
    return tag + struct.pack('>I', len(data) + 8) + data
rows256 = rendered[256]
rows512 = render(512, 2)
body = icns_chunk(b'ic08', png_bytes(256, rows256)) + icns_chunk(b'ic09', png_bytes(512, rows512))
open(os.path.join(root, 'desktop', 'icon.icns'), 'wb').write(b'icns' + struct.pack('>I', len(body) + 8) + body)
print('wrote desktop/icon.icns')
