#!/usr/bin/env python3
"""Generate Tauri icons for Linux, Windows and macOS from one source.

Usage: python3 scripts/generate-icons.py
Requires only Python 3 (standard library).
"""
import math
import struct
import zlib
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / 'src-tauri' / 'icons'
OUT.mkdir(parents=True, exist_ok=True)


def chunk(kind, data):
    return struct.pack('>I', len(data)) + kind + data + struct.pack('>I', zlib.crc32(kind + data) & 0xffffffff)


def make_png(size):
    ss = 2
    raw = bytearray()
    for y in range(size):
        row = bytearray([0])
        for x in range(size):
            acc = [0.0, 0.0, 0.0, 0.0]
            for dy in range(ss):
                for dx in range(ss):
                    px = (x + (dx + 0.5) / ss) / size * 2 - 1
                    py = (y + (dy + 0.5) / ss) / size * 2 - 1
                    r, g, b, a = sample(px, py)
                    acc[0] += r * a
                    acc[1] += g * a
                    acc[2] += b * a
                    acc[3] += a
            count = ss * ss
            a = acc[3] / count
            if a <= 0:
                row.extend((0, 0, 0, 0))
            else:
                def byte(value):
                    return max(0, min(255, int(round(value))))

                row.extend((
                    byte(acc[0] / acc[3]),
                    byte(acc[1] / acc[3]),
                    byte(acc[2] / acc[3]),
                    byte(a * 255),
                ))
        raw.extend(row)
    if len(raw) != size * (size * 4 + 1):
        raise ValueError(f"unexpected PNG row data size for {size}x{size}")
    ihdr = struct.pack('>IIBBBBB', size, size, 8, 6, 0, 0, 0)
    return b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', ihdr) + chunk(b'IDAT', zlib.compress(bytes(raw), 9)) + chunk(b'IEND', b'')


def sample(x, y):
    if y < -0.62:
        return 0, 0, 0, 0
    half = 0.74
    if y > 0.05:
        half *= max(0.0, 1.0 - (y - 0.05) / 0.92)
    if y < -0.42:
        dy = -0.42 - y
        corner = min(0.24, dy)
        limit = half - (0.24 - math.sqrt(max(0.0, 0.24 * 0.24 - (0.24 - corner) ** 2)))
        if abs(x) > limit:
            return 0, 0, 0, 0
    if abs(x) > half:
        return 0, 0, 0, 0

    t = max(0.0, min(1.0, (x + y + 1.4) / 2.8))
    r = int(45 + t * 105)
    g = int(125 - t * 60)
    b = int(235 - t * 10)
    border = abs(x) > half - 0.055 or y < -0.57 or (y > 0.05 and abs(x) > half - 0.05)
    if border:
        r, g, b = int(r * 0.7), int(g * 0.7), int(b * 0.8)

    if dist_to_segment(x, y, -0.38, 0.0, -0.09, 0.30) < 0.085 or \
       dist_to_segment(x, y, -0.09, 0.30, 0.43, -0.32) < 0.085:
        r, g, b = 255, 255, 255
    return r, g, b, 255


def dist_to_segment(px, py, ax, ay, bx, by):
    dx, dy = bx - ax, by - ay
    l2 = dx * dx + dy * dy
    t = max(0.0, min(1.0, ((px - ax) * dx + (py - ay) * dy) / l2))
    return math.hypot(px - (ax + t * dx), py - (ay + t * dy))


def make_ico(sizes):
    entries = [(s, make_png(s)) for s in sizes]
    out = bytearray(struct.pack('<HHH', 0, 1, len(entries)))
    offset = 6 + 16 * len(entries)
    for size, data in entries:
        out.extend(struct.pack('<BBBBHHII', 0 if size >= 256 else size,
                               0 if size >= 256 else size, 0, 0, 1, 32,
                               len(data), offset))
        offset += len(data)
    for _, data in entries:
        out.extend(data)
    return bytes(out)


def make_icns(entries):
    chunks = []
    for fourcc, size in entries:
        data = make_png(size)
        chunks.append(fourcc.encode('ascii') + struct.pack('>I', len(data) + 8) + data)
    body = b''.join(chunks)
    return b'icns' + struct.pack('>I', len(body) + 8) + body


def main():
    png32 = make_png(32)
    (OUT / 'icon.png').write_bytes(png32)
    (OUT / '32x32.png').write_bytes(png32)
    (OUT / '128x128.png').write_bytes(make_png(128))
    (OUT / '128x128@2x.png').write_bytes(make_png(256))
    (OUT / 'icon.ico').write_bytes(make_ico([16, 32, 48, 64, 128, 256]))
    (OUT / 'icon.icns').write_bytes(make_icns([('ic07', 128), ('ic08', 256), ('ic09', 512)]))
    for path in sorted(OUT.iterdir()):
        print(f'{path.name:20} {path.stat().st_size:8} bytes')


if __name__ == '__main__':
    main()
