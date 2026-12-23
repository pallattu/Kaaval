#!/usr/bin/env python3
"""Generate a clean 128x128 PNG icon for the Kaaval VS Code extension using stdlib only."""
import math
import pathlib
import struct
import zlib

WIDTH = 128
HEIGHT = 128


def chunk(tag: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(tag + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)


def inside_shield(x: int, y: int) -> float:
    nx = (x - 63.5) / 40.0
    ny = (y - 20.0) / 86.0
    if ny < 0.0 or ny > 1.0:
        return -1.0
    if ny <= 0.48:
        half_w = 0.96 - 0.08 * ny
    else:
        t = (ny - 0.48) / 0.52
        half_w = 0.92 * max(0.0, 1.0 - t ** 1.65)
    return half_w - abs(nx)


def dist_to_segment(px: float, py: float, ax: float, ay: float, bx: float, by: float) -> float:
    vx, vy = bx - ax, by - ay
    wx, wy = px - ax, py - ay
    denom = vx * vx + vy * vy
    t = 0.0 if denom == 0 else max(0.0, min(1.0, (wx * vx + wy * vy) / denom))
    dx, dy = px - (ax + t * vx), py - (ay + t * vy)
    return math.hypot(dx, dy)


def render_png(out_path: pathlib.Path) -> None:
    rows = bytearray()
    for y in range(HEIGHT):
        rows.append(0)  # filter type 0
        for x in range(WIDTH):
            # Deep slate background matching galleryBanner (#0f172a)
            r, g, b, a = 15, 23, 42, 255
            sd = inside_shield(x, y)
            if sd >= 0.0:
                if sd < 0.14:
                    # Crisp cyan border
                    r, g, b = 56, 189, 248
                else:
                    # Subtle vertical slate gradient inside shield
                    t = max(0.0, min(1.0, (y - 20.0) / 86.0))
                    r = int(20 + 10 * t)
                    g = int(42 + 28 * (1.0 - t))
                    b = int(76 + 38 * (1.0 - t))

                # Checkmark glyph representing verified reachability
                d1 = dist_to_segment(x, y, 47.0, 64.0, 59.0, 76.0)
                d2 = dist_to_segment(x, y, 59.0, 76.0, 82.0, 50.0)
                if min(d1, d2) <= 5.2:
                    r, g, b = 52, 211, 153
            rows.extend((r, g, b, a))

    ihdr = struct.pack(">IIBBBBB", WIDTH, HEIGHT, 8, 6, 0, 0, 0)
    png = (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(bytes(rows), level=9))
        + chunk(b"IEND", b"")
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(png)


if __name__ == "__main__":
    target = pathlib.Path(__file__).resolve().parent.parent / "media" / "icon.png"
    render_png(target)
    print(f"Wrote {target} ({target.stat().st_size} bytes)")
