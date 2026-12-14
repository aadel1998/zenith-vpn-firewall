import math
import os
import struct
import zlib


def make_png(size: int) -> bytes:
    w = h = size
    rows = []
    cx = (w - 1) / 2.0
    cy = (h - 1) / 2.0

    for y in range(h):
        row = bytearray([0])  # filter type 0
        ny = (y - cy) / (h * 0.44)
        for x in range(w):
            nx = (x - cx) / (w * 0.42)
            # Shield silhouette: rounded top + tapered bottom tip
            in_shield = False
            edge_dist = 1.0
            if -1.0 <= ny <= 1.05:
                if ny < -0.55:
                    # Top crown arc
                    half_w = 0.92
                    dy = (ny + 0.55) / 0.45
                    dx = abs(nx) / half_w
                    r = math.hypot(dx * 0.35, dy)
                    in_shield = abs(nx) <= half_w and ny >= -0.95 + 0.22 * (nx * nx)
                else:
                    # Taper cleanly toward bottom tip (ny = 1.02)
                    t = max(0.0, (ny + 0.55) / 1.57)
                    half_w = 0.92 * (1.0 - (t ** 1.65))
                    in_shield = abs(nx) <= half_w
                    edge_dist = (half_w - abs(nx)) * (w * 0.42)

            if in_shield:
                # Dark slate-navy base with vibrant cyan/emerald glow border + inner "Z" bolt
                t_grad = (y / float(h))
                r_col = int(14 + 10 * (1.0 - t_grad))
                g_col = int(28 + 38 * (1.0 - t_grad))
                b_col = int(52 + 44 * (1.0 - t_grad))

                # Glowing border
                border = (abs(ny - (-0.95 + 0.22 * nx * nx)) < 0.10) or (edge_dist < max(1.4, size * 0.08))
                # Inner Z-bolt
                ux = nx / 0.55
                uy = (ny - 0.0) / 0.52
                on_z = False
                if abs(ux) <= 0.85 and abs(uy) <= 0.85:
                    if abs(uy + 0.55) < 0.16 or abs(uy - 0.55) < 0.16:
                        on_z = True
                    elif abs(uy + ux * 0.65) < 0.18:
                        on_z = True

                if on_z:
                    row.extend([52, 245, 200, 255])
                elif border:
                    row.extend([34, 211, 238, 255])
                else:
                    row.extend([r_col, g_col, b_col, 255])
            else:
                row.extend([0, 0, 0, 0])
        rows.append(bytes(row))

    raw = b"".join(rows)
    comp = zlib.compress(raw, 9)

    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", comp) + chunk(b"IEND", b"")


def write_ico(out_path: str) -> None:
    sizes = [16, 32, 48, 256]
    pngs = [make_png(s) for s in sizes]
    header = struct.pack("<HHH", 0, 1, len(sizes))
    offset = 6 + 16 * len(sizes)
    entries = []
    for s, data in zip(sizes, pngs):
        dim = 0 if s >= 256 else s
        entries.append(struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(data), offset))
        offset += len(data)
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "wb") as f:
        f.write(header)
        for e in entries:
            f.write(e)
        for data in pngs:
            f.write(data)


if __name__ == "__main__":
    out = os.path.join(os.path.dirname(__file__), "..", "ui_host", "resources", "zenith.ico")
    write_ico(os.path.abspath(out))
    print("Generated:", os.path.abspath(out))
