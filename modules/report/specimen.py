"""Spesimen: awan titik 3D dari glyph heksadesimal, bentuknya ditentukan SHA-256 sampel.

Satu sumber bentuk untuk web (diputar di canvas oleh static/specimen.js) dan laporan (SVG statis),
supaya sampel yang sama selalu tampil dengan bentuk yang sama di mana pun. Murni dekoratif: tidak
memuat data sampel selain hash yang memang sudah tercetak di halaman.
"""
from __future__ import annotations

import math
import re

_HEX = re.compile(r"[0-9a-f]+")
FALLBACK_SEED = "a52d2105d680d029f9cc5c9c77f639e47ae520e41ce7294bbad77b8f2931796a"


def _rng(seed: int):
    """mulberry32: kecil, deterministik, cukup acak untuk bentuk."""
    state = seed & 0xFFFFFFFF

    def nxt() -> float:
        nonlocal state
        state = (state + 0x6D2B79F5) & 0xFFFFFFFF
        t = state
        t = ((t ^ (t >> 15)) * (t | 1)) & 0xFFFFFFFF
        t ^= (t + (((t ^ (t >> 7)) * (t | 61)) & 0xFFFFFFFF)) & 0xFFFFFFFF
        return ((t ^ (t >> 14)) & 0xFFFFFFFF) / 4294967296

    return nxt


def clean_seed(seed: str | None) -> str:
    s = (seed or "").lower()
    s = "".join(_HEX.findall(s))
    return s if len(s) >= 16 else FALLBACK_SEED


def tag(seed: str | None) -> str:
    """Label spesimen, mis. SPC-A52D2105."""
    return "SPC-" + clean_seed(seed)[:8].upper()


def points(seed: str | None, n: int = 560) -> list[list]:
    """Titik [x, y, z, glyph] di dalam bola satuan. Bentuk: kapsid dengan duri sebanyak 5–10."""
    seed = clean_seed(seed)
    rnd = _rng(int(seed[:8], 16) ^ int(seed[8:16], 16))
    spikes = 5 + int(rnd() * 6)
    axes = []
    for _ in range(spikes):
        z = rnd() * 2 - 1
        a = rnd() * math.tau
        r = math.sqrt(1 - z * z)
        axes.append((r * math.cos(a), z, r * math.sin(a)))
    lobes = 2 + int(rnd() * 3)
    phase = rnd() * math.tau
    golden = math.pi * (3 - math.sqrt(5))
    out: list[list] = []
    for i in range(n):
        y = 1 - 2 * (i + 0.5) / n
        rr = math.sqrt(max(0.0, 1 - y * y))
        th = golden * i
        v = (math.cos(th) * rr, y, math.sin(th) * rr)
        bump = sum(max(0.0, v[0] * a[0] + v[1] * a[1] + v[2] * a[2]) ** 14 for a in axes)
        wobble = math.sin(lobes * math.atan2(v[2], v[0]) + phase) * math.cos(lobes * v[1])
        rad = 0.62 + 0.05 * wobble + 0.3 * min(bump, 1.0)
        out.append([round(v[0] * rad, 3), round(v[1] * rad, 3), round(v[2] * rad, 3), seed[i % len(seed)]])
    # tangkai duri: glyph berjajar keluar dari permukaan
    for k, a in enumerate(axes):
        for j in range(4):
            d = 0.93 + j * 0.05
            out.append([round(a[0] * d, 3), round(a[1] * d, 3), round(a[2] * d, 3), seed[(k * 4 + j) % len(seed)]])
    return out


def project(pts: list[list], yaw: float = 0.6, tilt: float = 0.38, f: float = 3.2):
    """Proyeksi perspektif. Hasil (sx, sy, depth01, glyph), diurutkan dari belakang ke depan."""
    cy, sy = math.cos(yaw), math.sin(yaw)
    cx, sx = math.cos(tilt), math.sin(tilt)
    res = []
    for x, y, z, g in pts:
        x1, z1 = x * cy + z * sy, -x * sy + z * cy
        y2, z2 = y * cx - z1 * sx, y * sx + z1 * cx
        s = f / (f - z2)
        res.append((x1 * s, y2 * s, (z2 + 1) / 2, g))
    res.sort(key=lambda p: p[2])
    return res


def svg(seed: str | None, size: int = 200) -> str:
    """SVG statis untuk laporan (tanpa script). Warna lewat class g0..g4, diatur CSS laporan."""
    half = size / 2
    scale = size * 0.4
    parts = [f'<svg class="specimen" viewBox="0 0 {size} {size}" width="{size}" height="{size}" '
             f'role="img" aria-label="Spesimen {tag(seed)}">']
    for sx, sy, d, g in project(points(seed)):
        bucket = min(4, int(d * 5))
        fs = 4.6 + 3.6 * d
        parts.append(f'<text x="{half + sx * scale:.1f}" y="{half + sy * scale:.1f}" class="g{bucket}" '
                     f'font-size="{fs:.1f}">{g}</text>')
    parts.append("</svg>")
    return "".join(parts)
