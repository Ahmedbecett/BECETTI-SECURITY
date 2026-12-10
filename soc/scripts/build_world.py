"""Build ``soc/web/world.js`` — simplified country outlines for the GeoIP map.

Input  : Natural Earth 1:110 m "Admin 0 - countries" GeoJSON (public domain).
Output : soc/web/world.js with the land drawn as one SVG path per ring.

The map must be real geography, not a decorative blur, but it must also not
weigh the console down, so outlines are simplified with Douglas-Peucker and
stored as hundredths-of-a-degree integer deltas in base-36.

Usage:
    python3 soc/scripts/build_world.py path/to/ne_110m_admin_0_countries.geojson

Without an input file it prints the download command instead of inventing
geometry.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "web" / "world.js"
SOURCE_URL = ("https://raw.githubusercontent.com/nvkelso/natural-earth-vector/"
              "master/geojson/ne_110m_admin_0_countries.geojson")
#: Douglas-Peucker tolerance in degrees. 0.35 deg keeps coastlines readable at
#: console size while dropping sub-pixel detail.
TOLERANCE = 0.35
#: Drop rings smaller than this (islands nobody can see at 700 px wide).
MIN_RING_DEGREES = 0.6
#: Excluded: Antarctica is 30% of the file and never carries an alert.
SKIP = {"Antarctica"}

B36 = "0123456789abcdefghijklmnopqrstuvwxyz"


def b36(value: int, width: int) -> str:
    if value < 0:
        raise ValueError("negative value")
    digits = ""
    while value:
        digits = B36[value % 36] + digits
        value //= 36
    return digits.rjust(width, "0")


def encode_delta(units: int) -> str:
    """Encode a signed hundredth-degree delta as 3 base-36 chars."""
    if not -24696 <= units <= 24696:
        raise ValueError(f"delta out of range: {units}")
    return b36(units + 24696, 3)


def ring_area(ring: list[list[float]]) -> float:
    s = 0.0
    for i in range(len(ring) - 1):
        x1, y1 = ring[i]
        x2, y2 = ring[i + 1]
        s += x1 * y2 - x2 * y1
    return abs(s) / 2


def bbox_degrees(ring: list[list[float]]) -> float:
    xs = [p[0] for p in ring]
    ys = [p[1] for p in ring]
    return max(max(xs) - min(xs), max(ys) - min(ys))


def simplify(points: list[list[float]], tol: float) -> list[list[float]]:
    """Douglas-Peucker on (lon, lat) pairs."""
    if len(points) < 3:
        return points
    (x1, y1), (x2, y2) = points[0], points[-1]
    dx, dy = x2 - x1, y2 - y1
    norm = (dx * dx + dy * dy) ** 0.5
    best, index = -1.0, 0
    for i in range(1, len(points) - 1):
        px, py = points[i]
        if norm == 0:
            dist = ((px - x1) ** 2 + (py - y1) ** 2) ** 0.5
        else:
            dist = abs(dy * (px - x1) - dx * (py - y1)) / norm
        if dist > best:
            best, index = dist, i
    if best > tol:
        left = simplify(points[:index + 1], tol)
        right = simplify(points[index:], tol)
        return left[:-1] + right
    return [points[0], points[-1]]


def build(geojson: dict) -> tuple[str, int, int]:
    rings_out: list[str] = []
    kept = dropped = 0
    for feature in geojson.get("features", []):
        props = feature.get("properties") or {}
        name = props.get("ADMIN") or props.get("NAME") or ""
        if name in SKIP:
            continue
        geom = feature.get("geometry") or {}
        gtype = geom.get("type")
        if gtype == "Polygon":
            polys = [geom["coordinates"]]
        elif gtype == "MultiPolygon":
            polys = geom["coordinates"]
        else:
            continue
        for poly in polys:
            for ring in poly:
                if len(ring) < 4:
                    dropped += 1
                    continue
                if bbox_degrees(ring) < MIN_RING_DEGREES or ring_area(ring) < 0.15:
                    dropped += 1
                    continue
                simple = simplify(ring, TOLERANCE)
                if len(simple) < 4:
                    dropped += 1
                    continue
                # closed ring required for the fill rule
                if simple[0] != simple[-1]:
                    simple.append(simple[0])
                lon0 = round(simple[0][0] * 100)
                lat0 = round(simple[0][1] * 100)
                chunk = b36(lon0 + 24696, 3) + b36(lat0 + 24696, 3) + b36(len(simple), 2)
                prev = [lon0, lat0]
                for pt in simple[1:]:
                    cur = [round(pt[0] * 100), round(pt[1] * 100)]
                    chunk += encode_delta(cur[0] - prev[0]) + encode_delta(cur[1] - prev[1])
                    prev = cur
                rings_out.append(chunk)
                kept += 1
    return "|".join(rings_out), kept, dropped


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("usage: build_world.py <ne_110m_admin_0_countries.geojson>")
        print(f"download: curl -L -o /tmp/ne.geojson {SOURCE_URL}")
        return 2
    src = Path(argv[1])
    geojson = json.loads(src.read_text(encoding="utf-8"))
    payload, kept, dropped = build(geojson)
    template = (Path(__file__).resolve().parent.parent / "web" / "world.js").read_text(encoding="utf-8")
    start = template.index('var RAW = "')
    end = template.index('";', start) + 2
    out = template[:start] + 'var RAW = "' + payload + '";' + template[end:]
    OUT.write_text(out, encoding="utf-8")
    print(f"wrote {OUT} — {kept} rings kept, {dropped} dropped, {len(payload):,} chars")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
