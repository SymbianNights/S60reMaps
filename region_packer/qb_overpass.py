"""Global on-the-fly Smart2Go /qb (.cdt) tile generator backed by Overpass API.

Pure Python stdlib — works anywhere on Earth (Bergen, Belgium, Belarus, Botswana)
with zero pre-downloaded country PBFs or SQLite region databases.

Supports:
  z = 7..9   : Instant valid parent tile container (links down to children)
  z = 10..12 : Major roads + place labels via Overpass QL
  z = 13     : Single-query bbox split into 4 z=14 children + sel=48 street names/refs
  z = 14     : Full roads (sel=56..60) + sel=63 style attributes
"""
import collections
import hashlib
import json
import math
import struct
import urllib.parse
import urllib.request
import zlib

OVERPASS_MIRRORS = (
    'https://overpass.private.coffee/api/interpreter',
    'https://overpass-api.de/api/interpreter',
    'https://lz4.overpass-api.de/api/interpreter',
    'https://overpass.kumi.systems/api/interpreter',
)

STYLE_WORDS = [0x6CC0001A, 0x06000008, 0x0DC00008]
MAX_PARTS = 460
MAX_POINTS = 4400
CLASS_CAPS = {'steps': 8}
WIDE_CLASSES = {
    'motorway', 'trunk', 'motorway_link', 'trunk_link',
    'primary', 'primary_link', 'secondary', 'secondary_link',
    'tertiary', 'tertiary_link', 'residential', 'unclassified', 'living_street',
}
DOTTED_CLASSES = {'footway', 'path', 'steps', 'cycleway'}
PRIORITY_LIST = [
    'motorway', 'motorway_link',
    'trunk', 'trunk_link',
    'primary', 'primary_link',
    'secondary', 'secondary_link',
    'tertiary', 'tertiary_link',
    'residential', 'living_street', 'unclassified', 'pedestrian',
    'service', 'track', 'footway', 'path', 'cycleway', 'steps',
]
PRIORITY = {c: i for i, c in enumerate(PRIORITY_LIST)}
RESERVE_QUOTAS = [
    ('primary', 14), ('secondary', 14), ('trunk', 10), ('tertiary', 10),
    ('residential', 18), ('living_street', 6), ('pedestrian', 14),
    ('footway', 16), ('path', 10), ('cycleway', 6),
    ('service', 10), ('track', 6), ('steps', 4),
]
TAIL_AFTER_COUNTS_19B = [0, 1, 1, 1, 1, 0, 0]
ROAD_SEL_SLOT = {
    'motorway': 1, 'motorway_link': 1,
    'trunk': 1, 'trunk_link': 1,
    'primary': 2, 'primary_link': 2,
    'secondary': 3, 'secondary_link': 3,
    'tertiary': 3, 'tertiary_link': 3,
}


# ---- Smart2Go bit & key helpers (matching qb_encoder.py exactly) ----

def fixed(v, n):
    return [(v >> i) & 1 for i in range(n)]


def gamma_msb(n):
    k = n.bit_length() - 1
    return [0] * k + [1] + fixed(n - (1 << k), k)


def gamma_lsb(n):
    b = n.bit_length() - 1
    return [0] * b + [1] + fixed(n - (1 << b), b)


def rice(v, k):
    q, r = divmod(abs(v), 1 << k)
    return [int(v < 0)] + [1] * q + [0] + fixed(r, k)


def rice_unsigned(v, k):
    q = v >> k
    return [1] * q + [0] + fixed(v & ((1 << k) - 1), k)


def pack_bits(bits):
    out = bytearray((len(bits) + 7) // 8)
    for i, bit in enumerate(bits):
        if bit:
            out[i >> 3] |= 1 << (i & 7)
    return bytes(out)


def align_to_byte(bits):
    rem = len(bits) & 7
    if rem:
        bits.extend([0] * (8 - rem))


def len_prefix(n):
    v = n - 1
    if v < 255:
        return bytes([v])
    if v < 65535:
        return bytes([255]) + v.to_bytes(2, 'little')
    return bytes([255, 255, 255]) + v.to_bytes(3, 'little')


def encode_key(z, x, y):
    return (1 << (2 * z)) | (y << z) | x


def decode_key(key):
    if key < 4:
        raise ValueError('Invalid Smart2Go tile key')
    z = (key.bit_length() - 1) // 2
    if z < 1 or z > 15 or (key >> (2 * z)) != 1:
        raise ValueError('Invalid Smart2Go tile key')
    mask = (1 << z) - 1
    x = key & mask
    y = (key >> z) & mask
    if y >= (1 << (z - 1)):
        raise ValueError('Smart2Go y out of latitude bounds')
    return z, x, y


def tile_bbox(z, x, y, pad_frac=0.0):
    span = 360.0 / (1 << z)
    west = x * span - 180.0
    south = y * span - 90.0
    east = west + span
    north = south + span
    if pad_frac > 0:
        p = span * pad_frac
        west = max(-180.0, west - p)
        east = min(180.0, east + p)
        south = max(-89.9, south - p)
        north = min(89.9, north + p)
    return south, west, north, east


def style_ref_for(cl, name=None):
    if cl in WIDE_CLASSES or (cl == 'service' and name):
        return 0
    return 2 if cl in DOTTED_CLASSES else 1


def road_slot_for(cl):
    return ROAD_SEL_SLOT.get(cl, 4)


def clip_seg(a, b, lo_b=-1024, hi_b=1023):
    x, y = a
    dx, dy = b[0] - x, b[1] - y
    lo, hi = 0.0, 1.0
    for p, q in [(-dx, x - lo_b), (dx, hi_b - x), (-dy, y - lo_b), (dy, hi_b - y)]:
        if p == 0:
            if q < 0:
                return None
        elif p < 0:
            lo = max(lo, q / p)
        else:
            hi = min(hi, q / p)
        if lo > hi:
            return None
    pts = [(round(x + t * dx), round(y + t * dy)) for t in (lo, hi)]
    return pts if pts[0] != pts[1] else None


def geom_len(pts):
    return sum(((b[0] - a[0]) ** 2 + (b[1] - a[1]) ** 2) ** 0.5 for a, b in zip(pts, pts[1:]))


def select_balanced(rows):
    indexed = list(enumerate(rows))
    lens = {i: geom_len(r['local']) for i, r in indexed}
    ordered = sorted(indexed, key=lambda kv: (PRIORITY.get(kv[1]['class_name'], 99), -lens[kv[0]], kv[1]['osm_id']))
    by_class = collections.defaultdict(list)
    for item in ordered:
        by_class[item[1]['class_name']].append(item)

    chosen = []
    chosen_ids = set()
    used_pts = 0
    counts = collections.Counter()

    def try_add(idx, row):
        nonlocal used_pts
        if idx in chosen_ids or len(chosen) >= MAX_PARTS:
            return False
        cap = CLASS_CAPS.get(row['class_name'])
        if cap is not None and counts[row['class_name']] >= cap:
            return False
        n = len(row['local'])
        if used_pts + n > MAX_POINTS:
            return False
        chosen.append((idx, row))
        chosen_ids.add(idx)
        counts[row['class_name']] += 1
        used_pts += n
        return True

    for cls, quota in RESERVE_QUOTAS:
        for idx, row in by_class.get(cls, []):
            if counts[cls] >= quota:
                break
            try_add(idx, row)
    for idx, row in ordered:
        if len(chosen) >= MAX_PARTS or used_pts >= MAX_POINTS:
            break
        try_add(idx, row)
    return [r for _, r in sorted(chosen, key=lambda kv: kv[0])], used_pts


def _pack_selectors(records):
    word_masks = {}
    for sel in sorted(records):
        wi = sel // 32
        word_masks[wi] = word_masks.get(wi, 0) | (1 << (sel & 31))
    gm = 0
    for wi in word_masks:
        gm |= 1 << wi
    hdr = bytearray([0x00, gm])
    for wi in sorted(word_masks):
        hdr.extend(struct.pack('<I', word_masks[wi]))
    lens = bytearray()
    pays = bytearray()
    for sel in sorted(records):
        p = records[sel]
        lens.extend(len_prefix(len(p)))
        pays.extend(p)
    return bytes(hdr) + bytes(lens) + bytes(pays)


def _write_str_table(bits, occ_indices, unique_strs):
    """Exact Unicorn/C5-verified Nokia StringTable (0x28DC08 = idx + strs)."""
    if not unique_strs or not occ_indices:
        bits.append(0)
        bits.extend(gamma_lsb(1))
        return
    raw = b''.join(s.encode('utf8') + b'\x00' for s in unique_strs)
    idx_bytes = (
        b''.join(struct.pack('<H', i) for i in occ_indices)
        if len(occ_indices) >= 0x100
        else bytes(occ_indices)
    )
    bits.append(1)
    comp_idx = zlib.compress(idx_bytes)
    bits.extend(gamma_lsb(len(occ_indices) + 1))
    bits.extend(gamma_lsb(len(comp_idx) + 1))
    bits.extend(gamma_lsb(len(idx_bytes)))
    align_to_byte(bits)
    for byte in comp_idx:
        bits.extend(fixed(byte, 8))
    comp_raw = zlib.compress(raw)
    bits.extend(gamma_lsb(len(unique_strs) + 1))
    bits.extend(gamma_lsb(len(comp_raw) + 1))
    bits.extend(gamma_lsb(len(raw)))
    align_to_byte(bits)
    for byte in comp_raw:
        bits.extend(fixed(byte, 8))


def _encode_unique(values):
    raw_unique = sorted({v for v in values if v})[:255]
    v2i = {v: idx for idx, v in enumerate(raw_unique)}
    occ = []
    linked = []
    for v in values:
        idx = v2i.get(v) if v else None
        if idx is None:
            linked.append(False)
            continue
        occ.append(idx)
        linked.append(True)
    return occ, raw_unique, linked


def build_sel48_payload(counts_4x6, per_seg_name, per_seg_ref=None):
    total = sum(counts_4x6)
    if per_seg_ref is None:
        per_seg_ref = [None] * total
    occ_streets, uniq_streets, has_street = _encode_unique(per_seg_name)
    occ_refs, uniq_refs, has_ref = _encode_unique(per_seg_ref)
    bits = fixed(0, 5)
    for c in counts_4x6:
        bits.extend(rice_unsigned(c, 0))
    # Table order matching 0x3BB188: t140, t80, tA0, tC0, tE0
    _write_str_table(bits, occ_refs, uniq_refs)
    _write_str_table(bits, [], [])
    _write_str_table(bits, [], [])
    _write_str_table(bits, [], [])
    _write_str_table(bits, [], [])
    bits.extend(fixed(0, 5))
    bits.extend(fixed(0, 5))
    _write_str_table(bits, [0] * (total * 2), [''])
    # t120 = street names table referenced by seg_to_street
    _write_str_table(bits, occ_streets, uniq_streets)
    for i in range(total):
        bits.extend(gamma_lsb(2 if has_ref[i] else 1))
        bits.extend(gamma_lsb(2 if has_street[i] else 1))
        bits.append(0)
        bits.extend(gamma_lsb(1))
        bits.extend(gamma_lsb(1))
        bits.extend(gamma_lsb(1))
        bits.extend(gamma_lsb(1))
        bits.extend([0, 0])
    return pack_bits(bits)


def _overpass_fetch(query, timeout=15):
    data = urllib.parse.urlencode({'data': query}).encode('utf-8')
    last_err = None
    for url in OVERPASS_MIRRORS:
        try:
            req = urllib.request.Request(
                url, data=data,
                headers={'User-Agent': 'S60reMaps/1.0', 'Content-Type': 'application/x-www-form-urlencoded'},
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if resp.status == 200:
                    return json.loads(resp.read(24 * 1024 * 1024).decode('utf-8'))
        except Exception as exc:
            last_err = exc
    raise RuntimeError(f'All Overpass mirrors failed: {last_err}')


def _roads_for_tile_from_elements(elements, z, x, y):
    origin = ((2 * x + 1) * (1 << (31 - z)), (2 * y + 1) * (1 << (31 - z)))
    scale = 1 << (21 - z)  # z=14 -> 128
    rows = []
    for el in elements:
        if el.get('type') != 'way':
            continue
        tags = el.get('tags') or {}
        hw = tags.get('highway')
        if not hw or hw not in PRIORITY:
            continue
        geom = el.get('geometry') or []
        if len(geom) < 2:
            continue
        pts = [
            (
                round(((pt['lon'] + 180.0) * (1 << 32) / 360.0 - origin[0]) / scale),
                round(((pt['lat'] + 90.0) * (1 << 32) / 360.0 - origin[1]) / scale),
            )
            for pt in geom
        ]
        active, parts = [], []
        for a, b in zip(pts, pts[1:]):
            k = clip_seg(a, b)
            if not k:
                if active:
                    parts.append(active)
                    active = []
            elif active and active[-1] == k[0]:
                active.append(k[1])
            else:
                if active:
                    parts.append(active)
                active = k
        if active:
            parts.append(active)
        name = tags.get('name')
        ref = tags.get('ref')
        oid = int(el.get('id', 0))
        for part in parts:
            start = 0
            while start < len(part) - 1:
                chunk = part[start:start + 128]
                if len(chunk) >= 2:
                    rows.append({'osm_id': oid, 'class_name': hw, 'name': name, 'ref': ref, 'local': chunk})
                start += 127
    return rows


def _encode_road_tile(z, x, y, rows, buildings_payload=None):
    if not rows and not buildings_payload:
        return None, [], [], [0] * 6
    selected, used_pts = select_balanced(rows) if rows else ([], 0)
    buckets = [[], [], [], [], [], []]
    for r in selected:
        buckets[road_slot_for(r['class_name'])].append(r)
    counts_6 = [len(b) for b in buckets]
    ordered = [r for b in buckets for r in b]
    refs = [
        0 if slot != 4 else style_ref_for(r['class_name'], r['name'])
        for slot, b in enumerate(buckets)
        for r in b
    ]
    records = {}
    for slot, grp in enumerate(buckets):
        if not grp:
            continue
        sel = 56 + slot
        meta = ([1, 1, 1, 1] + fixed(sel, 8)
                + [1] + fixed(z, 4)
                + [1, 0, 0] + fixed(x, 14)
                + [1, 0, 0] + fixed(y, 14)
                + [1, 1] + fixed(0, 24))
        if len(grp) > 1:
            meta += [0] * (len(grp) - 1)
        bits = fixed(9, 5) + fixed(3, 5) + gamma_msb(len(grp)) + [1] + fixed(len(meta), 24) + meta
        for r in grp:
            bits += [0] + gamma_msb(len(r['local']))
            last = (0, 0)
            for i, pt in enumerate(r['local']):
                bits += rice(pt[0] - last[0], 9 if i == 0 else 3) + rice(pt[1] - last[1], 9 if i == 0 else 3)
                last = pt
        records[sel] = pack_bits(bits)
    ab = fixed(4, 5)
    for cnt in counts_6:
        ab += rice_unsigned(cnt, 4)
    ab += gamma_msb(1) + [0] + fixed(0, 7) + [0]
    for ref in refs:
        w = STYLE_WORDS[ref]
        ab += (fixed((w >> 29) & 3, 2) + fixed((w >> 31) & 1, 1) + fixed((w >> 22) & 15, 4) + [0]
               + fixed((w >> 26) & 7, 3) + [0] + fixed(0, 4) + [1] + fixed(w & 1023, 10) + [0, 0, 0])
    records[63] = pack_bits(ab)
    if buildings_payload:
        records[66] = buildings_payload
    seg_names = [r['name'] for r in ordered]
    seg_refs = [r['ref'] for r in ordered]
    return _pack_selectors(records), seg_names, seg_refs, counts_6


def _signed_rice_sel65(v, k):
    bits = [1 if v < 0 else 0]
    mag = abs(v)
    q = mag >> k
    r = mag & ((1 << k) - 1)
    bits.extend([1] * q)
    bits.append(0)
    bits.extend(fixed(r, k))
    return bits


def encode_polygons(subpolys, k_first=10, k_delta=4, flagged=False, leading=False, flag_bit=0):
    """Exact qb_encoder.py 4x4 grid polygon encoder for sel=42 (water), sel=44/68 (woodland/park), sel=66 (buildings, fl=0)."""
    mask = 0
    sub_bits_list = []
    total = 0
    fb = 1 if flag_bit else 0
    for idx in range(16):
        polys = subpolys.get(idx)
        if not polys:
            continue
        mask |= 1 << idx
        sb = []
        sb.extend(gamma_lsb(len(polys)))
        for sp in polys:
            if flagged:
                sb.append(fb)
            sb.extend(gamma_lsb(len(sp)))
            px, py = sp[0]
            sb.extend(_signed_rice_sel65(px, k_first))
            sb.extend(_signed_rice_sel65(py, k_first))
            for nx, ny in sp[1:]:
                sb.extend(_signed_rice_sel65(nx - px, k_delta))
                sb.extend(_signed_rice_sel65(ny - py, k_delta))
                px, py = nx, ny
        sub_bits_list.append(sb)
        total += len(polys)
    if not sub_bits_list:
        return b'', 0
    hb = ([0] if leading else []) + fixed(mask, 16)
    for sb in sub_bits_list:
        hb.extend(gamma_lsb(len(sb)))
    hb.extend(fixed(k_first, 5))
    hb.extend(fixed(k_delta, 5))
    for sb in sub_bits_list:
        hb.extend(sb)
    return pack_bits(hb), total


def _extract_geoms_from_elements(elements):
    """Extract water and building Shapely geometries from Overpass JSON elements."""
    try:
        import shapely as sh
        from shapely.ops import polygonize
    except ImportError:
        return [], []
    water = []
    buildings = []
    for el in elements:
        et = el.get('type')
        tags = el.get('tags') or {}
        is_water = (
            tags.get('natural') == 'water'
            or tags.get('waterway') == 'riverbank'
            or tags.get('landuse') == 'reservoir'
        )
        is_bldg = bool(tags.get('building')) and tags.get('building') != 'no'
        if not is_water and not is_bldg:
            continue
        if et == 'way':
            geom = el.get('geometry') or []
            if len(geom) < 4:
                continue
            coords = [(pt['lon'], pt['lat']) for pt in geom]
            if coords[0] != coords[-1]:
                continue
            try:
                poly = sh.Polygon(coords)
                if not poly.is_valid:
                    poly = sh.make_valid(poly)
                if not poly.is_empty:
                    if is_water:
                        water.append(poly)
                    if is_bldg:
                        buildings.append(poly)
            except Exception:
                continue
        elif et == 'relation' and is_water:
            outer_lines = []
            for m in el.get('members') or []:
                if m.get('type') == 'way' and m.get('role', 'outer') in ('outer', ''):
                    mg = m.get('geometry') or []
                    if len(mg) >= 2:
                        outer_lines.append(sh.LineString([(pt['lon'], pt['lat']) for pt in mg]))
            if outer_lines:
                try:
                    for poly in polygonize(outer_lines):
                        if not poly.is_empty:
                            water.append(poly)
                except Exception:
                    continue
    return water, buildings


_SEL65_CAT_MAP = {'city': 1, 'town': 8, 'village': 8, 'suburb': 10, 'hamlet': 10, 'quarter': 10}
_SEL65_DEFAULT_POP = {'city': 40000, 'town': 8000, 'village': 1200, 'suburb': 500, 'hamlet': 100, 'quarter': 200}
_SEL65_PRIO = {'city': 0, 'town': 1, 'village': 2, 'suburb': 3, 'hamlet': 4, 'quarter': 5}


def _simplify_line_sel3x(pts, min_dist=8):
    if len(pts) <= 2:
        return pts
    out = [pts[0]]
    md2 = min_dist * min_dist
    for p in pts[1:-1]:
        lx, ly = out[-1]
        if (p[0] - lx) ** 2 + (p[1] - ly) ** 2 >= md2:
            out.append(p)
    if out[-1] != pts[-1]:
        out.append(pts[-1])
    return out


def _clip_line_rect(pts, x0, y0, x1, y1):
    def clip_seg_r(a, b):
        x, y = a
        dx, dy = b[0] - x, b[1] - y
        lo, hi = 0.0, 1.0
        for p, q in ((-dx, x - x0), (dx, x1 - x), (-dy, y - y0), (dy, y1 - y)):
            if p == 0:
                if q < 0:
                    return None
            elif p < 0:
                lo = max(lo, q / p)
            else:
                hi = min(hi, q / p)
            if lo > hi:
                return None
        res = [(round(x + t * dx), round(y + t * dy)) for t in (lo, hi)]
        return res if res[0] != res[1] else None

    parts, active = [], []
    for a, b in zip(pts, pts[1:]):
        k = clip_seg_r(a, b)
        if not k:
            if active:
                parts.append(active)
                active = []
        elif active and active[-1] == k[0]:
            active.append(k[1])
        else:
            if active:
                parts.append(active)
            active = k
    if active:
        parts.append(active)
    return parts


def build_sel65_payload(z, tx, ty, places):
    """Exact qb_encoder.py sel=65 (z=10) / sel=32 (z=12) place-label payload."""
    if not places:
        return b'', 0
    scale = (1 << 32) / 360.0
    shift = 15 if z == 10 else (13 if z == 12 else (16 if z == 8 else max(0, 23 - z)))
    sz = 1 << (32 - z)
    origin_x = ((tx << (32 - z)) + (sz >> 1)) >> shift
    origin_y = ((ty << (32 - z)) + (sz >> 1)) >> shift
    rice_k = 5 if z == 10 else 6

    strings, entries, seen = [], [], set()
    for p in places:
        nm = (p.get('name') or '').strip()
        if not nm or nm in seen:
            continue
        seen.add(nm)
        px = int(round((p['lon'] + 180.0) * scale)) >> shift
        py = int(round((p['lat'] + 90.0) * scale)) >> shift
        dx, dy = px - origin_x, py - origin_y
        if abs(dx) > 512 or abs(dy) > 512:
            continue
        kind = p.get('kind', 'village')
        cat = _SEL65_CAT_MAP.get(kind, 10)
        pop = int(p.get('pop', _SEL65_DEFAULT_POP.get(kind, 0))) & 0x3FFFFFFF
        strings.append(('ENG' + nm).encode('utf-8') + b'\x00')
        # Selector 10 uses 256 units per tile. Keep the existing filter in its original grid.
        if z == 6:
            dx, dy = dx >> 1, dy >> 1
        entries.append((dx, dy, cat, pop))
        if len(entries) >= 60:
            break
    if not entries:
        return b'', 0

    raw_str = b''.join(strings)
    comp = zlib.compress(raw_str, 6)
    n, clen, ulen = len(entries), len(comp), len(raw_str)
    hb = []
    hb.extend(fixed(n, 8))
    hb.append(0)
    hb.extend(gamma_lsb(n + 1))
    hb.extend(gamma_lsb(clen + 1))
    hb.extend(gamma_lsb(ulen))
    align_to_byte(hb)
    tb = []
    tb.extend(fixed(rice_k, 5))
    for dx, dy, cat, pop in entries:
        tb.extend(_signed_rice_sel65(dx, rice_k))
        tb.extend(_signed_rice_sel65(dy, rice_k))
        tb.append(0)
        tb.extend(fixed(cat, 4))
        tb.extend(fixed(pop, 30))
        tb.extend(gamma_lsb(2))
    return pack_bits(hb) + comp + pack_bits(tb), n


def build_sel3x_payload(lines, k_first=11, k_delta=5):
    """Exact qb_encoder.py sel=35/36/37 overview highway payload."""
    if not lines:
        return b'', 0
    by_sub = collections.defaultdict(list)
    for refs, pts in lines:
        for idx in range(16):
            sx, sy = idx & 3, idx >> 2
            x0, x1 = -4096 + sx * 2048, -4096 + (sx + 1) * 2048
            y0, y1 = -4096 + sy * 2048, -4096 + (sy + 1) * 2048
            if all(p[0] < x0 or p[0] > x1 or p[1] < y0 or p[1] > y1 for p in pts):
                continue
            for part in _clip_line_rect(pts, x0, y0, x1, y1):
                if len(part) >= 2:
                    by_sub[idx].append((refs, part))
    if not by_sub:
        return b'', 0
    mask = 0
    for idx in by_sub:
        mask |= 1 << idx

    def encode_all(offs_list):
        buf = []
        buf.extend(fixed(mask, 16))
        for ov in offs_list:
            buf.extend(gamma_lsb(ov))
        buf.extend(fixed(k_first, 5))
        buf.extend(fixed(k_delta, 5))
        align_to_byte(buf)
        measured = []
        total_lines = 0
        for idx in sorted(by_sub):
            sub_lines = by_sub[idx]
            total_lines += len(sub_lines)
            ss = len(buf)
            strings = []
            for refs, _pts in sub_lines:
                for rf in refs:
                    if rf:
                        strings.append(rf.encode('utf-8') + b'\x00')
            raw_str = b''.join(strings)
            comp = zlib.compress(raw_str, 6) if raw_str else b''
            buf.extend(gamma_lsb(len(sub_lines)))
            buf.append(0)
            if strings:
                buf.extend(gamma_lsb(len(strings) + 1))
                buf.extend(gamma_lsb(len(comp) + 1))
                buf.extend(gamma_lsb(len(raw_str)))
                align_to_byte(buf)
                for byte in comp:
                    buf.extend(fixed(byte, 8))
            else:
                # 0 strings: write gamma_lsb(1) only, no zlib stream or bogus raw_len=1
                buf.extend(gamma_lsb(1))
            for refs, pts in sub_lines:
                clean_refs = [r for r in refs if r]
                buf.extend(gamma_lsb(len(clean_refs) + 1))
                buf.extend(gamma_lsb(len(pts)))
                x0, y0 = pts[0]
                buf.extend(_signed_rice_sel65(x0, k_first))
                buf.extend(_signed_rice_sel65(y0, k_first))
                px, py = x0, y0
                for nx, ny in pts[1:]:
                    buf.extend(_signed_rice_sel65(nx - px, k_delta))
                    buf.extend(_signed_rice_sel65(ny - py, k_delta))
                    px, py = nx, ny
            measured.append(len(buf) - ss)
        return buf, measured, total_lines

    offs = [1] * len(by_sub)
    for _ in range(6):
        buf, measured, total_lines = encode_all(offs)
        if measured == offs:
            break
        offs = measured
    return pack_bits(buf), total_lines


def _extract_places_from_elements(elements):
    out = []
    for el in elements:
        if el.get('type') != 'node':
            continue
        tags = el.get('tags') or {}
        kind = tags.get('place')
        name = tags.get('name')
        if not kind or not name:
            continue
        pop_raw = tags.get('population', '')
        try:
            pop = int(str(pop_raw).replace(' ', '').replace(',', '').split('.')[0])
        except ValueError:
            pop = _SEL65_DEFAULT_POP.get(kind, 500)
        out.append({'name': name, 'kind': kind, 'pop': pop, 'lon': float(el['lon']), 'lat': float(el['lat'])})
    out.sort(key=lambda p: (_SEL65_PRIO.get(p['kind'], 99), -p['pop'], p['name']))
    return out


def _extract_sel3x_lines(elements, z, tx, ty, classes, min_dist=10, max_lines=160):
    span = 360.0 / (1 << z)
    u = 8192.0 / span
    w = tx * span - 180.0
    s = ty * span - 90.0
    class_set = set(classes)
    lines = []
    for el in elements:
        if el.get('type') != 'way':
            continue
        tags = el.get('tags') or {}
        if tags.get('highway') not in class_set:
            continue
        geom = el.get('geometry') or []
        if len(geom) < 2:
            continue
        pts = [(round((pt['lon'] - w) * u - 4096), round((pt['lat'] - s) * u - 4096)) for pt in geom]
        pts = _simplify_line_sel3x(pts, min_dist=min_dist)
        if len(pts) < 2:
            continue
        ref = (tags.get('ref') or '').strip()
        lines.append(([ref] if ref else [], pts))
        if len(lines) >= max_lines:
            break
    return lines


def _shape_payload(z, x, y, geoms, building, limit=None, flagged=None, flag_bit=0, leading=None, detail=None):
    if not geoms:
        return b'', 0
    try:
        import shapely as sh
        from shapely.affinity import affine_transform
    except ImportError:
        return b'', 0

    def parts(g):
        if g.is_empty:
            return
        if g.geom_type == 'Polygon':
            yield g
        elif hasattr(g, 'geoms'):
            for p in g.geoms:
                yield from parts(p)

    def simple(p, level=0):
        if not p.interiors:
            yield p
            return
        if level > 12:
            yield from parts(sh.constrained_delaunay_triangles(p))
            return
        holes = sorted(r.bounds for r in p.interiors)
        a, _b, c, _d = holes[len(holes) // 2]
        mid = (a + c) / 2
        for side in (sh.box(-4100, -4100, mid, 4100), sh.box(mid, -4100, 4100, 4100)):
            for q in parts(p.intersection(side)):
                yield from simple(q, level + 1)

    span = 360.0 / (1 << z)
    u = 8192.0 / span
    w = x * span - 180.0
    s = y * span - 90.0
    minimum = {7: 500, 8: 400, 10: 300, 12: 130, 13: 90, 14: 190}.get(z, 130)
    tolerance = {7: 24, 8: 20, 10: 14, 12: 8, 13: 6, 14: 2}.get(z, 6)
    if z == 12 and detail is not None:
        tolerance = detail
    groups = collections.defaultdict(list)
    for geom in geoms:
        try:
            g = sh.clip_by_rect(geom, w, s, w + span, s + span)
            if g.is_empty:
                continue
            if not g.is_valid:
                g = sh.make_valid(g)
        except Exception:
            continue
        for part in parts(g):
            if part.area * u * u < minimum:
                continue
            p = affine_transform(part, [u, 0, 0, u, -w * u - 4096, -s * u - 4096])
            p = p.simplify(tolerance, preserve_topology=True)
            x0, y0, x1, y1 = p.bounds

            def cell(v):
                return max(0, min(3, int((v + 4096) // 2048)))

            for sy in range(cell(y0), cell(y1) + 1):
                for sx in range(cell(x0), cell(x1) + 1):
                    left, bottom = sx * 2048 - 4096, sy * 2048 - 4096
                    piece = (
                        p if (x0 >= left and x1 <= left + 2048 and y0 >= bottom and y1 <= bottom + 2048)
                        else p.intersection(sh.box(left, bottom, left + 2048, bottom + 2048))
                    )
                    for section in parts(piece):
                        for q in simple(section):
                            if q.area < minimum:
                                continue
                            tol = tolerance
                            while len(q.exterior.coords) > 161 and tol < 512:
                                tol *= 1.6
                                q = q.simplify(tol, preserve_topology=True)
                            pts = []
                            for a, b in list(q.exterior.coords)[:-1]:
                                v = (max(-4096, min(4095, round(a))), max(-4096, min(4095, round(b))))
                                if not pts or pts[-1] != v:
                                    pts.append(v)
                            if len(pts) > 1 and pts[-1] == pts[0]:
                                pts.pop()
                            if len(pts) < 3:
                                continue
                            area = sum(a * d - b * c for (a, b), (c, d) in zip(pts, pts[1:] + pts[:1]))
                            if not area:
                                continue
                            if area < 0:
                                pts.reverse()
                            groups[sx + 4 * sy].append((abs(area), pts))
    if limit is None:
        limit = 80 if building else 180
    use_flagged = building if flagged is None else bool(flagged)
    polys = {i: [p for _, p in sorted(g, reverse=True)[:limit]] for i, g in groups.items()}
    return encode_polygons(polys, k_delta=4 if (building or flag_bit) else 5, flagged=use_flagged, leading=(z in (7, 10, 12) if leading is None else leading), flag_bit=flag_bit)


def build_parent_container(mask=0x0F):
    """Lightweight valid Smart2Go parent tile linking to child tiles."""
    m = mask & 0x0F
    n_children = bin(m).count('1')
    return bytes([m]) + struct.pack('<' + 'I' * n_children, *([0] * n_children)) + bytes([0x00])


def _pack_z13_bundle(mask, records, child_blobs):
    n_children = bin(mask).count('1')
    if records:
        word_masks = {}
        for sel in sorted(records):
            w = sel // 32
            word_masks[w] = word_masks.get(w, 0) | (1 << (sel & 31))
        gm = 0
        for w in word_masks:
            gm |= 1 << w
        hdr = bytearray([gm])
        for w in sorted(word_masks):
            hdr.extend(struct.pack('<I', word_masks[w]))
        lens = bytearray()
        pays = bytearray()
        for sel in sorted(records):
            p = records[sel]
            lens.extend(len_prefix(len(p)))
            pays.extend(p)
        tail = bytes(hdr) + bytes(lens) + bytes(pays)
    else:
        tail = bytes([0x00])
    if child_blobs:
        hdr_len = 1 + 4 * n_children + len(tail)
        offsets = []
        cur = hdr_len
        for blob in child_blobs:
            offsets.append(cur)
            cur += len(blob)
        return bytes([mask]) + struct.pack('<' + 'I' * n_children, *offsets) + tail + b''.join(child_blobs)
    return bytes([mask]) + struct.pack('<' + 'I' * n_children, *([0] * n_children)) + tail


def build_tile(z, x, y, timeout=15):
    """Fetch OSM data from Overpass (for z>=10) and return (cdt_bytes, meta_dict)."""
    if 7 <= z <= 9:
        data = build_parent_container(0x0F)
        return data, {'z': z, 'x': x, 'y': y, 'bytes': len(data), 'source': 'parent_stub', 'sha256': hashlib.sha256(data).hexdigest()}

    s, w, n, e = tile_bbox(z, x, y, pad_frac=0.02)
    hw_detail = 'motorway|trunk|primary|secondary|tertiary|unclassified|residential|living_street|pedestrian|.*_link'
    if z == 14:
        q = f'[out:json][timeout:12];way["highway"~"^({hw_detail})$"]({s:.6f},{w:.6f},{n:.6f},{e:.6f});out geom;'
        raw = _overpass_fetch(q, timeout=timeout)
        rows = _roads_for_tile_from_elements(raw.get('elements', []), 14, x, y)
        data, names, refs, c6 = _encode_road_tile(14, x, y, rows)
        if data is None:
            data = build_parent_container(0x00)
        return data, {
            'z': z, 'x': x, 'y': y, 'bytes': len(data), 'parts': sum(c6),
            'named': sum(1 for nm in names if nm), 'source': 'overpass',
            'sha256': hashlib.sha256(data).hexdigest(),
        }

    if z == 13:
        q = (
            f'[out:json][timeout:14];('
            f'way["highway"~"^({hw_detail})$"]({s:.6f},{w:.6f},{n:.6f},{e:.6f});'
            f'way["natural"="water"]({s:.6f},{w:.6f},{n:.6f},{e:.6f});'
            f'way["waterway"="riverbank"]({s:.6f},{w:.6f},{n:.6f},{e:.6f});'
            f'way["landuse"="reservoir"]({s:.6f},{w:.6f},{n:.6f},{e:.6f});'
            f'relation["natural"="water"]({s:.6f},{w:.6f},{n:.6f},{e:.6f});'
            f'way["building"]({s:.6f},{w:.6f},{n:.6f},{e:.6f});'
            f');out geom;'
        )
        raw = _overpass_fetch(q, timeout=timeout)
        elements = raw.get('elements', [])
        water_geoms, bldg_geoms = _extract_geoms_from_elements(elements)
        n_water = 0
        sub_order = [(2 * x, 2 * y), (2 * x + 1, 2 * y), (2 * x, 2 * y + 1), (2 * x + 1, 2 * y + 1)]
        children = []
        counts_4x6 = []
        all_names = []
        all_refs = []
        total_bldgs = 0
        mask = 0
        for idx, (cx, cy) in enumerate(sub_order):
            rows = _roads_for_tile_from_elements(elements, 14, cx, cy)
            bldg_payload, n_bldg = _shape_payload(14, cx, cy, bldg_geoms, building=True)
            total_bldgs += n_bldg
            cdata, names, refs, c6 = _encode_road_tile(14, cx, cy, rows, buildings_payload=bldg_payload or None)
            if cdata is not None:
                children.append(cdata)
                counts_4x6.extend(c6)
                all_names.extend([('ENG' + nm) if nm else None for nm in names])
                all_refs.extend([rf.strip() if (rf and rf.strip()) else None for rf in refs])
                mask |= 1 << idx
            else:
                counts_4x6.extend([0] * 6)
        records = {}
        if not children and not records:
            data = build_parent_container(0x00)
        else:
            # Keep sel=48 disabled until verified in EKA2L1; water belongs to the z=12 parent.
            data = _pack_z13_bundle(mask, records, children)
        return data, {
            'z': z, 'x': x, 'y': y, 'bytes': len(data), 'mask': mask,
            'parts': sum(counts_4x6), 'water': n_water, 'buildings': total_bldgs,
            'named': sum(1 for nm in all_names if nm),
            'source': 'overpass', 'sha256': hashlib.sha256(data).hexdigest(),
        }

    if z == 12:
        q = (
            f'[out:json][timeout:14];('
            f'way["waterway"="riverbank"]({s:.6f},{w:.6f},{n:.6f},{e:.6f});'
            f'relation["natural"="water"]({s:.6f},{w:.6f},{n:.6f},{e:.6f});'
            f'node["place"~"^(city|town|village)$"]({s:.6f},{w:.6f},{n:.6f},{e:.6f});'
            f');out geom;'
        )
        raw = _overpass_fetch(q, timeout=timeout)
        elements = raw.get('elements', [])
        water_geoms, _ = _extract_geoms_from_elements(elements)
        sel42, n_water = _shape_payload(12, x, y, water_geoms, building=False)
        places = _extract_places_from_elements(elements)
        sel32, n_places = build_sel65_payload(12, x, y, places[:40])
        records = {}
        if sel32:
            records[32] = sel32
        if sel42:
            records[42] = sel42
        data = _pack_z13_bundle(0x0F, records, [])
        return data, {
            'z': z, 'x': x, 'y': y, 'bytes': len(data),
            'water': n_water, 'places': n_places, 'selectors': sorted(records),
            'source': 'overpass', 'sha256': hashlib.sha256(data).hexdigest(),
        }

    if z == 10:
        q = (
            f'[out:json][timeout:14];('
            f'way["highway"~"^(motorway|trunk|primary)$"]({s:.6f},{w:.6f},{n:.6f},{e:.6f});'
            f'way["waterway"="riverbank"]({s:.6f},{w:.6f},{n:.6f},{e:.6f});'
            f'node["place"~"^(city|town)$"]({s:.6f},{w:.6f},{n:.6f},{e:.6f});'
            f');out geom;'
        )
        raw = _overpass_fetch(q, timeout=timeout)
        elements = raw.get('elements', [])
        records = {}
        water_geoms, _ = _extract_geoms_from_elements(elements)
        sel25, n_water = _shape_payload(10, x, y, water_geoms, building=False)
        if sel25:
            records[25] = sel25
        hw_count = 0
        for sel, classes, k1 in ((35, ('motorway', 'trunk'), 6), (36, ('primary',), 5), (37, ('secondary',), 4)):
            lines = _extract_sel3x_lines(elements, 10, x, y, classes)
            pay, nl = build_sel3x_payload(lines, 11, k1)
            if pay:
                records[sel] = pay
                hw_count += nl
        places = _extract_places_from_elements(elements)
        sel65, n_places = build_sel65_payload(10, x, y, places)
        if sel65:
            records[65] = sel65
        data = _pack_z13_bundle(0x0F, records, [])
        return data, {
            'z': z, 'x': x, 'y': y, 'bytes': len(data),
            'water': n_water, 'highways': hw_count, 'places': n_places,
            'selectors': sorted(records),
            'source': 'overpass', 'sha256': hashlib.sha256(data).hexdigest(),
        }

    if z == 11:
        data = build_parent_container(0x0F)
        return data, {'z': z, 'x': x, 'y': y, 'bytes': len(data), 'source': 'parent_stub', 'sha256': hashlib.sha256(data).hexdigest()}

    raise ValueError(f'Unsupported zoom z={z}')


def build_tile_by_hex(key_hex, timeout=15):
    z, x, y = decode_key(int(key_hex, 16))
    return build_tile(z, x, y, timeout=timeout)
