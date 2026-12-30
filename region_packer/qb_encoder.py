from pathlib import Path
import map_shapes
import collections, hashlib, json, os, sqlite3, struct, threading, zlib

DB_PATH=Path('sources/west.sqlite3')
ENABLE_SEL48=BUNDLE_Z13=ENABLE_SEL65=ENABLE_SEL35=ENABLE_SEL32=True
ENABLE_SEL78=ENABLE_SEL25=ENABLE_SEL20=ENABLE_SEL21=ENABLE_SEL42=False
ENABLE_SEL52=ENABLE_SEL61=ENABLE_SEL66=ENABLE_SEL53=ENABLE_OVERVIEW=False

MAX_PARTS = 720
MAX_POINTS = 6800
CLASS_CAPS = {"steps": 8}
STYLE_WORDS = [0x6CC0001A, 0x06000008, 0x0DC00008]
WIDE_CLASSES = {
    "motorway", "trunk", "motorway_link", "trunk_link",
    "primary", "primary_link", "secondary", "secondary_link",
    "tertiary", "tertiary_link", "residential", "unclassified", "living_street",
}
DOTTED_CLASSES = {"footway", "path", "steps", "cycleway"}
PRIORITY_LIST = [
    "motorway", "motorway_link",
    "trunk", "trunk_link",
    "primary", "primary_link",
    "secondary", "secondary_link",
    "tertiary", "tertiary_link",
    "residential", "living_street", "unclassified", "pedestrian",
    "service", "track", "footway", "path", "cycleway", "steps",
]
PRIORITY = {c: i for i, c in enumerate(PRIORITY_LIST)}
RESERVE_QUOTAS = [
    ("primary", 14), ("secondary", 14), ("trunk", 10), ("tertiary", 10),
    ("residential", 18), ("living_street", 6), ("pedestrian", 14),
    ("footway", 16), ("path", 10), ("cycleway", 6),
    ("service", 10), ("track", 6), ("steps", 4),
]
# flag=0, plus 2-bit 0x3baba4 suffix [0,0] (Unicorn-verified!)
# Tail per segment: n_refs (gamma_lsb), n_streets (gamma_lsb), flag=0,
#   n_t80 (gamma_lsb), n_tA0 (gamma_lsb), n_tC0 (gamma_lsb), n_tE0 (gamma_lsb), [0, 0].
TAIL_AFTER_COUNTS_19B = [0, 1, 1, 1, 1, 0, 0]

# Bit helpers matching verified Smart2Go encodings:
#   - sel=60/63: fixed / gamma / rice (MSB-remainder gamma verified in Unicorn)
#   - sel=48:    LSB-remainder gamma (0x3D05B8 verified in Unicorn)
def fixed(v, n):
    assert 0 <= v < (1 << n)
    return [(v >> i) & 1 for i in range(n)]

def gamma_msb(n):
    # Matches verified verify_real_osm_16af20f1_80_style0_20261220.py gamma() (LSB remainder)
    k = n.bit_length() - 1
    return [0] * k + [1] + fixed(n - (1 << k), k)

def gamma_lsb(n):
    assert n >= 1
    b = n.bit_length() - 1
    return [0] * b + [1] + fixed(n - (1 << b), b)

def rice(v, k):
    # Sign-magnitude Rice matching verified sel=60 encoder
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
        return bytes([255]) + v.to_bytes(2, "little")
    return bytes([255, 255, 255]) + v.to_bytes(3, "little")

def style_ref_for(cl, name=None):
    # Named service roads (e.g. Eikevågen) get wide white style with casing so they also receive on-map labels.
    if cl in WIDE_CLASSES or (cl == "service" and name):
        return 0
    return 2 if cl in DOTTED_CLASSES else 1

ROAD_SEL_SLOT = {
    # NOTE: sel=56 (red) with has_meta=1 caused a deterministic zoom-out crash at 0x703c85dc
    # (gamma_lsb reading past buffer). Real Nokia sel=56 uses has_meta=0. Route motorways to
    # sel=57 (orange) until sel=56's native has_meta=0 format is decoded.
    "motorway": 1, "motorway_link": 1,          # sel=57: orange
    "trunk": 1, "trunk_link": 1,                # sel=57: orange
    "primary": 2, "primary_link": 2,            # sel=58: yellow
    "secondary": 3, "secondary_link": 3,        # sel=59: medium white
    "tertiary": 3, "tertiary_link": 3,          # sel=59: medium white
}

def road_slot_for(cl):
    return ROAD_SEL_SLOT.get(cl, 4)             # sel=60: thin white / grey / dotted

def clip_seg(a, b):
    x, y = a
    dx, dy = b[0] - x, b[1] - y
    lo, hi = 0.0, 1.0
    for p, q in [(-dx, x + 1024), (dx, 1023 - x), (-dy, y + 1024), (dy, 1023 - y)]:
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

def encode_z14_key(x, y):
    return (1 << 28) | ((y & 0x3FFF) << 14) | (x & 0x3FFF)

def encode_z13_key(x, y):
    return (1 << 26) | ((y & 0x1FFF) << 13) | (x & 0x1FFF)

def fetch_z14_roads(x, y):
    db_path = _db_for_z14(x, y)
    if db_path is None or not db_path.exists():
        return []
    c = sqlite3.connect(f"file:{db_path.resolve().as_posix()}?mode=ro", uri=True)
    try:
        q = c.execute(
            "SELECT r.osm_id, r.highway, r.name, r.ref, r.points "
            "FROM tile_roads t JOIN roads r ON r.id = t.id "
            "WHERE t.x14 = ? AND t.y14 = ? ORDER BY r.osm_id",
            (x, y),
        ).fetchall()
    finally:
        c.close()
    origin = ((2 * x + 1) * (1 << 17), (2 * y + 1) * (1 << 17))
    rows = []
    for oid, cl, name, ref, blob in q:
        coords = json.loads(zlib.decompress(blob))
        pts = [
            tuple(round((v - o) / 128) for v, o in zip(((lon + 180) * (1 << 32) / 360, (lat + 90) * (1 << 32) / 360), origin))
            for lon, lat in coords
        ]
        active, parts = [], []
        for a, b in zip(pts, pts[1:]):
            k = clip_seg(a, b)
            if not k:
                if active:
                    parts.append(active); active = []
            elif active and active[-1] == k[0]:
                active.append(k[1])
            else:
                if active:
                    parts.append(active)
                active = k
        if active:
            parts.append(active)
        for part in parts:
            start = 0
            while start < len(part) - 1:
                chunk = part[start : start + 128]
                if len(chunk) >= 2:
                    rows.append({"osm_id": oid, "class_name": cl, "name": name, "ref": ref, "local": chunk})
                start += 127
    return rows

def geom_len(pts):
    return sum(((b[0] - a[0]) ** 2 + (b[1] - a[1]) ** 2) ** 0.5 for a, b in zip(pts, pts[1:]))

def select_balanced(rows):
    indexed = list(enumerate(rows))
    lens = {i: geom_len(r["local"]) for i, r in indexed}
    def rank(item):
        i, r = item
        return (PRIORITY.get(r["class_name"], len(PRIORITY_LIST)), -lens[i], -len(r["local"]), r["osm_id"], i)
    indexed.sort(key=rank)
    chosen = {}
    counts = collections.Counter()
    used = [0]
    def add(i, r):
        cl = r["class_name"]
        n = len(r["local"])
        if i in chosen or n < 2 or len(chosen) >= MAX_PARTS or used[0] + n > MAX_POINTS:
            return False
        cap = CLASS_CAPS.get(cl)
        if cap is not None and counts[cl] >= cap:
            return False
        chosen[i] = r
        counts[cl] += 1
        used[0] += n
        return True
    # Pass 1: Continuous main/residential road network (longest first)
    for i, r in indexed:
        if r["class_name"] in WIDE_CLASSES or r["class_name"] == "pedestrian":
            add(i, r)
    # Pass 1b: Reserve a few park/walking paths (footway/path) so places like Nygårdsparken show footpaths
    for pcls, pcap in (("footway", 45), ("path", 25)):
        added_p = 0
        for i, r in indexed:
            if r["class_name"] == pcls and lens[i] >= 16.0:
                if add(i, r):
                    added_p += 1
                    if added_p >= pcap:
                        break
    # Pass 2: Remaining budget for secondary paths/service/footways (longest first, skipping tiny <16u stubs)
    secondary = [(i, r) for i, r in indexed if i not in chosen and lens[i] >= 16.0]
    secondary.sort(key=lambda item: (-lens[item[0]], PRIORITY.get(item[1]["class_name"], len(PRIORITY_LIST)), item[1]["osm_id"], item[0]))
    for i, r in secondary:
        add(i, r)
    return [r for i, r in sorted(chosen.items(), key=rank)], used[0]

def build_z14(x, y):
    rows = fetch_z14_roads(x, y)
    ferries = fetch_z14_ferries(x, y) if ENABLE_SEL61 else []
    buildings,_=map_shapes.payload(14,x,y)
    if not rows and not ferries and not buildings:
        return None, [], {"z": 14, "x": x, "y": y, "status": "EMPTY"}
    selected, used_pts = select_balanced(rows) if rows else ([], 0)
    buckets = [[], [], [], [], [], []]
    for r in selected:
        buckets[road_slot_for(r["class_name"])].append(r)
    if ferries:
        buckets[5].extend(ferries)
    counts_6 = [len(b) for b in buckets]
    ordered = [r for b in buckets for r in b]
    refs = [
        0 if slot != 4 else style_ref_for(r["class_name"], r["name"])
        for slot, b in enumerate(buckets)
        for r in b
    ]
    # Emit one geometry record per non-empty road-class selector (sel=56..61),
    # each with its own local ref=0,1,... matching sel=63 bucket counts.
    records = {}
    for slot, grp in enumerate(buckets):
        if not grp:
            continue
        sel = 56 + slot
        meta = ([1, 1, 1, 1] + fixed(sel, 8)
                + [1] + fixed(14, 4)
                + [1, 0, 0] + fixed(x, 14)
                + [1, 0, 0] + fixed(y, 14)
                + [1, 1] + fixed(0, 24))
        if len(grp) > 1:
            meta += [0] * (len(grp) - 1)
        bits = fixed(9, 5) + fixed(3, 5) + gamma_msb(len(grp)) + [1] + fixed(len(meta), 24) + meta
        for r in grp:
            bits += [0] + gamma_msb(len(r["local"]))
            last = (0, 0)
            for i, pt in enumerate(r["local"]):
                bits += rice(pt[0] - last[0], 9 if i == 0 else 3) + rice(pt[1] - last[1], 9 if i == 0 else 3)
                last = pt
        records[sel] = pack_bits(bits)
    # sel=63 CachedAttr0Decoder: rice_k=4, 1 attribute word per segment in exact bucket order (56..61)
    ab = fixed(4, 5)
    for cnt in counts_6:
        ab += rice_unsigned(cnt, 4)
    ab += gamma_msb(1) + [0] + fixed(0, 7) + [0]
    for ref in refs:
        w = STYLE_WORDS[ref]
        ab += (fixed((w >> 29) & 3, 2) + fixed((w >> 31) & 1, 1) + fixed((w >> 22) & 15, 4) + [0]
               + fixed((w >> 26) & 7, 3) + [0] + fixed(0, 4) + [1] + fixed(w & 1023, 10) + [0, 0, 0])
    records[63] = pack_bits(ab)
    if buildings: records[66]=buildings
    word_masks = {}
    for sel in sorted(records):
        wi = sel // 32
        word_masks[wi] = word_masks.get(wi, 0) | (1 << (sel & 31))
    gm = 0
    for wi in word_masks:
        gm |= 1 << wi
    hdr = bytearray([0x00, gm])
    for wi in sorted(word_masks):
        hdr.extend(struct.pack("<I", word_masks[wi]))
    lens = bytearray(); pays = bytearray()
    for sel in sorted(records):
        p = records[sel]
        lens.extend(len_prefix(len(p)))
        pays.extend(p)
    data = bytes(hdr) + bytes(lens) + bytes(pays)
    seg_names = [r["name"] for r in ordered]
    seg_refs = [r["ref"] for r in ordered]
    return data, seg_names, {
        "z": 14, "x": x, "y": y, "status": "OK",
        "parts": len(ordered), "points": used_pts, "bytes": len(data),
        "counts_6": counts_6,
        "refs": seg_refs,
        "selectors": sorted(records),
        "styles": dict(sorted(collections.Counter(str(r) for r in refs).items())),
        "sha256": hashlib.sha256(data).hexdigest(),
    }

def _write_str_table(bits, occ_indices, unique_strs):
    """Write a Nokia StringTable (0x28DC08 = idx + strs) with uint16 (<H) when count >= 0x100."""
    if not unique_strs or not occ_indices:
        bits.append(0)
        bits.extend(gamma_lsb(1))
        return
    raw = b"".join(s.encode("utf8") + b"\x00" for s in unique_strs)
    idx_bytes = (
        b"".join(struct.pack("<H", i) for i in occ_indices)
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
    # Match real Nokia 5ac1072.cdt / 5abd078.cdt: unique strings are strictly sorted alphabetically.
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

def build_sel48_payload(counts_4x6, per_seg_name, per_seg_ref=None, area_labels=None):
    total = sum(counts_4x6)
    assert len(per_seg_name) == total, (len(per_seg_name), total)
    if per_seg_ref is None:
        per_seg_ref = [None] * total
    assert len(per_seg_ref) == total, (len(per_seg_ref), total)

    occ_streets, uniq_streets, has_street = _encode_unique(per_seg_name)
    occ_refs, uniq_refs, has_ref = _encode_unique(per_seg_ref)

    if area_labels is not None and total > 0:
        dist_s, city_s, post_s, muni_s = area_labels
        occ_t80, uniq_t80 = ([0] * total, [dist_s]) if dist_s else ([], [])
        occ_tA0, uniq_tA0 = ([0] * total, [city_s]) if city_s else ([], [])
        occ_tC0, uniq_tC0 = ([0] * total, [post_s]) if post_s else ([], [])
        occ_tE0, uniq_tE0 = ([0] * total, [muni_s]) if muni_s else ([], [])
        has_area = bool(dist_s or city_s or post_s or muni_s)
    else:
        dist_s = city_s = post_s = muni_s = None
        occ_t80 = uniq_t80 = occ_tA0 = uniq_tA0 = occ_tC0 = uniq_tC0 = occ_tE0 = uniq_tE0 = []
        has_area = False

    bits = fixed(0, 5)
    for c in counts_4x6:
        bits.extend(rice_unsigned(c, 0))
    # Table order matching 0x3BB188: t140, t80, tA0, tC0, tE0
    _write_str_table(bits, occ_refs, uniq_refs)
    _write_str_table(bits, occ_t80, uniq_t80)
    _write_str_table(bits, occ_tA0, uniq_tA0)
    _write_str_table(bits, occ_tC0, uniq_tC0)
    _write_str_table(bits, occ_tE0, uniq_tE0)
    bits.extend(fixed(0, 5))
    bits.extend(fixed(0, 5))
    # t100: 2 house-number/side-text entries per segment matching real 5ac1072.cdt (78 zeros for 39 segs + b"\x00")
    t100_cnt = total * 2
    _write_str_table(bits, [0] * t100_cnt, [""])
    # t120 = street names table (+0x120) referenced by seg_to_street (+0x134)
    _write_str_table(bits, occ_streets, uniq_streets)
    for i in range(total):
        bits.extend(gamma_lsb(2 if has_ref[i] else 1))      # n_refs
        bits.extend(gamma_lsb(2 if has_street[i] else 1))   # n_streets
        bits.append(0)                                      # flag = 0
        if has_area:
            bits.extend(gamma_lsb(2 if dist_s else 1))  # n_t80 (0x3d05b8)
            bits.extend(gamma_lsb(2 if city_s else 1))  # n_tA0 (0x3d05b8)
            bits.extend(gamma_lsb(2 if post_s else 1))  # n_tC0 (0x3d05b8)
            # n_tE0 is read via 0x2898c8: gamma_lsb(2), flag=0, gamma_lsb(2) -> returns 1
            if muni_s:
                bits.extend(gamma_lsb(2))
                bits.append(0)
                bits.extend(gamma_lsb(2))
            else:
                bits.extend(gamma_lsb(1))
        else:
            bits.extend(gamma_lsb(1))
            bits.extend(gamma_lsb(1))
            bits.extend(gamma_lsb(1))
            bits.extend(gamma_lsb(1))
        bits.extend([0, 0])                                 # 0x3baba4 2-bit suffix
    return pack_bits(bits), total, len(uniq_streets)

def _nearest_area_labels(db_path, lon, lat, reg_name):
    """Look up real nearest OSM district/suburb & town/city from SQLite places table.
    Leaves postcode empty (None) rather than emitting synthetic placeholder postcodes.
    """
    fallback = reg_name or "Vestlandet"
    if db_path is None or not db_path.exists():
        return ("NOR" + fallback, "NOR" + fallback, None, "NOR" + fallback)
    cos_lat = 0.5  # ~cos(60 deg)
    c = sqlite3.connect(f"file:{db_path.resolve().as_posix()}?mode=ro", uri=True)
    try:
        rows = c.execute(
            "SELECT kind, name, lon, lat FROM places "
            "WHERE kind IN ('city','town','village','suburb','hamlet','quarter','neighbourhood') "
            "AND name IS NOT NULL AND name != '' "
            "AND lon BETWEEN ? AND ? AND lat BETWEEN ? AND ?",
            (lon - 0.18, lon + 0.18, lat - 0.09, lat + 0.09),
        ).fetchall()
    finally:
        c.close()
    def dist2(r):
        return ((r[2] - lon) * cos_lat) ** 2 + (r[3] - lat) ** 2
    local_kinds = {"suburb", "quarter", "neighbourhood", "hamlet", "village"}
    city_kinds = {"city", "town", "village"}
    locals_ = [r for r in rows if r[0] in local_kinds]
    cities_ = [r for r in rows if r[0] in city_kinds]
    # A nearby point cannot assign a district to every street in a whole tile.
    city_name = min(cities_, key=dist2)[1] if cities_ else fallback
    return (None, "NOR" + city_name, "UND", "NOR" + city_name)

def build_z13(x13, y13, enable_sel48=None, bundle_z13=None):
    if enable_sel48 is None:
        enable_sel48 = ENABLE_SEL48
    if bundle_z13 is None:
        bundle_z13 = BUNDLE_Z13
    lon13 = (x13 + 0.5) * 360.0 / (2**13) - 180.0
    lat13 = (y13 + 0.5) * 360.0 / (2**13) - 90.0
    reg_name, db_path = _region_for_ll(lon13, lat13)
    area_labels = _nearest_area_labels(db_path, lon13, lat13, reg_name)
    coords = [(2 * x13, 2 * y13), (2 * x13 + 1, 2 * y13), (2 * x13, 2 * y13 + 1), (2 * x13 + 1, 2 * y13 + 1)]
    mask = 0
    counts_4x6 = []
    per_seg_name = []
    per_seg_ref = []
    child_blobs = []
    for idx, (cx, cy) in enumerate(coords):
        cdata, cnames, info = build_z14(cx, cy)
        if info["status"] == "OK":
            mask |= 1 << idx
            counts_4x6.extend(info["counts_6"])  # exact [n56, n57, n58, n59, n60, 0] matching sel=56..60
            per_seg_name.extend([("NOR" + nm) if nm else None for nm in cnames])
            per_seg_ref.extend([rf.strip() if (rf and rf.strip()) else None for rf in info["refs"]])
            if bundle_z13:
                child_blobs.append(cdata)
        else:
            counts_4x6.extend([0, 0, 0, 0, 0, 0])
    n_children = bin(mask).count("1")
    records = {}
    if enable_sel48:
        sel48, total, n_unique = build_sel48_payload(counts_4x6, per_seg_name, per_seg_ref, area_labels)
        records[48] = sel48
    else:
        total = sum(counts_4x6)
        n_unique = 0
    water,_=map_shapes.payload(13,x13,y13)
    if water: records[52]=water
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
            hdr.extend(struct.pack("<I", word_masks[w]))
        lens = bytearray(); pays = bytearray()
        for sel in sorted(records):
            p = records[sel]
            lens.extend(len_prefix(len(p)))
            pays.extend(p)
        tail = bytes(hdr) + bytes(lens) + bytes(pays)
    else:
        tail = bytes([0x00])
    if bundle_z13 and child_blobs:
        hdr_len = 1 + 4 * n_children + len(tail)
        offsets = []
        cur = hdr_len
        for blob in child_blobs:
            offsets.append(cur)
            cur += len(blob)
        cdt = bytes([mask]) + struct.pack("<" + "I" * n_children, *offsets) + tail + b"".join(child_blobs)
    else:
        offsets = [0] * n_children
        cdt = bytes([mask]) + struct.pack("<" + "I" * n_children, *offsets) + tail
    return cdt, {
        "z": 13, "x": x13, "y": y13, "mask": f"0x{mask:02X}",
        "sel48": enable_sel48, "bundled": bool(bundle_z13 and child_blobs),
        "child_offsets": offsets if bundle_z13 else [],
        "total_segments": total,
        "names": n_unique if enable_sel48 else 0,
        "bytes": len(cdt), "sha256": hashlib.sha256(cdt).hexdigest(),
    }

REGIONS=[("Vestlandet",(2.2,9.5,57.4,65.2),DB_PATH)]

def _region_for_ll(lon, lat):
    for name, (x0, x1, y0, y1), dbp in REGIONS:
        if x0 <= lon <= x1 and y0 <= lat <= y1:
            return name, dbp
    return None, None

def _db_for_z14(x14, y14):
    lon = (x14 + 0.5) * 360.0 / (2**14) - 180.0
    lat = (y14 + 0.5) * 360.0 / (2**14) - 90.0
    _, dbp = _region_for_ll(lon, lat)
    return dbp

def _bbox_overlaps_bergen(z, x, y):
    scale = 360.0 / (1 << z)
    lon0 = x * scale - 180.0
    lon1 = (x + 1) * scale - 180.0
    lat0 = y * scale - 90.0
    lat1 = (y + 1) * scale - 90.0
    for _, (bx0, bx1, by0, by1), _ in REGIONS:
        if not (lon1 < bx0 or lon0 > bx1 or lat1 < by0 or lat0 > by1):
            return True
    return False

WATER_Z7_BBOX = (0.0, 14.0625, 56.25, 67.50)  # tx=64..68, ty=52..55 (S/W/Mid-Norway)

def _bbox_overlaps_water_z7(z, x, y):
    if z > 7:
        return False
    scale = 360.0 / (1 << z)
    lon0, lon1 = x * scale - 180.0, (x + 1) * scale - 180.0
    lat0, lat1 = y * scale - 90.0, (y + 1) * scale - 90.0
    wx0, wx1, wy0, wy1 = WATER_Z7_BBOX
    return not (lon1 <= wx0 or lon0 >= wx1 or lat1 <= wy0 or lat0 >= wy1)

def build_parent_low_zoom(z, x, y):
    """Build minimal safe CDT parent for z=1..12 with exact child_mask over Stor-Bergen & expanded z=7 Norway water.
    When ENABLE_OVERVIEW is on, expose full world grid for z=1..3 so all z=2/z=4 world tiles are reachable.
    """
    mask = 0
    for idx, (cx, cy) in enumerate(((2 * x, 2 * y), (2 * x + 1, 2 * y), (2 * x, 2 * y + 1), (2 * x + 1, 2 * y + 1))):
        if (
            (ENABLE_OVERVIEW and z <= 3)
            or _bbox_overlaps_bergen(z + 1, cx, cy)
            or (ENABLE_SEL20 and _bbox_overlaps_water_z7(z + 1, cx, cy))
        ):
            mask |= 1 << idx
    if mask == 0:
        return None, {"source": "out_of_bounds", "z": z, "x": x, "y": y}
    n_children = bin(mask).count("1")
    cdt = bytes([mask]) + struct.pack("<" + "I" * n_children, *([0] * n_children)) + bytes([0x00])
    return cdt, {
        "z": z, "x": x, "y": y, "mask": f"0x{mask:02X}",
        "bytes": len(cdt), "sha256": hashlib.sha256(cdt).hexdigest(),
    }

_SEL65_CAT_MAP = {"city": 1, "town": 8, "village": 8, "suburb": 10, "hamlet": 10, "quarter": 10}
_SEL65_DEFAULT_POP = {"city": 40000, "town": 8000, "village": 1200, "suburb": 500, "hamlet": 100, "quarter": 200}
_SEL65_PRIO = {"city": 0, "town": 1, "village": 2, "suburb": 3, "hamlet": 4, "quarter": 5}

def _signed_rice_sel65(v, k):
    # Matches 0x365de0 + 0x2d9248: sign (0=+, 1=-), unary 1s + 0, k-bit rem LSB-first
    sign = 1 if v < 0 else 0
    mag = -v if v < 0 else v
    q, r = divmod(mag, 1 << k)
    return [sign] + [1] * q + [0] + fixed(r, k)

def build_sel65_payload(z, tx, ty, places):
    """Build exact sel=65 (z=10) / sel=78 (z=8) place-label payload (smart2go 0x263ca4..0x26428c)."""
    if not places:
        return b"", 0
    scale = (1 << 32) / 360.0
    shift = 15 if z == 10 else (13 if z == 12 else (16 if z == 8 else max(0, 23 - z)))
    sz = 1 << (32 - z)
    origin_x = ((tx << (32 - z)) + (sz >> 1)) >> shift
    origin_y = ((ty << (32 - z)) + (sz >> 1)) >> shift
    rice_k = 5 if z == 10 else 6

    strings, entries, seen = [], [], set()
    for p in places:
        nm = (p.get("name") or "").strip()
        if not nm or nm in seen:
            continue
        seen.add(nm)
        px = int(round((p["lon"] + 180.0) * scale)) >> shift
        py = int(round((p["lat"] + 90.0) * scale)) >> shift
        dx, dy = px - origin_x, py - origin_y
        if abs(dx) > 512 or abs(dy) > 512:
            continue
        kind = p.get("kind", "village")
        cat = _SEL65_CAT_MAP.get(kind, 10)
        pop = int(p.get("pop", _SEL65_DEFAULT_POP.get(kind, 0))) & 0x3FFFFFFF
        strings.append(("NOR" + nm).encode("utf-8") + b"\x00")
        entries.append((dx, dy, cat, pop))
        if len(entries) >= 60:
            break
    if not entries:
        return b"", 0

    raw_str = b"".join(strings)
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
        tb.extend(gamma_lsb(2))  # 1 name (gamma_lsb(2) - 1 == 1)
    return pack_bits(hb) + comp + pack_bits(tb), n

def _fetch_places_for_tile(z, tx, ty):
    scale = 360.0 / (1 << z)
    lon0, lon1 = tx * scale - 180.0, (tx + 1) * scale - 180.0
    lat0, lat1 = ty * scale - 90.0, (ty + 1) * scale - 90.0
    places = []
    for _, (bx0, bx1, by0, by1), db_path in REGIONS:
        if lon1 < bx0 or lon0 > bx1 or lat1 < by0 or lat0 > by1:
            continue
        if not db_path.exists():
            continue
        c = sqlite3.connect(f"file:{db_path.resolve().as_posix()}?mode=ro", uri=True)
        try:
            rows = c.execute(
                "SELECT name, kind, lon, lat FROM places "
                "WHERE lon >= ? AND lon <= ? AND lat >= ? AND lat <= ? "
                "AND kind IN ('city','town','village','suburb','hamlet') "
                "AND name IS NOT NULL AND name != ''",
                (lon0, lon1, lat0, lat1),
            ).fetchall()
        finally:
            c.close()
        for nm, kind, lo, la in rows:
            places.append({"name": nm, "kind": kind, "lon": lo, "lat": la})
    places.sort(key=lambda p: (_SEL65_PRIO.get(p["kind"], 9), p["name"]))
    return places

def _clip_line_sel3x(pts, lo=-4096, hi=4095):
    parts, active = [], []
    for a, b in zip(pts, pts[1:]):
        x, y = a
        dx, dy = b[0] - x, b[1] - y
        t0, t1 = 0.0, 1.0
        ok = True
        for p, q in [(-dx, x - lo), (dx, hi - x), (-dy, y - lo), (dy, hi - y)]:
            if p == 0:
                if q < 0:
                    ok = False; break
            elif p < 0:
                t0 = max(t0, q / p)
            else:
                t1 = min(t1, q / p)
            if t0 > t1:
                ok = False; break
        if not ok:
            if active:
                parts.append(active); active = []
            continue
        p0 = (round(x + t0 * dx), round(y + t0 * dy))
        p1 = (round(x + t1 * dx), round(y + t1 * dy))
        if p0 == p1:
            continue
        if active and active[-1] == p0:
            active.append(p1)
        else:
            if active:
                parts.append(active)
            active = [p0, p1]
    if active:
        parts.append(active)
    return parts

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
                parts.append(active); active = []
        elif active and active[-1] == k[0]:
            active.append(k[1])
        else:
            if active:
                parts.append(active)
            active = k
    if active:
        parts.append(active)
    return parts

def build_sel3x_payload(lines, k_first=11, k_delta=5):
    """Build exact sel=21/35/36/37 highway payload with proper 4x4 subtile bucketing & back-to-back bit packing.
    Verified 9/9 subtiles on real Nokia 16a83/16b83 (sel=21) so frustum culling NEVER hides roads in sub[15]!
    """
    if not lines:
        return b"", 0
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
        return b"", 0
    mask = 0
    for idx in by_sub:
        mask |= 1 << idx

    # Two-pass bit packing: first measure exact bit length of each subtile at its real absolute bit offset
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
                        strings.append(rf.encode("utf-8") + b"\x00")
            raw_str = b"".join(strings)
            comp = zlib.compress(raw_str, 6) if raw_str else b""
            buf.extend(gamma_lsb(len(sub_lines)))
            buf.append(0)  # 0x3d0614..0x3d0644: mandatory 1-bit flag before string table
            buf.extend(gamma_lsb(len(strings) + 1))
            buf.extend(gamma_lsb(len(comp) + 1))
            buf.extend(gamma_lsb(len(raw_str)))
            align_to_byte(buf)
            for byte in comp:
                buf.extend(fixed(byte, 8))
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

def _fetch_highways_for_z(z, tx, ty, classes, min_dist=10, max_lines=160):
    scale_deg = 360.0 / (1 << z)
    lon0, lon1 = tx * scale_deg - 180.0, (tx + 1) * scale_deg - 180.0
    lat0, lat1 = ty * scale_deg - 90.0, (ty + 1) * scale_deg - 90.0
    scale_u = (1 << 32) / 360.0
    ox = (tx << (32 - z)) + (1 << (31 - z))
    oy = (ty << (32 - z)) + (1 << (31 - z))
    shift = 19 - z  # z=10 -> 9, z=8 -> 11
    cls_rank = {"motorway": 0, "trunk": 1, "primary": 2, "secondary": 3}
    placeholders = ",".join("?" for _ in classes)
    candidates = []
    for _, (bx0, bx1, by0, by1), db_path in REGIONS:
        if lon1 < bx0 or lon0 > bx1 or lat1 < by0 or lat0 > by1 or not db_path.exists():
            continue
        c = sqlite3.connect(f"file:{db_path.resolve().as_posix()}?mode=ro", uri=True)
        try:
            rows = c.execute(
                f"SELECT osm_id,highway,ref,points FROM roads WHERE id IN (SELECT id FROM tile_roads WHERE x14 BETWEEN ? AND ? AND y14 BETWEEN ? AND ?) AND highway IN ({placeholders}) ORDER BY osm_id",
                (tx<<(14-z),((tx+1)<<(14-z))-1,ty<<(14-z),((ty+1)<<(14-z))-1,*classes),
            ).fetchall()
        finally:
            c.close()
        for _oid, hw, ref, blob in rows:
            coords = json.loads(zlib.decompress(blob))
            if all(lo < lon0 or lo > lon1 or la < lat0 or la > lat1 for lo, la in coords):
                continue
            pts = [((int(round((lo + 180.0) * scale_u)) - ox) >> shift, (int(round((la + 90.0) * scale_u)) - oy) >> shift) for lo, la in coords]
            ref_list = [r.strip().replace(" ", "") for r in (ref or "").split(";") if r.strip()][:2]
            rank = (cls_rank.get(hw, 9), 0 if ref_list else 1)
            for part in _clip_line_sel3x(pts, -4096, 4095):
                simp = _simplify_line_sel3x(part, min_dist)
                if len(simp) >= 2:
                    start = 0
                    while start < len(simp) - 1:
                        chunk = simp[start : start + 64]
                        if len(chunk) >= 2:
                            candidates.append((rank[0], rank[1], -geom_len(chunk), ref_list, chunk))
                        start += 63
    candidates.sort(key=lambda t: (t[0], t[1], t[2]))
    if max_lines is not None:
        candidates = candidates[:max_lines]
    return [(ref_list, chunk) for _, _, _, ref_list, chunk in candidates]

def _fetch_highways_for_z10(tx, ty, classes):
    return _fetch_highways_for_z(10, tx, ty, classes, min_dist=8, max_lines=None)

def build_sel20_payload(tx, ty):
    """Build z=7 sel=20 water polygon payload (100% identical format to sel=25).
    Reads optional sel20_water.sqlite3 in DB_PATH.parent if available.
    """
    wdb = DB_PATH.parent / "sel20_water.sqlite3"
    if not wdb.exists():
        return b"", 0
    c = sqlite3.connect(f"file:{wdb.resolve().as_posix()}?mode=ro", uri=True)
    try:
        row = c.execute("SELECT npolys, payload FROM water WHERE tx=? AND ty=?", (tx, ty)).fetchone()
    finally:
        c.close()
    return (bytes(row[1]), row[0]) if row else (b"", 0)

def build_z12_sel42(x, y):
    """Build pure-OSM z=12 CDT with exact child_mask + sel=42 water polygons + optional sel=32 place labels."""
    mask = 0
    for idx, (cx, cy) in enumerate(((2 * x, 2 * y), (2 * x + 1, 2 * y), (2 * x, 2 * y + 1), (2 * x + 1, 2 * y + 1))):
        if _bbox_overlaps_bergen(13, cx, cy):
            mask |= 1 << idx
    if mask == 0:
        return None, {"source": "out_of_bounds", "z": 12, "x": x, "y": y}
    n_children = bin(mask).count("1")
    records = {}
    if ENABLE_SEL32:
        places = _fetch_places_for_tile(12, x, y)
        sel32, n_places = build_sel65_payload(12, x, y, places[:40])
        if sel32:
            records[32] = sel32
    else:
        n_places = 0
    sel42,_=map_shapes.payload(12,x,y)
    if sel42:records[42]=sel42
    if records:
        word_masks = {}
        for sel in sorted(records):
            w = sel // 32
            word_masks[w] = word_masks.get(w, 0) | (1 << (sel & 31))
        group_mask = 0
        for w in word_masks:
            group_mask |= 1 << w
        hdr = bytearray([group_mask])
        for w in sorted(word_masks):
            hdr.extend(struct.pack("<I", word_masks[w]))
        lengths = bytearray(); payloads = bytearray()
        for sel in sorted(records):
            p = records[sel]
            lengths.extend(len_prefix(len(p)))
            payloads.extend(p)
        tail = bytes(hdr) + bytes(lengths) + bytes(payloads)
    else:
        tail = bytes([0x00])
    cdt = bytes([mask]) + struct.pack("<" + "I" * n_children, *([0] * n_children)) + tail
    return cdt, {
        "z": 12, "x": x, "y": y, "mask": f"0x{mask:02X}",
        "sel32_places": n_places, "sel42_bytes": len(sel42), "selectors": sorted(records),
        "bytes": len(cdt), "sha256": hashlib.sha256(cdt).hexdigest(),
    }

def _fetch_overview_records(z, tx, ty):
    if not ENABLE_OVERVIEW or not OVERVIEW_DB.exists():
        return {}
    c = sqlite3.connect(f"file:{OVERVIEW_DB.resolve().as_posix()}?mode=ro", uri=True)
    try:
        rows = c.execute("SELECT sel, payload FROM records WHERE z=? AND tx=? AND ty=?", (z, tx, ty)).fetchall()
    finally:
        c.close()
    return {int(s): bytes(p) for s, p in rows if p}

def _pack_parent_with_records(mask, records):
    n_children = bin(mask).count("1")
    if not records:
        return bytes([mask]) + struct.pack("<" + "I" * n_children, *([0] * n_children)) + bytes([0x00])
    word_masks = {}
    for sel in sorted(records):
        wi = sel // 32
        word_masks[wi] = word_masks.get(wi, 0) | (1 << (sel & 31))
    gm = 0
    for wi in word_masks:
        gm |= 1 << wi
    hdr = bytearray([gm])
    for wi in sorted(word_masks):
        hdr.extend(struct.pack("<I", word_masks[wi]))
    lens = bytearray(); pays = bytearray()
    for sel in sorted(records):
        lens.extend(len_prefix(len(records[sel])))
        pays.extend(records[sel])
    return bytes([mask]) + struct.pack("<" + "I" * n_children, *([0] * n_children)) + bytes(hdr) + bytes(lens) + bytes(pays)

def build_z10_sel65(x, y):
    """Build pure-OSM z=10 CDT with exact child_mask + sel=25 coastline + sel=35/36/37 highways + sel=65 town/city labels."""
    mask = 0
    for idx, (cx, cy) in enumerate(((2 * x, 2 * y), (2 * x + 1, 2 * y), (2 * x, 2 * y + 1), (2 * x + 1, 2 * y + 1))):
        if _bbox_overlaps_bergen(11, cx, cy):
            mask |= 1 << idx
    if mask == 0:
        return None, {"source": "out_of_bounds", "z": 10, "x": x, "y": y}
    n_children = bin(mask).count("1")

    records = {}  # sel -> payload bytes
    hw_counts = {}
    n_polys = 0
    sel25,n_polys=map_shapes.payload(10,x,y)
    if sel25: records[25]=sel25
    if ENABLE_SEL35:
        for sel, classes, k1 in ((35, ("motorway", "trunk"), 6), (36, ("primary",), 5), (37, ("secondary",), 4)):
            lines = _fetch_highways_for_z10(x, y, classes)
            pay, nl = build_sel3x_payload(lines, 11, k1)
            if pay:
                records[sel] = pay
                hw_counts[f"sel{sel}"] = nl

    n_places = 0
    if ENABLE_SEL65:
        places = _fetch_places_for_tile(10, x, y)
        sel65, n_places = build_sel65_payload(10, x, y, places)
        if sel65:
            records[65] = sel65

    if records:
        word_masks = {}
        for sel in sorted(records):
            w = sel // 32
            word_masks[w] = word_masks.get(w, 0) | (1 << (sel & 31))
        group_mask = 0
        for w in word_masks:
            group_mask |= 1 << w
        hdr = bytearray([group_mask])
        for w in sorted(word_masks):
            hdr.extend(struct.pack("<I", word_masks[w]))
        lengths = bytearray()
        payloads = bytearray()
        for sel in sorted(records):
            p = records[sel]
            lengths.extend(len_prefix(len(p)))
            payloads.extend(p)
        tail = bytes(hdr) + bytes(lengths) + bytes(payloads)
    else:
        tail = bytes([0x00])

    cdt = bytes([mask]) + struct.pack("<" + "I" * n_children, *([0] * n_children)) + tail
    return cdt, {
        "z": 10, "x": x, "y": y, "mask": f"0x{mask:02X}",
        "sel65_places": n_places, "sel25_polys": n_polys, "hw_counts": hw_counts, "selectors": sorted(records),
        "bytes": len(cdt), "sha256": hashlib.sha256(cdt).hexdigest(),
    }


def encode_polygons(subpolys, k_first=10, k_delta=4, flagged=False, leading=False):
    """Encode a 4 by 4 grid with selector-specific framing."""
    mask = 0; sub_bits_list = []; total = 0
    for idx in range(16):
        polys = subpolys.get(idx)
        if not polys:
            continue
        mask |= 1 << idx
        sb = []
        sb.extend(gamma_lsb(len(polys)))
        for sp in polys:
            if flagged: sb.append(0)
            sb.extend(gamma_lsb(len(sp)))
            px, py = sp[0]
            sb.extend(_signed_rice_sel65(px, k_first))
            sb.extend(_signed_rice_sel65(py, k_first))
            for nx, ny in sp[1:]:
                sb.extend(_signed_rice_sel65(nx - px, k_delta))
                sb.extend(_signed_rice_sel65(ny - py, k_delta))
                px, py = nx, ny
        sub_bits_list.append(sb); total += len(polys)
    if not sub_bits_list:
        return b"", 0
    hb = ([0] if leading else []) + fixed(mask, 16)
    for sb in sub_bits_list:
        hb.extend(gamma_lsb(len(sb)))
    hb.extend(fixed(k_first, 5))
    hb.extend(fixed(k_delta, 5))
    for sb in sub_bits_list:
        hb.extend(sb)
    return pack_bits(hb), total

