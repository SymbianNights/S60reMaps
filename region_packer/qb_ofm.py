"""Global on-the-fly Smart2Go /qb (.cdt) tile generator backed by OpenFreeMap MVT vector tiles.

Pure Python stdlib protobuf/MVT decoder + reuses qb_overpass.py verified Smart2Go encoders.
~0.07-0.15 s per source tile across z=0..14 worldwide (Bergen, Hamburg, Belgium, Belarus, Botswana).
No rate limits, no 504 timeouts, no pre-downloaded country PBFs.
"""
import collections
import concurrent.futures
import gzip
import hashlib
import json
import math
import struct
import threading
import time
import urllib.request

import qb_overpass as qbo

TILEJSON_URL = 'https://tiles.openfreemap.org/planet'
_tj_lock = threading.Lock()
_tj_template = None
_tj_fetched_at = 0.0
_mvt_lock = threading.Lock()
_mvt_cache = collections.OrderedDict()
_MVT_CACHE_MAX = 96


# ---- Minimal pure-stdlib protobuf wire helpers ----

def _read_varint(buf, pos, end):
    val = 0
    shift = 0
    while pos < end:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7
    raise ValueError('Truncated varint')


def _iter_fields(buf, start, end):
    pos = start
    while pos < end:
        tag, pos = _read_varint(buf, pos, end)
        field = tag >> 3
        wtype = tag & 7
        if wtype == 0:
            v, pos = _read_varint(buf, pos, end)
            yield field, wtype, v
        elif wtype == 1:
            yield field, wtype, buf[pos:pos + 8]
            pos += 8
        elif wtype == 2:
            ln, pos = _read_varint(buf, pos, end)
            yield field, wtype, buf[pos:pos + ln]
            pos += ln
        elif wtype == 5:
            yield field, wtype, buf[pos:pos + 4]
            pos += 4
        else:
            raise ValueError(f'Unsupported wire type {wtype}')


def _zigzag(n):
    return (n >> 1) ^ -(n & 1)


def _decode_value(buf):
    for f, wt, v in _iter_fields(buf, 0, len(buf)):
        if f == 1 and wt == 2:
            return v.decode('utf-8', errors='replace')
        if f == 2 and wt == 5:
            return struct.unpack('<f', v)[0]
        if f == 3 and wt == 1:
            return struct.unpack('<d', v)[0]
        if f == 4 and wt == 0:
            return v if v < (1 << 63) else v - (1 << 64)
        if f == 5 and wt == 0:
            return v
        if f == 6 and wt == 0:
            return _zigzag(v)
        if f == 7 and wt == 0:
            return bool(v)
    return None


def _decode_packed_varints(buf):
    out = []
    pos = 0
    end = len(buf)
    while pos < end:
        v, pos = _read_varint(buf, pos, end)
        out.append(v)
    return out


def _mvt_px_to_lonlat(px, py, z, tx, ty, extent):
    n = float(1 << z)
    lon = (tx + px / extent) / n * 360.0 - 180.0
    lat_rad = math.atan(math.sinh(math.pi * (1.0 - 2.0 * (ty + py / extent) / n)))
    lat = math.degrees(lat_rad)
    return lon, lat


def _decode_geom_rings(ints, gtype, z, tx, ty, extent):
    parts = []
    cur = []
    x = 0
    y = 0
    i = 0
    n = len(ints)
    while i < n:
        cmd_int = ints[i]
        i += 1
        cmd = cmd_int & 7
        count = cmd_int >> 3
        if cmd == 1:  # MoveTo
            for _ in range(count):
                if i + 1 >= n:
                    break
                x += _zigzag(ints[i])
                y += _zigzag(ints[i + 1])
                i += 2
                if cur:
                    parts.append(cur)
                cur = [_mvt_px_to_lonlat(x, y, z, tx, ty, extent)]
        elif cmd == 2:  # LineTo
            for _ in range(count):
                if i + 1 >= n:
                    break
                x += _zigzag(ints[i])
                y += _zigzag(ints[i + 1])
                i += 2
                cur.append(_mvt_px_to_lonlat(x, y, z, tx, ty, extent))
        elif cmd == 7:  # ClosePath
            if cur and cur[0] != cur[-1]:
                cur.append(cur[0])
            if cur:
                parts.append(cur)
                cur = []
        else:
            break
    if cur:
        parts.append(cur)
    return parts


def decode_mvt(raw, z, tx, ty, want_layers=None):
    """Return {layer_name: [(gtype, tags_dict, parts_lonlat), ...]}."""
    data = gzip.decompress(raw) if raw[:2] == b'\x1f\x8b' else raw
    layers = {}
    for f, wt, lbuf in _iter_fields(data, 0, len(data)):
        if f != 3 or wt != 2:
            continue
        name = ''
        extent = 4096
        keys = []
        values = []
        raw_feats = []
        for lf, lwt, lv in _iter_fields(lbuf, 0, len(lbuf)):
            if lf == 1 and lwt == 2:
                name = lv.decode('utf-8', errors='replace')
            elif lf == 2 and lwt == 2:
                raw_feats.append(lv)
            elif lf == 3 and lwt == 2:
                keys.append(lv.decode('utf-8', errors='replace'))
            elif lf == 4 and lwt == 2:
                values.append(_decode_value(lv))
            elif lf == 5 and lwt == 0:
                extent = lv
        if want_layers is not None and name not in want_layers:
            continue
        feats = []
        for fbuf in raw_feats:
            gtype = 0
            tag_ints = []
            geom_ints = []
            for ff, fwt, fv in _iter_fields(fbuf, 0, len(fbuf)):
                if ff == 2 and fwt == 2:
                    tag_ints = _decode_packed_varints(fv)
                elif ff == 3 and fwt == 0:
                    gtype = fv
                elif ff == 4 and fwt == 2:
                    geom_ints = _decode_packed_varints(fv)
            tags = {}
            for k_i in range(0, len(tag_ints) - 1, 2):
                ki, vi = tag_ints[k_i], tag_ints[k_i + 1]
                if ki < len(keys) and vi < len(values):
                    tags[keys[ki]] = values[vi]
            parts = _decode_geom_rings(geom_ints, gtype, z, tx, ty, extent)
            if parts:
                feats.append((gtype, tags, parts))
        layers[name] = feats
    return layers


# ---- OpenFreeMap fetching & LRU cache ----

def _get_template():
    global _tj_template, _tj_fetched_at
    with _tj_lock:
        if _tj_template and (time.monotonic() - _tj_fetched_at) < 21600:
            return _tj_template
    req = urllib.request.Request(TILEJSON_URL, headers={'User-Agent': 'S60reMaps/1.0'})
    with urllib.request.urlopen(req, timeout=8) as resp:
        tj = json.loads(resp.read(65536).decode('utf-8'))
    tmpl = tj['tiles'][0]
    with _tj_lock:
        _tj_template = tmpl
        _tj_fetched_at = time.monotonic()
    return tmpl


def _fetch_mvt(z, tx, ty, want_layers=None):
    key = (z, tx, ty, tuple(sorted(want_layers)) if want_layers else None)
    with _mvt_lock:
        cached = _mvt_cache.get(key)
        if cached is not None:
            _mvt_cache.move_to_end(key)
            return cached
    tmpl = _get_template()
    url = tmpl.replace('{z}', str(z)).replace('{x}', str(tx)).replace('{y}', str(ty))
    req = urllib.request.Request(url, headers={'User-Agent': 'S60reMaps/1.0'})
    with urllib.request.urlopen(req, timeout=10) as resp:
        raw = resp.read(4 * 1024 * 1024)
    decoded = decode_mvt(raw, z, tx, ty, want_layers=want_layers)
    with _mvt_lock:
        _mvt_cache[key] = decoded
        _mvt_cache.move_to_end(key)
        while len(_mvt_cache) > _MVT_CACHE_MAX:
            _mvt_cache.popitem(last=False)
    return decoded


def _wm_tiles_for_bbox(south, west, north, east, wz):
    n = 1 << wz

    def lon_to_x(lon):
        return max(0, min(n - 1, int((lon + 180.0) / 360.0 * n)))

    def lat_to_y(lat):
        lc = max(-85.0511, min(85.0511, lat))
        r = math.radians(lc)
        return max(0, min(n - 1, int((1.0 - math.log(math.tan(r) + 1.0 / math.cos(r)) / math.pi) / 2.0 * n)))

    x0, x1 = lon_to_x(west), lon_to_x(east)
    y0, y1 = lat_to_y(north), lat_to_y(south)
    out = []
    for ty in range(y0, y1 + 1):
        for tx in range(x0, x1 + 1):
            out.append((wz, tx, ty))
    return out


_OMT_CLASS_MAP = {
    'motorway': 'motorway',
    'trunk': 'trunk',
    'primary': 'primary',
    'secondary': 'secondary',
    'tertiary': 'tertiary',
    'minor': 'residential',
    'service': 'service',
    'track': 'track',
    'path': 'path',
    'pedestrian': 'pedestrian',
}


def _roads_from_layers(layer_list, z, x, y, allowed=None):
    origin = ((2 * x + 1) * (1 << (31 - z)), (2 * y + 1) * (1 << (31 - z)))
    scale = 1 << (21 - z)
    rows = []
    oid = 1
    for layers in layer_list:
        for gtype, tags, parts in layers.get('transportation', []):
            if gtype != 2:
                continue
            cls = _OMT_CLASS_MAP.get(tags.get('class', ''))
            if not cls:
                continue
            if allowed is not None and cls not in allowed:
                continue
            if tags.get('brunnel') == 'tunnel':
                continue  # keep map readable
            ref = tags.get('ref')
            for line in parts:
                if len(line) < 2:
                    continue
                pts = [
                    (
                        round(((lon + 180.0) * (1 << 32) / 360.0 - origin[0]) / scale),
                        round(((lat + 90.0) * (1 << 32) / 360.0 - origin[1]) / scale),
                    )
                    for lon, lat in line
                ]
                active, segs = [], []
                for a, b in zip(pts, pts[1:]):
                    k = qbo.clip_seg(a, b)
                    if not k:
                        if active:
                            segs.append(active)
                            active = []
                    elif active and active[-1] == k[0]:
                        active.append(k[1])
                    else:
                        if active:
                            segs.append(active)
                        active = k
                if active:
                    segs.append(active)
                for seg in segs:
                    start = 0
                    while start < len(seg) - 1:
                        chunk = seg[start:start + 128]
                        if len(chunk) >= 2:
                            rows.append({
                                'osm_id': oid,
                                'class_name': cls,
                                'name': None,
                                'ref': str(ref) if ref else None,
                                'local': chunk,
                            })
                            oid += 1
                        start += 127
    return rows


def _signed_area(ring):
    return sum(a[0] * b[1] - b[0] * a[1] for a, b in zip(ring, ring[1:]))


def _polys_from_layers(layer_list, lname, allowed_classes=None):
    try:
        import shapely as sh
    except ImportError:
        return []
    out = []
    for layers in layer_list:
        for gtype, tags, rings in layers.get(lname, []):
            if gtype != 3:
                continue
            if allowed_classes is not None and tags.get('class') not in allowed_classes:
                continue
            # After MVT pixel (y-down) -> WGS84 lon/lat (y-up) flip:
            #   outer rings are CCW (signed area > 0)
            #   hole rings are CW  (signed area < 0)
            outers = []
            holes = []
            for r in rings:
                if len(r) < 4:
                    continue
                if r[0] != r[-1]:
                    r = r + [r[0]]
                a = _signed_area(r)
                if a == 0:
                    continue
                if a < 0:
                    outers.append(r)
                else:
                    holes.append(r)
            if not outers:
                continue
            # Group consecutive/contained holes with their enclosing outer ring
            if len(outers) == 1:
                try:
                    p = sh.Polygon(outers[0], holes)
                    if not p.is_valid:
                        p = sh.make_valid(p)
                    if not p.is_empty:
                        out.append(p)
                except Exception:
                    continue
            else:
                outer_polys = []
                for o in outers:
                    try:
                        op = sh.Polygon(o)
                        if not op.is_valid:
                            op = sh.make_valid(op)
                        if not op.is_empty:
                            outer_polys.append((o, op, []))
                    except Exception:
                        continue
                for h in holes:
                    try:
                        hp = sh.Polygon(h).representative_point()
                        for _o, op, hlist in outer_polys:
                            if op.contains(hp):
                                hlist.append(h)
                                break
                    except Exception:
                        continue
                for o, _op, hlist in outer_polys:
                    try:
                        p = sh.Polygon(o, hlist) if hlist else sh.Polygon(o)
                        if not p.is_valid:
                            p = sh.make_valid(p)
                        if not p.is_empty:
                            out.append(p)
                    except Exception:
                        continue
    return out


def _places_from_layers(layer_list, max_places=60):
    out = []
    seen = set()
    for layers in layer_list:
        for gtype, tags, parts in layers.get('place', []):
            if gtype != 1 or not parts or not parts[0]:
                continue
            kind = tags.get('class', '')
            if kind not in qbo._SEL65_CAT_MAP:
                continue
            nm = (tags.get('name') or tags.get('name:en') or '').strip()
            if not nm or nm in seen:
                continue
            seen.add(nm)
            lon, lat = parts[0][0]
            rank = tags.get('rank', 10)
            pop = qbo._SEL65_DEFAULT_POP.get(kind, 500)
            out.append({'name': nm, 'kind': kind, 'pop': pop, 'rank': rank, 'lon': lon, 'lat': lat})
    out.sort(key=lambda p: (qbo._SEL65_PRIO.get(p['kind'], 99), p.get('rank', 99), p['name']))
    return out[:max_places]


def _sel3x_lines_from_layers(layer_list, z, tx, ty, classes, min_dist=12, max_lines=450):
    span = 360.0 / (1 << z)
    u = 8192.0 / span
    w = tx * span - 180.0
    s = ty * span - 90.0
    cset = set(classes)
    lines = []
    for layers in layer_list:
        for gtype, tags, parts in layers.get('transportation', []):
            if gtype != 2:
                continue
            if _OMT_CLASS_MAP.get(tags.get('class', '')) not in cset:
                continue
            ref = str(tags.get('ref') or '').strip()
            for line in parts:
                if len(line) < 2:
                    continue
                pts = [(round((lon - w) * u - 4096), round((lat - s) * u - 4096)) for lon, lat in line]
                # Discard lines completely outside this tile BEFORE counting toward max_lines
                if (all(p[0] < -4096 for p in pts) or all(p[0] > 4095 for p in pts)
                        or all(p[1] < -4096 for p in pts) or all(p[1] > 4095 for p in pts)):
                    continue
                pts = qbo._simplify_line_sel3x(pts, min_dist=min_dist)
                if len(pts) >= 2:
                    length = qbo.geom_len(pts)
                    lines.append((length, [ref] if ref else [], pts))
    lines.sort(key=lambda item: -item[0])
    return [(refs, pts) for _l, refs, pts in lines[:max_lines]]


def _build_name_grid(s, w, n, e, ll=None):
    """Fetch z=14 transportation_name lines in parallel and index midpoints for fast matching."""
    wm = _wm_tiles_for_bbox(s, w, n, e, 14)
    grid = collections.defaultdict(list)
    cell_deg = 0.0005  # ~55 m latitude
    if ll is None:
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
                ll = list(ex.map(
                    lambda c: _fetch_mvt(c[0], c[1], c[2], want_layers={'transportation_name'}),
                    wm,
                ))
        except Exception:
            return grid
    for layers in ll:
        for gtype, tags, parts in layers.get('transportation_name', []):
            if gtype != 2:
                continue
            nm = (tags.get('name') or '').strip()
            ref = str(tags.get('ref') or '').strip()
            if not nm and not ref:
                continue
            if not nm and not ref:
                continue
            for line in parts:
                for lon, lat in line:
                    gx = int(math.floor(lon / cell_deg))
                    gy = int(math.floor(lat / cell_deg))
                    grid[(gx, gy)].append((lon, lat, nm or None, ref))
    return grid


def _match_road_names(rows, z, cx, cy, name_grid):
    """Assign closest street name/ref from name_grid to each z=14 road segment."""
    if not name_grid or not rows:
        return rows
    origin = ((2 * cx + 1) * (1 << (31 - z)), (2 * cy + 1) * (1 << (31 - z)))
    scale = 1 << (21 - z)
    cell_deg = 0.0005
    max_d2 = 0.00055 * 0.00055
    for r in rows:
        pts = r['local']
        mid = pts[len(pts) // 2]
        lon = (mid[0] * scale + origin[0]) * 360.0 / (1 << 32) - 180.0
        lat = (mid[1] * scale + origin[1]) * 360.0 / (1 << 32) - 90.0
        gx = int(math.floor(lon / cell_deg))
        gy = int(math.floor(lat / cell_deg))
        best_d2 = max_d2
        best_nm = None
        best_ref = r.get('ref')
        for dx in (-1, 0, 1):
            for dy in (-1, 0, 1):
                for (nl, na, nm, ref) in name_grid.get((gx + dx, gy + dy), ()):
                    d2 = (nl - lon) ** 2 + (na - lat) ** 2
                    if d2 < best_d2:
                        best_d2 = d2
                        best_nm = nm
                        if ref and not best_ref:
                            best_ref = ref
        if best_nm:
            r['name'] = best_nm
        if best_ref:
            r['ref'] = best_ref
    return rows


def _encode_sel_jpeg(jpg_bytes, w=256, h=256):
    """Exact overview_20_500.sqlite3 header: fixed(w,12)+fixed(h,12)+gamma_lsb(len(jpg))+align+jpg."""
    hb = qbo.fixed(w, 12) + qbo.fixed(h, 12) + qbo.gamma_lsb(len(jpg_bytes))
    qbo.align_to_byte(hb)
    return qbo.pack_bits(hb) + jpg_bytes


def _clip_seg_rect(a, b, x0, y0, x1, y1):
    """Liang-Barsky clip of segment a->b to integer rect [x0..x1, y0..y1]."""
    ax, ay = a
    bx, by = b
    dx, dy = bx - ax, by - ay
    t0, t1 = 0.0, 1.0
    for p, q in ((-dx, ax - x0), (dx, x1 - ax), (-dy, ay - y0), (dy, y1 - ay)):
        if p == 0:
            if q < 0:
                return None
        else:
            r = q / p
            if p < 0:
                if r > t1:
                    return None
                if r > t0:
                    t0 = r
            else:
                if r < t0:
                    return None
                if r < t1:
                    t1 = r
    return (
        (round(ax + t0 * dx), round(ay + t0 * dy)),
        (round(ax + t1 * dx), round(ay + t1 * dy)),
    )


def _is_boundary_seg(a, b, lim=3950):
    return ((a[0] == b[0] and abs(a[0]) >= lim) or
            (a[1] == b[1] and abs(a[1]) >= lim))


def build_sel79_payload(z, x, y, water_geoms, min_dist=24, max_segs_per_sub=32, max_pts=120):
    """Encode z=8 sel=79 Land/Island Outlines (bit-exact match to real Nokia 16a83.cdt).

    Format:
      fixed(mask, 16)
      for each set subtile bit: gamma_lsb(sub_bit_len)
      fixed(kf=11, 5) + fixed(kd=3, 5)
      back-to-back subtiles (no byte alignment between subtiles):
        gamma_lsb(n_items)
        for each item:
          fixed(a, 24) + fixed(b, 24) + gamma_lsb(n_pts)
          first pt: signed_rice(x0, kf), signed_rice(y0, kf)
          deltas:   signed_rice(dx, kd), signed_rice(dy, kd)
    """
    if not water_geoms:
        return b'', 0
    span = 360.0 / (1 << z)
    u = 8192.0 / span
    w = x * span - 180.0
    s = y * span - 90.0

    # Extract rings (exterior + interiors) in tile-local coords [-4096, 4096]
    rings_local = []
    poly_id = 0

    def add_geom(g):
        nonlocal poly_id
        if g.is_empty:
            return
        if g.geom_type == 'Polygon':
            poly_id += 1
            pid = poly_id
            for ring in [g.exterior] + list(g.interiors):
                pts = [(round((lon - w) * u - 4096), round((lat - s) * u - 4096))
                       for lon, lat in ring.coords]
                if len(pts) >= 2:
                    rings_local.append((pid, pts))
        elif hasattr(g, 'geoms'):
            for sub in g.geoms:
                add_geom(sub)

    for g in water_geoms:
        add_geom(g)

    if not rings_local:
        return b'', 0

    # Clip non-boundary segments into each 4x4 subtile
    buckets = {}
    for pid, pts in rings_local:
        # Quick reject completely outside tile
        xs = [p[0] for p in pts]
        ys = [p[1] for p in pts]
        if max(xs) < -4096 or min(xs) > 4096 or max(ys) < -4096 or min(ys) > 4096:
            continue
        a_id = (0x080000 + pid * 997) & 0xFFFFFF
        b_id = (0x020000 + pid * 613) & 0xFFFFFF
        for bit_i in range(16):
            sx, sy = bit_i & 3, bit_i >> 2
            x0, y0 = -4096 + sx * 2048, -4096 + sy * 2048
            x1, y1 = x0 + 2048, y0 + 2048
            if max(xs) < x0 or min(xs) > x1 or max(ys) < y0 or min(ys) > y1:
                continue
            active = []
            segs = []
            for p0, p1 in zip(pts, pts[1:]):
                if _is_boundary_seg(p0, p1):
                    if len(active) >= 2:
                        segs.append(active)
                    active = []
                    continue
                k = _clip_seg_rect(p0, p1, x0, y0, x1, y1)
                if not k:
                    if len(active) >= 2:
                        segs.append(active)
                    active = []
                elif active and active[-1] == k[0]:
                    active.append(k[1])
                else:
                    if len(active) >= 2:
                        segs.append(active)
                    active = [k[0], k[1]]
            if len(active) >= 2:
                segs.append(active)
            for seg in segs:
                simp = qbo._simplify_line_sel3x(seg, min_dist=min_dist)
                if len(simp) < 2:
                    continue
                # Split long chains cleanly into <= max_pts
                start = 0
                while start < len(simp) - 1:
                    chunk = simp[start:start + max_pts]
                    if len(chunk) >= 2:
                        # Clamp strictly to [-4096, 4096]
                        chunk = [(max(-4096, min(4096, cx)), max(-4096, min(4096, cy))) for cx, cy in chunk]
                        length = qbo.geom_len(chunk)
                        if length >= 16:
                            buckets.setdefault(bit_i, []).append((length, a_id, b_id, chunk))
                    start += max_pts - 1

    if not buckets:
        return b'', 0

    kf, kd = 11, 3
    mask = 0
    sub_bitstreams = []
    total_items = 0
    for bit_i in sorted(buckets):
        items = buckets[bit_i]
        items.sort(key=lambda it: -it[0])
        items = items[:max_segs_per_sub]
        sb = qbo.gamma_lsb(len(items))
        for _ln, a_id, b_id, chunk in items:
            sb.extend(qbo.fixed(a_id, 24))
            sb.extend(qbo.fixed(b_id, 24))
            sb.extend(qbo.gamma_lsb(len(chunk)))
            lx = ly = 0
            for j, (px, py) in enumerate(chunk):
                kk = kf if j == 0 else kd
                sb.extend(qbo.rice(px - lx, kk))
                sb.extend(qbo.rice(py - ly, kk))
                lx, ly = px, py
        mask |= 1 << bit_i
        sub_bitstreams.append(sb)
        total_items += len(items)

    hdr = qbo.fixed(mask, 16)
    for sb in sub_bitstreams:
        hdr.extend(qbo.gamma_lsb(len(sb)))
    hdr.extend(qbo.fixed(kf, 5))
    hdr.extend(qbo.fixed(kd, 5))
    for sb in sub_bitstreams:
        hdr.extend(sb)
    qbo.align_to_byte(hdr)
    return qbo.pack_bits(hdr), total_items


def _render_coast_jpeg(z, x, y, water_geoms, size=256):
    """Render a crisp Ovi Maps-style beige land / blue water 256x256 JPEG from Shapely water polygons."""
    import io
    from PIL import Image, ImageDraw
    import shapely as sh

    # Exact Ovi Maps 3.04 land & ocean palette
    im = Image.new('RGB', (size, size), (234, 232, 214))  # warm beige land
    draw = ImageDraw.Draw(im)
    water_rgb = (108, 178, 224)  # crisp blue sea/lakes
    land_rgb = (234, 232, 214)

    span = 360.0 / (1 << z)
    west = x * span - 180.0
    south = y * span - 90.0
    east = west + span
    north = south + span

    def to_px(coords):
        return [
            ((lon - west) / span * size, (north - lat) / span * size)
            for lon, lat in coords
        ]

    def draw_poly(p):
        if p.is_empty:
            return
        if p.geom_type == 'Polygon':
            ext = to_px(p.exterior.coords)
            if len(ext) >= 3:
                draw.polygon(ext, fill=water_rgb)
            for hole in p.interiors:
                hpx = to_px(hole.coords)
                if len(hpx) >= 3:
                    draw.polygon(hpx, fill=land_rgb)
        elif hasattr(p, 'geoms'):
            for sub in p.geoms:
                draw_poly(sub)

    for g in water_geoms:
        try:
            c = sh.clip_by_rect(g, west, south, east, north)
            if not c.is_empty:
                draw_poly(c)
        except Exception:
            continue

    buf = io.BytesIO()
    im.save(buf, format='JPEG', quality=78)
    return buf.getvalue()


def build_tile(z, x, y):
    """Generate Smart2Go .cdt bytes for z=6..14 using OpenFreeMap MVT tiles."""
    if z in (9, 11):
        data = qbo.build_parent_container(0x0F)
        return data, {'z': z, 'x': x, 'y': y, 'bytes': len(data), 'source': 'ofm_parent_stub',
                      'sha256': hashlib.sha256(data).hexdigest()}

    s, w, n, e = qbo.tile_bbox(z, x, y, pad_frac=0.01)
    want = {'transportation', 'water', 'building', 'place', 'landcover', 'park'} if z >= 13 else ({'water', 'place', 'landcover', 'park'} if z == 12 else ({'water'} if z in (2, 7) else {'transportation', 'water', 'place'}))
    wz = min(14, max(0, z))
    wm_coords = _wm_tiles_for_bbox(s, w, n, e, wz)
    if z in (13, 14):
        south, west, north, east = qbo.tile_bbox(z, x, y)
        wm_coords = _wm_tiles_for_bbox(south, west, north, east - 1e-9, 14)
        def street_source(c):
            layers = _fetch_mvt(*c, want_layers={'transportation', 'transportation_name', 'building'})
            # Keep each road segment inside its source tile, excluding MVT buffers.
            import shapely as sh
            _, col, row = c
            left = col * 360 / 16384 - 180
            top = math.degrees(math.atan(math.sinh(math.pi * (1 - 2 * row / 16384))))
            bottom = math.degrees(math.atan(math.sinh(math.pi * (1 - 2 * (row+1) / 16384))))
            right = left + 360 / 16384
            roads = []
            for typ, tags, parts in layers.get('transportation', []):
                if typ != 2:
                    continue
                lines = []
                for line in parts:
                    if len(line)<2:
                        continue
                    if all(left<=a<=right and bottom<=b<=top for a,b in line):
                        lines.append(line)
                    else:
                        clip = sh.clip_by_rect(sh.LineString(line),left,bottom,right,top)
                        lines.extend(list(g.coords) for g in sh.get_parts(clip) if not g.is_empty and g.geom_type=='LineString')
                if lines:
                    roads.append((typ,tags,lines))
            return dict(layers, transportation=roads)
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            layer_list = list(pool.map(street_source, wm_coords))
    elif z == 12:
        # More source vertices without changing Nokia tile coordinates.
        # Two source columns cover this longitude range exactly.
        south, west, north, east = qbo.tile_bbox(z, x, y, pad_frac=0.0)
        fine = _wm_tiles_for_bbox(south, west, north, east - 1e-9, 13)
        def load_area(c):
            return _fetch_mvt(*c, want_layers=want)
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            if len(fine) <= 16:
                try:
                    layer_list = list(pool.map(load_area, fine))
                    wm_coords = fine
                except Exception:
                    layer_list = list(pool.map(load_area, wm_coords))
            else:
                layer_list = list(pool.map(load_area, wm_coords))
    else:
        layer_list = [_fetch_mvt(tz, tx, ty, want_layers=want) for (tz, tx, ty) in wm_coords]

    if z in (2, 4):
        records = {}
        water = _polys_from_layers(layer_list, 'water')
        jpg = _render_coast_jpeg(z, x, y, water)
        sel = 0 if z == 2 else 5
        records[sel] = _encode_sel_jpeg(jpg, 256, 256)
        n_places = 0
        if z == 4:
            places = [p for p in _places_from_layers(layer_list, 60) if p.get('kind') in ('city', 'town')][:30]
            sel4, n_places = qbo.build_sel65_payload(4, x, y, places)
            if sel4:
                records[4] = sel4
        data = qbo._pack_z13_bundle(0x0F, records, [])
        return data, {
            'z': z, 'x': x, 'y': y, 'bytes': len(data), 'wm_tiles': len(wm_coords),
            'water': len(water), 'places': n_places, 'selectors': sorted(records), 'source': 'openfreemap',
            'sha256': hashlib.sha256(data).hexdigest(),
        }

    if z == 6:
        records = {}
        water = _polys_from_layers(layer_list, 'water')
        jpg = _render_coast_jpeg(6, x, y, water)
        records[11] = _encode_sel_jpeg(jpg, 256, 256)
        hw_count = 0
        lines13 = _sel3x_lines_from_layers(layer_list, 6, x, y, ('trunk', 'primary'), min_dist=16, max_lines=220)
        sel13, n13 = qbo.build_sel3x_payload(lines13, 11, 3)
        if sel13:
            records[13] = sel13
            hw_count += n13
        lines14 = _sel3x_lines_from_layers(layer_list, 6, x, y, ('motorway',), min_dist=16, max_lines=160)
        sel14, n14 = qbo.build_sel3x_payload(lines14, 11, 3)
        if sel14:
            records[14] = sel14
            hw_count += n14
        places = [p for p in _places_from_layers(layer_list, 60) if p.get('kind') in ('city', 'town')][:35]
        sel10, n_places = qbo.build_sel65_payload(6, x, y, places)
        if sel10:
            records[10] = sel10
        data = qbo._pack_z13_bundle(0x0F, records, [])
        return data, {
            'z': z, 'x': x, 'y': y, 'bytes': len(data), 'wm_tiles': len(wm_coords),
            'water': len(water), 'highways': hw_count, 'places': n_places, 'selectors': sorted(records), 'source': 'openfreemap',
            'sha256': hashlib.sha256(data).hexdigest(),
        }

    if z == 7:
        records = {}
        water = _polys_from_layers(layer_list, 'water')
        jpg = _render_coast_jpeg(7, x, y, water)
        records[15] = _encode_sel_jpeg(jpg, 256, 256)
        sel20, n_water = qbo._shape_payload(7, x, y, water, building=False, limit=180)
        if sel20:
            records[20] = sel20
        data = qbo._pack_z13_bundle(0x0F, records, [])
        return data, {
            'z': z, 'x': x, 'y': y, 'bytes': len(data), 'wm_tiles': len(wm_coords),
            'water': n_water, 'highways': 0, 'places': 0,
            'selectors': sorted(records), 'source': 'openfreemap',
            'sha256': hashlib.sha256(data).hexdigest(),
        }

    if z == 8:
        records = {}
        water = _polys_from_layers(layer_list, 'water')
        sel79, n_coast = build_sel79_payload(8, x, y, water)
        if sel79:
            records[79] = sel79
        hw_count = 0
        lines21 = _sel3x_lines_from_layers(layer_list, 8, x, y, ('trunk', 'primary'), min_dist=16, max_lines=320)
        sel21, n21 = qbo.build_sel3x_payload(lines21, 10, 4)
        if sel21:
            records[21] = sel21
            hw_count += n21
        lines22 = _sel3x_lines_from_layers(layer_list, 8, x, y, ('motorway',), min_dist=16, max_lines=220)
        sel22, n22 = qbo.build_sel3x_payload(lines22, 10, 5)
        if sel22:
            records[22] = sel22
            hw_count += n22
        places = [p for p in _places_from_layers(layer_list, 60) if p.get('kind') in ('city', 'town')][:40]
        sel78, n_places = qbo.build_sel65_payload(8, x, y, places)
        if sel78:
            records[78] = sel78
        data = qbo._pack_z13_bundle(0x0F, records, [])
        return data, {
            'z': z, 'x': x, 'y': y, 'bytes': len(data), 'wm_tiles': len(wm_coords),
            'water': n_coast, 'highways': hw_count, 'places': n_places,
            'selectors': sorted(records), 'source': 'openfreemap',
            'sha256': hashlib.sha256(data).hexdigest(),
        }

    if z == 10:
        records = {}
        water = _polys_from_layers(layer_list, 'water')
        sel25, n_water = qbo._shape_payload(10, x, y, water, building=False)
        if sel25:
            records[25] = sel25
        hw_count = 0
        for sel, classes, k1 in ((35, ('motorway', 'trunk'), 6), (36, ('primary',), 5), (37, ('secondary',), 4)):
            lines = _sel3x_lines_from_layers(layer_list, 10, x, y, classes)
            pay, nl = qbo.build_sel3x_payload(lines, 11, k1)
            if pay:
                records[sel] = pay
                hw_count += nl
        places = _places_from_layers(layer_list, 60)
        sel65, n_places = qbo.build_sel65_payload(10, x, y, places)
        if sel65:
            records[65] = sel65
        data = qbo._pack_z13_bundle(0x0F, records, [])
        return data, {
            'z': z, 'x': x, 'y': y, 'bytes': len(data), 'wm_tiles': len(wm_coords),
            'water': n_water, 'highways': hw_count, 'places': n_places,
            'selectors': sorted(records), 'source': 'openfreemap',
            'sha256': hashlib.sha256(data).hexdigest(),
        }

    if z == 12:
        records = {}
        water = _polys_from_layers(layer_list, 'water')
        woods = _polys_from_layers(layer_list, 'landcover', allowed_classes={'wood'})
        parks = (_polys_from_layers(layer_list, 'park')
                 + _polys_from_layers(layer_list, 'landcover', allowed_classes={'grass'}))
        import shapely as sh
        # Merge overlapping MVT buffers before simplifying and clipping.
        def merged(gs):
            if not gs:
                return []
            try:
                return list(sh.get_parts(sh.union_all(gs)))
            except sh.errors.GEOSException:
                return gs
        water, woods, parks = map(merged, (water, woods, parks))
        for tol in (1, 3, 8):
            records.clear()
            for selector, shapes in ((42, water), (44, woods), (68, parks)):
                payload, count = qbo._shape_payload(
                    12, x, y, shapes, building=False, leading=selector == 42,
                    limit=180 if selector == 42 else 24,
                    detail=tol if selector == 42 else max(2, tol))
                if selector == 42:
                    n_water = count
                if payload:
                    records[selector] = payload
            if sum(map(len, records.values())) <= 48000:
                break
        places = _places_from_layers(layer_list, 40)
        sel32, n_places = qbo.build_sel65_payload(12, x, y, places)
        if sel32:
            records[32] = sel32
        data = qbo._pack_z13_bundle(0x0F, records, [])
        return data, {
            'z': z, 'x': x, 'y': y, 'bytes': len(data), 'wm_tiles': len(wm_coords),
            'water': n_water, 'places': n_places, 'selectors': sorted(records),
            'source': 'openfreemap', 'sha256': hashlib.sha256(data).hexdigest(),
        }

    if z == 13:
        bldgs = _polys_from_layers(layer_list, 'building')
        bldgs = list({g.wkb:g for g in bldgs}.values())
        s13, w13, n13, e13 = qbo.tile_bbox(13, x, y, pad_frac=0.0)
        name_grid = _build_name_grid(s13, w13, n13, e13, layer_list)
        sub_order = [(2 * x, 2 * y), (2 * x + 1, 2 * y), (2 * x, 2 * y + 1), (2 * x + 1, 2 * y + 1)]
        children = []
        counts_4x6 = []
        all_names = []
        all_refs = []
        total_parts = 0
        total_bldgs = 0
        mask = 0
        for idx, (cx, cy) in enumerate(sub_order):
            rows = _roads_from_layers(layer_list, 14, cx, cy)
            _match_road_names(rows, 14, cx, cy, name_grid)
            bldg_payload, n_bldg = qbo._shape_payload(14, cx, cy, bldgs, building=True, limit=22)
            total_bldgs += n_bldg
            cdata, names, refs, c6 = qbo._encode_road_tile(14, cx, cy, rows, buildings_payload=bldg_payload or None)
            if cdata is not None:
                children.append(cdata)
                counts_4x6.extend(c6)
                all_names.extend([('ENG' + nm) if nm else None for nm in names])
                all_refs.extend([rf.strip() if (rf and rf.strip()) else None for rf in refs])
                total_parts += sum(c6)
                mask |= 1 << idx
            else:
                counts_4x6.extend([0] * 6)
        records = {}
        if any(all_names) or any(all_refs):
            sel48 = qbo.build_sel48_payload(counts_4x6, all_names, all_refs)
            if sel48:
                records[48] = sel48
        if not children and not records:
            data = qbo.build_parent_container(0x00)
        else:
            data = qbo._pack_z13_bundle(mask, records, children)
        return data, {
            'z': z, 'x': x, 'y': y, 'bytes': len(data), 'wm_tiles': len(wm_coords),
            'mask': mask, 'parts': total_parts, 'buildings': total_bldgs,
            'named': sum(1 for nm in all_names if nm),
            'source': 'openfreemap', 'sha256': hashlib.sha256(data).hexdigest(),
        }

    if z == 14:
        bldgs = _polys_from_layers(layer_list, 'building')
        bldgs = list({g.wkb:g for g in bldgs}.values())
        bldg_payload, n_bldg = qbo._shape_payload(14, x, y, bldgs, building=True)
        rows = _roads_from_layers(layer_list, 14, x, y)
        data, _names, _refs, c6 = qbo._encode_road_tile(14, x, y, rows, buildings_payload=bldg_payload or None)
        if data is None:
            data = qbo.build_parent_container(0x00)
        return data, {
            'z': z, 'x': x, 'y': y, 'bytes': len(data), 'wm_tiles': len(wm_coords),
            'parts': sum(c6), 'buildings': n_bldg, 'source': 'openfreemap',
            'sha256': hashlib.sha256(data).hexdigest(),
        }

    raise ValueError(f'Unsupported zoom z={z}')


def build_tile_by_hex(key_hex):
    z, x, y = qbo.decode_key(int(key_hex, 16))
    return build_tile(z, x, y)
