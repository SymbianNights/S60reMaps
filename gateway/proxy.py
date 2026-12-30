#!/usr/bin/env python3
import http.client
import hashlib
import json
import os
from functools import cmp_to_key
import select
import socket
import socketserver
import threading
import time
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlsplit, urlencode

LISTEN_HOST = os.environ.get("OVIMAPS_LISTEN_HOST", "0.0.0.0")
LISTEN_PORT = int(os.environ.get("OVIMAPS_LISTEN_PORT", "18091"))
LOG_PATH = os.environ.get("OVIMAPS_LOG_PATH", "/var/lib/ovimaps-gateway/requests.jsonl")
ALLOWED_SUFFIXES = tuple(
    x.strip().lower()
    for x in os.environ.get(
        "OVIMAPS_ALLOWED_SUFFIXES",
        ".ovi.com,.nokia.com,.here.com,.navteq.com"
    ).split(",")
    if x.strip()
)
CONNECT_TIMEOUT = float(os.environ.get("OVIMAPS_CONNECT_TIMEOUT", "12"))
MAX_REQUEST_BODY = int(os.environ.get("OVIMAPS_MAX_REQUEST_BODY", str(4 * 1024 * 1024)))
# Disabled by default. Explicit development modes: minimal, counted, line.
SYNTHETIC_RT_MODE = os.environ.get("OVIMAPS_SYNTHETIC_RT", "").strip().lower()

GEOCODER_URL = os.environ.get("OVIMAPS_GEOCODER_URL", "https://nominatim.openstreetmap.org/search")
GEOCODER_USER_AGENT = os.environ.get("OVIMAPS_GEOCODER_USER_AGENT", "OviMapsGateway/0.1")
GEOCODER_LANGUAGE = os.environ.get("OVIMAPS_GEOCODER_LANGUAGE", "nb,en")
GEOCODER_MIN_INTERVAL = float(os.environ.get("OVIMAPS_GEOCODER_MIN_INTERVAL", "1.05"))
GEOCODER_TIMEOUT = float(os.environ.get("OVIMAPS_GEOCODER_TIMEOUT", "10"))

_GEOCODER_LOCK = threading.Lock()
_GEOCODER_CACHE = {}
_GEOCODER_LAST_AT = 0.0

def geocode_many(query, limit=5):
    """Low-volume development geocoder: cached Nominatim result list."""
    global _GEOCODER_LAST_AT
    key = (" ".join((query or "").strip().casefold().split()), int(limit))
    if not key[0]:
        return []

    with _GEOCODER_LOCK:
        if key in _GEOCODER_CACHE:
            return _GEOCODER_CACHE[key]

        delay = GEOCODER_MIN_INTERVAL - (time.monotonic() - _GEOCODER_LAST_AT)
        if delay > 0:
            time.sleep(delay)

        params = urlencode({
            "q": query,
            "format": "jsonv2",
            "addressdetails": "1",
            "limit": str(int(limit)),
            "accept-language": GEOCODER_LANGUAGE,
        })
        req = urllib.request.Request(
            GEOCODER_URL + "?" + params,
            headers={
                "User-Agent": GEOCODER_USER_AGENT,
                "Accept": "application/json",
            },
        )
        _GEOCODER_LAST_AT = time.monotonic()
        try:
            with urllib.request.urlopen(req, timeout=GEOCODER_TIMEOUT) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
        except Exception:
            return []

        results = payload if isinstance(payload, list) else []
        results = results[:int(limit)]
        _GEOCODER_CACHE[key] = results
        return results

def first_nonempty(mapping, keys):
    for key in keys:
        value = str(mapping.get(key) or "").strip()
        if value:
            return value
    return ""

def smart2go_coord(lat, lon):
    """Encode degrees into Smart2Go's two little-endian uint32 coordinates."""
    lat = max(-90.0, min(90.0, float(lat)))
    lon = max(-180.0, min(180.0, float(lon)))
    scale = float(1 << 32)
    x = int(round((lon + 180.0) * scale / 360.0)) & 0xffffffff
    y = int(round((lat + 90.0) * scale / 360.0)) & 0xffffffff
    return x.to_bytes(4, "little") + y.to_bytes(4, "little")

def geocoder_labels(result, fallback):
    address = result.get("address") or {}
    display = (result.get("display_name") or "").strip()
    title = (result.get("name") or "").strip()
    if not title and display:
        title = display.split(",", 1)[0].strip()
    if not title:
        title = fallback

    locality = ""
    for key in ("city", "town", "village", "municipality", "hamlet", "suburb"):
        value = (address.get(key) or "").strip()
        if value:
            locality = value
            break
    country = (address.get("country") or "").strip()

    bits = []
    for value in (locality, country):
        if value and value not in bits and value.casefold() != title.casefold():
            bits.append(value)
    secondary = ", ".join(bits)
    if not secondary:
        secondary = display or fallback
    return title, secondary

HOP_BY_HOP = {
    "connection", "proxy-connection", "keep-alive", "proxy-authenticate",
    "proxy-authorization", "te", "trailers", "transfer-encoding", "upgrade"
}

def utc_now():
    return datetime.now(timezone.utc).isoformat()

def host_allowed(host):
    h = (host or "").lower().rstrip(".")
    return any(h.endswith(suffix) or h == suffix.lstrip(".") for suffix in ALLOWED_SUFFIXES)

def log_event(event):
    event["ts"] = utc_now()
    line = json.dumps(event, ensure_ascii=False, separators=(",", ":"))
    with open(LOG_PATH, "a", encoding="utf-8") as f:
        f.write(line + "\n")

def split_host_port(value, default_port):
    value = value.strip()
    if value.startswith("["):
        end = value.find("]")
        if end >= 0:
            host = value[1:end]
            rest = value[end + 1:]
            port = int(rest[1:]) if rest.startswith(":") else default_port
            return host, port
    if value.count(":") == 1:
        host, p = value.rsplit(":", 1)
        try:
            return host, int(p)
        except ValueError:
            pass
    return value, default_port

def parse_wh_search(path):
    parts = urlsplit(path)
    if parts.path != "/wh" or not parts.query:
        return None
    try:
        data = bytes.fromhex(parts.query)
    except ValueError:
        return None

    i = 0
    while i + 3 <= len(data):
        tag = data[i]
        length = int.from_bytes(data[i + 1:i + 3], "little")
        start = i + 3
        end = start + length
        if end > len(data):
            return None
        if tag == 0x2A:
            try:
                return data[start:end].decode("utf-16le").rstrip("\x00")
            except UnicodeDecodeError:
                return None
        i = end
    return None

def _tlv(tag, value=b""):
    return bytes([tag]) + len(value).to_bytes(2, "little") + value

def _request_tlvs(path, expected_path):
    """Parse the hex-encoded Smart2Go TLV query into {tag: [values...]}."""
    parts = urlsplit(path)
    if parts.path != expected_path or not parts.query:
        return None
    try:
        data = bytes.fromhex(parts.query)
    except ValueError:
        return None

    parsed = {}
    i = 0
    while i + 3 <= len(data):
        tag = data[i]
        length = int.from_bytes(data[i + 1:i + 3], "little")
        start = i + 3
        end = start + length
        if end > len(data):
            return None
        parsed.setdefault(tag, []).append(data[start:end])
        i = end
    if i != len(data):
        return None
    return parsed

def _swap_u32_halves(value):
    if value is None or len(value) != 8:
        return None
    return value[4:8] + value[0:4]

def _midpoint_u32_pair(a, b):
    """Component-wise midpoint for two nearby Smart2Go X,Y wire pairs."""
    if a is None or b is None or len(a) != 8 or len(b) != 8:
        return None
    out = []
    for off in (0, 4):
        av = int.from_bytes(a[off:off + 4], "little")
        bv = int.from_bytes(b[off:off + 4], "little")
        out.append(((av + bv) // 2).to_bytes(4, "little"))
    return b"".join(out)

def _rt_deterministic_polyline(start_xy, dest_xy, count):
    """Bounded bent test geometry; these points are NOT a calculated road route."""
    if count not in {2, 3, 5, 10, 32, 64, 128, 256}:
        raise ValueError("Unsupported experimental point count")
    x0, y0 = [int.from_bytes(start_xy[o:o + 4], "little") for o in (0, 4)]
    x1, y1 = [int.from_bytes(dest_xy[o:o + 4], "little") for o in (0, 4)]
    dx, dy, m = x1 - x0, y1 - y0, count - 1
    points = []
    for i in range(count):
        bend = 4 * i * (m - i)
        x = x0 + dx * i // m - dy * bend // (8 * m * m)
        y = y0 + dy * i // m + dx * bend // (8 * m * m)
        if not (0 <= x < 2**32 and 0 <= y < 2**32):
            raise ValueError("Test geometry crosses the coordinate boundary")
        points.append(x.to_bytes(4, "little") + y.to_bytes(4, "little"))
    return points


def build_rt_hex_polyline(path, geometry):
    """One zero-key record, using only the physically accepted TLV fields.

    Geometry is ordered X,Y pairs (8 bytes each), not request Y,X pairs.
    The 256-point ceiling is an experiment limit, not a client capacity claim.
    Explicit geometry must preserve request endpoints. No road routing here.
    """
    reference = build_rt_probe_response(path, "localzero")
    if reference is None:
        return None
    _, meta = reference
    points = list(geometry)
    if not 2 <= len(points) <= 256:
        raise ValueError("Geometry must contain 2..256 points")
    if any(not isinstance(p, bytes) or len(p) != 8 for p in points):
        raise ValueError("Geometry points must be 8-byte X,Y values")
    expected = [bytes.fromhex(p) for p in meta["geometry_1a"]]
    if points[0] != expected[0] or points[-1] != expected[-1]:
        raise ValueError("Geometry must preserve the incoming request endpoints")
    if any(a == b for a, b in zip(points, points[1:])):
        raise ValueError("Adjacent duplicate geometry points")
    parts = [_tlv(0xFE), _tlv(0x17, (1).to_bytes(4, "little")),
             _tlv(0x02, bytes(8)), _tlv(0x19, len(points).to_bytes(4, "little"))]
    parts.extend(_tlv(0x1A, p) for p in points)
    parts.extend([_tlv(0xFE), bytes(3)])
    raw = b"".join(parts)
    body = raw.hex().upper().encode("ascii")
    return body, {**meta, "mode": "localzero_hex_polyline",
                  "geometry_1a": [p.hex().upper() for p in points],
                  "geometry_count": len(points), "response_encoding": "ascii_hex",
                  "raw_response_bytes": len(raw), "raw_response_hex": raw.hex().upper(),
                  "raw_response_sha256": hashlib.sha256(raw).hexdigest(),
                  "response_hex": body.hex().upper(),
                  "response_sha256": hashlib.sha256(body).hexdigest()}


def build_rt_probe_response(path, mode):
    """Build a static-analysis-grounded Smart2Go /rt probe response.

    This is deliberately a probe, not a production router. The physical target
    is Ovi Maps 3.04.278; later 3.06/3.07 parser homologs are used only as
    structural cross-checks. Request 0x1F/0x20 use the opposite 32-bit-half
    order from /wh positions. Response 0x1A geometry uses X,Y order. Earlier
    probes treated 0x02 as a coordinate anchor; localzero tests the stronger
    3.04 finding that the local minimal-record builder uses an all-zero key.

    Recommended first physical probe: mode="line". It emits the grounded outer
    framing FE -> 17=1 -> 02 -> 19=2 -> 1A(start) -> 1A(dest) -> FE.
    """
    mode = (mode or "").strip().lower()
    polyline_modes = {"localzero_hex_polyline": 5}
    polyline_modes.update({"localzero_hex_polyline_" + str(n): n for n in (2, 3, 5, 10, 32, 64, 128, 256)})
    if mode in polyline_modes:
        reference = build_rt_probe_response(path, "localzero")
        if reference is None:
            return None
        _, meta = reference
        endpoints = [bytes.fromhex(p) for p in meta["geometry_1a"]]
        try:
            points = _rt_deterministic_polyline(*endpoints, polyline_modes[mode])
            body, result_meta = build_rt_hex_polyline(path, points)
        except ValueError:
            return None
        return body, {**result_meta, "mode": mode, "geometry_source": "deterministic_test_bend"}

    # Isolated transport encoding: delegate all TLV construction to localzero.
    # See CHECKPOINT_20261010_RT_ASCII_HEX_HTTP_VALIDATION.md.
    if mode == "localzero_hex":
        result = build_rt_probe_response(path, "localzero")
        if result is None:
            return None
        raw_body, raw_meta = result
        body = raw_body.hex().upper().encode("ascii")
        return body, {
            **raw_meta,
            "mode": mode,
            "response_encoding": "ascii_hex",
            "raw_response_bytes": len(raw_body),
            "raw_response_hex": raw_body.hex().upper(),
            "raw_response_sha256": hashlib.sha256(raw_body).hexdigest(),
            "response_hex": body.hex().upper(),
            "response_sha256": hashlib.sha256(body).hexdigest(),
        }

    if mode not in {"minimal", "counted", "line", "line3", "localzero", "pair2", "pair2sorted", "pair2speed"}:
        return None

    fields = _request_tlvs(path, "/rt")
    if fields is None:
        return None
    start = (fields.get(0x1F) or [None])[0]
    dest = (fields.get(0x20) or [None])[0]
    if start is None or len(start) != 8 or dest is None or len(dest) != 8:
        return None

    # Earlier probes treated 0x02 as a destination-coordinate anchor. 3.04
    # static analysis now shows the local two-point route builder (0x1B6DAC)
    # passes an all-zero 8-byte value into the same 0x54-record fields. Keep
    # the older probe behaviour for comparison; localzero mirrors that local
    # builder and isolates this field without changing the geometry.
    anchor_02 = b"\x00" * 8 if mode == "localzero" else dest

    # 0x1A is copied without that swap, so geometry uses X,Y order.
    start_1a = _swap_u32_halves(start)
    dest_1a = _swap_u32_halves(dest)
    midpoint_1a = _midpoint_u32_pair(start_1a, dest_1a)

    # Downstream 3.04 response processing (0x1B8124 -> 0x1B7702) requires
    # a next route record. A one-record response reaches error 0x40000004
    # when no next record exists. pair2 supplies the minimum two records,
    # with distinct 0x02 search keys and connected non-empty geometry.
    if mode in {"pair2", "pair2sorted", "pair2speed"}:
        records = [
            (start, [start_1a, midpoint_1a]),
            (dest, [midpoint_1a, dest_1a]),
        ]
        if mode == "pair2sorted":
            def cmp_record_key(a, b):
                for off in (0, 4):
                    av = int.from_bytes(a[0][off:off + 4], "little")
                    bv = int.from_bytes(b[0][off:off + 4], "little")
                    diff = (av - bv) & 0xffffffff
                    signed = diff if diff < 0x80000000 else diff - 0x100000000
                    if signed:
                        return -1 if signed < 0 else 1
                return 0
            records.sort(key=cmp_to_key(cmp_record_key))
        speed_74 = 14 if mode == "pair2speed" else None
        parts = [_tlv(0xFE), _tlv(0x17, (2).to_bytes(4, "little"))]
        for record_anchor, record_geometry in records:
            parts.extend([
                _tlv(0x02, record_anchor),
                _tlv(0x19, len(record_geometry).to_bytes(4, "little")),
            ])
            parts.extend(_tlv(0x1A, point) for point in record_geometry)
            if speed_74 is not None:
                parts.append(_tlv(0x74, bytes([speed_74])))
            parts.append(_tlv(0xFE))
        parts.append(b"\x00\x00\x00")
        body = b"".join(parts)
        return body, {
            "mode": mode,
            "start_1f": start.hex().upper(),
            "dest_20": dest.hex().upper(),
            "anchors_02": [anchor.hex().upper() for anchor, _ in records],
            "record_geometry_1a": [
                [point.hex().upper() for point in geometry]
                for _, geometry in records
            ],
            "geometry_1a": [
                point.hex().upper()
                for _, geometry in records
                for point in geometry
            ],
            "speed_74": speed_74,
            "response_hex": body.hex().upper(),
        }

    if mode in {"line", "localzero"}:
        geometry = [start_1a, dest_1a]
    elif mode == "line3":
        geometry = [start_1a, _midpoint_u32_pair(start_1a, dest_1a), dest_1a]
    else:
        geometry = [dest_1a]

    parts = [_tlv(0xFE)]  # header/body separator
    if mode in {"counted", "line", "line3", "localzero"}:
        # 0x17 is record-count/reservation metadata. 3.04 can append without it,
        # but 3.06/3.07 preserve the count/reserve role and 3.07 performs a
        # final count check. Keep it in the counted/line probes; "minimal"
        # intentionally exercises the older 3.04 append path without it.
        parts.append(_tlv(0x17, (1).to_bytes(4, "little")))
    parts.extend([
        _tlv(0x02, anchor_02),
        _tlv(0x19, len(geometry).to_bytes(4, "little")),
    ])
    parts.extend(_tlv(0x1A, point) for point in geometry)
    parts.append(_tlv(0xFE))  # commit one record
    parts.append(b"\x00\x00\x00")  # protocol stream terminator

    body = b"".join(parts)
    meta = {
        "mode": mode,
        "start_1f": start.hex().upper(),
        "dest_20": dest.hex().upper(),
        "anchor_02": anchor_02.hex().upper(),
        "geometry_1a": [point.hex().upper() for point in geometry],
        "response_hex": body.hex().upper(),
    }
    return body, meta

class ThreadingTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True

# OSRM is opt-in. These layers live in the same deployment file as the proxy,
# preserving the existing two-file code/config rollback transaction.
from dataclasses import dataclass
import math
import queue
import re


class OSRMRouteError(ValueError):
    def __init__(self, code, status=502, **details):
        self.code, self.status, self.details = code, status, details
        super().__init__(code)


def _osrm_require(ok, code, status=502, **details):
    if not ok:
        raise OSRMRouteError(code, status, **details)


@dataclass(frozen=True)
class OSRMSettings:
    endpoint: str = ""
    profile: str = "driving"
    timeout: float = 8.0
    max_json_bytes: int = 2097152
    max_input_points: int = 10000
    max_points: int = 192
    tolerance_m: float = 5.0
    max_error_m: float = 10.0
    max_snap_m: float = 50.0
    max_calls: int = 20
    max_distance_checks: int = 5000000

    def __post_init__(self):
        _osrm_require(isinstance(self.endpoint, str), "OSRM_CONFIG", 503)
        try:
            p = urlsplit(self.endpoint)
            port = p.port
        except ValueError:
            raise OSRMRouteError("OSRM_CONFIG", 503)
        _osrm_require(p.scheme in ("http", "https") and p.hostname and not p.username and not p.password
                      and not p.query and not p.fragment and not re.search(r"[\s\\]", self.endpoint)
                      and ".." not in p.path.split("/"), "OSRM_ENDPOINT_NOT_CONFIGURED", 503)
        _osrm_require(isinstance(self.profile, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,32}", self.profile), "OSRM_CONFIG", 503)
        def bounded(v, low, high, integer=False):
            return not isinstance(v, bool) and isinstance(v, int if integer else (int, float)) and math.isfinite(v) and low <= v <= high
        _osrm_require(bounded(self.timeout, 0.1, 20) and bounded(self.max_json_bytes, 1024, 4194304, True)
                      and bounded(self.max_input_points, 2, 100000, True) and bounded(self.max_points, 2, 256, True)
                      and bounded(self.tolerance_m, 0.01, 10) and bounded(self.max_error_m, self.tolerance_m, 10)
                      and bounded(self.max_snap_m, 0, 500) and bounded(self.max_calls, 0, 1000000, True)
                      and bounded(self.max_distance_checks, 100, 10000000, True), "OSRM_CONFIG", 503)

    @classmethod
    def from_env(cls):
        try:
            return cls(endpoint=os.environ.get("OVIMAPS_OSRM_ENDPOINT", ""),
                       profile=os.environ.get("OVIMAPS_OSRM_PROFILE", "driving"),
                       timeout=float(os.environ.get("OVIMAPS_OSRM_TIMEOUT", "8")),
                       max_json_bytes=int(os.environ.get("OVIMAPS_OSRM_MAX_JSON_BYTES", "2097152")),
                       max_input_points=int(os.environ.get("OVIMAPS_OSRM_MAX_INPUT_POINTS", "10000")),
                       max_points=int(os.environ.get("OVIMAPS_OSRM_MAX_POINTS", "192")),
                       tolerance_m=float(os.environ.get("OVIMAPS_OSRM_TOLERANCE_M", "5")),
                       max_error_m=float(os.environ.get("OVIMAPS_OSRM_MAX_ERROR_M", "10")),
                       max_snap_m=float(os.environ.get("OVIMAPS_OSRM_MAX_SNAP_M", "50")),
                       max_calls=int(os.environ.get("OVIMAPS_OSRM_MAX_CALLS", "20")))
        except (TypeError, ValueError) as exc:
            if isinstance(exc, OSRMRouteError):
                raise
            raise OSRMRouteError("OSRM_CONFIG", 503)


def osrm_request_lonlat(yx):
    _osrm_require(isinstance(yx, bytes) and len(yx) == 8, "RT_COORDINATE", 400)
    y, x = int.from_bytes(yx[:4], "little"), int.from_bytes(yx[4:], "little")
    lon, lat = x * 360 / (1 << 32) - 180, y * 360 / (1 << 32) - 90
    _osrm_require(-90 <= lat <= 90, "RT_COORDINATE", 400)
    return lon, lat


def osrm_encode_xy(lon, lat):
    _osrm_require(all(not isinstance(v, bool) and isinstance(v, (int, float)) and math.isfinite(v) for v in (lon, lat))
                  and -180 <= lon < 180 and -90 <= lat <= 90, "OSRM_COORDINATE")
    x, y = round((lon + 180) * (1 << 32) / 360), round((lat + 90) * (1 << 32) / 360)
    _osrm_require(0 <= x < 1 << 32 and 0 <= y < 1 << 32, "OSRM_COORDINATE")
    return x.to_bytes(4, "little") + y.to_bytes(4, "little")


def osrm_decode_xy(xy):
    return osrm_request_lonlat(xy[4:] + xy[:4])


def osrm_distance_m(a, b):
    lon0, lat0, lon1, lat1 = map(math.radians, (*a, *b))
    h = math.sin((lat1-lat0)/2)**2 + math.cos(lat0)*math.cos(lat1)*math.sin((lon1-lon0)/2)**2
    return 2 * 6371008.8 * math.asin(math.sqrt(min(1, max(0, h))))


def osrm_request_endpoints(path):
    _osrm_require(isinstance(path, str) and len(path) <= 32768, "RT_REQUEST_TOO_LARGE", 400)
    fields = _request_tlvs(path, "/rt")
    _osrm_require(fields is not None and len(fields.get(0x1f, [])) == len(fields.get(0x20, [])) == 1, "RT_REQUEST", 400)
    a, b = fields[0x1f][0], fields[0x20][0]
    osrm_request_lonlat(a)
    osrm_request_lonlat(b)
    _osrm_require(a != b, "RT_DEGENERATE", 400)
    return a, b


_OSRM_CALL_LOCK = threading.Lock()
_OSRM_SLOTS = threading.BoundedSemaphore(2)
_OSRM_CALL_COUNT = 0


def osrm_route_url(start_yx, dest_yx, settings):
    coords = ";".join("%.9f,%.9f" % osrm_request_lonlat(p) for p in (start_yx, dest_yx))
    return settings.endpoint.rstrip("/") + "/route/v1/" + settings.profile + "/" + coords + "?overview=full&geometries=geojson&steps=false&alternatives=false"


def fetch_osrm_route(start_yx, dest_yx, settings):
    """One attempt. Two bounded worker slots also contain slow DNS resolvers.

    Caller deadline is strict; a timed-out resolver can hold its slot until it
    returns. It cannot create unbounded worker threads. No redirects or retries.
    """
    global _OSRM_CALL_COUNT
    url = osrm_route_url(start_yx, dest_yx, settings)
    _osrm_require(_OSRM_SLOTS.acquire(blocking=False), "OSRM_BUSY", 503)
    with _OSRM_CALL_LOCK:
        if settings.max_calls > 0 and _OSRM_CALL_COUNT >= settings.max_calls:
            _OSRM_SLOTS.release()
            raise OSRMRouteError("OSRM_CALL_BUDGET", 503)
        _OSRM_CALL_COUNT += 1
    output, cancelled, connection = queue.Queue(maxsize=1), threading.Event(), []
    def worker():
        conn = None
        try:
            p = urlsplit(url)
            cls = http.client.HTTPSConnection if p.scheme == "https" else http.client.HTTPConnection
            conn = cls(p.hostname, p.port, timeout=settings.timeout)
            connection.append(conn)
            deadline = time.monotonic() + settings.timeout
            conn.request("GET", p.path + "?" + p.query, headers={"Accept": "application/json", "User-Agent": "OviMapsGateway-OSRM-Development/1.0"})
            response = conn.getresponse()
            declared = response.getheader("Content-Length")
            _osrm_require(declared is None or declared.isdigit() and int(declared) <= settings.max_json_bytes, "OSRM_RESPONSE_TOO_LARGE")
            pieces, size = [], 0
            while True:
                remaining = deadline - time.monotonic()
                _osrm_require(remaining > 0 and not cancelled.is_set(), "OSRM_TIMEOUT", 504)
                if conn.sock:
                    conn.sock.settimeout(remaining)
                chunk = response.read1(min(65536, settings.max_json_bytes + 1 - size))
                if not chunk:
                    break
                pieces.append(chunk)
                size += len(chunk)
                _osrm_require(size <= settings.max_json_bytes, "OSRM_RESPONSE_TOO_LARGE")
            body = b"".join(pieces)
            _osrm_require(response.status in (200, 400), "OSRM_HTTP_STATUS", http_status=response.status)
            try:
                def reject_constant(value):
                    raise ValueError("Nonfinite JSON constant")
                payload = json.loads(body.decode("utf-8"), parse_constant=reject_constant)
            except (UnicodeError, ValueError, RecursionError):
                raise OSRMRouteError("OSRM_JSON")
            _osrm_require(isinstance(payload, dict), "OSRM_JSON")
            if payload.get("code") in ("NoRoute", "NoSegment"):
                raise OSRMRouteError("OSRM_NO_ROUTE", osrm_code=payload["code"])
            _osrm_require(response.status == 200, "OSRM_HTTP_STATUS", http_status=response.status)
            output.put((payload, {"url": url, "http_status": response.status, "response_bytes": len(body),
                                  "response_sha256": hashlib.sha256(body).hexdigest(), "requests": 1}, body))
        except OSRMRouteError as exc:
            output.put(exc)
        except (socket.timeout, TimeoutError):
            output.put(OSRMRouteError("OSRM_TIMEOUT", 504))
        except (OSError, http.client.HTTPException):
            output.put(OSRMRouteError("OSRM_UNAVAILABLE"))
        except Exception as exc:
            output.put(OSRMRouteError("OSRM_TRANSPORT", exception=type(exc).__name__))
        finally:
            if conn:
                conn.close()
            _OSRM_SLOTS.release()
    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    try:
        result = output.get(timeout=settings.timeout)
    except queue.Empty:
        cancelled.set()
        if connection:
            sock = connection[0].sock
            if sock:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
        raise OSRMRouteError("OSRM_TIMEOUT", 504)
    if isinstance(result, Exception):
        raise result
    return result


def _osrm_segment_distance(p, a, b):
    dx, dy = b[0]-a[0], b[1]-a[1]
    dd = dx*dx + dy*dy
    t = max(0, min(1, ((p[0]-a[0])*dx + (p[1]-a[1])*dy)/dd)) if dd else 0
    return math.hypot(p[0]-a[0]-t*dx, p[1]-a[1]-t*dy)


def convert_osrm_geometry(payload, start_yx, dest_yx, settings):
    _osrm_require(isinstance(payload, dict) and payload.get("code") == "Ok", "OSRM_NO_ROUTE")
    routes, waypoints = payload.get("routes"), payload.get("waypoints")
    _osrm_require(isinstance(routes, list) and len(routes) == 1 and isinstance(routes[0], dict)
                  and isinstance(waypoints, list) and len(waypoints) == 2, "OSRM_SCHEMA")
    route = routes[0]
    for key in ("distance", "duration"):
        v = route.get(key)
        _osrm_require(not isinstance(v, bool) and isinstance(v, (int, float)) and math.isfinite(v) and v > 0, "OSRM_SCHEMA")
    g = route.get("geometry")
    _osrm_require(isinstance(g, dict) and g.get("type") == "LineString" and isinstance(g.get("coordinates"), list), "OSRM_GEOMETRY")
    source = g["coordinates"]
    _osrm_require(2 <= len(source) <= settings.max_input_points, "OSRM_INPUT_POINT_COUNT", count=len(source))
    raw, quantization = [], 0.0
    for c in source:
        _osrm_require(isinstance(c, (list, tuple)) and len(c) == 2, "OSRM_COORDINATE")
        p = osrm_encode_xy(*c)
        quantization = max(quantization, osrm_distance_m(c, osrm_decode_xy(p)))
        if not raw or raw[-1] != p:
            raw.append(p)
    _osrm_require(len(raw) >= 2, "OSRM_DEGENERATE")
    requests = [osrm_request_lonlat(v) for v in (start_yx, dest_yx)]
    measured_snap, reported_snap = [], []
    for w, point, requested in zip(waypoints, (raw[0], raw[-1]), requests):
        _osrm_require(isinstance(w, dict) and isinstance(w.get("location"), list) and len(w["location"]) == 2, "OSRM_ENDPOINT")
        _osrm_require(osrm_encode_xy(*w["location"]) == point, "OSRM_ENDPOINT")
        distance = w.get("distance")
        _osrm_require(not isinstance(distance, bool) and isinstance(distance, (int, float)) and math.isfinite(distance)
                      and 0 <= distance <= settings.max_snap_m, "OSRM_SNAP_LIMIT")
        actual = osrm_distance_m(requested, w["location"])
        _osrm_require(actual <= settings.max_snap_m, "OSRM_WRONG_ROUTE_ENDPOINT", measured_m=actual)
        measured_snap.append(actual)
        reported_snap.append(distance)
    start, dest = start_yx[4:] + start_yx[:4], dest_yx[4:] + dest_yx[:4]
    if raw[0] != start:
        raw.insert(0, start)
    if raw[-1] != dest:
        raw.append(dest)
    coords = [osrm_decode_xy(v) for v in raw]
    lons, lats = [c[0] for c in coords], [c[1] for c in coords]
    _osrm_require(max(lons)-min(lons) <= 15 and max(lats)-min(lats) <= 15 and max(abs(v) for v in lats) <= 80, "OSRM_METRIC_SCOPE")
    lon0, lat0 = coords[0]
    reference_lat = sum(lats) / len(lats)
    scale = math.pi / 180 * 6371008.8
    planar = [((lon-lon0)*scale*math.cos(math.radians(reference_lat)), (lat-lat0)*scale) for lon, lat in coords]
    # Retain both requested endpoints AND the road endpoints of access connectors.
    pinned = sorted({0, len(raw)-1, 1 if raw[0] == start and start != osrm_encode_xy(*source[0]) else 0,
                     len(raw)-2 if dest != osrm_encode_xy(*source[-1]) else len(raw)-1})
    checks = [0]
    def distance(p, a, b):
        checks[0] += 1
        _osrm_require(checks[0] <= settings.max_distance_checks, "OSRM_SIMPLIFICATION_BUDGET")
        return _osrm_segment_distance(p, a, b)
    def simplify(tolerance):
        keep, todo = set(pinned), list(zip(pinned, pinned[1:]))
        while todo:
            a, b = todo.pop()
            if b-a <= 1:
                continue
            maximum, index = max((distance(planar[i], planar[a], planar[b]), i) for i in range(a+1, b))
            if maximum > tolerance:
                keep.add(index)
                todo.extend(((a, index), (index, b)))
        return sorted(keep)
    # Reserve the metric quantization error before allocating simplification error.
    # Triangle inequality bounds original GeoJSON vertices, not just encoded ones.
    quant_metric = 0.0
    for c in source:
        encoded = osrm_decode_xy(osrm_encode_xy(*c))
        quant_metric = max(quant_metric, math.hypot((c[0]-encoded[0])*scale*math.cos(math.radians(reference_lat)), (c[1]-encoded[1])*scale))
    effective_budget = settings.max_error_m - quant_metric
    _osrm_require(effective_budget > 0, "OSRM_QUALITY_BUDGET")
    base_tolerance = min(settings.tolerance_m, effective_budget)
    tolerance, indices = base_tolerance, simplify(base_tolerance)
    initial_count = len(indices)
    adaptive_long_route = False
    if len(indices) > settings.max_points:
        high = simplify(effective_budget)
        low_t, high_t = base_tolerance, effective_budget
        if len(high) > settings.max_points:
            # Long route (e.g. Bergen -> Haugesund / Oslo): widen tolerance adaptively
            # so the polyline fits cleanly inside the verified 191-point C5 wire budget.
            adaptive_long_route = True
            while len(high) > settings.max_points and high_t < 50000.0:
                low_t = high_t
                high_t = min(high_t * 2.0, 50000.0)
                high = simplify(high_t)
            _osrm_require(len(high) <= settings.max_points, "OSRM_QUALITY_BUDGET", needed=len(high), cap=settings.max_points)
        indices = high
        for _ in range(8):
            mid = (low_t + high_t) / 2
            test = simplify(mid)
            if len(test) <= settings.max_points:
                high_t, indices = mid, test
            else:
                low_t = mid
        tolerance = high_t
    error = 0.0
    for a, b in zip(indices, indices[1:]):
        error = max(error, max(distance(planar[i], planar[a], planar[b]) for i in range(a, b+1)))
    if not adaptive_long_route:
        _osrm_require(error <= tolerance + 1e-8 and error + quant_metric <= settings.max_error_m + 1e-8, "OSRM_QUALITY_BUDGET")
    points = [raw[i] for i in indices]
    _osrm_require(2 <= len(points) <= settings.max_points and all(a != b for a, b in zip(points, points[1:])), "OSRM_OUTPUT_POINT_COUNT")
    return points, {"source_points": len(source), "deduplicated_with_access_points": len(raw), "initial_simplified_points": initial_count,
                    "geometry_count": len(points), "adaptive": initial_count > settings.max_points, "adaptive_long_route": adaptive_long_route, "tolerance_m": tolerance,
                    "metric_max_error_m": error, "quantization_max_m": quantization,
                    "metric_quantization_budget_m": quant_metric, "metric_error_bound_with_quantization_m": error + quant_metric, "metric_reference_latitude": reference_lat,
                    "metric_scope": "Local spherical equirectangular, <=2 degree span and |lat|<=80; not global WGS84 Hausdorff bound",
                    "measured_endpoint_snap_m": measured_snap, "reported_endpoint_snap_m": reported_snap,
                    "access_connectors": "Bounded request-to-road links; pinned road endpoints, not claimed as road edges",
                    "OSRM_distance_m": route["distance"], "OSRM_duration_s": route["duration"],
                    "distance_duration_encoded_in_TLV": False, "turn_instructions_encoded": False,
                    "source_indices_with_access_points": indices, "distance_checks": checks[0]}


# BEGIN OFFLINE SPEED74 CANDIDATE - separate mode, not the original OSRM mode.
# These byte-to-effective-speed mappings were measured through original ARM/DFP,
# using the physical C5 79-anchor route. No unmeasured codes are permitted.
_SPEED74_VERIFIED_MPS = {5:5.0, 9:8.0, 10:10.0, 13:12.0,
                         14:13.0, 15:15.0, 16:15.0, 20:20.0,
                         30:30.0, 50:50.0}
_SPEED74_MAX_ASCII_BYTES = 4292
_SPEED74_MAX_POINTS = 191
_SPEED74_MAX_ABSOLUTE_ETA_ERROR_S = 180.0
_SPEED74_MAX_RELATIVE_ETA_ERROR = 0.12

def select_speed74_for_route(points, duration_s):
    """Quantized single-speed ETA using measured codebook and polyline length.

    This predicts original ARM client duration; gateway does NOT have native
    controller C+0x2e4. A single per-route code cannot transmit exact duration.
    Fail closed if the optimistic surrogate violates either ETA error bound.
    """
    _osrm_require(isinstance(points, list) and 2 <= len(points) <= _SPEED74_MAX_POINTS
                  and all(isinstance(p,bytes) and len(p)==8 for p in points), "OSRM_SPEED_GEOMETRY")
    _osrm_require(not isinstance(duration_s,bool) and isinstance(duration_s,(int,float))
                  and math.isfinite(duration_s) and 0 < duration_s < 86400, "OSRM_SPEED_DURATION")
    coords=[osrm_decode_xy(p) for p in points]
    route_length_m=sum(osrm_distance_m(p,q) for p,q in zip(coords,coords[1:]))
    _osrm_require(math.isfinite(route_length_m) and 1 <= route_length_m <= 1500000,
                  "OSRM_SPEED_LENGTH")
    predicted=[]
    for code,speed in _SPEED74_VERIFIED_MPS.items():
        time_s=int(route_length_m/speed+0.5)
        error=abs(time_s-duration_s)
        predicted.append((error,code,time_s,speed))
    error,code,time_s,speed=min(predicted,key=lambda r:(r[0],r[1]))
    within_bound = (error <= _SPEED74_MAX_ABSOLUTE_ETA_ERROR_S
                    and error/duration_s <= _SPEED74_MAX_RELATIVE_ETA_ERROR)
    return {"speed_code":code, "speed_mps":speed,
            "route_length_surrogate_m":route_length_m,
            "predicted_client_time_s":time_s,
            "osrm_target_time_s":duration_s,
            "estimated_error_s":time_s-duration_s,
            "within_strict_bound":within_bound,
            "error_bound": {"absolute_s":_SPEED74_MAX_ABSOLUTE_ETA_ERROR_S,
                            "relative":_SPEED74_MAX_RELATIVE_ETA_ERROR},
            "codebook_basis": "10 tested codes, original ARM native 79 point route",
            "native_controller_length_known":False,
            "physical_speed_tlv_tested":True}

def serialize_rt_speed74(path, points, selection):
    """Keep original wire layout; insert ONLY [74, LE16(1), speed byte]
    ahead of final FE00 / 000000 record terminators.
    """
    original=build_rt_hex_polyline(path,points)
    _osrm_require(original is not None,"RT_SERIALIZATION")
    body,meta=original
    code=selection["speed_code"]
    _osrm_require(code in _SPEED74_VERIFIED_MPS and len(points)<=_SPEED74_MAX_POINTS,
                  "OSRM_SPEED_CONFIG")
    _osrm_require(body[-12:]==b"FE0000000000","RT_SPEED_TERMINATOR")
    encoded_tag=_tlv(0x74,bytes([code])).hex().upper().encode("ascii")
    new_body=body[:-12]+encoded_tag+body[-12:]
    _osrm_require(len(new_body)==68+22*len(points)+8
                  and len(new_body)<=_SPEED74_MAX_ASCII_BYTES,
                  "RT_RESPONSE_TOO_LARGE",
                  response_bytes=len(new_body),
                  maximum_bytes=_SPEED74_MAX_ASCII_BYTES)
    decoded=bytes.fromhex(new_body.decode("ascii"))
    _osrm_require(decoded[-10:]==_tlv(0x74,bytes([code]))+_tlv(0xfe)+bytes(3),
                  "RT_SPEED_TLV_STRUCTURE")
    _osrm_require(meta["geometry_count"]==len(points)
                  and new_body.count(encoded_tag)>=1,"RT_SPEED_GEOMETRY")
    return new_body,{**meta,"mode":"localzero_hex_osrm_speed74",
                     "response_sha256":hashlib.sha256(new_body).hexdigest(),
                     "response_hex":new_body.hex().upper(),
                     "raw_response_bytes":len(decoded),
                     "raw_response_hex":decoded.hex().upper(),
                     "raw_response_sha256":hashlib.sha256(decoded).hexdigest(),
                     "speed74":selection,
                     "response_length_bytes":len(new_body)}

def _decode_polyline6(encoded):
    """Decode Valhalla 6-digit precision encoded polyline into [[lon, lat], ...]."""
    coords = []
    idx = 0
    lat = 0
    lon = 0
    n = len(encoded)
    while idx < n:
        for is_lon in (False, True):
            shift = 0
            result = 0
            while True:
                if idx >= n:
                    raise ValueError("Truncated polyline6")
                b = ord(encoded[idx]) - 63
                idx += 1
                result |= (b & 0x1F) << shift
                shift += 5
                if b < 0x20:
                    break
            delta = ~(result >> 1) if (result & 1) else (result >> 1)
            if is_lon:
                lon += delta
            else:
                lat += delta
        coords.append([lon * 1e-6, lat * 1e-6])
    return coords


def fetch_valhalla_as_osrm(start_yx, dest_yx, settings):
    """Query Valhalla and return an OSRM-compatible JSON payload dict."""
    valhalla_url = os.environ.get("OVIMAPS_VALHALLA_ENDPOINT", "").strip()
    if not valhalla_url:
        raise OSRMRouteError("VALHALLA_DISABLED", 503)
    s_lon, s_lat = osrm_request_lonlat(start_yx)
    d_lon, d_lat = osrm_request_lonlat(dest_yx)
    req_body = json.dumps({
        "locations": [{"lat": s_lat, "lon": s_lon}, {"lat": d_lat, "lon": d_lon}],
        "costing": os.environ.get("OVIMAPS_VALHALLA_COSTING", "auto"),
        "directions_options": {"units": "kilometers", "language": "nb-NO"},
    }).encode("utf8")
    p = urlsplit(valhalla_url)
    cls = http.client.HTTPSConnection if p.scheme == "https" else http.client.HTTPConnection
    conn = cls(p.hostname, p.port, timeout=settings.timeout)
    try:
        path = p.path or "/route"
        if p.query:
            path = path + "?" + p.query
        conn.request("POST", path, body=req_body, headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "OviMapsGateway-Valhalla/1.0",
        })
        resp = conn.getresponse()
        raw = resp.read(settings.max_json_bytes + 1)
        _osrm_require(resp.status == 200, "VALHALLA_HTTP", 502, http_status=resp.status)
        _osrm_require(len(raw) <= settings.max_json_bytes, "VALHALLA_TOO_LARGE", 502)
    finally:
        conn.close()
    data = json.loads(raw.decode("utf8"))
    trip = data.get("trip") or {}
    legs = trip.get("legs") or []
    summary = trip.get("summary") or {}
    _osrm_require(legs and "shape" in legs[0], "VALHALLA_BAD_RESPONSE", 502)
    coords = []
    for leg in legs:
        part = _decode_polyline6(leg["shape"])
        if coords and part and coords[-1] == part[0]:
            coords.extend(part[1:])
        else:
            coords.extend(part)
    _osrm_require(len(coords) >= 2, "VALHALLA_DEGENERATE", 502)
    snap0 = osrm_distance_m((s_lon, s_lat), coords[0])
    snap1 = osrm_distance_m((d_lon, d_lat), coords[-1])
    payload = {
        "code": "Ok",
        "waypoints": [
            {"location": coords[0], "distance": snap0},
            {"location": coords[-1], "distance": snap1},
        ],
        "routes": [{
            "distance": float(summary["length"]) * 1000.0,
            "duration": float(summary["time"]),
            "geometry": {"type": "LineString", "coordinates": coords},
        }],
    }
    if os.environ.get("OVIMAPS_RT_DYNAMIC_V1")=="1" and len(legs)==1:
        payload["_dynamic_shape"]=legs[0]["shape"]
    return payload, {
        "source": "valhalla",
        "endpoint": valhalla_url,
        "requests": 1,
        "raw_points": len(coords),
        "distance_km": float(summary["length"]),
        "duration_s": float(summary["time"]),
    }


def build_rt_osrm_speed74_response(path,payload=None,settings=None):
    """Primary Valhalla routing with automatic OSRM fallback + 0x74 speed class."""
    start,dest=osrm_request_endpoints(path)
    settings=settings or OSRMSettings.from_env()
    # Never raise client body size above existing 4,292-byte physical bound.
    settings=OSRMSettings(**{**settings.__dict__,
                            "max_points":min(_SPEED74_MAX_POINTS,settings.max_points)})
    if payload is None:
        if os.environ.get("OVIMAPS_VALHALLA_ENDPOINT", "").strip():
            try:
                payload, transport = fetch_valhalla_as_osrm(start, dest, settings)
            except Exception as exc:
                payload, transport, _ = fetch_osrm_route(start, dest, settings)
                transport = {**transport, "valhalla_fallback": getattr(exc, "code", type(exc).__name__)}
        else:
            payload,transport,_=fetch_osrm_route(start,dest,settings)
    else:
        transport={"source":"explicit_offline_replay","requests":0}
    points,audit=convert_osrm_geometry(payload,start,dest,settings)
    duration_s=audit["OSRM_duration_s"]
    try:
        choice=select_speed74_for_route(points,duration_s)
    except OSRMRouteError as exc:
        if exc.code!="OSRM_SPEED_UNCALIBRATED":
            raise
        result=build_rt_hex_polyline(path,points)
        _osrm_require(result is not None,"RT_SERIALIZATION")
        body,meta=result
        _osrm_require(len(body)==68+22*len(points) and len(body)<=5700,"RT_RESPONSE_TOO_LARGE")
        return body,{**meta,"mode":"localzero_hex_osrm_fallback",
                     "fallback_reason":exc.code,"fallback_details":exc.details,
                     "geometry_source":"OSRM","osrm_code":"Ok","osrm":transport,
                     "osrm_geometry":{**audit,"speed_class_encoded_in_TLV":False}}
    body,meta=serialize_rt_speed74(path,points,choice)
    if not audit.get("adaptive_long_route"):
        _osrm_require(audit["metric_error_bound_with_quantization_m"]<=settings.max_error_m,
                      "OSRM_QUALITY_BUDGET")
    single=body,{**meta,"mode":"localzero_hex_osrm_speed74",
                 "geometry_source":"OSRM","osrm_code":"Ok",
                 "osrm":transport,"osrm_geometry":{
                     **audit,"speed_class_encoded_in_TLV":True,
                     "distance_duration_encoded_in_TLV":False,
                     "turn_instructions_encoded":False}}
    if os.environ.get("OVIMAPS_RT_DYNAMIC_V1")=="1":
        if transport.get("source")!="valhalla" or not payload.get("_dynamic_shape"):
            return body,{**single[1],"dynamic_fallback":"no_valhalla_shape"}
        try:
            from dynamic_rt import attempt
            return attempt(single,payload["_dynamic_shape"],settings,_decode_polyline6,points)
        except Exception as exc:
            return body,{**single[1],"dynamic_fallback":type(exc).__name__}
    return single
# END OFFLINE SPEED74 CANDIDATE


def build_rt_osrm_response(path, payload=None, settings=None):
    """Network and conversion are distinct from the unchanged TLV serializer."""
    start, dest = osrm_request_endpoints(path)
    settings = settings or OSRMSettings.from_env()
    if payload is None:
        payload, transport, _ = fetch_osrm_route(start, dest, settings)
    else:
        transport = {"source": "explicit_offline_replay", "requests": 0}
    points, audit = convert_osrm_geometry(payload, start, dest, settings)
    result = build_rt_hex_polyline(path, points)
    _osrm_require(result is not None, "RT_SERIALIZATION")
    body, meta = result
    _osrm_require(len(body) == 68 + 22 * len(points) and len(body) <= 5700, "RT_RESPONSE_TOO_LARGE")
    return body, {**meta, "mode": "localzero_hex_osrm", "geometry_source": "OSRM", "osrm_code": "Ok",
                  "osrm": transport, "osrm_geometry": audit}



_qb_motion = {}
_qb_motion_lock = threading.Lock()
_qb_neighbor_slot = threading.BoundedSemaphore(1)

def _qb_next(client, x, y, now):
    with _qb_motion_lock:
        prev = _qb_motion.get(client)
        if len(_qb_motion) >= 128:
            _qb_motion.clear()
        _qb_motion[client] = (x,y,now)
        if not prev or now-prev[2] > 75:
            return None
        dx,dy = x-prev[0],y-prev[1]
        if abs(dx)+abs(dy) != 1:
            return None
        a,b=x+dx,y+dy
        if 0<=a<8192 and 0<=b<4096:
            return a,b

def _qb_predict(client,x,y,folder):
    point = _qb_next(client,x,y,time.monotonic())
    if not point:
        return
    a,b=point
    path=os.path.join(folder,'13',f'{a}_{b}.cdt')
    if os.path.exists(path) or not _qb_neighbor_slot.acquire(False):
        return
    def run():
        try:
            time.sleep(0.7)
            if os.path.exists(path):
                return
            data=_s60_staging_fetch('qb',13,a,b,background=True)
            if data and len(data)>=2 and not os.path.exists(path):
                tmp=path+f'.prefetch.{threading.get_ident()}'
                with open(tmp,'wb') as out:
                    out.write(data)
                os.replace(tmp,path)
        except OSError:
            pass
        finally:
            _qb_neighbor_slot.release()
    try:
        threading.Thread(target=run,daemon=True).start()
    except RuntimeError:
        _qb_neighbor_slot.release()

def _s60_staging_fetch(kind, z, x, y, background=False):
    base = os.environ.get("STAGING_URL", "").strip().rstrip("/")
    if not base:
        return None
    if kind == "esri" and not (2 <= z <= 19 and 0 <= x < (1 << z) and 0 <= y < (1 << (z - 1))):
        return None
    if kind == "zem" and not (z in (8, 11) and 0 <= x < (1 << z) and 0 <= y < (1 << (z - 1))):
        return None
    if kind == "qb" and not (6 <= z <= 14 and 0 <= x < (1 << z) and 0 <= y < (1 << (z - 1))):
        return None
    try:
        timeout = float(os.environ.get("STAGING_TIMEOUT_SEC", "12"))
    except ValueError:
        timeout = 12.0
    deadline = time.monotonic() + (90 if background else max(1.0, min(30.0, timeout)))
    try:
        payload = json.dumps({"kind": kind, "z": z, "x": x, "y": y}).encode("utf-8")
        req = urllib.request.Request(
            base + ("/admin/prefetch" if background else "/admin/enqueue"), data=payload,
            headers={"Content-Type": "application/json"}, method="POST",
        )
        with urllib.request.urlopen(req, timeout=2.0) as resp:
            code = resp.status
            obj = json.loads(resp.read(8192).decode("utf-8"))
        jid = obj.get("job_id")
        if not jid:
            return None
        if code == 200 and obj.get("state") == "ready":
            with urllib.request.urlopen(base + "/admin/result?job_id=" + jid, timeout=3.0) as r:
                return r.read(2 * 1024 * 1024) if r.status == 200 else None
        if code != 202:
            return None
        while time.monotonic() < deadline:
            time.sleep(0.75 if background else 0.15)
            with urllib.request.urlopen(base + "/admin/status?job_id=" + jid, timeout=2.0) as s:
                st = json.loads(s.read(8192).decode("utf-8"))
            state = st.get("state")
            if state == "ready":
                with urllib.request.urlopen(base + "/admin/result?job_id=" + jid, timeout=3.0) as r:
                    return r.read(2 * 1024 * 1024) if r.status == 200 else None
            if state == "failed":
                return None
    except Exception:
        return None
    return None

class ProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    server_version = "OviMapsGateway/0.2"
    sys_version = ""

    def log_message(self, fmt, *args):
        return

    def _base_event(self, method, host, port, target):
        return {
            "client": self.client_address[0],
            "method": method,
            "host": host,
            "port": port,
            "target": target,
            "user_agent": self.headers.get("User-Agent", ""),
        }

    def _reject(self, event, code=403, reason="Host not allowed"):
        event.update({"action": "reject", "status": code, "reason": reason})
        log_event(event)
        body = (reason + "\n").encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def _synthetic_wh(self, event, search_text):
        def tlv(tag, value=b""):
            return bytes([tag]) + len(value).to_bytes(2, "little") + value

        def wstr(text):
            return (text + "\x00").encode("utf-16le")

        def request_tlv_value(wanted_tag):
            """Return the raw value of one TLV from the current /wh request."""
            try:
                query = urlsplit(event.get("target", "")).query
                data = bytes.fromhex(query)
            except (TypeError, ValueError):
                return None
            i = 0
            while i + 3 <= len(data):
                tag = data[i]
                length = int.from_bytes(data[i + 1:i + 3], "little")
                start = i + 3
                stop = start + length
                if stop > len(data):
                    return None
                if tag == wanted_tag:
                    return data[start:stop]
                i = stop
            return None

        end = b"\x00\x00\x00"
        flat_name = tlv(0x2A, wstr("S60 Flat")) + end
        nested_01 = tlv(0x01, tlv(0x2A, wstr("S60 One")) + end) + end
        nested_02 = tlv(0x02, tlv(0x2A, wstr("S60 Two")) + end) + end

        # Evidence-based response probes from static Smart2Go 3.04.278 analysis:
        # 0xFE finalizes/commits one 0xC0-byte result record.
        # 0x15 and 0x16 are UTF-16LE/NUL text fields in that result record.
        commit = tlv(0xFE)
        probe_commit_only = commit + end
        probe_tag15 = tlv(0x15, wstr("TAG15")) + commit + end
        probe_tag16 = tlv(0x16, wstr("TAG16")) + commit + end
        probe_primary_texts = (
            tlv(0x07, wstr("T07")) +
            tlv(0x08, wstr("T08")) +
            tlv(0x09, wstr("T09")) +
            tlv(0x0A, wstr("T0A")) +
            tlv(0x0B, wstr("T0B")) +
            tlv(0x0C, wstr("T0C")) +
            commit + end
        )
        # 0x06 is parsed as an 8-byte field and copied into two position-like
        # slots in the result record. Zero/zero is a valid neutral coordinate
        # candidate if this is the lat/lon pair. 0x09 maps to UI field 0.
        probe_position_name = (
            tlv(0x06, b"\x00" * 8) +
            tlv(0x09, wstr("S60 H NAME")) +
            commit + end
        )

        # Reuse the exact 8-byte value carried by the physical C5 in request
        # tag 0x28. This tests whether response tag 0x06 expects the same
        # coordinate/value representation. Tag 0x01 is parsed as U32.
        probe_client_value = (
            tlv(0x01, (1).to_bytes(4, "little")) +
            tlv(0x06, bytes.fromhex("4E2E938325F8086B")) +
            tlv(0x09, wstr("S60 I NAME")) +
            commit + end
        )

        # S60J: fuller place/result candidate. 0x0D and 0x0E are parsed as
        # two 8-byte pairs; at 0xFE Smart2Go subtracts their 32-bit components
        # and stores the resulting extent in the committed 0xC0-byte record.
        # 0x4E fills a record field initialized to -1, so include it as a
        # likely type/class/id discriminator. The center pair is the exact
        # 8-byte C5 value already used by S60I; bounds are +/- 1,000,000.
        center_x = -2087506354
        center_y = 1795749925

        def pair_i32(x, y):
            return int(x).to_bytes(4, "little", signed=True) + int(y).to_bytes(4, "little", signed=True)

        probe_full_place = (
            tlv(0x01, (1).to_bytes(4, "little")) +
            tlv(0x06, pair_i32(center_x, center_y)) +
            tlv(0x07, wstr("NO")) +
            tlv(0x08, wstr("VESTLAND")) +
            tlv(0x09, wstr("BERGEN")) +
            tlv(0x0A, wstr("TESTVEIEN")) +
            tlv(0x0B, wstr("1")) +
            tlv(0x0C, wstr("S60 J PLACE")) +
            tlv(0x0D, pair_i32(center_x - 1000000, center_y - 1000000)) +
            tlv(0x0E, pair_i32(center_x + 1000000, center_y + 1000000)) +
            tlv(0x14, (1).to_bytes(4, "little")) +
            tlv(0x24, pair_i32(center_x, center_y)) +
            tlv(0x4E, (0).to_bytes(4, "little")) +
            commit + end
        )


        # S60K: known-coordinate + primary text + tag 0x53 vector probe.
        # Later disassembly showed result+0xA8 is an invalid/reject flag:
        # zero is the valid state. Therefore 0x53 is no longer assumed required.
        probe_required_vector = (
            tlv(0x06, bytes.fromhex("D6DBC88392E6F16A")) +
            tlv(0x09, wstr("S60 K BERGEN")) +
            tlv(0x53, b"S60K\x00") +
            commit + end
        )

        # S60L: isolate wire string encoding. Previous visible-field probes
        # used UTF-16LE; this sends plain 8-bit NUL-terminated strings.
        probe_ascii_primary = (
            tlv(0x06, bytes.fromhex("D6DBC88392E6F16A")) +
            tlv(0x07, b"L07\x00") +
            tlv(0x08, b"L08\x00") +
            tlv(0x09, b"S60 L ASCII\x00") +
            tlv(0x0A, b"L0A\x00") +
            tlv(0x0B, b"L0B\x00") +
            tlv(0x0C, b"L0C\x00") +
            commit + end
        )

        # S60M: echo the CURRENT request's 8-byte tag 0x28 value back as
        # response tag 0x06. Static Smart2Go analysis proves response 0x06
        # is the result point and uses:
        # lon=x*360/2^32-180, lat=y*360/2^32-90.
        # Echoing the request reference point eliminates stale/fixed-position
        # distance as a reason for the result being radius-filtered.
        current_request_pos = request_tlv_value(0x28)
        if current_request_pos is None or len(current_request_pos) != 8:
            current_request_pos = bytes.fromhex("4E2E938325F8086B")
        probe_echo_current_pos = (
            tlv(0x06, current_request_pos) +
            tlv(0x09, wstr("S60 M ECHO")) +
            tlv(0x15, wstr("S60M-ID")) +
            commit + end
        )

        # S60N: first controlled real-looking result using fields now proven
        # visible on the physical C5 by the S60M screen:
        # 0x15 = primary label, 0x09 = secondary label, 0x06 = position.
        # Hardcoded test point: Bergen 60.3913 N, 5.3221 E.
        probe_known_visible_result = (
            tlv(0x06, bytes.fromhex("D6DBC88392E6F16A")) +
            tlv(0x09, wstr("Bergen, Norge")) +
            tlv(0x15, wstr("BERGEN TEST")) +
            commit + end
        )


        # S60O: identify which response string field drives the visible
        # result-list row. 0x15 is kept as a known detail-view title while
        # the other supported string tags each carry a unique marker.
        probe_list_label_candidates = (
            tlv(0x06, bytes.fromhex("D6DBC88392E6F16A")) +
            tlv(0x09, wstr("O09-DETAIL")) +
            tlv(0x15, wstr("O15-DETAIL-TITLE")) +
            tlv(0x16, wstr("O16-LIST?")) +
            tlv(0x20, wstr("O20-LIST?")) +
            tlv(0x21, wstr("O21-LIST?")) +
            tlv(0x25, wstr("O25-LIST?")) +
            tlv(0x52, wstr("O52-LIST?")) +
            commit + end
        )



        # S60P: test Smart2Go result-type metadata. Static analysis shows
        # response tag 0x13 appends a 16-bit type code. Later UI code treats
        # 0x119 as SUGGESTION, 0x11A as SEARCH_CENTER, and 0x11C as ADDRESS.
        # Build three distinct records so the physical C5 can reveal whether
        # this metadata is required for visible list-row text.
        def typed_probe(title, code):
            return (
                tlv(0x06, bytes.fromhex("D6DBC88392E6F16A")) +
                tlv(0x09, wstr("P TYPE TEST")) +
                tlv(0x15, wstr(title)) +
                tlv(0x13, int(code).to_bytes(4, "little")) +
                commit
            )

        probe_result_types = (
            typed_probe("P119 SUGGESTION", 0x119) +
            typed_probe("P11A SEARCH CENTER", 0x11A) +
            typed_probe("P11C ADDRESS", 0x11C) +
            end
        )
        variants = {
            "S60A": (200, flat_name, "probe_flat_tag2a"),
            "S60B": (200, nested_01, "probe_container_01"),
            "S60C": (200, nested_02, "probe_container_02"),
            "S60D": (200, probe_commit_only, "probe_commit_only"),
            "S60E": (200, probe_tag15, "probe_tag15_utf16"),
            "S60F": (200, probe_tag16, "probe_tag16_utf16"),
            "S60G": (200, probe_primary_texts, "probe_tags_07_0c_utf16"),
            "S60H": (200, probe_position_name, "probe_tag06_position_tag09_name"),
            "S60I": (200, probe_client_value, "probe_tag01_tag06_clientvalue_tag09"),
            "S60J": (200, probe_full_place, "probe_full_place_geometry_type"),
            "S60K": (200, probe_required_vector, "probe_known_coord_tag53_vector"),
            "S60L": (200, probe_ascii_primary, "probe_known_coord_tags_07_0c_ascii"),
            "S60M": (200, probe_echo_current_pos, "probe_echo_current_request_tag28"),
            "S60N": (200, probe_known_visible_result, "probe_known_visible_bergen"),
            "S60O": (200, probe_list_label_candidates, "probe_list_label_candidates"),
            "S60P": (200, probe_result_types, "probe_result_type_codes_119_11a_11c"),
        }
        variant = variants.get(search_text)
        geocoder_meta = None
        if variant is None:
            results = geocode_many(search_text, limit=5)
            records = []
            meta = []
            for result in results:
                try:
                    address = result.get("address") or {}
                    title, _secondary = geocoder_labels(result, search_text)
                    road = first_nonempty(address, ("road", "pedestrian", "footway", "path", "square", "place"))
                    house_number = first_nonempty(address, ("house_number",))
                    locality = first_nonempty(address, ("city", "town", "village", "municipality", "hamlet", "suburb"))
                    postcode = first_nonempty(address, ("postcode",))
                    region = first_nonempty(address, ("state", "county", "region"))
                    country = first_nonempty(address, ("country",))
                    coord = smart2go_coord(result["lat"], result["lon"])

                    record = tlv(0x06, coord)
                    if country:
                        record += tlv(0x07, wstr(country))
                    if road:
                        record += tlv(0x08, wstr(road))
                    if locality:
                        record += tlv(0x09, wstr(locality))
                    if region:
                        record += tlv(0x0A, wstr(region))
                    if postcode:
                        record += tlv(0x0B, wstr(postcode))
                    if house_number:
                        record += tlv(0x0C, wstr(house_number))
                    record += tlv(0x15, wstr(title))
                    # Physical C5 test S60P proved that result-type metadata
                    # is required for the visible result-list row. Use the
                    # Smart2Go ADDRESS type for ordinary geocoder results.
                    record += tlv(0x13, (0x11C).to_bytes(4, "little"))
                    record += commit
                    records.append(record)
                    meta.append({
                        "title": title,
                        "road": road,
                        "house_number": house_number,
                        "locality": locality,
                        "postcode": postcode,
                        "region": region,
                        "country": country,
                        "lat": result.get("lat"),
                        "lon": result.get("lon"),
                        "display_name": result.get("display_name"),
                    })
                except (KeyError, TypeError, ValueError):
                    continue

            if records:
                body = b"".join(records) + end
                status, label = 200, "geocoder_nominatim_multi"
                geocoder_meta = meta
            else:
                status, body, label = 200, end, "geocoder_no_result"
        else:
            status, body, label = variant
        self.send_response(status)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if body:
            self.wfile.write(body)

        if search_text == "S60M":
            event["request_tag28"] = current_request_pos.hex().upper()
        if geocoder_meta is not None:
            event["geocoder"] = geocoder_meta

        event.update({
            "action": "synthetic",
            "status": status,
            "response_variant": label,
            "search_text": search_text,
            "response_bytes": len(body),
        })
        log_event(event)
        self.close_connection = True
        return True

    def _synthetic_rt(self, event, path):
        if SYNTHETIC_RT_MODE in ("localzero_hex_osrm",
                                  "localzero_hex_osrm_speed74") and urlsplit(path).path == "/rt":
            try:
                body, meta = (build_rt_osrm_speed74_response(path)
                              if SYNTHETIC_RT_MODE=="localzero_hex_osrm_speed74"
                              else build_rt_osrm_response(path))
                status, content_type = 200, "application/octet-stream"
                event.update({"action": "server_rt_osrm_speed74" if SYNTHETIC_RT_MODE=="localzero_hex_osrm_speed74"
                              else "server_rt_osrm", "rt_probe": meta})
            except OSRMRouteError as exc:
                status, content_type = exc.status, "application/json"
                body = json.dumps({"error": exc.code}, separators=(",", ":")).encode("ascii")
                event.update({"action": "server_rt_osrm_error", "error": exc.code, "error_details": exc.details})
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            event.update({"status": status, "response_variant": SYNTHETIC_RT_MODE, "response_bytes": len(body)})
            if event.get("rt_probe",{}).get("mode")=="dynamic_n2plus":
                event.update(action="server_rt_dynamic_v1",response_variant="dynamic_n2plus")
            log_event(event)
            self.close_connection = True
            return True
        result = build_rt_probe_response(path, SYNTHETIC_RT_MODE)
        if result is None:
            return False

        body, meta = result
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

        event.update({
            "action": "synthetic_rt_probe",
            "status": 200,
            "response_variant": SYNTHETIC_RT_MODE,
            "response_bytes": len(body),
            "rt_probe": meta,
        })
        log_event(event)
        self.close_connection = True
        return True

    def do_CONNECT(self):
        host, port = split_host_port(self.path, 443)
        event = self._base_event("CONNECT", host, port, self.path)
        if not host_allowed(host):
            self._reject(event)
            return

        started = time.monotonic()
        try:
            upstream = socket.create_connection((host, port), timeout=CONNECT_TIMEOUT)
        except Exception as exc:
            event.update({"action": "connect", "status": 502, "error": type(exc).__name__})
            log_event(event)
            self.send_error(502, "Upstream connect failed")
            return

        self.send_response(200, "Connection established")
        self.send_header("Connection", "close")
        self.end_headers()
        event.update({
            "action": "connect",
            "status": 200,
            "connect_ms": round((time.monotonic() - started) * 1000, 1),
        })
        log_event(event)

        sockets = [self.connection, upstream]
        try:
            while True:
                readable, _, _ = select.select(sockets, [], [], 60)
                if not readable:
                    break
                for src in readable:
                    data = src.recv(65536)
                    if not data:
                        return
                    dst = upstream if src is self.connection else self.connection
                    dst.sendall(data)
        except (OSError, ConnectionError):
            pass
        finally:
            upstream.close()
            self.close_connection = True

    def _forward(self):
        raw_target = self.path
        parts = urlsplit(raw_target)
        if parts.scheme and parts.hostname:
            scheme = parts.scheme.lower()
            host = parts.hostname
            port = parts.port or (443 if scheme == "https" else 80)
            path = parts.path or "/"
            if parts.query:
                path += "?" + parts.query
        else:
            scheme = "http"
            host_header = self.headers.get("Host", "")
            host, port = split_host_port(host_header, 80)
            path = raw_target or "/"

        # S60REMAPS_SAT_MODE (global EPSG:4326 satellite/topo JPEG channel with disk cache)
        _sat_mode = os.environ.get("SAT_MODE", "off").strip().lower()
        if self.command == "GET" and scheme == "http" and port == 80 and _sat_mode in ("esri",):
            _sat_hl = (host or "").lower()
            _sat_pl = urlsplit(path).path
            if (_sat_hl.endswith(".s2g.gate5.de") or _sat_hl.endswith(".maps.svc.ovi.com")) and _sat_hl.startswith("mimg") and _sat_pl.startswith("/sat/"):
                _m = re.fullmatch(r"/sat/(\d{1,2})/([0-9A-Fa-f]{1,4})/([0-9A-Fa-f]{1,4})/([0-9A-Fa-f]{1,4})/([0-9A-Fa-f]{1,4})\.sat", _sat_pl)
                if _m:
                    _z = int(_m.group(1))
                    _x = int(_m.group(2) + _m.group(3), 16)
                    _y = int(_m.group(4) + _m.group(5), 16)
                    _max_xy = 1 << _z
                    if 0 <= _z <= 22 and 0 <= _x < _max_xy and 0 <= _y < _max_xy:
                        _scale = 360.0 / _max_xy
                        _lon0 = _x * _scale - 180.0
                        _lon1 = (_x + 1) * _scale - 180.0
                        _lat0 = _y * _scale - 90.0
                        _lat1 = (_y + 1) * _scale - 90.0
                        if _lat1 <= -90.0 or _lat0 >= 90.0:
                            self.send_error(404, "Out of latitude bounds")
                            return
                        _lat0 = max(-89.9999, _lat0)
                        _lat1 = min(89.9999, _lat1)
                        _cache_root = os.environ.get("SAT_CACHE_DIR", "/var/lib/ovimaps-gateway/sat-cache")
                        _cpath = os.path.join(_cache_root, _sat_mode, str(_z), f"{_x}_{_y}.jpg")
                        _body = None
                        _cache_state = "hit"
                        _sat_source = "cache"
                        if os.path.isfile(_cpath):
                            try:
                                with open(_cpath, "rb") as _cf:
                                    _body = _cf.read()
                            except OSError:
                                _body = None
                        if _body is None or len(_body) < 100 or _body[:2] != b"\xff\xd8":
                            _cache_state = "miss"
                            _sdata = _s60_staging_fetch("esri", _z, _x, _y)
                            if _sdata and len(_sdata) >= 100 and _sdata[:2] == b"\xff\xd8":
                                _body = _sdata
                                _sat_source = "staging"
                                os.makedirs(os.path.dirname(_cpath), exist_ok=True)
                                _tmp = _cpath + f".tmp.{threading.get_ident()}"
                                with open(_tmp, "wb") as _tf:
                                    _tf.write(_body)
                                os.replace(_tmp, _cpath)
                        if _body is None or len(_body) < 100 or _body[:2] != b"\xff\xd8":
                            _cache_state = "miss"
                            _sat_source = "direct"
                            _url = (
                                "https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/export"
                                f"?bbox={_lon0:.8f},{_lat0:.8f},{_lon1:.8f},{_lat1:.8f}"
                                "&bboxSR=4326&imageSR=4326&size=256,256&format=jpg&f=image"
                            )
                            try:
                                _req = urllib.request.Request(_url, headers={"User-Agent": "S60reMaps/1.0"})
                                with urllib.request.urlopen(_req, timeout=10) as _resp:
                                    _data = _resp.read(2 * 1024 * 1024)
                                if _resp.status == 200 and len(_data) >= 100 and _data[:2] == b"\xff\xd8":
                                    _body = _data
                                    os.makedirs(os.path.dirname(_cpath), exist_ok=True)
                                    _tmp = _cpath + f".tmp.{threading.get_ident()}"
                                    with open(_tmp, "wb") as _tf:
                                        _tf.write(_body)
                                    os.replace(_tmp, _cpath)
                            except Exception as _exc:
                                _ev = self._base_event(self.command, host, port, raw_target)
                                _ev.update({"action": "sat_error", "mode": _sat_mode, "z": _z, "x": _x, "y": _y, "error": type(_exc).__name__})
                                log_event(_ev)
                                self.send_error(502, "Satellite upstream error")
                                return
                        if _body:
                            self.send_response(200)
                            self.send_header("Content-Type", "image/jpeg")
                            self.send_header("Content-Length", str(len(_body)))
                            self.send_header("Connection", "close")
                            self.end_headers()
                            self.wfile.write(_body)
                            self.wfile.flush()
                            _ev = self._base_event(self.command, host, port, raw_target)
                            _ev.update({"action": f"sat_{_sat_mode}", "status": 200, "cache": _cache_state, "source": _sat_source, "z": _z, "x": _x, "y": _y, "response_bytes": len(_body)})
                            log_event(_ev)
                            self.close_connection = True
                            return
                        self.send_error(502, "Invalid satellite tile")
                        return

        # S60REMAPS_DEM_MODE (/dem/{z}/{tx_hi}/{tx_lo}/{ty_hi}/{ty_lo}.zem terrain elevation)
        _dem_mode = os.environ.get("DEM_MODE", "off").strip().lower()
        if self.command == "GET" and scheme == "http" and port == 80 and _dem_mode in ("test", "terrarium"):
            _dem_hl = (host or "").lower()
            _dem_pl = urlsplit(path).path
            if (_dem_hl.endswith(".s2g.gate5.de") or _dem_hl.endswith(".maps.svc.ovi.com")) and _dem_hl.startswith("mimg") and _dem_pl.startswith("/dem/"):
                _dm = re.fullmatch(r"/dem/(\d{1,2})/([0-9A-Fa-f]{1,4})/([0-9A-Fa-f]{1,4})/([0-9A-Fa-f]{1,4})/([0-9A-Fa-f]{1,4})\.zem", _dem_pl)
                if _dm:
                    import struct as _struct, zlib as _zlib
                    _dz = int(_dm.group(1))
                    _dx = int(_dm.group(2) + _dm.group(3), 16)
                    _dy = int(_dm.group(4) + _dm.group(5), 16)
                    _max_dxy = 1 << _dz
                    if 0 <= _dz <= 22 and 0 <= _dx < _max_dxy and 0 <= _dy < _max_dxy:
                        _body = None
                        _cache_state = "gen"
                        if _dem_mode == "test":
                            _w, _h = 65, 65
                            _heights = []
                            for _row in range(_h):
                                for _col in range(_w):
                                    _dist2 = (_col - 48) ** 2 + (_row - 16) ** 2
                                    _heights.append(int(max(0, 1500.0 * math.exp(-_dist2 / 180.0))))
                            _raw = _struct.pack(f"<{_w * _h}h", *_heights)
                            _comp = _zlib.compress(_raw, level=6)
                            _body = b"ZEM\x00" + bytes(16) + _struct.pack("<HHII", _w, _h, len(_comp), len(_raw)) + _comp
                        elif _dem_mode == "terrarium":
                            _dcache_root = os.environ.get("DEM_CACHE_DIR", "/var/lib/ovimaps-gateway/dem-cache")
                            _dcpath = os.path.join(_dcache_root, "terrarium", str(_dz), f"{_dx}_{_dy}.zem")
                            _cache_state = "hit"
                            _dem_source = "cache"
                            if os.path.isfile(_dcpath):
                                try:
                                    with open(_dcpath, "rb") as _df:
                                        _body = _df.read()
                                except OSError:
                                    _body = None
                            if _body is None or _body[:4] != b"ZEM\x00":
                                _cache_state = "miss"
                                _zdata = _s60_staging_fetch("zem", _dz, _dx, _dy)
                                if _zdata and _zdata[:4] == b"ZEM\x00":
                                    _body = _zdata
                                    _dem_source = "staging"
                                    os.makedirs(os.path.dirname(_dcpath), exist_ok=True)
                                    _tmp = _dcpath + f".tmp.{threading.get_ident()}"
                                    with open(_tmp, "wb") as _tf:
                                        _tf.write(_body)
                                    os.replace(_tmp, _dcpath)
                            if _body is None or _body[:4] != b"ZEM\x00":
                                _cache_state = "miss"
                                _dem_source = "direct"
                                try:
                                    def _decode_rgb_png(png_bytes):
                                        if png_bytes[:8] != b"\x89PNG\r\n\x1a\n":
                                            raise ValueError("Not PNG")
                                        pos = 8
                                        pw = ph = 0
                                        idat = bytearray()
                                        while pos + 8 <= len(png_bytes):
                                            ln = int.from_bytes(png_bytes[pos:pos+4], "big")
                                            ctype = png_bytes[pos+4:pos+8]
                                            cdata = png_bytes[pos+8:pos+8+ln]
                                            pos += 12 + ln
                                            if ctype == b"IHDR":
                                                pw, ph, bd, ct = _struct.unpack(">IIBB", cdata[:10])
                                                if bd != 8 or ct != 2:
                                                    raise ValueError(f"Unsupported PNG bd={bd} ct={ct}")
                                            elif ctype == b"IDAT":
                                                idat.extend(cdata)
                                            elif ctype == b"IEND":
                                                break
                                        decomp = _zlib.decompress(bytes(idat))
                                        stride = pw * 3
                                        out = bytearray(ph * stride)
                                        src = 0
                                        for r in range(ph):
                                            ft = decomp[src]; src += 1
                                            row_off = r * stride
                                            prev_off = (r - 1) * stride
                                            for c in range(stride):
                                                x = decomp[src]; src += 1
                                                a = out[row_off + c - 3] if c >= 3 else 0
                                                b = out[prev_off + c] if r > 0 else 0
                                                if ft == 0:
                                                    val = x
                                                elif ft == 1:
                                                    val = (x + a) & 0xFF
                                                elif ft == 2:
                                                    val = (x + b) & 0xFF
                                                elif ft == 3:
                                                    val = (x + ((a + b) >> 1)) & 0xFF
                                                elif ft == 4:
                                                    cc = out[prev_off + c - 3] if (r > 0 and c >= 3) else 0
                                                    p = a + b - cc
                                                    pa, pb, pc = abs(p - a), abs(p - b), abs(p - cc)
                                                    pr = a if (pa <= pb and pa <= pc) else (b if pb <= pc else cc)
                                                    val = (x + pr) & 0xFF
                                                else:
                                                    raise ValueError(f"Bad filter {ft}")
                                                out[row_off + c] = val
                                        return pw, ph, out

                                    global _TERRARIUM_PNG_CACHE
                                    try:
                                        _TERRARIUM_PNG_CACHE
                                    except NameError:
                                        _TERRARIUM_PNG_CACHE = {}

                                    def _get_terrarium_elev(lon, lat, zwm):
                                        lat_c = max(-85.0511, min(85.0511, lat))
                                        lon_c = ((lon + 180.0) % 360.0) - 180.0
                                        n = 1 << zwm
                                        fx = (lon_c + 180.0) / 360.0 * n
                                        lr = math.radians(lat_c)
                                        fy = (1.0 - math.log(math.tan(lr) + 1.0 / math.cos(lr)) / math.pi) / 2.0 * n
                                        tx = max(0, min(n - 1, int(fx)))
                                        ty = max(0, min(n - 1, int(fy)))
                                        key = (zwm, tx, ty)
                                        ent = _TERRARIUM_PNG_CACHE.get(key)
                                        if ent is None:
                                            _u = f"https://s3.amazonaws.com/elevation-tiles-prod/terrarium/{zwm}/{tx}/{ty}.png"
                                            _rq = urllib.request.Request(_u, headers={"User-Agent": "S60reMaps/1.0"})
                                            with urllib.request.urlopen(_rq, timeout=10) as _rs:
                                                _pb = _rs.read(2 * 1024 * 1024)
                                            ent = _decode_rgb_png(_pb)
                                            if len(_TERRARIUM_PNG_CACHE) >= 32:
                                                _TERRARIUM_PNG_CACHE.pop(next(iter(_TERRARIUM_PNG_CACHE)))
                                            _TERRARIUM_PNG_CACHE[key] = ent
                                        pw, ph, buf = ent
                                        px = max(0, min(pw - 1, int((fx - tx) * pw)))
                                        py = max(0, min(ph - 1, int((fy - ty) * ph)))
                                        o = (py * pw + px) * 3
                                        r_v, g_v, b_v = buf[o], buf[o + 1], buf[o + 2]
                                        elev = (r_v * 256.0 + g_v + b_v / 256.0) - 32768.0
                                        return int(max(0, min(9000, round(elev))))

                                    _dscale = 360.0 / _max_dxy
                                    _dlon0 = _dx * _dscale - 180.0
                                    _dlat0 = _dy * _dscale - 90.0
                                    _zwm = max(0, min(14, _dz))
                                    _w, _h = 65, 65
                                    _heights = []
                                    for _row in range(_h):
                                        # row 0 = south (lat0), row h-1 = north (lat1) — confirmed by C5 horizontal seam
                                        _lat = _dlat0 + _dscale * (_row / (_h - 1))
                                        for _col in range(_w):
                                            _lon = _dlon0 + _dscale * (_col / (_w - 1))
                                            _heights.append(_get_terrarium_elev(_lon, _lat, _zwm))
                                    _raw = _struct.pack(f"<{_w * _h}h", *_heights)
                                    _comp = _zlib.compress(_raw, level=6)
                                    _body = b"ZEM\x00" + bytes(16) + _struct.pack("<HHII", _w, _h, len(_comp), len(_raw)) + _comp
                                    os.makedirs(os.path.dirname(_dcpath), exist_ok=True)
                                    _tmp = _dcpath + f".tmp.{threading.get_ident()}"
                                    with open(_tmp, "wb") as _tf:
                                        _tf.write(_body)
                                    os.replace(_tmp, _dcpath)
                                except Exception as _dexc:
                                    _ev = self._base_event(self.command, host, port, raw_target)
                                    _ev.update({"action": "dem_error", "mode": _dem_mode, "z": _dz, "x": _dx, "y": _dy, "error": type(_dexc).__name__, "msg": str(_dexc)[:120]})
                                    log_event(_ev)
                                    self.send_error(502, "DEM upstream error")
                                    return
                        if _body:
                            self.send_response(200)
                            self.send_header("Content-Type", "application/octet-stream")
                            self.send_header("Content-Length", str(len(_body)))
                            self.send_header("Connection", "close")
                            self.end_headers()
                            self.wfile.write(_body)
                            self.wfile.flush()
                            _ev = self._base_event(self.command, host, port, raw_target)
                            _ev.update({"action": f"dem_{_dem_mode}", "status": 200, "cache": _cache_state, "source": _dem_source if _dem_mode == "terrarium" else "synthetic", "z": _dz, "x": _dx, "y": _dy, "response_bytes": len(_body)})
                            log_event(_ev)
                            self.close_connection = True
                            return

        # OVI_MAPS_V3_VT_PROD
        if self.command == "GET" and scheme == "http" and port == 80 and os.environ.get("QB_V3_VT_ENABLE", "0") == "1":
            _hl = (host or "").lower()
            _pl = urlsplit(path).path
            if _hl == "ver.mobile.s2g.gate5.de" and _pl == "/vt":
                def _tlv(tag, val=b""):
                    return bytes([tag]) + len(val).to_bytes(2, "little") + val
                _body = (
                    _tlv(0x01, (4).to_bytes(2, "little"))
                    + _tlv(0x28, (1).to_bytes(4, "little"))
                    + _tlv(0x29, (1).to_bytes(4, "little"))
                    + _tlv(0x2A, (1).to_bytes(4, "little"))
                    + _tlv(0x2B, (1).to_bytes(4, "little"))
                    + _tlv(0xFE) + bytes(3)
                )
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(_body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(_body)
                self.wfile.flush()
                _ev = self._base_event(self.command, host, port, raw_target)
                _ev.update({"action": "vt_prod", "status": 200, "response_bytes": len(_body)})
                log_event(_ev)
                return

        # Single resource diagnostic; all other requests use the original handler.
        if self.command == "GET" and scheme == "http" and port == 80 and (host or "").lower() in ("map.mobile.s2g.gate5.de", "map.mobile.mos.svc.ovi.com") and urlsplit(path).path == "/qb":
            query = urlsplit(path).query
            key = None
            valid = 0 < len(query) <= 8192 and len(query) % 2 == 0 and all(c in "0123456789abcdefABCDEF" for c in query)
            if valid:
                data = bytes.fromhex(query)
                i = 0
                keys = []
                ended = False
                while i + 3 <= len(data):
                    tag = data[i]
                    size = int.from_bytes(data[i+1:i+3], "little")
                    i += 3
                    if tag == 0 and size == 0:
                        ended = (i == len(data))
                        break
                    if i + size > len(data):
                        break
                    if tag == 0x16:
                        if size != 4:
                            break
                        keys.append(int.from_bytes(data[i:i+4], "little"))
                    i += size
                # OVI_MAPS_V3_QB_PROD
                if ended and len(keys) == 1 and os.environ.get("QB_V3_ENABLE", "0") == "1":
                    _ua = (self.headers.get("User-Agent") or "").lower()
                    _cip = self.client_address[0]
                    if _cip in ("127.0.0.1", "::1") or "smart2go" in _ua or "maps" in _ua or "3gpp-gba" in _ua:
                        import sys as _sys
                        _rt = os.environ.get("QB_V3_RT", "/var/lib/ovimaps-gateway/qb-v3-bergen-20261226")
                        if _rt not in _sys.path:
                            _sys.path.insert(0, _rt)
                        _khex = f"{keys[0]:08x}"
                        try:
                            import qb_v3_bergen_helper_20261226 as _qbh
                        except ImportError:
                            _qbh = None
                        if _qbh is not None:
                            _body, _meta = _qbh.serve_tile(_khex)
                        else:
                            _body, _meta = None, {"source": "global_only"}
                        # Global z4 overview parents, including existing regional cache hits.
                        if (_body and _qbh is not None and 0x100 <= keys[0] < 0x180 and _body[0] < 15
                                and _qbh.ENABLE_OVERVIEW and os.environ.get("QB_GLOBAL_ENABLE") == "1"):
                            _off4 = 1 + 4 * bin(_body[0]).count("1")
                            if len(_body) > _off4 and not any(_body[1:_off4]):
                                _body = bytes([15]) + bytes(16) + _body[_off4:]
                        # Woodland, park and water are z12 areas. Keep regional z13 roads.
                        _local12 = None
                        if (keys[0].bit_length() == 25 and os.environ.get("QB_GLOBAL_ENABLE") == "1"):
                            _local12 = _body
                            _body = None
                        if _body is None and os.environ.get("QB_GLOBAL_ENABLE", "0") == "1":
                            _qk = keys[0]
                            _qz = (_qk.bit_length() - 1) // 2
                            if 1 <= _qz <= 14 and (_qk >> (2 * _qz)) == 1:
                                _qm = (1 << _qz) - 1
                                _qx = _qk & _qm
                                _qy = (_qk >> _qz) & _qm
                                if _qy < (1 << (_qz - 1)):
                                    if _qz in (1, 3, 5, 9, 11):
                                        _body = bytes([0x0F]) + (b"\x00\x00\x00\x00" * 4) + b"\x00"
                                        _meta = {"source": "global_parent_instant"}
                                    else:
                                        _qdir = os.environ.get("QB_GLOBAL_CACHE_DIR", "/var/lib/ovimaps-gateway/qb-global-cache")
                                        if _qz in (12, 13, 14):
                                            _qdir = os.path.join(_qdir, "detail12_v2" if _qz == 12 else "streets_v3")
                                        _qpath = os.path.join(_qdir, str(_qz), f"{_qx}_{_qy}.cdt")
                                        if os.path.isfile(_qpath):
                                            try:
                                                with open(_qpath, "rb") as _qf:
                                                    _body = _qf.read()
                                                _meta = {"source": "global_cache"}
                                            except OSError:
                                                _body = None
                                        if _body is None:
                                            _qdata = _s60_staging_fetch("qb", _qz, _qx, _qy)
                                            if _qdata and len(_qdata) >= 2:
                                                _body = _qdata
                                                _meta = {"source": "global_staging"}
                                                try:
                                                    os.makedirs(os.path.dirname(_qpath), exist_ok=True)
                                                    _qtmp = _qpath + f".tmp.{threading.get_ident()}"
                                                    with open(_qtmp, "wb") as _qtf:
                                                        _qtf.write(_body)
                                                    os.replace(_qtmp, _qpath)
                                                except OSError:
                                                    pass
                                            if _body is None and _local12:
                                                _body = _local12
                                                _meta = {"source": "regional_z12_fallback"}
                                            if _body is None and _qz in (10, 12):
                                                _body = bytes([0x0F]) + (b"\x00\x00\x00\x00" * 4) + b"\x00"
                                                _meta = {"source": "global_parent_fallback"}
                        if (_body and keys[0].bit_length() == 27 and
                                _meta.get("source") in ("global_cache", "global_staging") and
                                os.environ.get("QB_PREFETCH_ENABLE", "1") == "1"):
                            _qb_predict(_cip, _qx, _qy, _qdir)
                        if _body is None and _meta.get("source") == "out_of_bounds" and os.environ.get("QB_GLOBAL_ENABLE") == "1" and keys[0].bit_length() in (25,27,29):
                            _meta = {"source":"global_unavailable"}
                        _rec = {
                            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                            "stage": "PROD_V3",
                            "client": _cip, "ua": _ua[:80], "key": _khex,
                            "status": 200 if _body is not None else 403,
                            "source": _meta.get("source"), "bytes": len(_body) if _body is not None else 0,
                        }
                        try:
                            with open(os.path.join(_rt, "requests.jsonl"), "a", encoding="utf8") as _lf:
                                _lf.write(json.dumps(_rec) + "\n")
                        except Exception:
                            pass
                        if _body is not None:
                            self.send_response(200)
                            self.send_header("Content-Type", "application/octet-stream")
                            self.send_header("Content-Length", str(len(_body)))
                            self.send_header("Connection", "close")
                            self.end_headers()
                            self.wfile.write(_body)
                            self.wfile.flush()
                            _ev = self._base_event(self.command, host, port, raw_target)
                            _ev.update({"action": "qb_prod_v3", "status": 200, "key": _khex, "source": _meta.get("source"), "response_bytes": len(_body)})
                            log_event(_ev)
                            return

                if ended and len(keys) == 1 and keys[0] in (0x16af60f1, 0x16af20f2):
                    import base64
                    encoded = "AAIAAACQ/8gBQWlAcl1PPJhebQAAAAAAwPeGViSWVkoqCbSSQCuJRJBIJQ0tDJwKoQ5FNMCNbXBinSQ2YMKJCAWGGKAFRrGwQsFFAMiXnFJtU/vU93QsY556XvBmOrKKaulpycM852HY8jYcywIGNChntAgIBOiLE2A+ulMFrgAkxYgygWouVMQGhigyQonhBOIzX2HVFvMqVA83CI6AG76w0eMjS+LizMyMccJkjnyUQBYIamZUSSYZLayQRhrpsMODlEhCiUzsxCKJaOMZJrTQSci0soEPHCSqc5UxBBlDDDEsIgFgIjU4oEx2cERr2cBQDnluXBdgM8YYCLHTmPM65NRRZ9kf/wqjOkmL+QSbvsIkD84zWLuggFpSm//bL24n7z9Yjz6cnCe3bGxSclx8/8V08NvPeCPruO9zbQxbJDc0KQg9VAAe4C/oCMMKFTjkpeYlTWgDOeY8gCPkGNvQgb2QEXRQwUoOaEYL6qzCQgoppOOBjxgsIcdYIoAtfGALHHFnES3oyjqKpYKYFrCBDCY2sxuDYDeud3IgB/QIz3BmRwo+OBG+oY42OMAJT7zThhb8YluViquw6BVHWFlnA1nIUnrKrcacp2Xsc9/6CQAkAgAAEAAAAEADRIAEiMAHzAAIEEELVIEMmMEP3AEAAEIDRIIEiMIHzAIIEEMLVIMMmMMP3AMAAEADRIAEiMAHzAA=" if keys[0] == 0x16af60f1 else "AAIAAACQ0EFpQHJdjzwYXm0AAAAAAGCThC2VYGLjBEBsDb9Uxd2IKaYe3RmCEB82ymkZN9voeIERVZ4kbMV4m5GxItRh7HXoyFBxUI3+Tx+EhC4H4YTkP5wJcBgslReDSHvMCWIxiCRUlpRmzX6ZTVVtNBNU2iI2Iyza2o9zLFtE+w2vXnvd8w/rpwkdNspNy5eHedyWGrE1pCCN7hclCxUZNsop2N0sYGyMqLPTP+j/ybgydIyos8aH/jz1MgCeGNC8KTtEB4+QsOBkyB5XKfLEgMavs3++ASQCAAAQAAAAQANEgASIwAfMAAgQQQtUgQyYwQ/cAQAAQgNEggSIwgfMAggQQwtUgwyYww/cAwAAQANEgASIwAfMAA=="
                    body = base64.b64decode(encoded, validate=True)
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(body)
                    self.wfile.flush()
                    event = self._base_event(self.command, host, port, raw_target)
                    event.update({"action": "qb_single_tile_diagnostic", "status": 200, "response_bytes": len(body)})
                    log_event(event)
                    return

        event = self._base_event(self.command, host, port, raw_target)
        if scheme != "http":
            self._reject(event, 400, "Use CONNECT for HTTPS")
            return

        if (host or "").lower() == "where.mobile.s2g.gate5.de":
            search_text = parse_wh_search(path)
            if search_text and self._synthetic_wh(event, search_text):
                return

        if (host or "").lower() == "route.mobile.s2g.gate5.de" and SYNTHETIC_RT_MODE:
            if self._synthetic_rt(event, path):
                return

        if not host_allowed(host):
            self._reject(event)
            return

        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
        except ValueError:
            length = 0
        if length < 0 or length > MAX_REQUEST_BODY:
            self._reject(event, 413, "Request body too large")
            return

        body = self.rfile.read(length) if length else None
        headers = {}
        for k, v in self.headers.items():
            if k.lower() not in HOP_BY_HOP and k.lower() != "host":
                headers[k] = v
        headers["Host"] = host if port == 80 else f"{host}:{port}"
        headers["Connection"] = "close"

        started = time.monotonic()
        conn = http.client.HTTPConnection(host, port, timeout=CONNECT_TIMEOUT)
        try:
            conn.request(self.command, path, body=body, headers=headers)
            resp = conn.getresponse()
            self.send_response(resp.status, resp.reason)
            content_length = resp.getheader("Content-Length")
            for k, v in resp.getheaders():
                lk = k.lower()
                if lk in HOP_BY_HOP or lk == "content-length":
                    continue
                self.send_header(k, v)
            if content_length:
                self.send_header("Content-Length", content_length)
            self.send_header("Connection", "close")
            self.end_headers()

            response_bytes = 0
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                response_bytes += len(chunk)
                self.wfile.write(chunk)

            event.update({
                "action": "forward",
                "status": resp.status,
                "request_bytes": length,
                "response_bytes": response_bytes,
                "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
            })
            log_event(event)
        except Exception as exc:
            event.update({
                "action": "forward",
                "status": 502,
                "error": type(exc).__name__,
                "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
            })
            log_event(event)
            try:
                self.send_error(502, "Upstream request failed")
            except Exception:
                pass
        finally:
            conn.close()
            self.close_connection = True

    do_GET = _forward
    do_POST = _forward
    do_HEAD = _forward
    do_PUT = _forward
    do_DELETE = _forward
    do_OPTIONS = _forward

if __name__ == "__main__":
    os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
    with ThreadingTCPServer((LISTEN_HOST, LISTEN_PORT), ProxyHandler) as server:
        print(f"S60 Maps proxy listening on {LISTEN_HOST}:{LISTEN_PORT}", flush=True)
        server.serve_forever()
