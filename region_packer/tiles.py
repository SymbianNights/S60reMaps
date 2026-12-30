import os
import urllib.error
from email.utils import parsedate_to_datetime
from http.client import IncompleteRead
import packer_guard as safety
import io, math, time, threading, urllib.request
from zem_encoder import encode_zem
from pathlib import Path
from PIL import Image

locks = [threading.Lock() for _ in range(64)]

KARTVERKET_WMS = 'https://wms.geonorge.no/skwms1/wms.topo'
KARTVERKET_CREDIT = '© Kartverket · https://www.kartverket.no/ · https://www.kartverket.no/api-og-data/vilkar-for-bruk'


def local_tile(t, check=lambda: None):
    """Request one live map for local display. Never persist or export Geovekst imagery."""
    provider, z, x, y = t
    if provider != 'kartverket_topo':
        raise ValueError('Expected kartverket_topo')
    if not (all(type(v) is int for v in (z,x,y)) and 2 <= z <= 15
            and 0 <= x < 1 << z and 0 <= y < 1 << (z-1)):
        raise ValueError('Invalid Smart2Go tile')
    # WMS 1.1.1 uses longitude first. Smart2Go rows increase northwards.
    u = 360 / (1 << z)
    bbox = ','.join(map(str,(x*u-180,y*u-90,(x+1)*u-180,(y+1)*u-90)))
    url = (KARTVERKET_WMS + '?SERVICE=WMS&VERSION=1.1.1&REQUEST=GetMap'
           '&LAYERS=topo&STYLES=&SRS=EPSG:4326&FORMAT=image/jpeg'
           '&WIDTH=256&HEIGHT=256&BBOX=' + bbox)
    check()
    req = urllib.request.Request(url, headers={'User-Agent':'S60reMaps/1.0'})
    with providers['kartverket_topo'].open(req) as response:
        if response.headers.get_content_type() != 'image/jpeg':
            raise ValueError('Expected a JPEG from Kartverket')
        data = response.read(2097153)
    if len(data) > 2097152:
        raise ValueError('Oversized WMS response')
    with Image.open(io.BytesIO(data)) as im:
        if im.size != (256,256) or im.format != 'JPEG':
            raise ValueError('Invalid WMS image')
        low, high = im.convert('L').getextrema()
        if high == low:
            raise ValueError('Blank WMS tile')
    return data, KARTVERKET_CREDIT


def plan(p):
    if p.get('kartverket_topo'):
        raise ValueError('Kartverket is live-only, not available for offline jobs')
    w,s,e,n = map(float,p["box"])
    a,b = int(p["a"]),int(p["b"])
    if not (-180<=w<e<=180 and -90<=s<n<=90 and 2<=a<=b<=15):
        raise ValueError("Check the coordinates and zoom range (2–15)")
    if p.get('qb'):
        import vectors
        vectors.validate((w,s,e,n))
    groups=[]
    counts=dict(sat=0,dem=0,qb=0)
    for layer,levels in [('sat',range(a,b+1)),('dem',[8,11]),('qb',range(7,15))]:
        if not p.get(layer): continue
        for z in levels:
            u=360/(1<<z)
            xs=range(math.floor((w+180)/u),math.ceil((e+180)/u))
            ys=range(math.floor((s+90)/u),math.ceil((n+90)/u))
            counts[layer]+=len(xs)*len(ys)
            groups.append((layer,z,xs,ys))
    if not sum(counts.values()): raise ValueError("Select at least one layer")
    return counts,((l,z,x,y) for l,z,xs,ys in groups for y in ys for x in xs)

def names(t):
    l,z,x,y=t
    k=(1<<(2*z)) | (y<<z) | x
    if l=='qb':
        import vectors
        return vectors.paths(z,x,y,k)
    if l == "kartverket_topo":
        raise ValueError("Use local_tile for Kartverket live display")
    sat=l=='sat'
    root,ext,suffix=('sat-cache/esri','jpg','s') if sat else ('dem-cache/terrarium','zem','d')
    return (f'{root}/{z}/{x}_{y}.{ext}',
            f'cities/diskcache/{k&15:x}/{(k>>4)&15:x}/{k:x}_{suffix}.cdt')

def save(path,data):
    path.parent.mkdir(parents=True,exist_ok=True)
    tmp=path.with_suffix('.part')
    tmp.write_bytes(data)
    tmp.replace(path)

def seconds(name, default):
    value = float(os.getenv(name, default))
    if not math.isfinite(value) or value <= 0:
        raise ValueError(name + ' must be positive and finite')
    return value


class Provider:
    """One monotonic request gate shared by both worker threads."""
    def __init__(self, interval):
        self.interval = interval
        self.ready = 0.0
        self.lock = threading.Lock()
        self.requests = self.retries = 0
        self.last_status = None

    def open(self, request, retry=False):
        # Count actual attempts, including retries, never queued or canceled waits.
        with self.lock:
            self.requests += 1
            self.retries += int(retry)
        try:
            response = urllib.request.urlopen(request, timeout=18)
        except urllib.error.HTTPError as exc:
            with self.lock:
                self.last_status = exc.code
            raise
        with self.lock:
            self.last_status = getattr(response, 'status', None)
        return response

    def snapshot(self, deadline=0.0):
        with self.lock:
            remaining = max(self.ready, deadline) - time.monotonic()
            return dict(requests=self.requests, retries=self.retries,
                        last_status=self.last_status,
                        cooldown_seconds=round(max(0.0, remaining), 3))

    def acquire(self, check):
        while True:
            check()
            if safety.panic():
                raise safety.Blocked('Stopped by Panic Mode')
            with self.lock:
                now = time.monotonic()
                remaining = self.ready - now
                if remaining <= 0:
                    self.ready = now + self.interval
                    return
            time.sleep(min(remaining, 0.05))

    def defer(self, delay):
        with self.lock:
            self.ready = max(self.ready, time.monotonic() + delay)


providers = {
    'esri': Provider(seconds('PACKER_ESRI_MIN_INTERVAL', .22)),
    'aws': Provider(seconds('PACKER_AWS_MIN_INTERVAL', .22)),
    'kartverket_topo': Provider(1.0),
}


def provider_stats(topo_deadline=0.0):
    """Use the preview endpoint's existing deadline for Kartverket."""
    return {key: gate.snapshot(topo_deadline if key == 'kartverket_topo' else 0.0)
            for key, gate in providers.items()}


retry_base = seconds('PACKER_RETRY_BASE_SECONDS', 1)
retry_cap = seconds('PACKER_RETRY_CAP_SECONDS', 30)
max_retries = int(os.getenv('PACKER_MAX_RETRIES', '3'))
if not 0 <= max_retries <= 10:
    raise ValueError('PACKER_MAX_RETRIES must be between 0 and 10')


def retry_delay(attempt, header):
    delay = retry_base * (2 ** attempt)
    if header:
        value = header.strip()
        try:
            if value.isascii() and value.isdigit():
                delay = float(value)
            else:
                delay = parsedate_to_datetime(value).timestamp() - time.time()
        except (TypeError, ValueError, OverflowError, OSError):
            pass
    return max(0.0, min(delay, retry_cap))


def fetch(url, fmt, check, provider):
    gate = providers[provider]
    req = urllib.request.Request(url, headers={'User-Agent':'S60reMaps/1.0'})
    for attempt in range(max_retries + 1):
        gate.acquire(check)
        try:
            with gate.open(req, retry=attempt > 0) as r:
                data = r.read(2097152)
        except urllib.error.HTTPError as exc:
            with exc:
                if exc.code not in (429, 503):
                    raise
                gate.defer(retry_delay(attempt, exc.headers.get('Retry-After')))
                if attempt == max_retries:
                    raise
            continue
        except (OSError, IncompleteRead):
            if attempt == max_retries:
                raise
            gate.defer(retry_delay(attempt, None))
            continue
        check()
        with Image.open(io.BytesIO(data)) as im:
            if im.size != (256,256) or im.format != fmt:
                raise ValueError('Unexpected image format')
            im.load()
        return data


def terrain(z,x,y,check):
    def cached_png(level,tx,ty):
        f=Path(f'cache/png/{level}/{tx}_{ty}.png')
        with locks[hash(f)%64]:
            check()
            if not f.exists():
                url=f'https://s3.amazonaws.com/elevation-tiles-prod/terrarium/{level}/{tx}/{ty}.png'
                data=fetch(url,'PNG',check,'aws')
                check()
                save(f,data)
            return f.read_bytes()

    return encode_zem(z,x,y,cached_png,check)


def build(t,check=lambda:None):
    check()
    l,z,x,y=t
    path=Path('cache')/names(t)[0]
    if path.exists(): return True
    if l=='qb':
        import vectors
        data=vectors.render(z,x,y)
    elif l=='sat':
        u=360/(1<<z)
        bbox=','.join(map(str,(x*u-180,y*u-90,(x+1)*u-180,(y+1)*u-90)))
        data=fetch('https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/export?bbox='+bbox+'&bboxSR=4326&imageSR=4326&size=256,256&format=jpg&f=image','JPEG',check,'esri')
    else: data=terrain(z,x,y,check)
    save(path,data)
    return False
