"""Local Smart2Go v3 road packages. No production upload path."""
from pathlib import Path
import sqlite3,json,hashlib,functools
import qb_encoder as enc
import map_shapes

@functools.lru_cache(maxsize=1)
def source():
    if not enc.DB_PATH.exists():raise ValueError('Regional road index is missing')
    with sqlite3.connect(f'file:{enc.DB_PATH}?mode=ro',uri=True) as db:
        filename,sha=db.execute('SELECT filename,sha FROM source').fetchone()
    with map_shapes.db('shapes') as db:
        if db.execute('select sha from source').fetchone()[0]!=sha:raise ValueError('Shape index snapshot mismatch')
    version=hashlib.sha256((sha+map_shapes.SEA_SHA+Path(map_shapes.__file__).read_text()+Path(enc.__file__).read_text()+Path(__file__).read_text()).encode()).hexdigest()[:16]
    return filename,sha,version

@functools.lru_cache(maxsize=1)
def polygon():
    return [tuple(map(float,l.split())) for l in Path('sources/vestlandet.poly').read_text().splitlines() if len(l.split())==2]

def validate(box):
    source()
    w,s,e,n=box
    ring=polygon()
    for x,y in ((w,s),(w,n),(e,s),(e,n),((w+e)/2,(s+n)/2)):
        inside=False
        for (a,b),(c,d) in zip(ring,ring[1:]+ring[:1]):
            if (b>y)!=(d>y) and x<(c-a)*(y-b)/(d-b)+a:inside=not inside
        if not inside: raise ValueError('Select an area within the Western Norway extract.')

def paths(z,x,y,k):
    return (f'qb/{source()[2]}/{z}/{k:x}.cdt',f'cities/diskcache/{k&15:x}/{k>>4&15:x}/{k:x}.cdt')

def render(z,x,y):
    if 7<=z<=9:return bytes(2)  # Rebuild the child mask from exported descendants in package().
    if z==14:return enc.build_z14(x,y)[0] or b''
    if z==13:
        data,meta=enc.build_z13(x,y,True,True)
        return data if data[0] or 52 in meta.get('selectors',[]) or enc.map_shapes.payload(13,x,y)[0] else b''
    if z==12:return enc.build_z12_sel42(x,y)[0] or b''
    if z==11:return enc.build_parent_low_zoom(z,x,y)[0] or b''
    if z==10:return enc.build_z10_sel65(x,y)[0] or b''
    raise ValueError('Unsupported vector zoom')

def package(ts,names,archive,dbpath,check,box):
    filename,sha,version=source()
    db=sqlite3.connect(dbpath)
    try:
        db.executescript('PRAGMA journal_mode=OFF; CREATE TABLE tiles(key INTEGER PRIMARY KEY,z INTEGER,x INTEGER,y INTEGER,cdt BLOB NOT NULL); CREATE TABLE metadata(name TEXT PRIMARY KEY,value TEXT);')
        available=set()
        for layer,z,x,y in reversed(ts):
            if layer!='qb':continue
            check()
            src,dst=names((layer,z,x,y))
            data=(Path('cache')/src).read_bytes()
            if not data:continue
            if z<=12:
                mask=sum(1<<i for i in range(4) if (z+1,x*2+i%2,y*2+i//2) in available)
                tail=data[1+4*data[0].bit_count():]
                if not mask and tail==b'\0':continue
                data=bytes([mask])+bytes(4*mask.bit_count())+tail
            k=(1<<(2*z))|(y<<z)|x
            db.execute('INSERT INTO tiles VALUES(?,?,?,?,?)',(k,z,x,y,data))
            archive.writestr(dst,data)
            available.add((z,x,y))
        if any(z>7 and (z-1,x//2,y//2) not in available for z,x,y in available):
            raise ValueError('Missing vector parent')
        if not available:raise ValueError('No vector data found in this area.')
        info=dict(format='S60reMaps CDT v3',sea_sha256=map_shapes.SEA_SHA,version=version,source=filename,sha256=sha,bbox=json.dumps(box),attribution='© OpenStreetMap contributors, ODbL 1.0. https://www.openstreetmap.org/copyright · Geofabrik Western Norway · coastline polygons from osmdata.openstreetmap.de')
        db.executemany('INSERT INTO metadata VALUES(?,?)',info.items())
        db.commit()
        if db.execute('PRAGMA quick_check').fetchone()[0]!='ok':raise ValueError('Invalid tile database')
        archive.writestr('OSM-CREDITS.txt',info['attribution']+'\nSource SHA256 '+sha+'\n')
        return len(available)
    finally:db.close()
