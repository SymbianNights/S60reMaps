"""Build native Ovi polygon records from indexed OSM data."""
from pathlib import Path
import sqlite3,zlib,functools,contextlib
import shapely as sh
from shapely.affinity import affine_transform
from collections import defaultdict
SEA_SHA='472b4a1143791913e4be0845228295dbf705a461b9484a0b52c4b97798735080'

def db(name):
    return contextlib.closing(sqlite3.connect('file:sources/'+name+'.sqlite3?mode=ro',uri=True))

@functools.lru_cache(maxsize=3)
def sea(id):
    with db('sea') as c:
        raw=c.execute('select wkb from water_polys where id=?',(id,)).fetchone()[0]
    return sh.from_wkb(zlib.decompress(raw))

def parts(g):
    if g.is_empty:return
    if g.geom_type=='Polygon':
        yield g
    elif hasattr(g,'geoms'):
        for p in g.geoms:yield from parts(p)

def simple(p,level=0):
    if not p.interiors:
        yield p
        return
    if level>20:
        yield from parts(sh.constrained_delaunay_triangles(p))
        return
    holes=sorted(r.bounds for r in p.interiors)
    a,b,c,d=holes[len(holes)//2]
    x=(a+c)/2
    for side in (sh.box(-4100,-4100,x,4100),sh.box(x,-4100,4100,4100)):
        for q in parts(p.intersection(side)):yield from simple(q,level+1)

def geometries(z,x,y,building):
    span=360/(1<<z)
    west=x*span-180
    south=y*span-90
    bounds=(west,south,west+span,south+span)
    query=(west,west+span,south,south+span)
    if not building:
        with db('sea') as c:
            for id, in c.execute('select id from water_polys where lon1>=? and lon0<=? and lat1>=? and lat0<=? order by id',query):
                yield sea(id)
    with db('shapes') as c:
        for raw, in c.execute('select wkb from bounds b join shapes s on b.id=s.id where b.x1>=? and b.x0<=? and b.y1>=? and b.y0<=? and s.kind=? order by b.id',query+('building' if building else 'water',)):
            yield sh.from_wkb(raw)

@functools.lru_cache(maxsize=128)
def payload(z,x,y):
    import qb_encoder as enc
    building=z==14
    span=360/(1<<z)
    u=8192/span
    w=x*span-180
    s=y*span-90
    minimum={10:300,12:130,13:90,14:300}[z]
    tolerance={10:14,12:8,13:6,14:6}[z]
    groups=defaultdict(list)
    for geom in geometries(z,x,y,building):
        g=sh.clip_by_rect(geom,w,s,w+span,s+span)
        if g.is_empty:continue
        if not g.is_valid:g=sh.make_valid(g)
        for part in parts(g):
            if part.area*u*u<minimum:continue
            p=affine_transform(part,[u,0,0,u,-w*u-4096,-s*u-4096])
            p=p.simplify(tolerance,preserve_topology=True)
            x0,y0,x1,y1=p.bounds
            def cell(v):return max(0,min(3,int((v+4096)//2048)))
            for sy in range(cell(y0),cell(y1)+1):
                for sx in range(cell(x0),cell(x1)+1):
                    left,bottom=sx*2048-4096,sy*2048-4096
                    piece=p if x0>=left and x1<=left+2048 and y0>=bottom and y1<=bottom+2048 else p.intersection(sh.box(left,bottom,left+2048,bottom+2048))
                    for section in parts(piece):
                        for q in simple(section):
                            if q.area<minimum:continue
                            tol=tolerance
                            while len(q.exterior.coords)>161 and tol<512:
                                tol*=1.6
                                q=q.simplify(tol,preserve_topology=True)
                            pts=[]
                            for a,b in list(q.exterior.coords)[:-1]:
                                v=(max(-4096,min(4095,round(a))),max(-4096,min(4095,round(b))))
                                if not pts or pts[-1]!=v:pts.append(v)
                            if len(pts)>1 and pts[-1]==pts[0]:pts.pop()
                            if len(pts)<3:continue
                            area=sum(a*d-b*c for (a,b),(c,d) in zip(pts,pts[1:]+pts[:1]))
                            if not area:continue
                            if area<0:pts.reverse()
                            groups[sx+4*sy].append((abs(area),pts))
    limit=80 if building else 180
    polys={i:[p for _,p in sorted(g,reverse=True)[:limit]] for i,g in groups.items()}
    return enc.encode_polygons(polys,k_delta=4 if building else 5,flagged=building,leading=z in (10,12))
