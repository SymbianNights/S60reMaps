"""Global vector export for Region Packer. Run from its directory."""
import argparse,hashlib,json,sqlite3,zipfile,time,os
from pathlib import Path
import qb_ofm as m
import shapely as sh
def render(z,x,y):
 try:return m.build_tile(z,x,y)
 except sh.errors.GEOSException:
  if z!=7:raise
  # Retry with fixed precision only in the overview polygon intersection.
  import inspect
  prev=m.qbo._shape_payload
  code=inspect.getsource(prev).replace('p.intersection(side)','sh.intersection(sh.make_valid(p),side,grid_size=0.001)')
  scope=vars(m.qbo).copy()
  exec(code,scope)
  m.qbo._shape_payload=scope['_shape_payload']
  try:return m.build_tile(z,x,y)
  finally:m.qbo._shape_payload=prev
def key(z,x,y):return (1<<(2*z))|(y<<z)|x
def dest(k):return f'cities/diskcache/{k&15:x}/{(k>>4)&15:x}/{k:x}.cdt'
def run(lon,lat,r,root):
 assert -180<=lon<180 and -80<lat<80 and 0<=r<=5
 x0=int((lon+180)*8192/360);y0=int((lat+90)*8192/360)
 assert r<=x0<8192-r and r<=y0<4096-r
 version=hashlib.sha256(Path(m.__file__).read_bytes()+Path(m.qbo.__file__).read_bytes()).hexdigest()
 cache=root/'raw'/version[:16];cache.mkdir(exist_ok=True,parents=True)
 cells={(13,x,y) for x in range(x0-r,x0+r+1) for y in range(y0-r,y0+r+1)}
 leaves=set(cells)
 for z in range(12,6,-1):cells.update({(z,x//2,y//2) for a,x,y in cells if a==z+1})
 out={}
 for z,x,y in sorted(cells,reverse=True):
  k=key(z,x,y);f=cache/f'{k:x}.cdt'
  if not f.exists():
   for i in range(3):
    try:
     b,_=render(z,x,y)
     assert len(b)>=2
     f.with_suffix('.tmp').write_bytes(b);os.replace(f.with_suffix('.tmp'),f)
     break
    except Exception:
     if i==2:raise
     time.sleep(2+i)
  b=f.read_bytes()
  if z<13:
   mask=sum(1<<i for i in range(4) if (z+1,2*x+i%2,2*y+i//2) in cells)
   assert mask and b[0]<16
   b=bytes([mask])+bytes(4*bin(mask).count('1'))+b[1+4*bin(b[0]).count('1'):]
  out[k]=b
  print(hex(k),len(b),flush=True)
 db=root/'tiles.tmp'
 if db.exists():raise RuntimeError('unfinished database')
 bbox=[(x0-r)*360/8192-180,(y0-r)*360/8192-90,(x0+r+1)*360/8192-180,(y0+r+1)*360/8192-90]
 info=dict(format='S60reMaps CDT v3',version=version,bbox=json.dumps(bbox),source='OpenFreeMap',attribution='OpenStreetMap contributors, ODbL 1.0 https://www.openstreetmap.org/copyright | OpenFreeMap | OpenMapTiles')
 conn=sqlite3.connect(db)
 conn.executescript('CREATE TABLE tiles(key INTEGER PRIMARY KEY,z INTEGER,x INTEGER,y INTEGER,cdt BLOB NOT NULL); CREATE TABLE metadata(name TEXT PRIMARY KEY,value TEXT);')
 conn.executemany('INSERT INTO metadata VALUES(?,?)',info.items())
 with zipfile.ZipFile(root/'map.tmp','w',zipfile.ZIP_DEFLATED) as a:
  for z,x,y in sorted(cells):
   k=key(z,x,y);b=out[k]
   if z>7:assert out[key(z-1,x//2,y//2)][0] & (1<<((x&1)+2*(y&1)))
   conn.execute('INSERT INTO tiles VALUES(?,?,?,?,?)',(k,z,x,y,b))
   a.writestr(dest(k),b)
  a.writestr('OSM-CREDITS.txt',info['attribution'])
 conn.commit()
 assert conn.execute('pragma integrity_check').fetchone()[0]=='ok'
 with zipfile.ZipFile(root/'map.tmp') as a:
  assert a.testzip() is None
  for k,b in conn.execute('select key,cdt from tiles'):assert a.read(dest(k))==out[k]==b
 conn.close()
 os.replace(db,root/'tiles.sqlite3');os.replace(root/'map.tmp',root/'map.zip')
 print('OK',len(out),bbox,sum(map(len,out.values())),(root/'map.zip').stat().st_size)
if __name__=='__main__':
 a=argparse.ArgumentParser()
 a.add_argument('lon',type=float);a.add_argument('lat',type=float);a.add_argument('output',type=Path);a.add_argument('--radius',type=int,default=1)
 o=a.parse_args()
 if any((o.output/f).exists() for f in ['tiles.sqlite3','map.zip']):a.error('choose a fresh output directory')
 run(o.lon,o.lat,o.radius,o.output)
