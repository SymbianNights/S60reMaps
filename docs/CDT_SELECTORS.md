# Smart2Go `.cdt` Selector Reference (`z=2..14`)

Verified against physical Nokia C5-00 (Ovi Maps 3.04.278) and clean-room analysis.

| Zoom | Selectors Produced by `qb_ofm.py` | Purpose |
|---:|---|---|
| `z=2` | `sel=0` | Global `256×256` ocean/land JPEG (`fixed(w,12)+fixed(h,12)+gamma_lsb(len)+align+jpg`) |
| `z=4` | `sel=4`, `sel=5` | City labels (`sel=4`) + `256×256` ocean/land JPEG (`sel=5`) |
| `z=6` | `sel=10`, `sel=11` | City labels (`sel=10`, `dx>>1, dy>>1` shift-18 units) + `256×256` ocean/land JPEG (`sel=11`) |
| `z=7` | `sel=15`, `sel=20` | Coastline JPEG (`sel=15`) + water polygons (`sel=20`, `leading=True`, no per-poly flag) |
| `z=8` | `sel=21`, `sel=78`, `sel=79` | Motorway/trunk highways (`sel=21`), major cities (`sel=78`), land/island outlines (`sel=79`) |
| `z=9` | *(empty `18 B` parent)* | Routing container (`mask=0x0F`, 4 zero offsets, `0x00`) |
| `z=10` | `sel=25`, `sel=35/36/37`, `sel=65` | Water (`sel=25`), highways (`35/36/37`), city labels (`sel=65`) |
| `z=11` | *(empty `18 B` parent)* | Routing container (`mask=0x0F`, 4 zero offsets, `0x00`) |
| `z=12` | `sel=32`, `sel=42` | Coarse place labels (`sel=32`), water polygons (`sel=42`) |
| `z=13` | `sel=48`, `sel=52`, `sel=53` + `4×z=14` | Street names (`sel=48`), water (`sel=52`), green parks/woods (`sel=53`, **per-poly `fl=1`**, `k0=10, k1=4`), embedded `z=14` roads + `sel=66` buildings (`fl=0`) |
| `z=14` | `sel=56..60`, `sel=63`, `sel=66` | Road segments + style refs + building footprints |

## Key Encoding Details

- **`sel=79` (Land/Island Outlines, `z=8`):**
  `fixed(mask, 16)` → `gamma_lsb(sub_bit_len)` per set bit → `fixed(kf=11, 5) + fixed(kd=3, 5)` → back-to-back subtiles (no inter-subtile byte alignment): `gamma_lsb(n_items)`, then per item `fixed(A, 24) + fixed(B, 24) + gamma_lsb(n_pts) + signed_rice`.
- **`sel=53` (Parks/Green Areas, `z=13`):**
  Same 4×4 subtile polygon layout as `sel=52` / `sel=66`, **except** each polygon is prefixed by a 1-bit flag **`1`** (`flag_bit=1`), with `k_first=10, k_delta=4`, `leading=False`.
- **`sel=10` (City Labels, `z=6`):**
  Uses 256 units per tile instead of 512 — apply signed `dx >> 1, dy >> 1` after filtering.
- **OpenFreeMap MVT polygon winding:**
  After y-flip from MVT pixel space to WGS84 lon/lat, signed area `< 0` is outer ring and `> 0` is hole ring.
- **HTTP compression:**
  Ovi Maps 3.04 (`smart2go 4.0 3gpp-gba`) does **not** decode `Content-Encoding: gzip` on `/qb` responses. Serve raw `.cdt` bytes.
