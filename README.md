# S60reMaps

Open-source global map gateway and on-the-fly Smart2Go (`.cdt`) tile generator for **unmodified Nokia Ovi Maps 3.04.278** (tested on physical Nokia C5-00) and **experimental Nokia Maps 3.08** (Symbian Anna/Belle, tested on physical Nokia E6-00).

No proprietary Nokia map data, binaries, keys, or certificates are included in this repository. Map data is generated on the fly from [OpenFreeMap](https://openfreemap.org/) vector tiles (with Overpass API fallback), satellite imagery, and Terrarium elevation data.

## Features

- **Global vector maps (`/qb`, `z=2..14`)** generated on the fly via `region_packer/qb_ofm.py`:
  - `z=2` (`sel=0`), `z=4` (`sel=4, 5`), `z=6` (`sel=10, 11`): ocean/coastline raster overviews & city labels
  - `z=7` (`sel=15, 20`): coastline JPEG + water polygons
  - `z=8` (`sel=21, 78, 79`): highways, major cities, land/island outlines
  - `z=10` (`sel=25, 35/36/37, 65`): water, motorways/primary/secondary roads, city labels
  - `z=12` (`sel=32, 42`): water polygons, coarse place labels
  - `z=13` (`sel=48, 52, 53` + bundled `4×z=14` roads + `sel=66` buildings): street names, water, green parks/forests, roads, and buildings
- **Satellite imagery (`/sat/`, `z=2..19`)** and **terrain DEM (`/dem/`, `z=8/11`)**
- **Routing (`/rt`)** via Valhalla primary / OSRM fallback
- **SUPL / A-GPS relay (`supl-relay/relay.py`, port `7275`)** — TLS 1.0 → TLS 1.2/1.3 translation bridge to `supl.google.com:7275`. **Required on physical phones for A-GPS:** Nokia's SUPL server is defunct and legacy S60 devices fail direct TLS handshakes with Google. (Satellite-only GPS can still lock outdoors without it, but much more slowly.)
- **Standalone offline export** via `region_packer/pack_global_cdt.py` (produces a `map.zip` you can inspect or sideload into `diskcache`)
- **2G-friendly queue & speculative prefetch** between the gateway and worker

## Architecture

```text
Nokia C5-00 (Ovi Maps 3.04, unmodified)
        │  HTTP proxy (:18091)
        ▼
ovimaps-gateway (gateway/proxy.py)
   ├── /qb   ──► local cache ──► s60remaps-staging (127.0.0.1:18092)
   ├── /sat/ ──► s60remaps-staging (direct fallback)
   ├── /dem/ ──► s60remaps-staging (direct fallback)
   └── /rt   ──► Valhalla / OSRM
                                    │
                                    ▼  pinned HTTPS (:443) + HMAC-SHA256
                         s60remaps-staging-worker (region_packer/staging_worker.py)
                                    │
                                    ▼
                         qb_ofm.py (OpenFreeMap MVT) / qb_overpass.py (fallback)
```

## Quick Start

For a full step-by-step copy-paste guide (both **single-server 1-command installer** and **split VPS + worker PC**), see **[docs/SETUP.md](docs/SETUP.md)**.

### 1. Single-Server Install (Ubuntu/Debian)
```bash
sudo bash deploy/install.sh --origin https://<YOUR_PUBLIC_IP_OR_DOMAIN>
```

### 2. Prerequisites (Manual / Split Setup)
- **Gateway host (Linux VPS):** Python 3.10+ (stdlib only for `staging_server.py`).
- **Worker host (Linux/PC):** Python 3.10+, `shapely`, and `Pillow` (`PIL`).
- TLS certificate for the staging endpoint (self-signed with SAN IP/domain works with `--ca-file`) and shared HMAC worker secret JSON.

### 2. Configure Gateway & Staging Server
Copy the templates from `deploy/`:
- `deploy/ovimaps-gateway.env.example` → `/etc/ovimaps-gateway.env`
- `deploy/ovimaps-gateway.service` → `/etc/systemd/system/ovimaps-gateway.service`
- `deploy/s60remaps-staging.service` → `/etc/systemd/system/s60remaps-staging.service`

Generate a TLS cert and HMAC worker key outside this repository (e.g. `/etc/s60remaps-staging/`), set `chmod 600` on secrets, open TCP `443` (staging worker uplink) and your chosen gateway proxy port (default `18091`), then enable & start both services:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now s60remaps-staging ovimaps-gateway
```

### 3. Configure Worker
Copy `deploy/s60remaps-staging-worker.service` to `~/.config/systemd/user/` (or run directly):

```bash
python3 -u region_packer/staging_worker.py \
  --origin https://your-server.example \
  --secret-file ~/.config/s60remaps-staging/worker.json \
  --ca-file ~/.config/s60remaps-staging/ca.pem \
  --poll-interval 0.5
```

### 4. Standalone Offline Region Export
To generate a local `map.zip` around any coordinate without running the staging server:

```bash
python3 region_packer/pack_global_cdt.py 11.576 48.137 Munich_C5 --radius 2
```

### 5. Phone Configuration (Nokia C5-00 / Ovi Maps 3.04)
Set the HTTP proxy in your S60 Access Point settings to your gateway host and port (`18091`). No client modifications or custom certificates are required on the phone for map tiles.

> **Positioning (A-GPS) note:** Pure satellite-only GPS can still work outdoors without SUPL, but takes much longer to get a fix. For working **Assisted GPS (A-GPS)** on a physical Nokia C5-00, you need the SUPL relay in `supl-relay/relay.py` (port `7275`) and its `ca.crt` installed on the phone (Nokia's SUPL server is long gone, and `supl.google.com:7275` cannot be reached directly over legacy S60 TLS). See **[docs/SETUP.md](docs/SETUP.md#optional-supl--a-gps-relay-fast-gps-fix-on-port-7275)** for setup instructions.

## Important Protocol Notes
- **Do not enable HTTP `Content-Encoding: gzip` on `/qb` responses.** Verified on physical Nokia C5-00 that Ovi Maps 3.04 (`smart2go 4.0 3gpp-gba`) does not decompress gzipped `/qb` payloads and fails to render roads on affected tiles.
- See [docs/CDT_SELECTORS.md](docs/CDT_SELECTORS.md) for the verified selector layout across `z=2..14`.

## Security & Secrets
Never commit `*.pem`, `*.key`, `keys.json`, `worker.json`, `.env`, `.sqlite3`, `.cdt`, or `.jsonl` logs. All are excluded by `.gitignore`.

## License
MIT — see [LICENSE](LICENSE). Map data © OpenStreetMap contributors / OpenFreeMap.
