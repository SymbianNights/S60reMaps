# S60reMaps Setup Guide

Complete step-by-step instructions to get **S60reMaps** running on your own server for an unmodified **Nokia C5-00 / Ovi Maps 3.04.278** phone.

> **Tip for beginners (and LLMs):** Option A (**Single Server**) is the easiest way to test everything. You only need one small Ubuntu/Debian VPS (e.g. 1 vCPU, 1 GB RAM) with a public IP.

---

## Option A: Single-Server Quick Setup (Recommended)

Run the included installer on a fresh Ubuntu/Debian server:

```bash
git clone https://github.com/SymbianNights/S60reMaps.git
cd S60reMaps
sudo bash deploy/install.sh --origin https://<YOUR_PUBLIC_IP_OR_DOMAIN>
```

Preview every action without making changes first:

```bash
sudo bash deploy/install.sh --origin https://<YOUR_PUBLIC_IP_OR_DOMAIN> --dry-run
```

The script will:
1. Install `python3`, `python3-shapely`, `python3-pil`, and `openssl`.
2. Create the `ovimaps` system user and runtime directories (`/opt/ovimaps-gateway`, `/opt/s60remaps-staging`, `/var/lib/s60remaps-staging`, `/var/lib/ovimaps-gateway/qb-global-cache`).
3. Generate a self-signed TLS certificate (`/etc/s60remaps-staging/cert.pem`, `key.pem`) with the matching `SAN` for your IP or domain.
4. Generate a random 32-byte HMAC secret and write `/etc/s60remaps-staging/keys.json` and `/etc/s60remaps-staging/worker.json` (`chmod 600`).
5. Install and start three systemd services:
   - `s60remaps-staging.service` (`:443` HTTPS uplink + `127.0.0.1:18092` loopback admin)
   - `s60remaps-staging-worker.service` (builds `.cdt` tiles on the fly from OpenFreeMap / Overpass)
   - `ovimaps-gateway.service` (`:18091` HTTP proxy for the phone)

### Open Firewall Ports
Allow TCP **`18091`** (HTTP proxy from your phone) on your VPS firewall / cloud security group.
*(In single-server mode you do not even need to expose TCP `443` externally — only open `443` if you run the worker on a separate machine. The proxy has no built-in authentication, so restrict access to `18091` with your firewall if possible.)*

> **Disk space requirement:** Keep at least **5 GB free disk** on the worker host (`PACKER_MIN_FREE_GB=5` in `packer_guard.py`), otherwise tile generation pauses automatically to protect the disk.

---

## Option B: Manual / Split Setup (VPS + Home Worker PC)

Use this if you want a low-RAM cloud VPS for the gateway + staging server and a separate Linux PC for tile generation.

### 1. Generate TLS Certificate & HMAC Keys (on the VPS)
```bash
sudo mkdir -p /etc/s60remaps-staging /var/lib/s60remaps-staging /var/lib/ovimaps-gateway/qb-global-cache
sudo useradd --system --home /nonexistent --shell /usr/sbin/nologin ovimaps || true

# Self-signed TLS cert (replace IP:203.0.113.10 with your IP, or DNS:maps.example.com)
sudo openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
  -keyout /etc/s60remaps-staging/key.pem \
  -out /etc/s60remaps-staging/cert.pem \
  -subj "/CN=s60remaps" \
  -addext "subjectAltName=IP:203.0.113.10"

# Random 32-byte (64 hex chars) shared HMAC secret
SECRET=$(openssl rand -hex 32)
printf '{"worker-1": "%s"}\n' "$SECRET" | sudo tee /etc/s60remaps-staging/keys.json > /dev/null
printf '{"key_id": "worker-1", "secret": "%s"}\n' "$SECRET" | sudo tee /etc/s60remaps-staging/worker.json > /dev/null

sudo chown -R ovimaps:ovimaps /etc/s60remaps-staging /var/lib/s60remaps-staging /var/lib/ovimaps-gateway
sudo chmod 600 /etc/s60remaps-staging/key.pem /etc/s60remaps-staging/keys.json /etc/s60remaps-staging/worker.json
```

### 2. Copy Code & Start Server Services (on the VPS)
```bash
sudo mkdir -p /opt/ovimaps-gateway/gateway /opt/s60remaps-staging
sudo cp gateway/proxy.py /opt/ovimaps-gateway/gateway/proxy.py
sudo cp region_packer/staging_server.py /opt/s60remaps-staging/staging_server.py
sudo cp deploy/ovimaps-gateway.env.example /etc/ovimaps-gateway.env
sudo cp deploy/ovimaps-gateway.service /etc/systemd/system/
sudo cp deploy/s60remaps-staging.service /etc/systemd/system/
```
Edit `/etc/systemd/system/s60remaps-staging.service` and replace `https://your-server.example` with your exact `--origin` (must match the worker's `--origin` and the cert's `SAN`!).

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now s60remaps-staging ovimaps-gateway
```
Open TCP **`443`** (for the worker) and TCP **`18091`** (for the phone) in your firewall / cloud security list.

### 3. Start the Worker (on your Linux Worker PC)
Install dependencies:
```bash
sudo apt-get update
sudo apt-get install -y python3 python3-shapely python3-pil
```
Copy `cert.pem` (renamed to `ca.pem`) and `worker.json` securely from the VPS into `~/.config/s60remaps-staging/` (`chmod 600 worker.json`), then run:
```bash
python3 -u region_packer/staging_worker.py \
  --origin https://203.0.113.10 \
  --secret-file ~/.config/s60remaps-staging/worker.json \
  --ca-file ~/.config/s60remaps-staging/ca.pem \
  --poll-interval 0.5
```
For background operation, copy `deploy/s60remaps-staging-worker.service` to `~/.config/systemd/user/`, update `--origin`, and run `systemctl --user enable --now s60remaps-staging-worker.service`.

---

## Phone Setup (Nokia C5-00 / Ovi Maps 3.04)

1. Open **Settings → Connectivity → Destinations → Internet** and select your Access Point (mobile data or Wi-Fi).
2. Open **Options → Advanced settings**:
   - **Proxy server address:** `<YOUR_VPS_PUBLIC_IP_OR_DOMAIN>`
   - **Proxy port number:** `18091`
3. Open **Ovi Maps** (keep it set to **Online**).
   - No custom certificates, hacking, or client patches are needed on the phone.

---

## Optional: SUPL / A-GPS Relay (Fast GPS Fix on Port 7275)

Nokia's original SUPL server (`supl.nokia.com`) is shut down, and legacy Symbian S60 devices like the Nokia C5-00 cannot connect directly to `supl.google.com:7275` due to outdated TLS/root certificates.

`supl-relay/relay.py` runs a minimal **TLS 1.0 → TLS 1.2/1.3 translation bridge** on TCP **`7275`** using your own CA certificate installed once on the phone, relaying A-GPS requests securely to `supl.google.com:7275` over modern TLS.

### 1. Generate CA + Server Certificate (on the VPS)
Replace `203.0.113.10` with your VPS public IP (or use `DNS:your.domain.example`):

```bash
sudo mkdir -p /opt/s60remaps-supl /etc/s60remaps-supl

# Private CA (install ca.crt on the phone, NEVER share ca.key!)
sudo openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
  -keyout /etc/s60remaps-supl/ca.key \
  -out /etc/s60remaps-supl/ca.crt \
  -subj "/CN=S60reMaps SUPL CA"

# Server certificate signed by your CA
sudo openssl req -newkey rsa:2048 -nodes \
  -keyout /etc/s60remaps-supl/server.key \
  -out /tmp/supl-server.csr \
  -subj "/CN=203.0.113.10"

printf "subjectAltName=IP:203.0.113.10\n" | sudo tee /tmp/supl-ext.cnf > /dev/null
sudo openssl x509 -req -in /tmp/supl-server.csr \
  -CA /etc/s60remaps-supl/ca.crt -CAkey /etc/s60remaps-supl/ca.key -CAcreateserial \
  -out /etc/s60remaps-supl/server.crt -days 3650 \
  -extfile /tmp/supl-ext.cnf
rm -f /tmp/supl-server.csr /tmp/supl-ext.cnf

sudo chmod 600 /etc/s60remaps-supl/ca.key /etc/s60remaps-supl/server.key
```
> **Security tip:** After signing `server.crt`, copy `ca.crt` to your phone and **move `ca.key` off the VPS** (or delete it if you don't need to re-sign). Anyone with `ca.key` could issue certificates your phone trusts.

### 2. Install and Start the Relay Service
```bash
sudo cp supl-relay/relay.py /opt/s60remaps-supl/relay.py
sudo cp deploy/supl-relay.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now supl-relay
```
Open TCP **`7275`** in your VPS firewall / cloud security group.

### 3. Configure the Phone (Nokia C5-00)
1. Copy **`/etc/s60remaps-supl/ca.crt`** (never `ca.key` or `server.key`) to the phone and open it to install it as a trusted authority certificate.
   - *Symbian Anna/Belle (e.g. Nokia E6 / Maps 3.08):* If the phone opens `.crt` as a text file, convert it to binary **DER** format first:
     ```bash
     openssl x509 -in /etc/s60remaps-supl/ca.crt -outform DER -out ca.cer
     ```
2. Open **Settings → General → Positioning → Positioning server**:
   - **Access point:** your mobile data / Internet access point
   - **Server address:** `<YOUR_VPS_PUBLIC_IP_OR_DOMAIN>` (port `7275` is used automatically by S60)
3. Ensure **Assisted GPS** is enabled under **Positioning methods**.

> **Note:** OpenSSL 3.x requires `@SECLEVEL=0` (already set in `relay.py`) to accept TLS 1.0 from S60. Keep the relay on a dedicated port `7275`; it uses only Python stdlib (`asyncio` + `ssl`) and ~32 MB RAM.

---

## Quick Verification (Smoke Test)

On the VPS, verify all services are active and test one `/qb` request (`z=10` tile) through the proxy:

```bash
systemctl is-active s60remaps-staging ovimaps-gateway

python3 -c "
import urllib.request
opener = urllib.request.build_opener(urllib.request.ProxyHandler({'http': 'http://127.0.0.1:18091'}))
k = (1 << 20) | (641 << 10) | 525  # z=10 tile
qhex = (b'\x16\x04\x00' + k.to_bytes(4, 'little') + b'\x00\x00\x00').hex()
req = urllib.request.Request(f'http://map.mobile.s2g.gate5.de/qb?{qhex}', headers={'User-Agent': 'smart2go 4.0 smoketest'})
with opener.open(req, timeout=25) as r:
    print('HTTP', r.status, 'bytes:', len(r.read()))
"
```
Expected output: `HTTP 200 bytes: ...` (a few thousand bytes).

---

## Troubleshooting

- **Phone hangs with no map tiles:**
  - Confirm TCP `18091` is open in **both** the VPS firewall (`ufw`/`iptables`) and your cloud provider's security group.
  - Check `journalctl -u ovimaps-gateway -u s60remaps-staging -n 30`.
- **Worker fails TLS or HMAC check:**
  - `--origin` must match **character-for-character** on both `staging_server.py` and `staging_worker.py` (no trailing slash).
  - The server certificate's `SAN` must include the IP/domain in `--origin`.
  - `keys.json` and `worker.json` must share the exact same 64-character hex secret and `key_id`.
- **No roads drawn on a single tile:**
  - Make sure you have **not** enabled HTTP `Content-Encoding: gzip` on `/qb` responses (Ovi Maps 3.04 does not decode gzip on `/qb`).
- **Stale tiles on phone SD card:**
  - Old cached `.cdt` files live under `D:\cities\diskcache\0..f\*.cdt` (safe to clear only the `.cdt` files inside folders `0` through `f`; keep voices, icons, and files outside `0..f`).
