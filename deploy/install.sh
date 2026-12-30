#!/usr/bin/env bash
# Single-server installer for S60reMaps (Ubuntu/Debian).
# Usage: sudo bash deploy/install.sh --origin https://<IP_OR_DOMAIN> [--dry-run]
set -euo pipefail

ORIGIN=""
DRY_RUN=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --origin)
      ORIGIN="${2:-}"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      echo "Usage: sudo bash deploy/install.sh --origin https://<IP_OR_DOMAIN> [--dry-run]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

if [[ -z "$ORIGIN" || ! "$ORIGIN" =~ ^https://[^/]+$ ]]; then
  echo "Error: --origin must look like https://203.0.113.10 or https://maps.example.com (no trailing slash)." >&2
  exit 1
fi

HOST_PART="${ORIGIN#https://}"
HOST_PART="${HOST_PART%%:*}"
if [[ "$HOST_PART" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  SAN="IP:${HOST_PART}"
else
  SAN="DNS:${HOST_PART}"
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

run() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] $*"
  else
    "$@"
  fi
}

if [[ "$DRY_RUN" -eq 0 && "$EUID" -ne 0 ]]; then
  echo "Please run as root (use sudo)." >&2
  exit 1
fi

echo "==> Installing S60reMaps from ${REPO_ROOT} (origin=${ORIGIN}, SAN=${SAN})"

run apt-get update
run apt-get install -y python3 python3-shapely python3-pil openssl

if ! id -u ovimaps >/dev/null 2>&1; then
  run useradd --system --home /nonexistent --shell /usr/sbin/nologin ovimaps
fi

run mkdir -p \
  /opt/ovimaps-gateway/gateway \
  /opt/s60remaps-staging \
  /opt/s60remaps-worker/region_packer \
  /etc/s60remaps-staging \
  /var/lib/s60remaps-staging \
  /var/lib/ovimaps-gateway/qb-global-cache \
  /var/lib/s60remaps-worker/data

run cp "${REPO_ROOT}/gateway/proxy.py" /opt/ovimaps-gateway/gateway/proxy.py
run cp "${REPO_ROOT}/region_packer/staging_server.py" /opt/s60remaps-staging/staging_server.py
run cp "${REPO_ROOT}/region_packer/"*.py /opt/s60remaps-worker/region_packer/

if [[ "$DRY_RUN" -eq 0 ]]; then
  if [[ ! -f /etc/ovimaps-gateway.env ]]; then
    cp "${REPO_ROOT}/deploy/ovimaps-gateway.env.example" /etc/ovimaps-gateway.env
  fi

  if [[ ! -f /etc/s60remaps-staging/cert.pem || ! -f /etc/s60remaps-staging/key.pem ]]; then
    openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
      -keyout /etc/s60remaps-staging/key.pem \
      -out /etc/s60remaps-staging/cert.pem \
      -subj "/CN=${HOST_PART}" \
      -addext "subjectAltName=${SAN}"
  fi

  if [[ ! -f /etc/s60remaps-staging/keys.json || ! -f /etc/s60remaps-staging/worker.json ]]; then
    SECRET="$(openssl rand -hex 32)"
    printf '{"worker-1": "%s"}\n' "$SECRET" > /etc/s60remaps-staging/keys.json
    printf '{"key_id": "worker-1", "secret": "%s"}\n' "$SECRET" > /etc/s60remaps-staging/worker.json
  fi

  chown -R ovimaps:ovimaps \
    /etc/s60remaps-staging \
    /var/lib/s60remaps-staging \
    /var/lib/ovimaps-gateway \
    /var/lib/s60remaps-worker
  chmod 600 \
    /etc/s60remaps-staging/key.pem \
    /etc/s60remaps-staging/keys.json \
    /etc/s60remaps-staging/worker.json

  sed "s|https://your-server.example|${ORIGIN}|g" \
    "${REPO_ROOT}/deploy/s60remaps-staging.service" \
    > /etc/systemd/system/s60remaps-staging.service

  cp "${REPO_ROOT}/deploy/ovimaps-gateway.service" /etc/systemd/system/ovimaps-gateway.service

  cat > /etc/systemd/system/s60remaps-staging-worker.service <<EOF
[Unit]
Description=S60reMaps Staging Worker (OpenFreeMap / Overpass tile builder)
After=network-online.target s60remaps-staging.service

[Service]
Type=simple
User=ovimaps
Group=ovimaps
WorkingDirectory=/opt/s60remaps-worker/region_packer
Environment=LC_ALL=C.UTF-8
Environment=PACKER_PANIC_FILE=/var/lib/s60remaps-worker/data/PANIC
Environment=PACKER_MIN_FREE_GB=5
ExecStart=/usr/bin/python3 -u staging_worker.py \
  --origin ${ORIGIN} \
  --secret-file /etc/s60remaps-staging/worker.json \
  --ca-file /etc/s60remaps-staging/cert.pem \
  --poll-interval 0.5
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  systemctl enable --now s60remaps-staging s60remaps-staging-worker ovimaps-gateway
  systemctl is-active s60remaps-staging s60remaps-staging-worker ovimaps-gateway
  echo "==> Done! Open TCP port 18091 in your firewall and point your phone proxy to ${HOST_PART}:18091"
else
  echo "[dry-run] Would generate TLS cert (SAN=${SAN}), HMAC keys.json/worker.json, install systemd units, and start services."
fi
