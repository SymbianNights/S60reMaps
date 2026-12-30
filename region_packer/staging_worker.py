"""Outbound-only Region Packer staging worker for Dell E7250.

Connects outbound over HTTPS (pinned CA/cert, strict verification, no proxies)
to staging_server.py (/staging/v1/*), executes leased esri/aws/zem jobs using
in-process TileWorker and encode_zem, and commits results atomically.

Leaves local PACKER_ONDEMAND HTTP route untouched/off.
"""
import argparse
import hashlib
import hmac
import http.client
import json
import os
import random
import re
import secrets
import signal
import ssl
import struct
import sys
import threading
import time
from concurrent.futures import CancelledError
from pathlib import Path
from urllib.parse import urlsplit

import packer_guard
import qb_ofm
import qb_overpass
from ondemand_worker import TileWorker, Unavailable
from zem_encoder import encode_zem

ROOT = '/staging/v1/'
JSON_CT = 'application/json'
BIN_CT = 'application/octet-stream'
MIME = {'esri': 'image/jpeg', 'aws': 'image/png', 'zem': BIN_CT, 'qb': BIN_CT}

MAX_SLOTS = 2
POLL_INTERVAL = 0.5
AUTH_CUTOFF_SEC = 10.0
UPLOAD_RESERVE_SEC = 10.0
CONNECT_TIMEOUT = 2.0
REQUEST_TIMEOUT = 5.0
BACKOFF_STEPS = (1.0, 2.0, 4.0, 8.0, 16.0, 30.0)
PROBE_INTERVAL = 60.0
MAX_RESULT_RETRIES = 2


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def json_bytes(obj):
    return json.dumps(obj, separators=(',', ':')).encode('utf-8')


def sign_request(secret, key_id, ts, nonce, origin, path, content_type, body):
    parts = [key_id, str(ts), nonce, 'POST', origin, path, content_type, sha256_hex(body)]
    return hmac.new(secret, '\n'.join(parts).encode('utf-8'), hashlib.sha256).hexdigest()


def frame_result(job_id, lease_token, mime, data):
    meta = {
        'job_id': job_id,
        'lease_token': lease_token,
        'mime': mime,
        'size': len(data),
        'sha256': sha256_hex(data),
    }
    meta_bytes = json_bytes(meta)
    return struct.pack('>I', len(meta_bytes)) + meta_bytes + data


def load_credentials(secret_file):
    obj = json.loads(Path(secret_file).read_text(encoding='utf-8'))
    key_id = obj['key_id']
    hex_secret = obj['secret']
    if not (isinstance(key_id, str) and re.fullmatch(r'[A-Za-z0-9._-]{1,64}', key_id)):
        raise ValueError('Invalid key_id')
    if not (isinstance(hex_secret, str) and re.fullmatch(r'[0-9a-fA-F]{64}', hex_secret)):
        raise ValueError('Secret must be 32 bytes hex')
    return key_id, bytes.fromhex(hex_secret)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, port, ssl_ctx, connect_timeout=CONNECT_TIMEOUT, timeout=REQUEST_TIMEOUT):
        super().__init__(host, port=port, timeout=connect_timeout, context=ssl_ctx)
        self._req_timeout = timeout

    def connect(self):
        super().connect()
        if self.sock is not None:
            self.sock.settimeout(self._req_timeout)


class StagingClient:
    """Strict TLS, no redirects, no proxy discovery, fresh HMAC signature per call."""

    def __init__(self, origin, key_id, secret, ca_file=None, ssl_ctx=None,
                 connect_timeout=CONNECT_TIMEOUT, request_timeout=REQUEST_TIMEOUT,
                 clock=time.time):
        self.origin = origin.rstrip('/')
        parsed = urlsplit(self.origin)
        if parsed.scheme != 'https' or not parsed.hostname or parsed.path or parsed.query:
            raise ValueError('origin must be https://host[:port] with no path')
        self.host = parsed.hostname
        self.port = parsed.port or 443
        self.host_header = f'{self.host}:{self.port}' if parsed.port else self.host
        self.key_id = key_id
        self.secret = secret
        self.connect_timeout = connect_timeout
        self.request_timeout = request_timeout
        self.clock = clock
        if ssl_ctx is not None:
            self.ssl_ctx = ssl_ctx
        else:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.check_hostname = True
            ctx.verify_mode = ssl.CERT_REQUIRED
            if ca_file:
                ctx.load_verify_locations(cafile=ca_file)
            else:
                ctx.load_default_certs()
            self.ssl_ctx = ctx

    def post(self, action, body, content_type=JSON_CT):
        """Returns (status_code, json_obj_or_dict, retry_after_sec)."""
        path = ROOT + action
        ts = str(int(self.clock()))
        nonce = secrets.token_hex(16)
        sig = sign_request(self.secret, self.key_id, ts, nonce, self.origin, path, content_type, body)
        headers = {
            'Host': self.host_header,
            'Content-Type': content_type,
            'Content-Length': str(len(body)),
            'X-Key-Id': self.key_id,
            'X-Time': ts,
            'X-Nonce': nonce,
            'X-Signature': sig,
            'Connection': 'close',
        }
        conn = _PinnedHTTPSConnection(
            self.host, self.port, self.ssl_ctx,
            connect_timeout=self.connect_timeout,
            timeout=self.request_timeout,
        )
        try:
            conn.request('POST', path, body=body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read(16384)
            retry_after = 0.0
            ra = resp.getheader('Retry-After')
            if ra and re.fullmatch(r'[0-9]+', ra.strip()):
                retry_after = min(30.0, float(ra.strip()))
            try:
                data = json.loads(raw.decode('utf-8')) if raw else {}
            except Exception:
                data = {}
            return resp.status, data, retry_after
        finally:
            conn.close()


class _ActiveJob:
    def __init__(self, lease, deadline_mono):
        self.lease = lease
        self.job_id = lease['job_id']
        self.lease_token = lease['lease_token']
        self.deadline_mono = deadline_mono
        self.cancel = threading.Event()
        self.release_reason = None
        self.thread = None


class StagingWorker:
    """Two-slot outbound worker sharing one TileWorker(workers=2)."""

    def __init__(self, client, tile_worker=None, poll_interval=POLL_INTERVAL,
                 auth_cutoff=AUTH_CUTOFF_SEC, max_slots=MAX_SLOTS,
                 upload_reserve=UPLOAD_RESERVE_SEC):
        self.client = client
        self._owns_worker = tile_worker is None
        self.tile_worker = tile_worker if tile_worker is not None else TileWorker(workers=2, depth=32)
        self.poll_interval = poll_interval
        self.auth_cutoff = auth_cutoff
        self.max_slots = max_slots
        self.upload_reserve = upload_reserve

        self.lock = threading.Lock()
        self.poll_session = secrets.token_hex(16)
        self.poll_seq = 0
        self.active = {}  # job_id -> _ActiveJob
        self.stop_event = threading.Event()
        self.fault_event = threading.Event()
        self.fault_reason = ''
        self.last_auth_mono = None
        self.server_paused = False
        self.consecutive_failures = 0
        self.stats = {'polls': 0, 'completed': 0, 'released': 0, 'errors': 0}

    def _local_state(self):
        if self.stop_event.is_set():
            return 'draining'
        st = packer_guard.status()
        if st['panic']:
            return 'panic'
        if st['reason']:
            return 'disk'
        return 'ready'

    def _cancel_all(self, reason):
        with self.lock:
            jobs = list(self.active.values())
            for job in jobs:
                if job.release_reason is None:
                    job.release_reason = reason
                job.cancel.set()

    def _release_best_effort(self, job, reason):
        body = json_bytes({
            'job_id': job.job_id,
            'lease_token': job.lease_token,
            'reason': reason,
        })
        try:
            self.client.post('release', body, JSON_CT)
            with self.lock:
                self.stats['released'] += 1
        except Exception:
            pass

    def _run_job(self, job):
        lease = job.lease
        kind, z, x, y = lease['kind'], lease['z'], lease['x'], lease['y']
        work_deadline = job.deadline_mono - self.upload_reserve

        def check():
            if self.stop_event.is_set() or job.cancel.is_set():
                raise CancelledError()
            if time.monotonic() >= work_deadline:
                raise TimeoutError('lease_work_deadline')
            packer_guard.check()

        try:
            check()
            if kind == 'zem':
                def png_src(tz, tx, ty):
                    check()
                    return self.tile_worker.get(('aws', tz, tx, ty), cancel=job.cancel)
                data = encode_zem(z, x, y, png_src, check=check)
            elif kind == 'qb':
                try:
                    data, _meta = qb_ofm.build_tile(z, x, y)
                except Exception:
                    data, _meta = qb_overpass.build_tile(z, x, y, timeout=20)
            else:
                data = self.tile_worker.get((kind, z, x, y), cancel=job.cancel)
            check()

            # Upload result with up to 2 retries within lease deadline
            body = frame_result(job.job_id, job.lease_token, MIME[kind], data)
            for attempt in range(MAX_RESULT_RETRIES + 1):
                if self.stop_event.is_set() or job.cancel.is_set():
                    self._release_best_effort(job, job.release_reason or 'shutdown')
                    return
                if time.monotonic() >= job.deadline_mono:
                    return
                try:
                    packer_guard.check()
                except packer_guard.Blocked:
                    self._release_best_effort(job, 'panic' if packer_guard.panic() else 'disk')
                    return
                try:
                    code, _resp, _ra = self.client.post('result', body, BIN_CT)
                except Exception:
                    if attempt < MAX_RESULT_RETRIES and time.monotonic() + 1.0 < job.deadline_mono:
                        time.sleep(0.5)
                        continue
                    return
                if code in (200, 201):
                    with self.lock:
                        self.stats['completed'] += 1
                    return
                if code in (401, 403):
                    self._latch_fault(f'result_auth_{code}')
                    return
                if code in (409, 410):
                    # Superseded, replay, paused, or expired lease: discard locally.
                    return
                if attempt < MAX_RESULT_RETRIES and time.monotonic() + 1.0 < job.deadline_mono:
                    time.sleep(0.5)
                    continue
                return
        except CancelledError:
            reason = job.release_reason
            if reason is None:
                reason = 'shutdown' if self.stop_event.is_set() else 'panic'
            self._release_best_effort(job, reason)
        except TimeoutError:
            self._release_best_effort(job, 'timeout')
        except packer_guard.Blocked:
            reason = 'panic' if packer_guard.panic() else 'disk'
            self._release_best_effort(job, reason)
        except ValueError:
            self._release_best_effort(job, 'invalid')
        except (Unavailable, Exception):
            with self.lock:
                self.stats['errors'] += 1
            if not self.stop_event.is_set():
                self._release_best_effort(job, 'provider')
        finally:
            with self.lock:
                self.active.pop(job.job_id, None)

    def _latch_fault(self, reason):
        self.fault_reason = reason
        self.fault_event.set()
        self._cancel_all('shutdown')
        print(f'staging_worker FAULT LATCHED: {reason}', file=sys.stderr, flush=True)

    def poll_once(self):
        """Perform one serialized control poll. Returns sleep delay before next poll."""
        if self.fault_event.is_set() or self.stop_event.is_set():
            return 0.0

        local_state = self._local_state()
        if local_state != 'ready':
            self._cancel_all('panic' if local_state == 'panic' else 'disk')

        with self.lock:
            active_ids = list(self.active.keys())
            free_slots = 0 if (local_state != 'ready' or self.server_paused) else max(0, self.max_slots - len(active_ids))

        if self.last_auth_mono is not None and (time.monotonic() - self.last_auth_mono) > self.auth_cutoff:
            self._cancel_all('timeout')
            free_slots = 0

        self.poll_seq += 1
        body = json_bytes({
            'session': self.poll_session, 'seq': self.poll_seq,
            'free_slots': free_slots,
            'active': active_ids,
            'state': local_state,
        })
        poll_start_mono = time.monotonic()
        try:
            code, resp, retry_after = self.client.post('poll', body, JSON_CT)
        except Exception:
            return self._on_poll_failure(0.0)

        if code in (401, 403):
            self._latch_fault(f'poll_auth_{code}')
            return 0.0
        if code == 409:
            self._latch_fault('poll_replay_409')
            return 0.0
        if code == 429 or code >= 500:
            return self._on_poll_failure(retry_after)
        if code != 200 or not isinstance(resp, dict):
            return self._on_poll_failure(0.0)

        self.consecutive_failures = 0
        self.last_auth_mono = time.monotonic()
        with self.lock:
            self.stats['polls'] += 1
        server_time = int(resp.get('server_time', 0))
        paused = bool(resp.get('paused', False))
        leases = resp.get('leases', [])
        self.server_paused = paused

        if paused:
            self._cancel_all('panic')
            for lease in leases:
                # Never hold a lease while paused.
                tmp = _ActiveJob(lease, poll_start_mono)
                self._release_best_effort(tmp, 'panic')
            return self.poll_interval

        # Re-check local guard right after receiving grants
        if self._local_state() != 'ready':
            reason = 'panic' if packer_guard.panic() else 'disk'
            for lease in leases:
                tmp = _ActiveJob(lease, poll_start_mono)
                self._release_best_effort(tmp, reason)
            return self.poll_interval

        for lease in leases:
            jid = lease.get('job_id')
            expires_at = int(lease.get('expires_at', server_time))
            deadline_mono = poll_start_mono + max(0, expires_at - server_time)
            job = _ActiveJob(lease, deadline_mono)
            with self.lock:
                if jid in self.active or len(self.active) >= self.max_slots:
                    reject = True
                else:
                    self.active[jid] = job
                    reject = False
            if reject:
                self._release_best_effort(job, 'shutdown')
                continue
            t = threading.Thread(target=self._run_job, args=(job,), daemon=True)
            job.thread = t
            t.start()

        return self.poll_interval

    def _on_poll_failure(self, retry_after):
        self.consecutive_failures += 1
        if self.last_auth_mono is not None and (time.monotonic() - self.last_auth_mono) > self.auth_cutoff:
            self._cancel_all('timeout')
        if self.consecutive_failures >= len(BACKOFF_STEPS):
            return max(PROBE_INTERVAL, retry_after)
        base = BACKOFF_STEPS[self.consecutive_failures - 1]
        jitter = random.uniform(0.0, 0.25 * base)
        return max(base + jitter, retry_after)

    def run_forever(self):
        while not self.stop_event.is_set() and not self.fault_event.is_set():
            delay = self.poll_once()
            if delay > 0:
                self.stop_event.wait(delay)
        self.shutdown()

    def shutdown(self, budget_sec=2.0):
        self.stop_event.set()
        self._cancel_all('shutdown')
        deadline = time.monotonic() + budget_sec
        with self.lock:
            threads = [j.thread for j in self.active.values() if j.thread is not None]
        for t in threads:
            remaining = max(0.05, deadline - time.monotonic())
            t.join(timeout=remaining)
        if self._owns_worker:
            self.tile_worker.close(wait=False)


def main(argv=None):
    ap = argparse.ArgumentParser(description='Region Packer outbound staging worker')
    ap.add_argument('--origin', required=True, help='https://host[:port]')
    ap.add_argument('--secret-file', required=True, help='JSON {"key_id": "...", "secret": "<64 hex>"}')
    ap.add_argument('--ca-file', default=None, help='Pinned CA/self-signed cert PEM')
    ap.add_argument('--poll-interval', type=float, default=POLL_INTERVAL)
    args = ap.parse_args(argv)

    key_id, secret = load_credentials(args.secret_file)
    client = StagingClient(args.origin, key_id, secret, ca_file=args.ca_file)
    worker = StagingWorker(client, poll_interval=args.poll_interval)

    def _stop(_sig, _frame):
        worker.stop_event.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    print(f'staging_worker polling {args.origin} as {key_id}', file=sys.stderr, flush=True)
    worker.run_forever()
    return 1 if worker.fault_event.is_set() else 0


if __name__ == '__main__':
    raise SystemExit(main())
