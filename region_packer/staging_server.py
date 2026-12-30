"""Standalone Region Packer staging server (pure Python stdlib, HTTPS + SQLite WAL).

Exposes:
  Public HTTPS listener (e.g. 0.0.0.0:443), HMAC-SHA256 authenticated:
    POST /staging/v1/poll
    POST /staging/v1/result
    POST /staging/v1/release

  Optional loopback-only HTTP admin/producer listener (e.g. 127.0.0.1:18092):
    POST /admin/enqueue   {"kind","z","x","y"}
    GET  /admin/status?job_id=...
    GET  /admin/result?job_id=...
    GET  /admin/health
    POST /admin/panic     {"paused": true|false}
"""
import argparse
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import shutil
import signal
import sqlite3
import ssl
import struct
import sys
import threading
import time
import uuid
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

ROOT = '/staging/v1/'
JSON_CT = 'application/json'
BIN_CT = 'application/octet-stream'
MIME = {'esri': 'image/jpeg', 'aws': 'image/png', 'zem': BIN_CT, 'qb': BIN_CT}
FIELDS = ('kind', 'z', 'x', 'y')

MAX_CONTROL_BYTES = 8192
MAX_META_BYTES = 1024
MAX_TILE_BYTES = 2097152
MAX_ZEM_BYTES = 16384
MAX_RESULT_BODY = 4 + MAX_META_BYTES + MAX_TILE_BYTES  # 2098180
MAX_PENDING_JOBS = 128
MAX_SLOTS_PER_WORKER = 2
LEASE_TTL = 90
JOB_TTL = 600
RECEIPT_TTL = 86400
NONCE_TTL = 120
BLOB_TTL = 3600
SKEW_SECONDS = 30
MAX_ATTEMPTS = 3

AUTH_HEADERS = ('X-Key-Id', 'X-Time', 'X-Nonce', 'X-Signature',
                'Content-Type', 'Content-Length', 'Host')


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def json_bytes(obj):
    return json.dumps(obj, separators=(',', ':')).encode('utf-8')


def require(ok, msg='Invalid input'):
    if not ok:
        raise ValueError(msg)


def parse_json_exact(data, fields):
    def unique_pairs(items):
        seen = set()
        out = {}
        for k, v in items:
            require(k not in seen, 'Duplicate JSON key')
            seen.add(k)
            out[k] = v
        return out

    obj = json.loads(data.decode('utf-8'), object_pairs_hook=unique_pairs)
    require(type(obj) is dict and set(obj.keys()) == set(fields), 'Unexpected JSON fields')
    return obj


def valid_key(kind, z, x, y):
    if kind not in MIME or not all(type(v) is int for v in (z, x, y)):
        return False
    max_z = 19 if kind == 'esri' else 15
    if not (0 <= z <= max_z and 0 <= x < (1 << z) and 0 <= y < (1 << z)):
        return False
    if kind in ('esri', 'zem', 'qb') and not (z >= 2 and y < (1 << (z - 1))):
        return False
    if kind == 'zem' and z not in (8, 11):
        return False
    if kind == 'qb' and not (2 <= z <= 14):
        return False
    return True


def _verify_png_256_rgb(data):
    require(len(data) >= 33 and data[:8] == b'\x89PNG\r\n\x1a\n', 'Bad PNG signature')
    chunk_len, chunk_type = struct.unpack_from('>I4s', data, 8)
    require(chunk_len == 13 and chunk_type == b'IHDR', 'Bad PNG IHDR')
    w, h, bit_depth, color_type = struct.unpack_from('>IIBB', data, 16)
    require((w, h) == (256, 256), 'PNG must be 256x256')
    require(bit_depth == 8 and color_type == 2, 'Terrarium PNG must be 8-bit RGB')
    require(data.endswith(b'IEND\xaeB`\x82'), 'Truncated PNG')


def _verify_jpeg_256(data):
    require(len(data) >= 4 and data[:2] == b'\xff\xd8', 'Bad JPEG SOI')
    pos = 2
    n = len(data)
    while pos + 1 < n:
        require(data[pos] == 0xFF, 'Bad JPEG marker prefix')
        while pos < n and data[pos] == 0xFF:
            pos += 1
        if pos >= n:
            break
        marker = data[pos]
        pos += 1
        if marker in (0xD8, 0xD9) or (0xD0 <= marker <= 0xD7) or marker == 0x01:
            continue
        require(pos + 2 <= n, 'Truncated JPEG segment')
        seg_len, = struct.unpack_from('>H', data, pos)
        require(seg_len >= 2 and pos + seg_len <= n, 'Bad JPEG segment length')
        if marker in (0xC0, 0xC1, 0xC2):
            require(seg_len >= 7, 'Truncated JPEG SOF')
            h, w = struct.unpack_from('>HH', data, pos + 3)
            require((w, h) == (256, 256), 'JPEG must be 256x256')
            return
        if marker == 0xDA:  # Start of Scan without SOF
            break
        pos += seg_len
    raise ValueError('JPEG SOF marker not found')


def verify_blob(kind, data):
    if kind == 'zem':
        require(32 <= len(data) <= MAX_ZEM_BYTES, 'ZEM size out of range')
        require(data[:20] == b'ZEM\0' + bytes(16), 'Bad ZEM header')
        w, h, comp_len, raw_len = struct.unpack_from('<HHII', data, 20)
        require((w, h, comp_len, raw_len) == (65, 65, len(data) - 32, 8450), 'Bad ZEM dimensions')
        stream = zlib.decompressobj()
        decoded = stream.decompress(data[32:], 8451)
        require(len(decoded) == 8450 and stream.eof
                and not stream.unused_data and not stream.unconsumed_tail,
                'Corrupt ZEM zlib stream')
    elif kind == 'aws':
        require(0 < len(data) <= MAX_TILE_BYTES, 'Tile size out of range')
        _verify_png_256_rgb(data)
    elif kind == 'esri':
        require(0 < len(data) <= MAX_TILE_BYTES, 'Tile size out of range')
        _verify_jpeg_256(data)
    elif kind == 'qb':
        require(2 <= len(data) <= MAX_TILE_BYTES, 'QB CDT size out of range')
    else:
        raise ValueError('Unsupported kind')


def sign_request(secret, key_id, ts, nonce, origin, path, content_type, body):
    parts = [key_id, str(ts), nonce, 'POST', origin, path, content_type, sha256_hex(body)]
    return hmac.new(secret, '\n'.join(parts).encode('utf-8'), hashlib.sha256).hexdigest()


def load_keys(path):
    raw = json.loads(Path(path).read_text(encoding='utf-8'))
    require(type(raw) is dict and len(raw) > 0, 'keys file must be a non-empty JSON object')
    keys = {}
    for key_id, hex_secret in raw.items():
        require(isinstance(key_id, str) and re.fullmatch(r'[A-Za-z0-9._-]{1,64}', key_id),
                'Invalid key_id')
        require(isinstance(hex_secret, str) and re.fullmatch(r'[0-9a-fA-F]{64}', hex_secret),
                'Secret must be 32 bytes hex')
        keys[key_id] = bytes.fromhex(hex_secret)
    return keys


class StagingEngine:
    """Durable SQLite WAL queue, replay store, and blob storage."""

    def __init__(self, state_dir, origin, keys, clock=time.time,
                 panic_file=None, max_storage_bytes=2 * 1024**3, min_free_bytes=5 * 10**9,
                 blob_ttl=BLOB_TTL):
        self.state_dir = Path(state_dir)
        self.blob_dir = self.state_dir / 'blobs'
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.blob_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = str(self.state_dir / 'staging.db')
        self.origin = origin.rstrip('/')
        self.keys = dict(keys)
        self.clock = clock
        self.panic_file = Path(panic_file) if panic_file else (self.state_dir / 'PANIC')
        self.max_storage_bytes = int(max_storage_bytes)
        self.min_free_bytes = int(min_free_bytes)
        self.blob_ttl = max(60, int(blob_ttl))
        self._init_db()

    def _connect(self):
        conn = sqlite3.connect(self.db_path, timeout=15.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute('PRAGMA foreign_keys = ON')
        conn.execute('PRAGMA synchronous = FULL')
        conn.execute('PRAGMA busy_timeout = 10000')
        return conn

    def _init_db(self):
        conn = self._connect()
        try:
            conn.execute('PRAGMA journal_mode = WAL')
            conn.executescript("""
                PRAGMA foreign_keys = ON;
                CREATE TABLE IF NOT EXISTS delivery (
                    job_id TEXT PRIMARY KEY REFERENCES jobs(job_id) ON DELETE CASCADE,
                    session TEXT, seq INTEGER, missing INTEGER, misses INTEGER DEFAULT 0,
                    background INTEGER DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS meta (
                    k TEXT PRIMARY KEY,
                    v TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS nonces (
                    key_id TEXT NOT NULL,
                    nonce TEXT NOT NULL,
                    until_ts INTEGER NOT NULL,
                    PRIMARY KEY (key_id, nonce)
                );
                CREATE TABLE IF NOT EXISTS jobs (
                    job_id TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    z INTEGER NOT NULL,
                    x INTEGER NOT NULL,
                    y INTEGER NOT NULL,
                    state TEXT NOT NULL CHECK(state IN ('pending','leased','ready','failed')),
                    attempt INTEGER NOT NULL DEFAULT 0,
                    token_hash TEXT,
                    worker_id TEXT,
                    born_ts INTEGER NOT NULL,
                    due_ts INTEGER NOT NULL,
                    until_ts INTEGER,
                    mime TEXT,
                    size INTEGER,
                    sha256 TEXT,
                    blob_name TEXT,
                    failed_reason TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_jobs_key ON jobs(kind, z, x, y, state);
                CREATE INDEX IF NOT EXISTS idx_jobs_state_due ON jobs(state, due_ts, born_ts);
                CREATE TABLE IF NOT EXISTS receipts (
                    job_id TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
                    token_hash TEXT NOT NULL,
                    worker_id TEXT NOT NULL,
                    mime TEXT NOT NULL,
                    size INTEGER NOT NULL,
                    sha256 TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL,
                    PRIMARY KEY (job_id, token_hash)
                );
                CREATE TABLE IF NOT EXISTS releases (
                    job_id TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
                    token_hash TEXT NOT NULL,
                    worker_id TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    PRIMARY KEY (job_id, token_hash)
                );
                INSERT OR IGNORE INTO meta(k, v) VALUES ('paused', '0');
            """)
        finally:
            conn.close()

    def _now(self):
        return int(self.clock())

    def _file_panic(self):
        try:
            self.panic_file.lstat()
            return True
        except FileNotFoundError:
            return False
        except OSError:
            return True  # fail closed

    def _is_paused(self, conn):
        if self._file_panic():
            return True
        row = conn.execute("SELECT v FROM meta WHERE k='paused'").fetchone()
        return row is not None and row['v'] == '1'

    def _disk_ok(self):
        try:
            free = shutil.disk_usage(self.state_dir).free
            return free >= self.min_free_bytes
        except OSError:
            return False

    def _storage_used(self, conn):
        row = conn.execute(
            "SELECT COALESCE(SUM(size), 0) AS total FROM jobs WHERE state='ready'"
        ).fetchone()
        return int(row['total']) if row else 0

    def _retry_row(self, conn, job_id, attempt, now, free=False):
        if free:
            attempt = max(0, attempt - 1)
        if attempt >= MAX_ATTEMPTS:
            conn.execute(
                "UPDATE jobs SET state='failed', token_hash=NULL, worker_id=NULL, "
                "until_ts=NULL, attempt=?, failed_reason='max_attempts' WHERE job_id=?",
                (attempt, job_id),
            )
        else:
            delay = 0 if free else (5 if attempt == 1 else 15)
            conn.execute(
                "UPDATE jobs SET state='pending', token_hash=NULL, worker_id=NULL, "
                "until_ts=NULL, attempt=?, due_ts=? WHERE job_id=?",
                (attempt, now + delay, job_id),
            )

    def _expire_in_tx(self, conn, now):
        rows = conn.execute(
            "SELECT job_id, state, attempt, born_ts, until_ts FROM jobs "
            "WHERE state IN ('pending','leased')"
        ).fetchall()
        for r in rows:
            if now >= r['born_ts'] + JOB_TTL:
                conn.execute(
                    "UPDATE jobs SET state='failed', token_hash=NULL, worker_id=NULL, "
                    "until_ts=NULL, failed_reason='ttl_expired' WHERE job_id=?",
                    (r['job_id'],),
                )
            elif r['state'] == 'leased' and r['until_ts'] is not None and now >= r['until_ts']:
                self._retry_row(conn, r['job_id'], r['attempt'], now, free=False)
        conn.execute('DELETE FROM receipts WHERE expires_at <= ?', (now,))
        conn.execute('DELETE FROM nonces WHERE until_ts <= ?', (now,))

    def _write_blob_atomic(self, job_id, sha, data):
        name = f'{job_id}_{sha[:16]}.bin'
        target = self.blob_dir / name
        tmp = self.blob_dir / f'.{name}.{secrets.token_hex(4)}.tmp'
        with open(tmp, 'wb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, target)
        return name

    def auth(self, headers, path, body):
        """Returns (error_status, worker_id_or_none, server_time). 0 means OK."""
        now = self._now()
        for name in AUTH_HEADERS:
            vals = headers.get_all(name, [])
            if len(vals) != 1 or re.search(r'[\r\n]', vals[0]):
                return 401, None, now
        key_id = headers['X-Key-Id']
        ts_str = headers['X-Time']
        nonce = headers['X-Nonce']
        sig = headers['X-Signature']
        ct = headers['Content-Type']
        secret = self.keys.get(key_id)
        if secret is None:
            return 401, None, now
        if (not re.fullmatch(r'[0-9]{10}', ts_str)
                or abs(int(ts_str) - now) > SKEW_SECONDS
                or not re.fullmatch(r'[0-9a-f]{32}', nonce)
                or not re.fullmatch(r'[0-9a-f]{64}', sig)):
            return 401, None, now
        expected = sign_request(secret, key_id, ts_str, nonce, self.origin, path, ct, body)
        if not hmac.compare_digest(expected, sig):
            return 401, None, now

        conn = self._connect()
        try:
            conn.execute('BEGIN IMMEDIATE')
            conn.execute('DELETE FROM nonces WHERE until_ts <= ?', (now,))
            conn.execute(
                'INSERT INTO nonces(key_id, nonce, until_ts) VALUES(?, ?, ?)',
                (key_id, nonce, now + NONCE_TTL),
            )
            conn.execute('COMMIT')
        except sqlite3.IntegrityError:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
            return 409, None, now
        except sqlite3.Error:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
            return 503, None, now
        finally:
            conn.close()
        return 0, key_id, now

    def set_panic(self, active):
        now = self._now()
        conn = self._connect()
        try:
            conn.execute('BEGIN IMMEDIATE')
            conn.execute("UPDATE meta SET v=? WHERE k='paused'", ('1' if active else '0',))
            revoked = 0
            if active:
                rows = conn.execute(
                    "SELECT job_id, attempt FROM jobs WHERE state='leased'"
                ).fetchall()
                for r in rows:
                    self._retry_row(conn, r['job_id'], r['attempt'], now, free=True)
                    revoked += 1
            conn.execute('COMMIT')
            return {'paused': self._file_panic() or bool(active), 'revoked': revoked, 'server_time': now}
        except Exception:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
            raise
        finally:
            conn.close()

    def enqueue(self, kind, z, x, y, background=False):
        if not valid_key(kind, z, x, y):
            return 400, {'error': 'invalid_key'}
        now = self._now()
        conn = self._connect()
        try:
            conn.execute('BEGIN IMMEDIATE')
            self._expire_in_tx(conn, now)
            row = conn.execute(
                "SELECT job_id, state, mime, size, sha256 FROM jobs "
                "WHERE kind=? AND z=? AND x=? AND y=? AND state!='failed' "
                "ORDER BY born_ts DESC LIMIT 1",
                (kind, z, x, y),
            ).fetchone()
            if row is not None:
                if not background:
                    conn.execute('UPDATE delivery SET background=0 WHERE job_id=?',(row['job_id'],))
                conn.execute('COMMIT')
                if row['state'] == 'ready':
                    return 200, {
                        'job_id': row['job_id'],
                        'state': 'ready',
                        'mime': row['mime'],
                        'size': row['size'],
                        'sha256': row['sha256'],
                    }
                return 202, {'job_id': row['job_id'], 'state': row['state']}
            active_count = conn.execute(
                "SELECT COUNT(*) AS c FROM jobs WHERE state IN ('pending','leased')"
            ).fetchone()['c']
            if background and (kind != 'qb' or z != 13 or active_count or self._is_paused(conn)):
                conn.execute('COMMIT')
                return 409, {'error':'busy'}
            if active_count >= MAX_PENDING_JOBS:
                conn.execute('COMMIT')
                return 503, {'error': 'queue_full'}
            if not self._disk_ok() or self._storage_used(conn) >= self.max_storage_bytes:
                conn.execute('COMMIT')
                return 503, {'error': 'storage_pressure'}
            job_id = str(uuid.uuid4())
            conn.execute(
                "INSERT INTO jobs(job_id, kind, z, x, y, state, attempt, born_ts, due_ts) "
                "VALUES(?, ?, ?, ?, ?, 'pending', 0, ?, ?)",
                (job_id, kind, z, x, y, now, now),
            )
            if background:
                conn.execute("INSERT INTO delivery(job_id,background) VALUES(?,1)",(job_id,))
            conn.execute('COMMIT')
            return 202, {'job_id': job_id, 'state': 'pending'}
        except Exception:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
            raise
        finally:
            conn.close()

    def get_status(self, job_id):
        now = self._now()
        conn = self._connect()
        try:
            conn.execute('BEGIN IMMEDIATE')
            self._expire_in_tx(conn, now)
            row = conn.execute('SELECT * FROM jobs WHERE job_id=?', (job_id,)).fetchone()
            conn.execute('COMMIT')
            if row is None:
                return 404, {'error': 'not_found'}
            return 200, {
                'job_id': row['job_id'],
                'kind': row['kind'],
                'z': row['z'],
                'x': row['x'],
                'y': row['y'],
                'state': row['state'],
                'attempt': row['attempt'],
                'mime': row['mime'],
                'size': row['size'],
                'sha256': row['sha256'],
                'failed_reason': row['failed_reason'],
            }
        except Exception:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
            raise
        finally:
            conn.close()

    def get_result(self, job_id):
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT mime, size, sha256, blob_name FROM jobs WHERE job_id=? AND state='ready'",
                (job_id,),
            ).fetchone()
        finally:
            conn.close()
        if row is None or not row['blob_name']:
            return 404, None, None
        path = self.blob_dir / row['blob_name']
        try:
            data = path.read_bytes()
        except FileNotFoundError:
            return 404, None, None
        return 200, row['mime'], data

    def health(self):
        now = self._now()
        conn = self._connect()
        try:
            conn.execute('BEGIN IMMEDIATE')
            self._expire_in_tx(conn, now)
            counts = {s: 0 for s in ('pending', 'leased', 'ready', 'failed')}
            for r in conn.execute('SELECT state, COUNT(*) AS c FROM jobs GROUP BY state'):
                counts[r['state']] = r['c']
            paused = self._is_paused(conn)
            storage_used = self._storage_used(conn)
            conn.execute('COMMIT')
        finally:
            conn.close()
        try:
            free_gb = round(shutil.disk_usage(self.state_dir).free / 1e9, 2)
        except OSError:
            free_gb = None
        return {
            'server_time': now,
            'paused': paused,
            'counts': counts,
            'storage_bytes': storage_used,
            'max_storage_bytes': self.max_storage_bytes,
            'blob_ttl_sec': self.blob_ttl,
            'disk_free_gb': free_gb,
        }

    def prune(self):
        """Remove expired ready/failed jobs, unreferenced blobs, and stale tmp files."""
        now = self._now()
        removed_ready = 0
        removed_failed = 0
        removed_files = 0
        conn = self._connect()
        try:
            conn.execute('BEGIN IMMEDIATE')
            self._expire_in_tx(conn, now)
            old_ready = conn.execute(
                "SELECT job_id, blob_name FROM jobs WHERE state='ready' AND born_ts <= ?",
                (now - self.blob_ttl,),
            ).fetchall()
            to_unlink = [r['blob_name'] for r in old_ready if r['blob_name']]
            for r in old_ready:
                conn.execute('DELETE FROM jobs WHERE job_id=?', (r['job_id'],))
            removed_ready = len(old_ready)

            cur = conn.execute(
                "DELETE FROM jobs WHERE state='failed' AND born_ts <= ?",
                (now - JOB_TTL,),
            )
            removed_failed = cur.rowcount

            keep = {
                r['blob_name']
                for r in conn.execute("SELECT blob_name FROM jobs WHERE blob_name IS NOT NULL")
            }
            conn.execute('COMMIT')
        except Exception:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
            raise
        finally:
            conn.close()

        for name in to_unlink:
            try:
                (self.blob_dir / name).unlink()
                removed_files += 1
            except FileNotFoundError:
                pass
            except OSError:
                pass
        try:
            for p in self.blob_dir.iterdir():
                if not p.is_file():
                    continue
                if p.name.startswith('.') and p.name.endswith('.tmp'):
                    try:
                        if now - p.stat().st_mtime > 300:
                            p.unlink()
                            removed_files += 1
                    except OSError:
                        pass
                elif p.name not in keep:
                    try:
                        if now - p.stat().st_mtime > 300:
                            p.unlink()
                            removed_files += 1
                    except OSError:
                        pass
        except OSError:
            pass
        return {
            'server_time': now,
            'removed_ready': removed_ready,
            'removed_failed': removed_failed,
            'removed_files': removed_files,
        }

    def handle_poll(self, worker_id, body):
        fields = ('free_slots', 'active', 'state')
        try:
            payload = parse_json_exact(body, fields)
            session, seq = None, 0
        except ValueError:
            payload = parse_json_exact(body, fields + ('session','seq'))
            session, seq = payload['session'], payload['seq']
            require(type(session) is str and re.fullmatch('[0-9a-f]{32}', session)
                    and type(seq) is int and 0 < seq < 2**63, 'Invalid session')
        free = payload['free_slots']
        active = payload['active']
        state = payload['state']
        require(type(free) is int and 0 <= free <= MAX_SLOTS_PER_WORKER, 'Bad free_slots')
        require(type(active) is list and len(active) <= MAX_SLOTS_PER_WORKER
                and all(isinstance(i, str) and str(uuid.UUID(i)) == i for i in active),
                'Bad active list')
        require(state in ('ready', 'panic', 'disk', 'draining'), 'Bad worker state')

        now = self._now()
        conn = self._connect()
        try:
            conn.execute('BEGIN IMMEDIATE')
            self._expire_in_tx(conn, now)
            paused = self._is_paused(conn)
            if paused:
                # Ensure any leased jobs are revoked if panic_file was touched externally.
                for r in conn.execute("SELECT job_id, attempt FROM jobs WHERE state='leased'").fetchall():
                    self._retry_row(conn, r['job_id'], r['attempt'], now, free=True)
            leases = []
            if not paused and state == 'ready' and free > 0:
                # Only reconcile a serial poller's own grants. Never infer
                # loss from another poller, silence or one missing report.
                if session:
                    for row in conn.execute(
                        "SELECT j.job_id,j.attempt,d.missing,d.misses FROM jobs j "
                        "JOIN delivery d ON j.job_id=d.job_id WHERE j.worker_id=? "
                        "AND j.kind='qb' AND j.state='leased' AND d.session=? AND d.seq<?",
                        (worker_id,session,seq)).fetchall():
                        jid = row['job_id']
                        missing = row['missing'] if row['missing'] is not None else now
                        misses = row['misses'] + 1
                        if jid in active:
                            missing, misses = None, 0
                        elif misses >= 3 and now - missing >= 5:
                            self._retry_row(conn,jid,row['attempt'],now,free=False)
                            if row['attempt'] < MAX_ATTEMPTS:
                                conn.execute("UPDATE jobs SET due_ts=? WHERE job_id=?", (now,jid))
                            continue
                        conn.execute("UPDATE delivery SET seq=?,missing=?,misses=? WHERE job_id=?",
                                     (seq,missing,misses,jid))
                outstanding = conn.execute(
                    "SELECT COUNT(*) AS c FROM jobs WHERE state='leased' AND worker_id=?",
                    (worker_id,),
                ).fetchone()['c']
                grant_cap = min(free, max(0, MAX_SLOTS_PER_WORKER - outstanding))
                if grant_cap > 0:
                    # Reserve one slot for demand. Only start speculative work
                    # when all worker capacity is free and no real work waits.
                    idle = int(outstanding == 0 and free >= 2 and not conn.execute(
                        "SELECT 1 FROM jobs WHERE state='pending' AND job_id NOT IN "
                        "(SELECT job_id FROM delivery WHERE background=1)").fetchone())
                    candidates = conn.execute(
                        "SELECT job_id, kind, z, x, y, attempt, born_ts FROM jobs "
                        "WHERE state='pending' AND due_ts <= ? "
                        "AND (? OR job_id NOT IN (SELECT job_id FROM delivery WHERE background=1)) "
                        "ORDER BY born_ts ASC LIMIT ?",
                        (now, idle, grant_cap),
                    ).fetchall()
                    for r in candidates:
                        token = secrets.token_hex(32)
                        token_hash = sha256_hex(token.encode('ascii'))
                        attempt = r['attempt'] + 1
                        until = min(now + LEASE_TTL, r['born_ts'] + JOB_TTL)
                        conn.execute(
                            "UPDATE jobs SET state='leased', attempt=?, token_hash=?, "
                            "worker_id=?, until_ts=? WHERE job_id=?",
                            (attempt, token_hash, worker_id, until, r['job_id']),
                        )
                        conn.execute("INSERT INTO delivery(job_id,session,seq) VALUES(?,?,?) "
                                     "ON CONFLICT(job_id) DO UPDATE SET session=excluded.session, "
                                     "seq=excluded.seq,missing=NULL,misses=0", (r['job_id'],session,seq))
                        leases.append({
                            'job_id': r['job_id'],
                            'lease_token': token,
                            'kind': r['kind'],
                            'z': r['z'],
                            'x': r['x'],
                            'y': r['y'],
                            'attempt': attempt,
                            'expires_at': until,
                        })
            conn.execute('COMMIT')
            return 200, {'server_time': now, 'paused': paused, 'leases': leases}
        except Exception:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
            raise
        finally:
            conn.close()

    def handle_result(self, worker_id, body):
        require(len(body) >= 4, 'Body too short')
        meta_len, = struct.unpack('>I', body[:4])
        require(0 < meta_len <= MAX_META_BYTES and len(body) >= 4 + meta_len, 'Bad metadata length')
        meta = parse_json_exact(body[4:4 + meta_len],
                                ('job_id', 'lease_token', 'mime', 'size', 'sha256'))
        data = body[4 + meta_len:]
        jid = meta['job_id']
        require(isinstance(jid, str) and str(uuid.UUID(jid)) == jid, 'Bad job_id')
        require(isinstance(meta['lease_token'], str) and re.fullmatch(r'[0-9a-f]{64}', meta['lease_token']),
                'Bad lease_token')
        require(type(meta['size']) is int and meta['size'] == len(data), 'Size mismatch')
        require(isinstance(meta['sha256'], str) and meta['sha256'] == sha256_hex(data), 'SHA mismatch')
        token_hash = sha256_hex(meta['lease_token'].encode('ascii'))
        now = self._now()

        # Check job kind and validate blob outside the write lock when possible
        conn = self._connect()
        try:
            job_row = conn.execute('SELECT kind FROM jobs WHERE job_id=?', (jid,)).fetchone()
        finally:
            conn.close()
        if job_row is None:
            return 410, {'error': 'unknown_job'}
        kind = job_row['kind']
        require(meta['mime'] == MIME[kind], 'MIME mismatch')
        verify_blob(kind, data)

        blob_name = None
        conn = self._connect()
        try:
            conn.execute('BEGIN IMMEDIATE')
            self._expire_in_tx(conn, now)

            # Check committed receipts first (idempotent retry even after expiry)
            rec = conn.execute(
                'SELECT * FROM receipts WHERE job_id=? AND token_hash=? AND worker_id=?',
                (jid, token_hash, worker_id),
            ).fetchone()
            if rec is not None:
                conn.execute('COMMIT')
                if rec['sha256'] == meta['sha256'] and rec['size'] == meta['size']:
                    return 200, {
                        'job_id': rec['job_id'],
                        'mime': rec['mime'],
                        'size': rec['size'],
                        'sha256': rec['sha256'],
                        'created_at': rec['created_at'],
                    }
                return 409, {'error': 'conflicting_payload'}

            j = conn.execute('SELECT * FROM jobs WHERE job_id=?', (jid,)).fetchone()
            if j is None:
                conn.execute('COMMIT')
                return 410, {'error': 'unknown_job'}
            if j['state'] == 'ready':
                conn.execute('COMMIT')
                return 409, {'error': 'superseded'}
            if self._is_paused(conn):
                conn.execute('COMMIT')
                return 410, {'error': 'paused'}
            if (j['state'] != 'leased' or j['worker_id'] != worker_id
                    or j['token_hash'] != token_hash
                    or j['until_ts'] is None or now >= j['until_ts']):
                conn.execute('COMMIT')
                return 410, {'error': 'stale_lease'}
            if not self._disk_ok() or self._storage_used(conn) + len(data) > self.max_storage_bytes:
                conn.execute('COMMIT')
                return 503, {'error': 'storage_pressure'}

            blob_name = self._write_blob_atomic(jid, meta['sha256'], data)
            conn.execute(
                "UPDATE jobs SET state='ready', token_hash=NULL, until_ts=NULL, "
                "mime=?, size=?, sha256=?, blob_name=? WHERE job_id=?",
                (meta['mime'], meta['size'], meta['sha256'], blob_name, jid),
            )
            conn.execute(
                'INSERT INTO receipts(job_id, token_hash, worker_id, mime, size, sha256, created_at, expires_at) '
                'VALUES(?, ?, ?, ?, ?, ?, ?, ?)',
                (jid, token_hash, worker_id, meta['mime'], meta['size'], meta['sha256'],
                 now, now + RECEIPT_TTL),
            )
            conn.execute('COMMIT')
            return 201, {
                'job_id': jid,
                'mime': meta['mime'],
                'size': meta['size'],
                'sha256': meta['sha256'],
                'created_at': now,
            }
        except Exception:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
            if blob_name is not None:
                try:
                    (self.blob_dir / blob_name).unlink()
                except OSError:
                    pass
            raise
        finally:
            conn.close()

    def handle_release(self, worker_id, body):
        meta = parse_json_exact(body, ('job_id', 'lease_token', 'reason'))
        jid = meta['job_id']
        reason = meta['reason']
        require(isinstance(jid, str) and str(uuid.UUID(jid)) == jid, 'Bad job_id')
        require(isinstance(meta['lease_token'], str) and re.fullmatch(r'[0-9a-f]{64}', meta['lease_token']),
                'Bad lease_token')
        require(reason in ('panic', 'disk', 'timeout', 'provider', 'invalid', 'shutdown'),
                'Bad release reason')
        token_hash = sha256_hex(meta['lease_token'].encode('ascii'))
        now = self._now()

        conn = self._connect()
        try:
            conn.execute('BEGIN IMMEDIATE')
            self._expire_in_tx(conn, now)
            prev = conn.execute(
                'SELECT reason FROM releases WHERE job_id=? AND token_hash=? AND worker_id=?',
                (jid, token_hash, worker_id),
            ).fetchone()
            if prev is not None:
                conn.execute('COMMIT')
                return 200, {'job_id': jid, 'released': True, 'idempotent': True}
            j = conn.execute('SELECT * FROM jobs WHERE job_id=?', (jid,)).fetchone()
            if j is None:
                conn.execute('COMMIT')
                return 200, {'job_id': jid, 'released': False}
            if j['state'] == 'leased' and j['worker_id'] == worker_id and j['token_hash'] == token_hash:
                if reason == 'invalid':
                    conn.execute(
                        "UPDATE jobs SET state='failed', token_hash=NULL, worker_id=NULL, "
                        "until_ts=NULL, failed_reason='invalid' WHERE job_id=?",
                        (jid,),
                    )
                else:
                    free = reason in ('panic', 'disk', 'shutdown')
                    self._retry_row(conn, jid, j['attempt'], now, free=free)
                conn.execute(
                    'INSERT INTO releases(job_id, token_hash, worker_id, reason, created_at) '
                    'VALUES(?, ?, ?, ?, ?)',
                    (jid, token_hash, worker_id, reason, now),
                )
            conn.execute('COMMIT')
            return 200, {'job_id': jid, 'released': True}
        except Exception:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
            raise
        finally:
            conn.close()


def _make_staging_handler(engine):
    class StagingHandler(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def log_message(self, fmt, *args):
            # Intentionally avoid logging headers, bodies, or credentials.
            pass

        def _send_json(self, code, obj):
            body = json_bytes(obj)
            self.send_response(code)
            self.send_header('Content-Type', JSON_CT)
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)

        def _read_bounded(self, limit):
            if self.headers.get('Content-Encoding') is not None:
                return None, 400
            if self.headers.get('Transfer-Encoding') is not None:
                return None, 411
            cl_vals = self.headers.get_all('Content-Length', [])
            if len(cl_vals) != 1 or not re.fullmatch(r'[0-9]+', cl_vals[0]):
                return None, 411
            length = int(cl_vals[0])
            if length > limit:
                return None, 413
            data = self.rfile.read(length)
            if len(data) != length:
                return None, 400
            return data, 0

        def do_POST(self):
            parsed = urlsplit(self.path)
            if parsed.query or not parsed.path.startswith(ROOT):
                self._send_json(404, {'error': 'not_found'})
                return
            action = parsed.path[len(ROOT):]
            if action not in ('poll', 'result', 'release'):
                self._send_json(404, {'error': 'not_found'})
                return
            expected_ct = BIN_CT if action == 'result' else JSON_CT
            limit = MAX_RESULT_BODY if action == 'result' else MAX_CONTROL_BYTES
            if self.headers.get('Content-Type') != expected_ct:
                self._send_json(415, {'error': 'unsupported_media_type'})
                return
            body, err = self._read_bounded(limit)
            if err:
                self._send_json(err, {'error': 'bad_body'})
                return
            code, worker_id, server_time = engine.auth(self.headers, parsed.path, body)
            if code:
                label = 'replay' if code == 409 else ('auth_failed' if code == 401 else 'replay_store_error')
                self._send_json(code, {'error': label, 'server_time': server_time})
                return
            try:
                if action == 'poll':
                    status, resp = engine.handle_poll(worker_id, body)
                elif action == 'result':
                    status, resp = engine.handle_result(worker_id, body)
                else:
                    status, resp = engine.handle_release(worker_id, body)
                self._send_json(status, resp)
            except ValueError as exc:
                self._send_json(400, {'error': str(exc)})
            except Exception:
                self._send_json(500, {'error': 'internal_error'})

    return StagingHandler


def _make_admin_handler(engine):
    class AdminHandler(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def log_message(self, fmt, *args):
            pass

        def _send_json(self, code, obj):
            body = json_bytes(obj)
            self.send_response(code)
            self.send_header('Content-Type', JSON_CT)
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            parsed = urlsplit(self.path)
            qs = parse_qs(parsed.query)
            if parsed.path == '/admin/health':
                self._send_json(200, engine.health())
                return
            if parsed.path == '/admin/status':
                jid = (qs.get('job_id') or [''])[0]
                code, obj = engine.get_status(jid)
                self._send_json(code, obj)
                return
            if parsed.path == '/admin/result':
                jid = (qs.get('job_id') or [''])[0]
                code, mime, data = engine.get_result(jid)
                if code != 200:
                    self._send_json(code, {'error': 'not_ready'})
                    return
                self.send_response(200)
                self.send_header('Content-Type', mime)
                self.send_header('Content-Length', str(len(data)))
                self.send_header('Cache-Control', 'no-store')
                self.end_headers()
                self.wfile.write(data)
                return
            self._send_json(404, {'error': 'not_found'})

        def do_POST(self):
            parsed = urlsplit(self.path)
            cl = int(self.headers.get('Content-Length') or '0')
            if cl > MAX_CONTROL_BYTES:
                self._send_json(413, {'error': 'too_large'})
                return
            body = self.rfile.read(cl) if cl > 0 else b''
            try:
                if parsed.path in ('/admin/enqueue','/admin/prefetch'):
                    p = parse_json_exact(body, FIELDS)
                    code, obj = engine.enqueue(p['kind'], p['z'], p['x'], p['y'], background=parsed.path=='/admin/prefetch')
                    self._send_json(code, obj)
                    return
                if parsed.path == '/admin/panic':
                    p = parse_json_exact(body, ('paused',))
                    require(type(p['paused']) is bool, 'paused must be boolean')
                    self._send_json(200, engine.set_panic(p['paused']))
                    return
                if parsed.path == '/admin/prune':
                    self._send_json(200, engine.prune())
                    return
            except ValueError as exc:
                self._send_json(400, {'error': str(exc)})
                return
            self._send_json(404, {'error': 'not_found'})

    return AdminHandler


def create_https_server(host, port, cert_file, key_file, engine):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)
    srv = ThreadingHTTPServer((host, port), _make_staging_handler(engine))
    srv.daemon_threads = True
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    return srv


def create_admin_server(host, port, engine):
    srv = ThreadingHTTPServer((host, port), _make_admin_handler(engine))
    srv.daemon_threads = True
    return srv


def main(argv=None):
    ap = argparse.ArgumentParser(description='Region Packer staging server')
    ap.add_argument('--listen', default='0.0.0.0:443')
    ap.add_argument('--admin-listen', default='127.0.0.1:18092')
    ap.add_argument('--cert', required=True)
    ap.add_argument('--key', required=True)
    ap.add_argument('--origin', required=True, help='Exact origin used in HMAC signature, e.g. https://your-server.example')
    ap.add_argument('--keys-file', required=True, help='JSON mapping key_id -> 32-byte hex secret')
    ap.add_argument('--state-dir', required=True)
    ap.add_argument('--panic-file', default=None)
    ap.add_argument('--max-storage-gb', type=float, default=2.0)
    ap.add_argument('--min-free-gb', type=float, default=5.0)
    ap.add_argument('--blob-ttl-sec', type=int, default=BLOB_TTL)
    args = ap.parse_args(argv)

    host, port_s = args.listen.rsplit(':', 1)
    admin_host, admin_port_s = args.admin_listen.rsplit(':', 1)
    keys = load_keys(args.keys_file)
    engine = StagingEngine(
        state_dir=args.state_dir,
        origin=args.origin,
        keys=keys,
        panic_file=args.panic_file,
        max_storage_bytes=int(args.max_storage_gb * 10**9),
        min_free_bytes=int(args.min_free_gb * 10**9),
        blob_ttl=args.blob_ttl_sec,
    )
    https_srv = create_https_server(host, int(port_s), args.cert, args.key, engine)
    admin_srv = create_admin_server(admin_host, int(admin_port_s), engine)

    stop_event = threading.Event()

    def _stop(_sig, _frame):
        stop_event.set()
        threading.Thread(target=https_srv.shutdown, daemon=True).start()
        threading.Thread(target=admin_srv.shutdown, daemon=True).start()

    def _prune_loop():
        try:
            engine.prune()
        except Exception:
            pass
        while not stop_event.wait(300):
            try:
                engine.prune()
            except Exception:
                pass

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    t_admin = threading.Thread(target=admin_srv.serve_forever, daemon=True)
    t_admin.start()
    t_prune = threading.Thread(target=_prune_loop, daemon=True)
    t_prune.start()
    print(f'staging_server listening on https://{args.listen} (admin http://{args.admin_listen})',
          file=sys.stderr, flush=True)
    try:
        https_srv.serve_forever()
    finally:
        https_srv.server_close()
        admin_srv.server_close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
