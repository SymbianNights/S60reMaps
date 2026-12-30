"""In-memory source tiles only. No service routes, cache writes or sync."""
from collections import OrderedDict
from concurrent.futures import CancelledError
from dataclasses import dataclass
import threading

import packer_guard
import tiles


class Unavailable(Exception):
    status_code = 503


def source(key):
    """Esri uses Smart2Go south-origin coordinates. AWS uses native XYZ."""
    if not isinstance(key, tuple) or len(key) != 4:
        raise ValueError('Expected (provider, z, x, y)')
    provider, z, x, y = key
    if not all(type(v) is int for v in (z, x, y)):
        raise ValueError('Integer tile coordinates required')
    if provider == 'esri' and 2 <= z <= 19 and 0 <= x < 2**z and 0 <= y < 2**(z-1):
        u = 360 / (1 << z)
        bbox = ','.join(map(str, (x*u-180, y*u-90, (x+1)*u-180, (y+1)*u-90)))
        return ('https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/'
                'MapServer/export?bbox=' + bbox +
                '&bboxSR=4326&imageSR=4326&size=256,256&format=jpg&f=image', 'JPEG')
    if provider == 'aws' and 0 <= z <= 15 and 0 <= x < 2**z and 0 <= y < 2**z:
        return (f'https://s3.amazonaws.com/elevation-tiles-prod/terrarium/{z}/{x}/{y}.png',
                'PNG')
    raise ValueError('Unsupported provider or tile coordinates')


@dataclass
class _Flight:
    waiters: int = 0
    done: bool = False
    data: bytes = None
    error: Exception = None


class TileWorker:
    """Share one instance across callers. Depth counts waiting distinct keys only."""
    def __init__(self, workers=2, depth=32):
        if any(type(n) is not int or n < 1 for n in (workers, depth)):
            raise ValueError('Positive worker count and queue depth required')
        self.depth = depth
        self.cv = threading.Condition()
        self.pending = OrderedDict()
        self.flights = {}
        self.closed = False
        self.threads = [threading.Thread(target=self._run, daemon=True)
                        for _ in range(workers)]
        for thread in self.threads:
            thread.start()

    def _abort_all(self, reason):
        with self.cv:
            for flight in self.flights.values():
                flight.error = Unavailable(reason)
                flight.done = True
            self.pending.clear()
            self.flights.clear()
            self.cv.notify_all()

    def _guard(self):
        try:
            packer_guard.check()
        except packer_guard.Blocked as exc:
            self._abort_all(str(exc))
            raise Unavailable(str(exc)) from exc

    def get(self, key, cancel=None):
        """Return original JPEG/PNG bytes. cancel is an optional threading.Event."""
        url, fmt = source(key)
        if cancel is not None and cancel.is_set():
            raise CancelledError()
        self._guard()
        with self.cv:
            if self.closed:
                raise Unavailable('Worker closed')
            flight = self.flights.get(key)
            if flight is None:
                if len(self.pending) >= self.depth:
                    raise Unavailable('Tile queue full')
                flight = self.flights[key] = _Flight()
                self.pending[key] = (flight, url, fmt)
            flight.waiters += 1
            self.cv.notify_all()
        try:
            while True:
                if cancel is not None and cancel.is_set():
                    raise CancelledError()
                self._guard()
                with self.cv:
                    if flight.done:
                        if flight.error is not None:
                            raise flight.error
                        return flight.data
                    self.cv.wait(.05)
        finally:
            with self.cv:
                flight.waiters -= 1
                if not flight.waiters and self.flights.get(key) is flight:
                    del self.flights[key]
                    self.pending.pop(key, None)
                    self.cv.notify_all()

    def _check(self, key, flight):
        self._guard()
        with self.cv:
            if self.flights.get(key) is not flight:
                raise CancelledError()

    def _run(self):
        while True:
            with self.cv:
                self.cv.wait_for(lambda: self.closed or self.pending)
                if self.closed:
                    return
                key, (flight, url, fmt) = self.pending.popitem(last=False)
            data = error = None
            try:
                data = tiles.fetch(url, fmt, lambda: self._check(key, flight), key[0])
            except packer_guard.Blocked as exc:
                self._abort_all(str(exc))
                continue
            except Exception as exc:
                error = exc
            with self.cv:
                # Never publish a late result to a replacement flight.
                if self.flights.get(key) is flight:
                    del self.flights[key]
                    flight.data, flight.error, flight.done = data, error, True
                    self.cv.notify_all()

    def close(self, wait=True):
        with self.cv:
            self.closed = True
            self._abort_all('Worker closed')
        if wait:
            for thread in self.threads:
                thread.join()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()
