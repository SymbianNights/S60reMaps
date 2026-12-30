"""Runtime interlocks for the local Region Packer service."""
import math
import os
from pathlib import Path
import shutil
import stat
import threading

trigger = Path(os.environ.get('PACKER_PANIC_FILE', 'data/PANIC'))
minimum_gb = float(os.environ.get('PACKER_MIN_FREE_GB', '5'))
if not math.isfinite(minimum_gb) or minimum_gb < 0:
    raise ValueError('PACKER_MIN_FREE_GB must be finite and non-negative')
minimum = math.ceil(minimum_gb * 10**9)
lock = threading.Lock()


class Blocked(Exception):
    pass


def panic():
    try:
        trigger.lstat()
    except FileNotFoundError:
        return False
    except OSError:
        return True  # Fail closed if the trigger cannot be inspected.
    return True


def status():
    active = panic()
    try:
        free = shutil.disk_usage('.').free
    except OSError:
        free = None
    if active:
        reason = 'Panic Mode active. Resume locally before starting work.'
    elif free is None:
        reason = 'Cannot determine free disk space. Work blocked.'
    elif free < minimum:
        reason = f'Low disk space. At least {minimum/1e9:g} GB free required.'
    else:
        reason = ''
    return dict(panic=active,freeGB=None if free is None else round(free/1e9,2),
                minimumGB=minimum/1e9,reason=reason)


def check():
    reason = status()['reason']
    if reason:
        raise Blocked(reason)


def switch(active):
    with lock:
        try:
            if active:
                trigger.parent.mkdir(parents=True,exist_ok=True)
                try:
                    trigger.touch(exist_ok=False)
                except FileExistsError:
                    pass
            elif panic():
                info = trigger.lstat()
                if not stat.S_ISREG(info.st_mode) or info.st_size:
                    raise Blocked('Remove the non-empty or special PANIC trigger manually.')
                trigger.unlink()
        except OSError as exc:
            raise Blocked('Cannot update the PANIC trigger. Check file permissions.') from exc
        return status()
