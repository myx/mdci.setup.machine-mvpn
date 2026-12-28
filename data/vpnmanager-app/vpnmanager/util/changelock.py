"""One lock across processes for a change of an account.

The account file, the RADIUS users file, the tunnel confs and the OS files a change
touches are written under this one lock, so two processes never interleave a change.
"""

import fcntl
import os
from contextlib import contextmanager

import vpnmanager.config


@contextmanager
def accountChangeLock():
    lockFile = open(vpnmanager.config.LOCK_FILE_PATH, "a")
    try:
        fcntl.flock(lockFile, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(lockFile, fcntl.LOCK_UN)
        lockFile.close()
