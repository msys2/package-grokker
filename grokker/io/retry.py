from __future__ import annotations

import random
import time
from collections.abc import Callable

from grokker.io.errors import ARCHIVE_ERRORS, PackageError

# Total tries for reading a remote archive
ARCHIVE_READ_ATTEMPTS = 3


def backoff_delay(attempt: int, base: float = 1.0) -> float:
    return base * (2 ** (attempt - 1)) + random.uniform(0, 0.5)


def read_archive[T](read: Callable[[], T], *, remote: bool) -> T:
    """Call `read`, retrying corrupt/truncated archives with backoff when the source is remote.

    `read` must reopen the archive on every call so a retry never sees a half-consumed stream.
    """
    attempts = ARCHIVE_READ_ATTEMPTS if remote else 1

    for attempt in range(1, attempts + 1):
        try:
            return read()
        except ARCHIVE_ERRORS as exc:
            if attempt < attempts:
                time.sleep(backoff_delay(attempt))
                continue

            suffix = f" (after {attempt} attempts)" if attempt > 1 else ""

            raise PackageError(f"corrupt/truncated archive: {exc}{suffix}") from exc

    raise AssertionError("unreachable")
