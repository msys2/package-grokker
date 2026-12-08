from __future__ import annotations

import tarfile
import urllib.error
from compression.zstd import ZstdError

ARCHIVE_ERRORS = (tarfile.TarError, ZstdError, EOFError)


class PackageError(RuntimeError):
    """A package or sync database could not be fetched or read."""


class IncompleteDownloadError(OSError):
    pass


def format_exception(exc: BaseException) -> str:
    if isinstance(exc, (PackageError, IncompleteDownloadError)):
        return str(exc)

    if isinstance(exc, urllib.error.HTTPError):
        return f"HTTP {exc.code} {exc.reason}"

    if isinstance(exc, urllib.error.URLError):
        return str(exc.reason)

    msg = str(exc)

    return f"{type(exc).__name__}: {msg}" if msg else type(exc).__name__
