from __future__ import annotations

import http.client
import os
import random
import tarfile
import tempfile
import time
import urllib.error
from collections.abc import Generator
from compression.zstd import ZstdError
from contextlib import AbstractContextManager, contextmanager
from pathlib import Path
from typing import IO
from urllib.parse import urlparse
from urllib.request import urlopen

import pacdb

DEFAULT_TIMEOUT = 30
DEFAULT_DOWNLOAD_RETRIES = 4
DEFAULT_MAX_DOWNLOAD_TIME = 300.0  # 5 minutes per attempt
DEFAULT_TAR_RETRIES = 3
DOWNLOAD_CHUNK_SIZE = 256 * 1024

RETRYABLE_HTTP_STATUSES = frozenset({408, 429, 500, 502, 503, 504})
ARCHIVE_ERRORS = (tarfile.TarError, ZstdError, EOFError)
REPO_OPEN_ERRORS = (
    OSError,
    http.client.HTTPException,
    KeyError,
    ValueError,
    *ARCHIVE_ERRORS,
)


class PackageGrokError(RuntimeError):
    pass


class IncompleteDownloadError(OSError):
    pass


def _backoff_delay(attempt: int, base: float = 1.0) -> float:
    return base * (2 ** (attempt - 1)) + random.uniform(0, 0.5)


def _format_exception(exc: BaseException) -> str:
    if isinstance(exc, (PackageGrokError, IncompleteDownloadError)):
        return str(exc)
    if isinstance(exc, urllib.error.HTTPError):
        return f"HTTP {exc.code} {exc.reason}"
    if isinstance(exc, urllib.error.URLError):
        return str(exc.reason)
    msg = str(exc)
    return f"{type(exc).__name__}: {msg}" if msg else type(exc).__name__


def _is_retryable_error(exc: BaseException) -> bool:
    if isinstance(exc, urllib.error.HTTPError):
        return exc.code in RETRYABLE_HTTP_STATUSES
    return isinstance(
        exc,
        (
            IncompleteDownloadError,
            urllib.error.URLError,
            http.client.HTTPException,
            TimeoutError,
            OSError,
        ),
    )


@contextmanager
def download_to_tempfile(
    url: str,
    *,
    retries: int = DEFAULT_DOWNLOAD_RETRIES,
    timeout: int = DEFAULT_TIMEOUT,
    max_download_time: float = DEFAULT_MAX_DOWNLOAD_TIME,
    backoff: float = 1.0,
) -> Generator[IO[bytes]]:
    for attempt in range(1, retries + 1):
        with tempfile.TemporaryFile() as tmp:
            try:
                deadline = time.monotonic() + max_download_time
                with urlopen(url, timeout=timeout) as resp:
                    content_length_hdr = (
                        None if resp.headers.get("Content-Encoding") else resp.headers.get("Content-Length")
                    )
                    expected_size = (
                        int(content_length_hdr) if content_length_hdr and content_length_hdr.isdigit() else None
                    )

                    bytes_read = 0
                    while chunk := resp.read(DOWNLOAD_CHUNK_SIZE):
                        tmp.write(chunk)
                        bytes_read += len(chunk)
                        if time.monotonic() > deadline:
                            raise IncompleteDownloadError(
                                f"download timed out after {max_download_time:.0f}s ({bytes_read} bytes read)"
                            )

                if expected_size is not None and bytes_read != expected_size:
                    raise IncompleteDownloadError(f"download truncated: got {bytes_read}/{expected_size} bytes")
                if bytes_read == 0:
                    raise IncompleteDownloadError("empty response body")

                tmp.seek(0)
            except (OSError, http.client.HTTPException) as exc:
                if attempt >= retries or not _is_retryable_error(exc):
                    suffix = f" (after {attempt} attempts)" if attempt > 1 else ""
                    raise PackageGrokError(f"{_format_exception(exc)}{suffix}") from exc
            else:
                yield tmp
                return

        time.sleep(_backoff_delay(attempt, backoff))


def _open_url(
    url: str,
    *,
    retries: int = DEFAULT_DOWNLOAD_RETRIES,
    timeout: int = DEFAULT_TIMEOUT,
) -> AbstractContextManager[IO[bytes]]:
    if urlparse(url).scheme in ("http", "https"):
        return download_to_tempfile(url, retries=retries, timeout=timeout)
    try:
        return urlopen(url)
    except (urllib.error.URLError, OSError) as exc:
        raise PackageGrokError(_format_exception(exc)) from exc


def open_repo(
    repo_name: str,
    local_mirror: str | os.PathLike[str] | None = None,
) -> tuple[pacdb.Database, Path | None]:
    resolved_mirror: Path | None = None
    try:
        if local_mirror is not None:
            base = Path(local_mirror).resolve()
            if repo_name == "msys":
                resolved_mirror = base / repo_name / "x86_64"
            else:
                resolved_mirror = base / "mingw" / repo_name
            repo = pacdb.Database(
                repo_name,
                filename=str(resolved_mirror / f"{repo_name}.files"),
            )
        elif repo_name == "msys":
            repo = pacdb.msys_db_by_arch("x86_64", "files")
        else:
            repo = pacdb.mingw_db_by_name(repo_name, "files")
    except REPO_OPEN_ERRORS as exc:
        raise PackageGrokError(_format_exception(exc)) from exc
    return repo, resolved_mirror
