from __future__ import annotations

import http.client
import tempfile
import time
import urllib.error
from collections.abc import Generator
from contextlib import AbstractContextManager, contextmanager
from typing import IO
from urllib.parse import urlparse
from urllib.request import urlopen

from grokker.io.errors import IncompleteDownloadError, PackageError, format_exception
from grokker.io.retry import backoff_delay

REQUEST_TIMEOUT = 30
# Total tries per download
DOWNLOAD_ATTEMPTS = 4
MAX_DOWNLOAD_SECONDS = 300.0  # per attempt
DOWNLOAD_CHUNK_SIZE = 256 * 1024

RETRYABLE_HTTP_STATUSES = frozenset({408, 429, 500, 502, 503, 504})


def is_remote_url(url: str) -> bool:
    return urlparse(url).scheme in ("http", "https")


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
    attempts: int = DOWNLOAD_ATTEMPTS,
    timeout: int = REQUEST_TIMEOUT,
    max_download_seconds: float = MAX_DOWNLOAD_SECONDS,
    backoff: float = 1.0,
) -> Generator[IO[bytes]]:
    for attempt in range(1, attempts + 1):
        with tempfile.TemporaryFile() as tmp:
            try:
                deadline = time.monotonic() + max_download_seconds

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
                                f"download timed out after {max_download_seconds:.0f}s ({bytes_read} bytes read)"
                            )

                if expected_size is not None and bytes_read != expected_size:
                    raise IncompleteDownloadError(f"download truncated: got {bytes_read}/{expected_size} bytes")

                if bytes_read == 0:
                    raise IncompleteDownloadError("empty response body")

                tmp.seek(0)
            except (OSError, http.client.HTTPException) as exc:
                if attempt >= attempts or not _is_retryable_error(exc):
                    suffix = f" (after {attempt} attempts)" if attempt > 1 else ""
                    raise PackageError(f"{format_exception(exc)}{suffix}") from exc
            else:
                yield tmp
                return

        time.sleep(backoff_delay(attempt, backoff))


def open_url(url: str) -> AbstractContextManager[IO[bytes]]:
    """Open an http(s) URL as a downloaded temp file, or any other URL (e.g. file://) directly."""
    if is_remote_url(url):
        return download_to_tempfile(url)
    try:
        return urlopen(url)
    except (urllib.error.URLError, OSError) as exc:
        raise PackageError(format_exception(exc)) from exc
