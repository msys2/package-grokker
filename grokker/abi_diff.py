from __future__ import annotations

import time
from pathlib import PurePosixPath
from urllib.parse import urlparse

from grokker.pe_inspect import exports_for_package
from grokker.repo import (
    ARCHIVE_ERRORS,
    DEFAULT_TAR_RETRIES,
    PackageGrokError,
    _backoff_delay,
    _open_url,
)


def _exports_for_url(url: str, *, verbose: int = 0) -> dict[str, set[bytes]]:
    is_remote = urlparse(url).scheme in ("http", "https")
    attempts = DEFAULT_TAR_RETRIES if is_remote else 1

    for attempt in range(1, attempts + 1):
        try:
            with _open_url(url) as fileobj:
                return exports_for_package(fileobj, verbose=verbose)
        except ARCHIVE_ERRORS as exc:
            if attempt < attempts:
                time.sleep(_backoff_delay(attempt))
                continue
            suffix = f" (after {attempt} attempts)" if attempt > 1 else ""
            raise PackageGrokError(f"corrupt/truncated archive: {exc}{suffix}") from exc
    raise AssertionError("unreachable")


def merge_problem_dll_symbols(
    target: dict[bytes, set[bytes]],
    updates: dict[bytes, set[bytes]],
) -> None:
    for dll, exports in updates.items():
        if dll in target:
            # Empty set means the entire DLL was removed and supersedes symbol lists.
            if not target[dll] or not exports:
                target[dll] = set()
            else:
                target[dll].update(exports)
        else:
            target[dll] = set(exports)


def diff_package_exports(url1: str, url2: str, *, verbose: int = 0) -> dict[bytes, set[bytes]]:
    exports1 = _exports_for_url(url1, verbose=verbose)
    exports2 = _exports_for_url(url2, verbose=verbose)

    problem_dll_symbols: dict[bytes, set[bytes]] = {}
    for dll, exports in exports1.items():
        dll_key = PurePosixPath(dll).name.encode("ascii", errors="replace").lower()
        if dll not in exports2:
            # Ignore removed non-DLL binaries (e.g. CLI .exe) that exported no symbols.
            if not exports and not dll.lower().endswith(".dll"):
                continue
            merge_problem_dll_symbols(problem_dll_symbols, {dll_key: set()})
        else:
            removed = exports - exports2[dll]
            if removed:
                merge_problem_dll_symbols(problem_dll_symbols, {dll_key: removed})
    return problem_dll_symbols
