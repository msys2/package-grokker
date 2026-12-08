from __future__ import annotations

import os
import sys
import time
from pathlib import PurePosixPath
from urllib.parse import urlparse

from grokker.archive import PE_FILE_EXTENSIONS, _is_pe_filename, _open_tar
from grokker.models import PackageFailure
from grokker.pe_inspect import (
    _descriptor_imports_any_symbol,
    _emit_pe_warnings,
    _has_problematic_import_fast,
    exports_for_package,
    pefile_set_max_import_symbols,
)
from grokker.repo import (
    ARCHIVE_ERRORS,
    DEFAULT_DOWNLOAD_RETRIES,
    DEFAULT_MAX_DOWNLOAD_TIME,
    DEFAULT_TAR_RETRIES,
    DEFAULT_TIMEOUT,
    DOWNLOAD_CHUNK_SIZE,
    REPO_OPEN_ERRORS,
    RETRYABLE_HTTP_STATUSES,
    IncompleteDownloadError,
    PackageGrokError,
    _backoff_delay,
    _format_exception,
    _is_retryable_error,
    _open_url,
    download_to_tempfile,
    open_repo,
)
from grokker.scanner import DEFAULT_MAX_WORKERS, ProblematicImportSearcher, grok_dependency_tree

__all__ = [
    "ARCHIVE_ERRORS",
    "DEFAULT_DOWNLOAD_RETRIES",
    "DEFAULT_MAX_DOWNLOAD_TIME",
    "DEFAULT_MAX_WORKERS",
    "DEFAULT_TAR_RETRIES",
    "DEFAULT_TIMEOUT",
    "DOWNLOAD_CHUNK_SIZE",
    "PE_FILE_EXTENSIONS",
    "REPO_OPEN_ERRORS",
    "RETRYABLE_HTTP_STATUSES",
    "IncompleteDownloadError",
    "PackageFailure",
    "PackageGrokError",
    "ProblematicImportSearcher",
    "_backoff_delay",
    "_descriptor_imports_any_symbol",
    "_emit_pe_warnings",
    "_format_exception",
    "_has_problematic_import_fast",
    "_is_pe_filename",
    "_is_retryable_error",
    "_open_tar",
    "_open_url",
    "download_to_tempfile",
    "exports_for_package",
    "grok_dependency_tree",
    "open_repo",
    "pefile_set_max_import_symbols",
]


def _escape_gha_data(value: str) -> str:
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def emit_error(message: str) -> None:
    print(f"ERROR: {message}", file=sys.stderr)
    if os.environ.get("GITHUB_ACTIONS") == "true":
        print(f"::error::{_escape_gha_data(message)}")


def report_failures(failures: list[PackageFailure]) -> None:
    if not failures:
        return

    is_gha = os.environ.get("GITHUB_ACTIONS") == "true"
    sorted_failures = sorted(failures, key=lambda f: f.package)

    print(
        f"\nFailed to grok {len(sorted_failures)} package(s):",
        file=sys.stderr,
    )
    for failure in sorted_failures:
        print(f"  - {failure.package}: {failure.reason}", file=sys.stderr)
        if is_gha:
            msg = _escape_gha_data(f"Failed to grok {failure.package}: {failure.reason}")
            print(f"::error::{msg}")


def _exports_for_url(url: str, *, verbose: int = 0):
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
