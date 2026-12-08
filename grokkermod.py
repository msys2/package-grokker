from __future__ import annotations

import concurrent.futures
import os
import sys
import time
from collections.abc import Mapping
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from urllib.parse import urlparse

from grokker.archive import PE_FILE_EXTENSIONS, _is_pe_filename, _open_tar, iter_pe_binaries
from grokker.pe_inspect import (
    _descriptor_imports_any_symbol,
    _emit_pe_warnings,
    _has_problematic_import_fast,
    exports_for_package,
    has_problematic_import,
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

__all__ = [
    "ARCHIVE_ERRORS",
    "DEFAULT_DOWNLOAD_RETRIES",
    "DEFAULT_MAX_DOWNLOAD_TIME",
    "DEFAULT_TAR_RETRIES",
    "DEFAULT_TIMEOUT",
    "DOWNLOAD_CHUNK_SIZE",
    "PE_FILE_EXTENSIONS",
    "REPO_OPEN_ERRORS",
    "RETRYABLE_HTTP_STATUSES",
    "IncompleteDownloadError",
    "PackageGrokError",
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
    "open_repo",
    "pefile_set_max_import_symbols",
]

DEFAULT_MAX_WORKERS = 8


@dataclass
class PackageFailure:
    package: str
    reason: str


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


class ProblematicImportSearcher:
    def __init__(
        self,
        problem_dll_symbols,
        local_mirror: str | os.PathLike[str] | None = None,
        artifacts: Mapping[str, str | os.PathLike[str]] | None = None,
        verbose: int = 0,
    ) -> None:
        self.problem_dlls = problem_dll_symbols
        self.local_mirror = Path(local_mirror) if local_mirror is not None else None
        self.artifacts = {k: Path(v) for k, v in artifacts.items()} if artifacts else None
        self.verbose = verbose

    def _is_remote(self, pkg) -> bool:
        if self.artifacts and pkg.name in self.artifacts:
            return False
        return self.local_mirror is None

    def _open_package(self, pkg):
        if self.artifacts and pkg.name in self.artifacts:
            return self.artifacts[pkg.name].open("rb")
        if self.local_mirror is not None:
            return (self.local_mirror / pkg.filename).open("rb")
        return download_to_tempfile(f"{pkg.db.url}/{pkg.filename}")

    def _scan_package(self, pkg, expected_pe_files: set[str] | None = None):
        with self._open_package(pkg) as pkgfile, closing(iter_pe_binaries(pkgfile, expected_pe_files)) as members:
            for member_name, data in members:
                if has_problematic_import(member_name, data, self.problem_dlls, self.verbose):
                    return pkg

        return None

    def __call__(self, pkg):
        is_artifact = bool(self.artifacts and pkg.name in self.artifacts)
        expected_pe_files: set[str] | None = None

        if not is_artifact:
            expected_pe_files = {f.removeprefix("./") for f in pkg.files if not f.endswith("/") and _is_pe_filename(f)}
            if not expected_pe_files:
                return None

        attempts = DEFAULT_TAR_RETRIES if self._is_remote(pkg) else 1

        for attempt in range(1, attempts + 1):
            try:
                return self._scan_package(pkg, expected_pe_files)
            except ARCHIVE_ERRORS as exc:
                if attempt < attempts:
                    time.sleep(_backoff_delay(attempt))
                    continue
                suffix = f" (after {attempt} attempts)" if attempt > 1 else ""
                raise PackageGrokError(f"corrupt/truncated archive: {exc}{suffix}") from exc


def grok_dependency_tree(
    repo,
    package,
    package_handler,
    *,
    failures: list[PackageFailure] | None = None,
    max_workers: int = DEFAULT_MAX_WORKERS,
):
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        makedepend = {}
        done = {}
        future_to_pkg = {}

        todo = {package} if isinstance(package, str) else set(package)

        # Check packages that immediately makedepend on the given package
        # https://github.com/jeremyd2019/package-grokker/issues/6
        for pkgname in list(todo):
            pkg = repo.get_pkg(pkgname)
            if pkg is None:
                msg = "package not found in sync database"
                if failures is not None:
                    failures.append(PackageFailure(pkgname, msg))
                    todo.discard(pkgname)
                    continue
                raise PackageGrokError(f"{pkgname}: {msg}")

            for rdep in pkg.compute_rdepends("makedepends"):
                if rdep not in makedepend:
                    rdep_pkg = repo.get_pkg(rdep)
                    if rdep_pkg is not None:
                        fut = executor.submit(package_handler, rdep_pkg)
                        makedepend[rdep] = fut
                        future_to_pkg[fut] = rdep

        while todo:
            more = set()
            for pkgname in todo:
                pkg = repo.get_pkg(pkgname)
                if pkg is None:
                    continue
                more.update(rdep for rdep in pkg.compute_requiredby() if rdep not in done and rdep not in todo)
                if pkgname in makedepend:
                    done[pkgname] = makedepend.pop(pkgname)
                else:
                    fut = executor.submit(package_handler, pkg)
                    done[pkgname] = fut
                    future_to_pkg[fut] = pkgname
            todo = more

        del repo

        seen_bases: set[str] = set()
        futures = set(done.values())
        futures.update(makedepend.values())
        for future in concurrent.futures.as_completed(futures):
            try:
                result = future.result()
            except Exception as exc:
                pkgname = future_to_pkg[future]
                reason = _format_exception(exc)
                if failures is not None:
                    failures.append(PackageFailure(pkgname, reason))
                    continue
                raise PackageGrokError(f"Failed to grok package {pkgname}: {reason}") from exc
            if result is not None and result.base not in seen_bases:
                seen_bases.add(result.base)
                yield result.base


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
