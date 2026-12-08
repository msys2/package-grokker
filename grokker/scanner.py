from __future__ import annotations

import concurrent.futures
import os
import time
from collections.abc import Callable, Generator, Iterable, Mapping
from collections.abc import Set as AbstractSet
from contextlib import AbstractContextManager, closing
from pathlib import Path
from typing import IO

from grokker.archive import _is_pe_filename, iter_pe_binaries
from grokker.models import PackageFailure, PackageRepo, RepoPackage
from grokker.pe_inspect import has_problematic_import
from grokker.repo import (
    ARCHIVE_ERRORS,
    DEFAULT_TAR_RETRIES,
    PackageGrokError,
    _backoff_delay,
    _format_exception,
    download_to_tempfile,
)

DEFAULT_MAX_WORKERS = 8


class ProblematicImportSearcher:
    def __init__(
        self,
        problem_dll_symbols: Mapping[bytes, AbstractSet[bytes]],
        local_mirror: str | os.PathLike[str] | None = None,
        artifacts: Mapping[str, str | os.PathLike[str]] | None = None,
        verbose: int = 0,
    ) -> None:
        # Frozen snapshot: shared read-only across worker threads (free-threaded safe)
        self.problem_dlls: Mapping[bytes, frozenset[bytes]] = {
            dll: frozenset(symbols) for dll, symbols in problem_dll_symbols.items()
        }
        self.local_mirror = Path(local_mirror) if local_mirror is not None else None
        self.artifacts = {k: Path(v) for k, v in artifacts.items()} if artifacts else None
        self.verbose = verbose

    def _is_remote(self, pkg: RepoPackage) -> bool:
        if self.artifacts and pkg.name in self.artifacts:
            return False
        return self.local_mirror is None

    def _open_package(self, pkg: RepoPackage) -> AbstractContextManager[IO[bytes]]:
        if self.artifacts and pkg.name in self.artifacts:
            return self.artifacts[pkg.name].open("rb")
        if self.local_mirror is not None:
            return (self.local_mirror / pkg.filename).open("rb")
        return download_to_tempfile(f"{pkg.db.url}/{pkg.filename}")

    def _scan_package[P: RepoPackage](self, pkg: P, expected_pe_files: frozenset[str] | None = None) -> P | None:
        with self._open_package(pkg) as pkgfile, closing(iter_pe_binaries(pkgfile, expected_pe_files)) as members:
            for member_name, data in members:
                if has_problematic_import(member_name, data, self.problem_dlls, self.verbose):
                    return pkg

        return None

    def __call__[P: RepoPackage](self, pkg: P) -> P | None:
        is_artifact = bool(self.artifacts and pkg.name in self.artifacts)
        expected_pe_files: frozenset[str] | None = None

        if not is_artifact:
            expected_pe_files = frozenset(
                f.removeprefix("./") for f in pkg.files if not f.endswith("/") and _is_pe_filename(f)
            )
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
        return None


def grok_dependency_tree[P: RepoPackage](
    repo: PackageRepo[P],
    package: str | Iterable[str],
    package_handler: Callable[[P], P | None],
    *,
    failures: list[PackageFailure] | None = None,
    max_workers: int = DEFAULT_MAX_WORKERS,
) -> Generator[str]:
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        makedepend: dict[str, concurrent.futures.Future[P | None]] = {}
        done: dict[str, concurrent.futures.Future[P | None]] = {}
        future_to_pkg: dict[concurrent.futures.Future[P | None], str] = {}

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
            more: set[str] = set()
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
            if result is not None:
                # pacman defaults pkgbase to the package name when %BASE% is absent.
                base = result.base or result.name
                if base not in seen_bases:
                    seen_bases.add(base)
                    yield base
