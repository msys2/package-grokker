from __future__ import annotations

import concurrent.futures
import os
from collections.abc import Callable, Generator, Iterable, Mapping
from contextlib import AbstractContextManager, closing
from pathlib import Path
from typing import IO

import pacdb

from grokker.io.download import download_to_tempfile
from grokker.io.errors import PackageError, format_exception
from grokker.io.retry import read_archive
from grokker.models import Finding, Identified, PackageFailure, RemovedExports
from grokker.pe.archive import expected_pe_paths, iter_pe_binaries
from grokker.pe.imports import find_removed_imports, imports_removed_export

DEFAULT_MAX_WORKERS = 8


class ImportScanner:
    """Callable that returns a Finding if any of a package's PE binaries imports something in `removed`.

    Instances are called from many threads at once, so every attribute is read-only after __init__.
    """

    def __init__(
        self,
        removed: RemovedExports,
        local_mirror: str | os.PathLike[str] | None = None,
        artifacts: Mapping[str, str | os.PathLike[str]] | None = None,
        verbose: int = 0,
        explain: bool = False,
    ) -> None:
        self.removed = removed
        self.local_mirror = Path(local_mirror) if local_mirror is not None else None
        self.artifacts = {k: Path(v) for k, v in artifacts.items()} if artifacts else None
        self.verbose = verbose
        self.explain = explain

    def _is_artifact(self, pkg: pacdb.Package) -> bool:
        return bool(self.artifacts and pkg.name in self.artifacts)

    def _open_package(self, pkg: pacdb.Package) -> AbstractContextManager[IO[bytes]]:
        if self.artifacts and pkg.name in self.artifacts:
            return self.artifacts[pkg.name].open("rb")

        if self.local_mirror is not None:
            return (self.local_mirror / pkg.filename).open("rb")

        if pkg.db is None or pkg.db.url is None:
            raise PackageError(f"Package {pkg.name} has no database URL")

        return download_to_tempfile(f"{pkg.db.url}/{pkg.filename}")

    def _scan(self, pkg: pacdb.Package, expected_pe_files: frozenset[str] | None) -> Finding | None:
        with self._open_package(pkg) as pkgfile, closing(iter_pe_binaries(pkgfile, expected_pe_files)) as members:
            for member_name, data in members:
                if imports_removed_export(member_name, data, self.removed, self.verbose):
                    # Explaining re-parses one binary; it only happens for hits, never on the scan path.
                    matches = find_removed_imports(data, self.removed) if self.explain else ()
                    return Finding(pkg.name, pkg.base, member_name, matches)
        return None

    def __call__(self, pkg: pacdb.Package) -> Finding | None:
        # Local artifacts are new builds, so the repo's .files list does not describe them: no early exit for those
        expected_pe_files: frozenset[str] | None = None

        if not self._is_artifact(pkg):
            expected_pe_files = expected_pe_paths(pkg.files)

            if not expected_pe_files:
                return None

        is_remote = not self._is_artifact(pkg) and self.local_mirror is None

        return read_archive(lambda: self._scan(pkg, expected_pe_files), remote=is_remote)


def find_affected_pkgbases[R: Identified](
    repo: pacdb.Database,
    package: str | Iterable[str],
    scan: Callable[[pacdb.Package], R | None],
    *,
    failures: list[PackageFailure] | None = None,
    max_workers: int = DEFAULT_MAX_WORKERS,
    on_flagged: Callable[[R], None] | None = None,
) -> Generator[str]:
    """Scan the reverse dependencies of `package` and yield the pkgbase of each one that `scan` flags.

    Scans reverse dependencies (`requiredby`) transitively, plus packages that directly makedepend on `package`.
    Per-package errors go to `failures` when given, otherwise they raise PackageError.
    `on_flagged` sees every flagged result (several per pkgbase for split packages), in the caller's thread.
    """
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        makedepend: dict[str, concurrent.futures.Future[R | None]] = {}
        done: dict[str, concurrent.futures.Future[R | None]] = {}
        future_to_pkg: dict[concurrent.futures.Future[R | None], str] = {}

        todo = {package} if isinstance(package, str) else set(package)

        # Check packages that immediately makedepend on the given package
        # https://github.com/jeremyd2019/package-grokker/issues/6
        for pkgname in list(todo):
            pkg = repo.get_package(pkgname)
            if pkg is None:
                msg = "package not found in sync database"
                if failures is not None:
                    failures.append(PackageFailure(pkgname, msg))
                    todo.discard(pkgname)
                    continue
                raise PackageError(f"{pkgname}: {msg}")

            for rdep in pkg.reverse_depends("makedepends"):
                if rdep not in makedepend:
                    rdep_pkg = repo.get_package(rdep)
                    if rdep_pkg is not None:
                        fut = executor.submit(scan, rdep_pkg)
                        makedepend[rdep] = fut
                        future_to_pkg[fut] = rdep

        while todo:
            more: set[str] = set()
            for pkgname in todo:
                pkg = repo.get_package(pkgname)
                if pkg is None:
                    continue
                more.update(rdep for rdep in pkg.required_by() if rdep not in done and rdep not in todo)
                if pkgname in makedepend:
                    done[pkgname] = makedepend.pop(pkgname)
                else:
                    fut = executor.submit(scan, pkg)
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
                reason = format_exception(exc)
                if failures is not None:
                    failures.append(PackageFailure(pkgname, reason))
                    continue
                raise PackageError(f"Failed to grok package {pkgname}: {reason}") from exc
            if result is not None:
                if on_flagged is not None:
                    on_flagged(result)
                # pacman defaults pkgbase to the package name when %BASE% is absent.
                base = result.base or result.name
                if base not in seen_bases:
                    seen_bases.add(base)
                    yield base
