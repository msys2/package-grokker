from __future__ import annotations

import concurrent.futures
import os
from collections.abc import Callable, Generator, Iterable, Mapping
from contextlib import AbstractContextManager, closing
from pathlib import Path
from typing import IO

from grokker.io.download import download_to_tempfile
from grokker.io.errors import PackageError, format_exception
from grokker.io.retry import read_archive
from grokker.models import PackageFailure, PackageRepo, RemovedExports, RepoPackage
from grokker.pe.archive import expected_pe_paths, iter_pe_binaries
from grokker.pe.imports import imports_removed_export

DEFAULT_MAX_WORKERS = 8


class ImportScanner:
    """Callable that returns the package if any of its PE binaries imports something in `removed`.

    Instances are called from many threads at once, so every attribute is read-only after __init__.
    """

    def __init__(
        self,
        removed: RemovedExports,
        local_mirror: str | os.PathLike[str] | None = None,
        artifacts: Mapping[str, str | os.PathLike[str]] | None = None,
        verbose: int = 0,
    ) -> None:
        self.removed = removed
        self.local_mirror = Path(local_mirror) if local_mirror is not None else None
        self.artifacts = {k: Path(v) for k, v in artifacts.items()} if artifacts else None
        self.verbose = verbose

    def _is_artifact(self, pkg: RepoPackage) -> bool:
        return bool(self.artifacts and pkg.name in self.artifacts)

    def _open_package(self, pkg: RepoPackage) -> AbstractContextManager[IO[bytes]]:
        if self.artifacts and pkg.name in self.artifacts:
            return self.artifacts[pkg.name].open("rb")

        if self.local_mirror is not None:
            return (self.local_mirror / pkg.filename).open("rb")

        return download_to_tempfile(f"{pkg.db.url}/{pkg.filename}")

    def _scan[P: RepoPackage](self, pkg: P, expected_pe_files: frozenset[str] | None) -> P | None:
        with self._open_package(pkg) as pkgfile, closing(iter_pe_binaries(pkgfile, expected_pe_files)) as members:
            for member_name, data in members:
                if imports_removed_export(member_name, data, self.removed, self.verbose):
                    return pkg

        return None

    def __call__[P: RepoPackage](self, pkg: P) -> P | None:
        # Local artifacts are new builds, so the repo's .files list does not describe them: no early exit for those
        expected_pe_files: frozenset[str] | None = None

        if not self._is_artifact(pkg):
            expected_pe_files = expected_pe_paths(pkg.files)

            if not expected_pe_files:
                return None

        is_remote = not self._is_artifact(pkg) and self.local_mirror is None

        return read_archive(lambda: self._scan(pkg, expected_pe_files), remote=is_remote)


def find_affected_pkgbases[P: RepoPackage](
    repo: PackageRepo[P],
    package: str | Iterable[str],
    scan: Callable[[P], P | None],
    *,
    failures: list[PackageFailure] | None = None,
    max_workers: int = DEFAULT_MAX_WORKERS,
) -> Generator[str]:
    """Scan the reverse dependencies of `package` and yield the pkgbase of each one that `scan` flags.

    Scans reverse dependencies (`requiredby`) transitively, plus packages that directly makedepend on `package`.
    Per-package errors go to `failures` when given, otherwise they raise PackageError.
    """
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
                raise PackageError(f"{pkgname}: {msg}")

            for rdep in pkg.compute_rdepends("makedepends"):
                if rdep not in makedepend:
                    rdep_pkg = repo.get_pkg(rdep)
                    if rdep_pkg is not None:
                        fut = executor.submit(scan, rdep_pkg)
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
                # pacman defaults pkgbase to the package name when %BASE% is absent.
                base = result.base or result.name
                if base not in seen_bases:
                    seen_bases.add(base)
                    yield base
