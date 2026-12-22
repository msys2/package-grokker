from __future__ import annotations

from pathlib import PurePosixPath

from grokker.io.download import is_remote_url, open_url
from grokker.io.retry import read_archive
from grokker.models import RemovedExports
from grokker.pe.exports import exports_for_package


def _exports_for_url(url: str, *, verbose: int = 0) -> dict[str, set[bytes]]:
    def read() -> dict[str, set[bytes]]:
        with open_url(url) as fileobj:
            return exports_for_package(fileobj, verbose=verbose)

    return read_archive(read, remote=is_remote_url(url))


def _exports_by_file_name(exports: dict[str, set[bytes]]) -> dict[bytes, set[bytes]]:
    """Merge per-path exports into per-file-name exports, since imports are resolved by file name."""
    by_name: dict[bytes, set[bytes]] = {}
    for member, symbols in exports.items():
        name = PurePosixPath(member).name.encode("ascii", errors="replace").lower()
        by_name.setdefault(name, set()).update(symbols)
    return by_name


def removed_exports(old_url: str, new_url: str, *, verbose: int = 0) -> RemovedExports:
    """DLLs and symbols that the old package build provided and the new one does not.

    Compared by file name, not path: a DLL that only moved (e.g. a version directory in its path) is not removed.
    """
    old_exports = _exports_by_file_name(_exports_for_url(old_url, verbose=verbose))
    new_exports = _exports_by_file_name(_exports_for_url(new_url, verbose=verbose))

    removed: list[RemovedExports] = []
    for name, symbols in old_exports.items():
        if name not in new_exports:
            # A vanished CLI .exe that exported nothing cannot break anyone.
            if not symbols and not name.endswith(b".dll"):
                continue
            removed.append(RemovedExports({name: ()}))
        elif gone := symbols - new_exports[name]:
            removed.append(RemovedExports({name: gone}))
    return RemovedExports.combine(removed)
