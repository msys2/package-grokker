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


def removed_exports(old_url: str, new_url: str, *, verbose: int = 0) -> RemovedExports:
    """DLLs and symbols that the old package build provided and the new one does not."""
    old_exports = _exports_for_url(old_url, verbose=verbose)
    new_exports = _exports_for_url(new_url, verbose=verbose)

    removed: list[RemovedExports] = []
    for member, symbols in old_exports.items():
        dll_name = PurePosixPath(member).name.encode("ascii", errors="replace").lower()
        if member not in new_exports:
            # A vanished CLI .exe that exported nothing cannot break anyone.
            if not symbols and not member.lower().endswith(".dll"):
                continue
            removed.append(RemovedExports({dll_name: ()}))
        elif gone := symbols - new_exports[member]:
            removed.append(RemovedExports({dll_name: gone}))
    return RemovedExports.combine(removed)
