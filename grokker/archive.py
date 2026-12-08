from __future__ import annotations

import tarfile
from collections.abc import Collection, Generator
from pathlib import PurePosixPath
from typing import IO

# python uses .pyd for extensions, ruby uses .so, and octave uses .oct
PE_FILE_EXTENSIONS = frozenset((".dll", ".exe", ".pyd", ".so", ".oct"))


def _is_pe_filename(filename: str) -> bool:
    return PurePosixPath(filename).suffix.lower() in PE_FILE_EXTENSIONS


def _open_tar(fileobj: IO[bytes]) -> tarfile.TarFile:
    # Two literal modes on purpose: typeshed has separate overloads, a Literal union fails type checks
    if fileobj.seekable():
        return tarfile.open(fileobj=fileobj, mode="r:*")
    return tarfile.open(fileobj=fileobj, mode="r|*")


def iter_pe_binaries(
    fileobj: IO[bytes],
    expected_pe_files: Collection[str] | None = None,
) -> Generator[tuple[str, bytes]]:
    """Yield (member name, contents) for each regular PE file in the tarball.

    When expected_pe_files is given, stop reading once every listed path was seen.
    Close the generator (e.g. via contextlib.closing) if you stop consuming early.
    """
    remaining = set(expected_pe_files) if expected_pe_files is not None else None
    if remaining is not None and not remaining:
        return

    with _open_tar(fileobj) as tar:
        for entry in tar:
            name = entry.name.removeprefix("./")

            # Discard before isreg(): pacman's .files DB lists symlinks too
            if remaining is not None:
                remaining.discard(name)

            if entry.isreg() and _is_pe_filename(name):
                extracted = tar.extractfile(entry)
                if extracted is not None:
                    with extracted as infofile:
                        data = infofile.read()
                    yield entry.name, data

            if remaining is not None and not remaining:
                break
