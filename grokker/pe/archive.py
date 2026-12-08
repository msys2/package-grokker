from __future__ import annotations

import tarfile
from collections.abc import Collection, Generator, Iterable
from pathlib import PurePosixPath
from typing import IO

# python uses .pyd for extensions, ruby uses .so, and octave uses .oct
PE_FILE_EXTENSIONS = frozenset((".dll", ".exe", ".pyd", ".so", ".oct"))


def is_pe_filename(filename: str) -> bool:
    return PurePosixPath(filename).suffix.lower() in PE_FILE_EXTENSIONS


def expected_pe_paths(package_files: Iterable[str]) -> frozenset[str]:
    """PE binaries listed in a package's pacman `.files` entry, as tar member names.

    Never restrict this to `bin/`: extension modules (e.g. .pyd) live under site-packages.
    """
    return frozenset(f.removeprefix("./") for f in package_files if not f.endswith("/") and is_pe_filename(f))


def open_tar(fileobj: IO[bytes]) -> tarfile.TarFile:
    # Two literal modes on purpose: typeshed has separate overloads, a Literal union fails type checks.
    # Do not pass bufsize: a 1 MiB value doubled runtime on 3.14 and is ignored for "r:*" anyway.
    # It doesn't change much for 3.15 too.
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
    # Own copy: callers share one frozenset across retries and threads.
    remaining = set(expected_pe_files) if expected_pe_files is not None else None
    if remaining is not None and not remaining:
        return

    with open_tar(fileobj) as tar:
        for entry in tar:
            name = entry.name.removeprefix("./")

            # Discard before isreg(): pacman's .files DB lists symlinks too, and they must not block early exit.
            if remaining is not None:
                remaining.discard(name)

            if entry.isreg() and is_pe_filename(name):
                extracted = tar.extractfile(entry)
                if extracted is not None:
                    with extracted as infofile:
                        data = infofile.read()
                    yield entry.name, data

            if remaining is not None and not remaining:
                break
