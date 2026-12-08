from __future__ import annotations

from contextlib import closing
from typing import IO

import pefile

from grokker.pe.archive import iter_pe_binaries
from grokker.pe.common import MAX_SYMBOLS, emit_pe_warnings


def exports_for_package(fileobj: IO[bytes], *, verbose: int = 0) -> dict[str, set[bytes]]:
    package_exports: dict[str, set[bytes]] = {}

    with closing(iter_pe_binaries(fileobj)) as members:
        for member_name, data in members:
            try:
                with closing(pefile.PE(data=data, fast_load=True, max_symbol_exports=MAX_SYMBOLS)) as pe:
                    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])

                    emit_pe_warnings(member_name, pe, verbose)

                    # assume we don't need to worry about ordinal-only exports
                    export_dir = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
                    if export_dir is not None:
                        package_exports[member_name] = {exp.name for exp in export_dir.symbols if exp.name is not None}
                    else:
                        package_exports[member_name] = set()
            except pefile.PEFormatError:
                continue

    return package_exports
