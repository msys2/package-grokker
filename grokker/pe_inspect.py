from __future__ import annotations

import struct
import sys
import threading
from collections.abc import Generator, Mapping
from collections.abc import Set as AbstractSet
from contextlib import closing, contextmanager
from typing import IO

import pefile

from grokker.archive import iter_pe_binaries

_pefile_lock = threading.Lock()
_pefile_refcount = 0
_pefile_orig_max_import_symbols: int | None = None

_IMPORT_DESC_STRUCT = struct.Struct("<5I")
_THUNK_STRUCT_32 = struct.Struct("<I")
_THUNK_STRUCT_64 = struct.Struct("<Q")
_DESC_CHUNK_ENTRIES = 64
_THUNK_CHUNK_ENTRIES = 512
_MAX_IMPORT_DESCRIPTORS = 4096
_MAX_IMPORT_THUNKS = 0x10000
_MAX_SYMBOLS = 0x10000


@contextmanager
def pefile_set_max_import_symbols(max_symbols: int) -> Generator[None]:
    # Thread-safe reference-counted bump for pefile's module-global limit.
    global _pefile_refcount, _pefile_orig_max_import_symbols
    with _pefile_lock:
        if _pefile_refcount == 0:
            _pefile_orig_max_import_symbols = pefile.MAX_IMPORT_SYMBOLS
        pefile.MAX_IMPORT_SYMBOLS = max(pefile.MAX_IMPORT_SYMBOLS, max_symbols)  # ty: ignore[invalid-assignment]
        _pefile_refcount += 1
    try:
        yield
    finally:
        with _pefile_lock:
            _pefile_refcount -= 1
            if _pefile_refcount == 0:
                orig = _pefile_orig_max_import_symbols
                _pefile_orig_max_import_symbols = None
                if orig is not None and pefile.MAX_IMPORT_SYMBOLS != orig:
                    pefile.MAX_IMPORT_SYMBOLS = orig  # ty: ignore[invalid-assignment]


def _emit_pe_warnings(member_name: str, pe: pefile.PE, verbose: int) -> None:
    if verbose < 2:
        return
    warnings = pe.get_warnings()
    if warnings:
        lines = [f"Warnings for {member_name}:"]
        lines.extend(f"  > {w}" for w in warnings)
        print("\n".join(lines), file=sys.stderr)


def _descriptor_imports_any_symbol(
    pe: pefile.PE,
    oft: int,
    ft: int,
    problem_symbols: AbstractSet[bytes],
    thunk_struct: struct.Struct,
    ordinal_flag: int,
) -> bool | None:
    """Scan a single IMAGE_IMPORT_DESCRIPTOR's ILT/IAT for problem_symbols.

    Returns True on match, False if cleanly scanned with no match, or None to
    fall back to pefile's full parser.
    """
    thunk_rva = oft or ft
    if not thunk_rva:
        return False

    entry_size = thunk_struct.size
    chunk_bytes = entry_size * _THUNK_CHUNK_ENTRIES
    seen = 0

    while seen < _MAX_IMPORT_THUNKS:
        try:
            raw = pe.get_data(thunk_rva, chunk_bytes)
        except pefile.PEFormatError:
            return None

        aligned = len(raw) - (len(raw) % entry_size)
        if aligned == 0:
            return None

        for (thunk,) in thunk_struct.iter_unpack(raw[:aligned]):
            if thunk == 0:
                if seen == 0 and oft and ft and oft != ft:
                    return None
                return False
            seen += 1
            if seen > _MAX_IMPORT_THUNKS:
                return None
            if thunk & ordinal_flag:
                continue
            try:
                sym_name = pe.get_string_at_rva(thunk + 2)
            except pefile.PEFormatError:
                return None
            if not sym_name:
                return None
            if sym_name in problem_symbols:
                return True

        thunk_rva += aligned

    return None


def _has_problematic_import_fast(
    pe: pefile.PE,
    problem_dlls: Mapping[bytes, AbstractSet[bytes]],
) -> bool | None:
    """Fast-path import check reading only IMAGE_IMPORT_DESCRIPTORs and
    thunks for matching DLLs.

    Returns True on match, False on confirmed non-match, or None to fall back
    to pe.parse_data_directories().
    """
    opt_header = getattr(pe, "OPTIONAL_HEADER", None)
    data_dirs = getattr(opt_header, "DATA_DIRECTORY", None)
    if not isinstance(data_dirs, list):
        return None

    import_idx = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]
    if len(data_dirs) <= import_idx:
        return False

    import_rva = getattr(data_dirs[import_idx], "VirtualAddress", None)
    if not isinstance(import_rva, int):
        return None
    if import_rva == 0:
        return False

    pe_type = getattr(pe, "PE_TYPE", None)
    if pe_type == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS:
        thunk_struct = _THUNK_STRUCT_64
        ordinal_flag = 1 << 63
    elif pe_type == pefile.OPTIONAL_HEADER_MAGIC_PE:
        thunk_struct = _THUNK_STRUCT_32
        ordinal_flag = 1 << 31
    else:
        return None

    desc_rva = import_rva
    desc_size = _IMPORT_DESC_STRUCT.size
    desc_chunk_bytes = desc_size * _DESC_CHUNK_ENTRIES
    seen_descs = 0

    while seen_descs < _MAX_IMPORT_DESCRIPTORS:
        try:
            raw = pe.get_data(desc_rva, desc_chunk_bytes)
        except pefile.PEFormatError:
            return None

        aligned = len(raw) - (len(raw) % desc_size)
        if aligned == 0:
            return None

        for oft, ts, fc, name_rva, ft in _IMPORT_DESC_STRUCT.iter_unpack(raw[:aligned]):
            if not (oft or ts or fc or name_rva or ft):
                return False
            seen_descs += 1
            if seen_descs > _MAX_IMPORT_DESCRIPTORS:
                return None

            if name_rva and (oft or ft):
                try:
                    dll_name = pe.get_string_at_rva(name_rva)
                except pefile.PEFormatError:
                    return None
                if not dll_name:
                    return None
                problem_symbols = problem_dlls.get(dll_name.lower())
                if problem_symbols is not None:
                    if not problem_symbols:
                        return True
                    match = _descriptor_imports_any_symbol(
                        pe,
                        oft,
                        ft,
                        problem_symbols,
                        thunk_struct,
                        ordinal_flag,
                    )
                    if match is True:
                        return True
                    if match is None:
                        return None

        desc_rva += aligned

    return None


def has_problematic_import(
    member_name: str,
    data: bytes,
    problem_dlls: Mapping[bytes, AbstractSet[bytes]],
    verbose: int = 0,
) -> bool:
    """True if the PE image imports a removed DLL (empty symbol set) or a removed symbol."""
    try:
        with closing(pefile.PE(data=data, fast_load=True, max_symbol_exports=_MAX_SYMBOLS)) as pe:
            fast_match = _has_problematic_import_fast(pe, problem_dlls)
            if fast_match is not None:
                _emit_pe_warnings(member_name, pe, verbose)
                return fast_match

            # Rare fallback: the only place the pefile global-limit lock is taken.
            with pefile_set_max_import_symbols(_MAX_SYMBOLS):
                pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])

            _emit_pe_warnings(member_name, pe, verbose)

            for imp_entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", ()):
                problem_symbols = problem_dlls.get(imp_entry.dll.lower())
                if problem_symbols is not None:
                    if not problem_symbols:
                        return True
                    for imp in imp_entry.imports:
                        if imp.name is not None and imp.name in problem_symbols:
                            return True
    except pefile.PEFormatError:
        pass
    return False


def exports_for_package(fileobj: IO[bytes], *, verbose: int = 0) -> dict[str, set[bytes]]:
    package_exports: dict[str, set[bytes]] = {}
    with closing(iter_pe_binaries(fileobj)) as members:
        for member_name, data in members:
            try:
                with closing(pefile.PE(data=data, fast_load=True, max_symbol_exports=_MAX_SYMBOLS)) as pe:
                    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])

                    _emit_pe_warnings(member_name, pe, verbose)

                    # assume we don't need to worry about ordinal-only exports
                    export_dir = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
                    if export_dir is not None:
                        package_exports[member_name] = {exp.name for exp in export_dir.symbols if exp.name is not None}
                    else:
                        package_exports[member_name] = set()
            except pefile.PEFormatError:
                continue
    return package_exports
