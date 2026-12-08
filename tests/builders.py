"""Builders for synthetic PE images and package archives."""

from __future__ import annotations

import io
import json
import lzma
import struct
import tarfile
from compression import zstd
from pathlib import Path

try:
    from compression import zstd as _stdlib_zstd

    def _compress_zst(data: bytes) -> bytes:
        return _stdlib_zstd.compress(data)
except ImportError:
    import zstandard

    def _compress_zst(data: bytes) -> bytes:
        return zstandard.ZstdCompressor().compress(data)


def make_pkg_archive(files: dict[str, bytes], fmt: str = "zst") -> bytes:
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    raw_tar = tar_buf.getvalue()
    if fmt == "zst":
        return _compress_zst(raw_tar)
    if fmt == "xz":
        return lzma.compress(raw_tar)
    if fmt == "tar":
        return raw_tar
    raise ValueError(f"Unsupported format: {fmt}")


def write_pkg_archive(path: Path, files: dict[str, bytes], fmt: str = "zst") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(make_pkg_archive(files, fmt=fmt))
    return path


def make_tar_zst(files: dict[str, bytes]) -> bytes:
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return zstd.compress(tar_buf.getvalue())


def make_tar_zst_entries(
    entries: list[tuple[str, bytes | None, str | None]],
) -> bytes:
    """Build a .tar.zst from (name, regular_bytes, symlink_target) tuples."""
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w") as tar:
        for name, data, linkname in entries:
            info = tarfile.TarInfo(name=name)
            if linkname is not None:
                info.type = tarfile.SYMTYPE
                info.linkname = linkname
                tar.addfile(info)
            else:
                payload = data or b""
                info.size = len(payload)
                tar.addfile(info, io.BytesIO(payload))
    return zstd.compress(tar_buf.getvalue())


FAKE_PE_MAGIC = b"FAKEPE:"


def make_fake_pe(
    *,
    imports: dict[str, list[str]] | None = None,
    exports: list[str] | None = None,
) -> bytes:
    """Create a synthetic payload recognized by FakePE."""
    payload = {
        "imports": imports if imports is not None else {},
        "exports": exports,
    }
    return FAKE_PE_MAGIC + json.dumps(payload).encode("ascii")


def make_pe(
    imports: list[tuple[bytes, list[bytes | int]]] | None = None,
    *,
    pe64: bool = True,
    use_iat_only: bool = False,
    empty_ilt_with_iat: bool = False,
) -> bytes:
    """Build a minimal valid PE32/PE32+ image with an .idata import table."""
    section_rva = 0x1000
    file_align = 0x200
    section_align = 0x1000

    if pe64:
        machine = 0x8664
        thunk_fmt = "<Q"
        thunk_size = 8
        ordinal_flag = 1 << 63
    else:
        machine = 0x014C
        thunk_fmt = "<I"
        thunk_size = 4
        ordinal_flag = 1 << 31

    imports = imports or []
    if imports:
        desc_table_size = (len(imports) + 1) * 20
        buf = bytearray(desc_table_size)
        for idx, (dll_name, symbols) in enumerate(imports):
            name_rva = section_rva + len(buf)
            buf.extend(dll_name + b"\x00")

            thunk_values: list[int] = []
            for sym in symbols:
                if isinstance(sym, int):
                    thunk_values.append(ordinal_flag | (sym & 0xFFFF))
                else:
                    if len(buf) % 2:
                        buf.append(0)
                    hint_rva = section_rva + len(buf)
                    buf.extend(struct.pack("<H", 0) + sym + b"\x00")
                    thunk_values.append(hint_rva)

            while len(buf) % thunk_size:
                buf.append(0)

            if use_iat_only:
                oft_rva = 0
            else:
                oft_rva = section_rva + len(buf)
                if empty_ilt_with_iat:
                    buf.extend(struct.pack(thunk_fmt, 0))
                else:
                    for val in (*thunk_values, 0):
                        buf.extend(struct.pack(thunk_fmt, val))

            ft_rva = section_rva + len(buf)
            for val in (*thunk_values, 0):
                buf.extend(struct.pack(thunk_fmt, val))

            struct.pack_into("<5I", buf, idx * 20, oft_rva, 0, 0, name_rva, ft_rva)

        import_rva = section_rva
        import_size = desc_table_size
        virtual_size = len(buf)
        pad = (-len(buf)) % file_align
        idata = bytes(buf) + b"\x00" * pad
    else:
        import_rva = 0
        import_size = 0
        virtual_size = file_align
        idata = b"\x00" * file_align

    size_of_image = section_rva + ((max(virtual_size, 1) + section_align - 1) // section_align * section_align)

    data_dirs = bytearray(16 * 8)
    struct.pack_into("<II", data_dirs, 1 * 8, import_rva, import_size)

    if pe64:
        opt_std = struct.pack("<HBBIIIII", 0x20B, 0, 0, 0, 0, 0, 0, section_rva)
        opt_win = struct.pack(
            "<QIIHHHHHHIIIIHHQQQQII",
            0x140000000,
            section_align,
            file_align,
            6,
            0,
            0,
            0,
            6,
            0,
            0,
            size_of_image,
            file_align,
            0,
            3,
            0,
            0x100000,
            0x1000,
            0x100000,
            0x1000,
            0,
            16,
        )
    else:
        opt_std = struct.pack("<HBBIIIIII", 0x10B, 0, 0, 0, 0, 0, 0, section_rva, section_rva)
        opt_win = struct.pack(
            "<IIIHHHHHHIIIIHHIIIIII",
            0x400000,
            section_align,
            file_align,
            6,
            0,
            0,
            0,
            6,
            0,
            0,
            size_of_image,
            file_align,
            0,
            3,
            0,
            0x100000,
            0x1000,
            0x100000,
            0x1000,
            0,
            16,
        )

    opt_header = opt_std + opt_win + bytes(data_dirs)
    dos_header = b"MZ" + b"\x00" * 58 + struct.pack("<I", 0x40)
    pe_sig = b"PE\x00\x00"
    coff_header = struct.pack("<HHIIIHH", machine, 1, 0, 0, 0, len(opt_header), 0x0002)
    sec_header = struct.pack(
        "<8sIIIIIIHHI",
        b".idata\x00\x00",
        virtual_size,
        section_rva,
        len(idata),
        file_align,
        0,
        0,
        0,
        0,
        0xC0000040,
    )

    headers = dos_header + pe_sig + coff_header + opt_header + sec_header
    return headers + b"\x00" * (file_align - len(headers)) + idata
