"""Shared fakes and builders for the test suite."""

from __future__ import annotations

import functools
import http.server
import io
import json
import lzma
import struct
import tarfile
import threading
import time
import unittest
from compression import zstd
from dataclasses import dataclass, field
from email.message import Message
from pathlib import Path
from types import SimpleNamespace
from typing import Self
from unittest import mock

import pefile
from grokker import download, retry, scanner
from grokker.models import RemovedExports

try:
    from compression import zstd as _stdlib_zstd

    def _compress_zst(data: bytes) -> bytes:
        return _stdlib_zstd.compress(data)
except ImportError:
    import zstandard

    def _compress_zst(data: bytes) -> bytes:
        return zstandard.ZstdCompressor().compress(data)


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


class FakePE:
    """Minimal pefile.PE stand-in compatible with both original and refactored code."""

    def __init__(self, data: bytes, fast_load: bool = False, **_kwargs: object) -> None:
        if not data.startswith(FAKE_PE_MAGIC):
            raise pefile.PEFormatError("Not a valid PE file")
        self._spec = json.loads(data[len(FAKE_PE_MAGIC) :].decode("ascii"))
        if not fast_load:
            self.parse_data_directories()

    def parse_data_directories(self, directories: list[int] | None = None) -> None:
        want_import = directories is None or pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"] in directories
        want_export = directories is None or pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"] in directories

        if want_import:
            self.DIRECTORY_ENTRY_IMPORT = [
                SimpleNamespace(
                    dll=dll.encode("ascii"),
                    imports=[SimpleNamespace(name=sym.encode("ascii")) for sym in syms],
                )
                for dll, syms in self._spec["imports"].items()
            ]

        if want_export and self._spec["exports"] is not None:
            self.DIRECTORY_ENTRY_EXPORT = SimpleNamespace(
                symbols=[SimpleNamespace(name=sym.encode("ascii")) for sym in self._spec["exports"]]
            )

    def show_warnings(self) -> None:
        return None

    def get_warnings(self) -> list[str]:
        return []

    def close(self) -> None:
        return None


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


class QuietHTTPRequestHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return None


def start_file_server(directory: Path) -> tuple[http.server.ThreadingHTTPServer, str]:
    handler = functools.partial(QuietHTTPRequestHandler, directory=str(directory))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_port}"


def patch_sleep(testcase: unittest.TestCase) -> mock.Mock:
    """Silence retry backoff in grokker modules without patching the shared `time` module."""
    sleep = mock.Mock()
    local_time = SimpleNamespace(sleep=sleep, monotonic=time.monotonic)
    for module in (download, retry):
        patcher = mock.patch.object(module, "time", local_time)
        patcher.start()
        testcase.addCleanup(patcher.stop)
    return sleep


def make_scanner(removed: dict[bytes, set[bytes]], *args: object, **kwargs: object) -> scanner.ImportScanner:
    return scanner.ImportScanner(RemovedExports(removed), *args, **kwargs)  # ty: ignore[invalid-argument-type]


class FakeHTTPResponse:
    def __init__(self, chunks: list[bytes], headers: dict[str, str] | None = None) -> None:
        self._chunks = list(chunks)
        self.headers = Message()
        for k, v in (headers or {}).items():
            self.headers[k] = v

    def read(self, _size: int = -1) -> bytes:
        if self._chunks:
            return self._chunks.pop(0)
        return b""

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_args: object) -> bool:
        return False


@dataclass
class FakeDB:
    url: str = "https://mirror.example/ucrt64"


@dataclass
class FakePkg:
    name: str
    base: str = ""
    filename: str = ""
    files: list[str] = field(default_factory=lambda: ["ucrt64/bin/app.exe"])
    rdepends_make: list[str] = field(default_factory=list)
    requiredby: list[str] = field(default_factory=list)
    db: FakeDB = field(default_factory=FakeDB)

    def __post_init__(self) -> None:
        if not self.base:
            self.base = self.name
        if not self.filename:
            self.filename = f"{self.name}-1.0-1-any.pkg.tar.zst"

    def compute_rdepends(self, kind: str) -> list[str]:
        return list(self.rdepends_make) if kind == "makedepends" else []

    def compute_requiredby(self) -> list[str]:
        return list(self.requiredby)


class FakeRepo:
    def __init__(self, pkgs: list[FakePkg]) -> None:
        self._pkgs = {p.name: p for p in pkgs}

    def get_pkg(self, name: str) -> FakePkg | None:
        return self._pkgs.get(name)


def make_tar_zst(files: dict[str, bytes]) -> bytes:
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return zstd.compress(tar_buf.getvalue())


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
