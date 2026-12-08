"""Stand-ins for pefile.PE, HTTP responses and pacdb objects."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from email.message import Message
from types import SimpleNamespace
from typing import Self

import pefile

from builders import FAKE_PE_MAGIC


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
