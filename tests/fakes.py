"""Stand-ins for pefile.PE, HTTP responses and pacdb objects."""

from __future__ import annotations

import json
from collections.abc import Iterable
from email.message import Message
from types import SimpleNamespace
from typing import Self

import pacdb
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


class FakeDB(pacdb.Database):
    def __init__(self, url: str | None = "https://mirror.example/ucrt64") -> None:
        self.name = "fake"
        self.url = url
        self.byname = {}
        self._rdepends_index = {}


class FakePkg(pacdb.Package):
    def __init__(
        self,
        name: str,
        base: str = "",
        filename: str = "",
        files: list[str] | None = None,
        rdepends_make: list[str] | None = None,
        requiredby: list[str] | None = None,
        db: pacdb.Database | None = None,
    ) -> None:
        entry = {
            "%NAME%": [name],
            "%BASE%": [base or name],
            "%FILENAME%": [filename or f"{name}-1.0-1-any.pkg.tar.zst"],
            "%FILES%": ["ucrt64/bin/app.exe"] if files is None else list(files),
        }
        super().__init__(db if db is not None else FakeDB(), entry)
        self.rdepends_make = list(rdepends_make) if rdepends_make is not None else []
        self.requiredby = list(requiredby) if requiredby is not None else []

    def compute_rdepends(
        self,
        dependattr: str = "depends",
        db: Iterable[pacdb.Package] | None = None,
    ) -> list[str]:
        return list(self.rdepends_make) if dependattr == "makedepends" else []

    def compute_requiredby(self, db: Iterable[pacdb.Package] | None = None) -> list[str]:
        return list(self.requiredby)


class FakeRepo(pacdb.Database):
    def __init__(self, pkgs: list[FakePkg]) -> None:
        self.name = "fake"
        self.url = None
        self.byname = {}
        self._rdepends_index = {}
        self._pkgs = {p.name: p for p in pkgs}

    def get_pkg(self, pkgname: str) -> FakePkg | None:
        return self._pkgs.get(pkgname)
