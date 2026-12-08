from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Protocol


@dataclass
class PackageFailure:
    package: str
    reason: str


class SyncDatabase(Protocol):
    @property
    def url(self) -> str | None: ...


class RepoPackage(Protocol):
    """The subset of pacdb.Package the scanner relies on."""

    @property
    def name(self) -> str: ...
    @property
    def base(self) -> str | None: ...
    @property
    def filename(self) -> str: ...
    @property
    def files(self) -> Iterable[str]: ...
    @property
    def db(self) -> SyncDatabase: ...

    def compute_rdepends(self, kind: str, /) -> Sequence[str]: ...
    def compute_requiredby(self) -> Iterable[str]: ...


class PackageRepo[P: RepoPackage](Protocol):
    def get_pkg(self, name: str, /) -> P | None: ...
