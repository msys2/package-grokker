from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Protocol


@dataclass
class PackageFailure:
    package: str
    reason: str


@dataclass(frozen=True, slots=True, init=False)
class RemovedExports:
    """What the new package builds no longer provide, keyed by lowercase DLL file name.

    An empty symbol set means the whole DLL is gone, so any import of it breaks.
    Deeply immutable on purpose: one instance is shared by all scanner threads (free-threaded Python).
    """

    by_dll: Mapping[bytes, frozenset[bytes]]

    def __init__(self, by_dll: Mapping[bytes, Iterable[bytes]] | None = None) -> None:
        frozen = {dll: frozenset(symbols) for dll, symbols in (by_dll or {}).items()}
        object.__setattr__(self, "by_dll", MappingProxyType(frozen))

    def __bool__(self) -> bool:
        return bool(self.by_dll)

    @classmethod
    def combine(cls, parts: Iterable[RemovedExports]) -> RemovedExports:
        merged: dict[bytes, frozenset[bytes]] = {}

        for part in parts:
            for dll, symbols in part.by_dll.items():
                previous = merged.get(dll)

                if previous is None:
                    merged[dll] = symbols
                elif not previous or not symbols:
                    # Whole-DLL removal supersedes any list of single symbols.
                    merged[dll] = frozenset()
                else:
                    merged[dll] = previous | symbols

        return cls(merged)


@dataclass(frozen=True, slots=True)
class ImportMatch:
    """A removed DLL a binary imports; `symbols` are the removed symbols it uses (empty: the whole DLL is gone)."""

    dll: str
    symbols: tuple[str, ...] = ()


class Identified(Protocol):
    """What the dependency walk needs from a scan result to name its pkgbase."""

    @property
    def name(self) -> str: ...
    @property
    def base(self) -> str | None: ...


@dataclass(frozen=True, slots=True)
class Finding:
    """A package whose binary `member` imports something that was removed. `matches` is empty unless explained."""

    name: str
    base: str | None
    member: str
    matches: tuple[ImportMatch, ...] = ()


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
