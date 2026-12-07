from __future__ import annotations

import concurrent.futures
import http.client
import os
import random
import struct
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
from collections.abc import Mapping
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from urllib.parse import urlparse
from urllib.request import urlopen

import pacdb
import pefile
from compression.zstd import ZstdError

_pefile_lock = threading.Lock()
_pefile_refcount = 0
_pefile_orig_max_import_symbols: int | None = None

DEFAULT_MAX_WORKERS = 8
DEFAULT_TIMEOUT = 30
DEFAULT_DOWNLOAD_RETRIES = 4
DEFAULT_MAX_DOWNLOAD_TIME = 300.0  # 5 minutes per attempt
DEFAULT_TAR_RETRIES = 3
DOWNLOAD_CHUNK_SIZE = 256 * 1024

_IMPORT_DESC_STRUCT = struct.Struct("<5I")
_THUNK_STRUCT_32 = struct.Struct("<I")
_THUNK_STRUCT_64 = struct.Struct("<Q")
_DESC_CHUNK_ENTRIES = 64
_THUNK_CHUNK_ENTRIES = 512
_MAX_IMPORT_DESCRIPTORS = 4096
_MAX_IMPORT_THUNKS = 0x10000

RETRYABLE_HTTP_STATUSES = frozenset({408, 429, 500, 502, 503, 504})
ARCHIVE_ERRORS = (tarfile.TarError, ZstdError, EOFError)
REPO_OPEN_ERRORS = (
    OSError,
    http.client.HTTPException,
    KeyError,
    ValueError,
    *ARCHIVE_ERRORS,
)

# python uses .pyd for extensions, ruby uses .so, and octave uses .oct
PE_FILE_EXTENSIONS = frozenset((".dll", ".exe", ".pyd", ".so", ".oct"))


class PackageGrokError(RuntimeError):
    pass


class IncompleteDownloadError(OSError):
    pass


@dataclass
class PackageFailure:
    package: str
    reason: str


def _descriptor_imports_any_symbol(
    pe: pefile.PE,
    oft: int,
    ft: int,
    problem_symbols: set[bytes],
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
    problem_dlls: Mapping[bytes, set[bytes]],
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


def _backoff_delay(attempt: int, base: float = 1.0) -> float:
    return base * (2 ** (attempt - 1)) + random.uniform(0, 0.5)


def _escape_gha_data(value: str) -> str:
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _format_exception(exc: BaseException) -> str:
    if isinstance(exc, (PackageGrokError, IncompleteDownloadError)):
        return str(exc)
    if isinstance(exc, urllib.error.HTTPError):
        return f"HTTP {exc.code} {exc.reason}"
    if isinstance(exc, urllib.error.URLError):
        return str(exc.reason)
    msg = str(exc)
    return f"{type(exc).__name__}: {msg}" if msg else type(exc).__name__


def _is_retryable_error(exc: BaseException) -> bool:
    if isinstance(exc, urllib.error.HTTPError):
        return exc.code in RETRYABLE_HTTP_STATUSES
    return isinstance(
        exc,
        (
            IncompleteDownloadError,
            urllib.error.URLError,
            http.client.HTTPException,
            TimeoutError,
            OSError,
        ),
    )


def _is_pe_filename(filename: str) -> bool:
    return PurePosixPath(filename).suffix.lower() in PE_FILE_EXTENSIONS


def emit_error(message: str) -> None:
    print(f"ERROR: {message}", file=sys.stderr)
    if os.environ.get("GITHUB_ACTIONS") == "true":
        print(f"::error::{_escape_gha_data(message)}")


@contextmanager
def download_to_tempfile(
    url: str,
    *,
    retries: int = DEFAULT_DOWNLOAD_RETRIES,
    timeout: int = DEFAULT_TIMEOUT,
    max_download_time: float = DEFAULT_MAX_DOWNLOAD_TIME,
    backoff: float = 1.0,
):
    for attempt in range(1, retries + 1):
        with tempfile.TemporaryFile() as tmp:
            try:
                deadline = time.monotonic() + max_download_time
                with urlopen(url, timeout=timeout) as resp:
                    content_length_hdr = (
                        None
                        if resp.headers.get("Content-Encoding")
                        else resp.headers.get("Content-Length")
                    )
                    expected_size = (
                        int(content_length_hdr)
                        if content_length_hdr and content_length_hdr.isdigit()
                        else None
                    )

                    bytes_read = 0
                    while chunk := resp.read(DOWNLOAD_CHUNK_SIZE):
                        tmp.write(chunk)
                        bytes_read += len(chunk)
                        if time.monotonic() > deadline:
                            raise IncompleteDownloadError(
                                f"download timed out after {max_download_time:.0f}s "
                                f"({bytes_read} bytes read)"
                            )

                if expected_size is not None and bytes_read != expected_size:
                    raise IncompleteDownloadError(
                        f"download truncated: got {bytes_read}/{expected_size} bytes"
                    )
                if bytes_read == 0:
                    raise IncompleteDownloadError("empty response body")

                tmp.seek(0)
            except (OSError, http.client.HTTPException) as exc:
                if attempt >= retries or not _is_retryable_error(exc):
                    suffix = f" (after {attempt} attempts)" if attempt > 1 else ""
                    raise PackageGrokError(f"{_format_exception(exc)}{suffix}") from exc
            else:
                yield tmp
                return

        time.sleep(_backoff_delay(attempt, backoff))


def _open_url(
    url: str,
    *,
    retries: int = DEFAULT_DOWNLOAD_RETRIES,
    timeout: int = DEFAULT_TIMEOUT,
):
    if urlparse(url).scheme in ("http", "https"):
        return download_to_tempfile(url, retries=retries, timeout=timeout)
    try:
        return urlopen(url)
    except (urllib.error.URLError, OSError) as exc:
        raise PackageGrokError(_format_exception(exc)) from exc


def open_repo(
    repo_name: str,
    local_mirror: str | os.PathLike[str] | None = None,
) -> tuple[pacdb.Database, Path | None]:
    resolved_mirror: Path | None = None
    try:
        if local_mirror is not None:
            base = Path(local_mirror).resolve()
            if repo_name == "msys":
                resolved_mirror = base / repo_name / "x86_64"
            else:
                resolved_mirror = base / "mingw" / repo_name
            repo = pacdb.Database(
                repo_name,
                filename=str(resolved_mirror / f"{repo_name}.files"),
            )
        elif repo_name == "msys":
            repo = pacdb.msys_db_by_arch("x86_64", "files")
        else:
            repo = pacdb.mingw_db_by_name(repo_name, "files")
    except REPO_OPEN_ERRORS as exc:
        raise PackageGrokError(_format_exception(exc)) from exc
    return repo, resolved_mirror


def report_failures(failures: list[PackageFailure]) -> None:
    if not failures:
        return

    is_gha = os.environ.get("GITHUB_ACTIONS") == "true"
    sorted_failures = sorted(failures, key=lambda f: f.package)

    print(
        f"\nFailed to grok {len(sorted_failures)} package(s):",
        file=sys.stderr,
    )
    for failure in sorted_failures:
        print(f"  - {failure.package}: {failure.reason}", file=sys.stderr)
        if is_gha:
            msg = _escape_gha_data(
                f"Failed to grok {failure.package}: {failure.reason}"
            )
            print(f"::error::{msg}")


@contextmanager
def pefile_set_max_import_symbols(max_symbols: int):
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
            if _pefile_refcount == 0 and _pefile_orig_max_import_symbols is not None:
                pefile.MAX_IMPORT_SYMBOLS = _pefile_orig_max_import_symbols  # ty: ignore[invalid-assignment]
                _pefile_orig_max_import_symbols = None


def _emit_pe_warnings(member_name: str, pe: pefile.PE, verbose: int) -> None:
    if verbose < 2:
        return
    warnings = pe.get_warnings()
    if warnings:
        lines = [f"Warnings for {member_name}:"]
        lines.extend(f"  > {w}" for w in warnings)
        print("\n".join(lines), file=sys.stderr)


def _open_tar(fileobj) -> tarfile.TarFile:
    if fileobj.seekable():
        return tarfile.open(fileobj=fileobj, mode="r:*")
    return tarfile.open(fileobj=fileobj, mode="r|*")


class ProblematicImportSearcher:
    def __init__(
        self,
        problem_dll_symbols,
        local_mirror: str | os.PathLike[str] | None = None,
        artifacts: Mapping[str, str | os.PathLike[str]] | None = None,
        verbose: int = 0,
    ):
        self.problem_dlls = problem_dll_symbols
        self.local_mirror = Path(local_mirror) if local_mirror is not None else None
        self.artifacts = (
            {k: Path(v) for k, v in artifacts.items()} if artifacts else None
        )
        self.verbose = verbose

    def _is_remote(self, pkg) -> bool:
        if self.artifacts and pkg.name in self.artifacts:
            return False
        return self.local_mirror is None

    def _open_package(self, pkg):
        if self.artifacts and pkg.name in self.artifacts:
            return self.artifacts[pkg.name].open("rb")
        if self.local_mirror is not None:
            return (self.local_mirror / pkg.filename).open("rb")
        return download_to_tempfile(f"{pkg.db.url}/{pkg.filename}")

    def _scan_package(self, pkg, expected_pe_files: set[str] | None = None):
        remaining = set(expected_pe_files) if expected_pe_files is not None else None
        if remaining is not None and not remaining:
            return None

        with self._open_package(pkg) as pkgfile, _open_tar(fileobj=pkgfile) as tar:
            for entry in tar:
                name = entry.name.removeprefix("./")
                if remaining is not None:
                    remaining.discard(name)

                if entry.isreg() and _is_pe_filename(name):
                    extracted = tar.extractfile(entry)
                    if extracted is not None:
                        try:
                            with (
                                extracted as infofile,
                                closing(
                                    pefile.PE(
                                        data=infofile.read(),
                                        fast_load=True,
                                        max_symbol_exports=0x10000,
                                    )
                                ) as pe,
                            ):
                                fast_match = _has_problematic_import_fast(
                                    pe, self.problem_dlls
                                )
                                if fast_match is True:
                                    _emit_pe_warnings(entry.name, pe, self.verbose)
                                    return pkg
                                if fast_match is False:
                                    _emit_pe_warnings(entry.name, pe, self.verbose)
                                else:
                                    with pefile_set_max_import_symbols(0x10000):
                                        pe.parse_data_directories(
                                            directories=[
                                                pefile.DIRECTORY_ENTRY[
                                                    "IMAGE_DIRECTORY_ENTRY_IMPORT"
                                                ]
                                            ]
                                        )

                                    _emit_pe_warnings(entry.name, pe, self.verbose)

                                    for imp_entry in getattr(
                                        pe, "DIRECTORY_ENTRY_IMPORT", ()
                                    ):
                                        problem_symbols = self.problem_dlls.get(
                                            imp_entry.dll.lower()
                                        )
                                        if problem_symbols is not None:
                                            if not problem_symbols:
                                                return pkg
                                            for imp in imp_entry.imports:
                                                if (
                                                    imp.name is not None
                                                    and imp.name in problem_symbols
                                                ):
                                                    return pkg
                        except pefile.PEFormatError:
                            pass

                if remaining is not None and not remaining:
                    break

        return None

    def __call__(self, pkg):
        is_artifact = bool(self.artifacts and pkg.name in self.artifacts)
        expected_pe_files: set[str] | None = None

        if not is_artifact:
            expected_pe_files = {
                f.removeprefix("./")
                for f in pkg.files
                if not f.endswith("/") and _is_pe_filename(f)
            }
            if not expected_pe_files:
                return None

        attempts = DEFAULT_TAR_RETRIES if self._is_remote(pkg) else 1

        for attempt in range(1, attempts + 1):
            try:
                return self._scan_package(pkg, expected_pe_files)
            except ARCHIVE_ERRORS as exc:
                if attempt < attempts:
                    time.sleep(_backoff_delay(attempt))
                    continue
                suffix = f" (after {attempt} attempts)" if attempt > 1 else ""
                raise PackageGrokError(
                    f"corrupt/truncated archive: {exc}{suffix}"
                ) from exc


def grok_dependency_tree(
    repo,
    package,
    package_handler,
    *,
    failures: list[PackageFailure] | None = None,
    max_workers: int = DEFAULT_MAX_WORKERS,
):
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        makedepend = {}
        done = {}
        future_to_pkg = {}

        todo = {package} if isinstance(package, str) else set(package)

        # Check packages that immediately makedepend on the given package
        # https://github.com/jeremyd2019/package-grokker/issues/6
        for pkgname in list(todo):
            pkg = repo.get_pkg(pkgname)
            if pkg is None:
                msg = "package not found in sync database"
                if failures is not None:
                    failures.append(PackageFailure(pkgname, msg))
                    todo.discard(pkgname)
                    continue
                raise PackageGrokError(f"{pkgname}: {msg}")

            for rdep in pkg.compute_rdepends("makedepends"):
                if rdep not in makedepend:
                    rdep_pkg = repo.get_pkg(rdep)
                    if rdep_pkg is not None:
                        fut = executor.submit(package_handler, rdep_pkg)
                        makedepend[rdep] = fut
                        future_to_pkg[fut] = rdep

        while todo:
            more = set()
            for pkgname in todo:
                pkg = repo.get_pkg(pkgname)
                if pkg is None:
                    continue
                more.update(
                    rdep
                    for rdep in pkg.compute_requiredby()
                    if rdep not in done and rdep not in todo
                )
                if pkgname in makedepend:
                    done[pkgname] = makedepend.pop(pkgname)
                else:
                    fut = executor.submit(package_handler, pkg)
                    done[pkgname] = fut
                    future_to_pkg[fut] = pkgname
            todo = more

        del repo

        seen_bases: set[str] = set()
        futures = set(done.values())
        futures.update(makedepend.values())
        for future in concurrent.futures.as_completed(futures):
            try:
                result = future.result()
            except Exception as exc:
                pkgname = future_to_pkg[future]
                reason = _format_exception(exc)
                if failures is not None:
                    failures.append(PackageFailure(pkgname, reason))
                    continue
                raise PackageGrokError(
                    f"Failed to grok package {pkgname}: {reason}"
                ) from exc
            if result is not None and result.base not in seen_bases:
                seen_bases.add(result.base)
                yield result.base


def exports_for_package(fileobj, *, verbose: int = 0):
    package_exports = {}
    with _open_tar(fileobj) as tar:
        for entry in tar:
            if not entry.isreg() or not _is_pe_filename(entry.name):
                continue

            extracted = tar.extractfile(entry)
            if extracted is None:
                continue

            try:
                with (
                    extracted as infofile,
                    closing(
                        pefile.PE(
                            data=infofile.read(),
                            fast_load=True,
                            max_symbol_exports=0x10000,
                        )
                    ) as pe,
                ):
                    pe.parse_data_directories(
                        directories=[
                            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]
                        ]
                    )

                    _emit_pe_warnings(entry.name, pe, verbose)

                    # assume we don't need to worry about ordinal-only exports
                    export_dir = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
                    if export_dir is not None:
                        package_exports[entry.name] = {
                            exp.name
                            for exp in export_dir.symbols
                            if exp.name is not None
                        }
                    else:
                        package_exports[entry.name] = set()
            except pefile.PEFormatError:
                continue
    return package_exports


def _exports_for_url(url: str, *, verbose: int = 0):
    is_remote = urlparse(url).scheme in ("http", "https")
    attempts = DEFAULT_TAR_RETRIES if is_remote else 1

    for attempt in range(1, attempts + 1):
        try:
            with _open_url(url) as fileobj:
                return exports_for_package(fileobj, verbose=verbose)
        except ARCHIVE_ERRORS as exc:
            if attempt < attempts:
                time.sleep(_backoff_delay(attempt))
                continue
            suffix = f" (after {attempt} attempts)" if attempt > 1 else ""
            raise PackageGrokError(f"corrupt/truncated archive: {exc}{suffix}") from exc


def merge_problem_dll_symbols(
    target: dict[bytes, set[bytes]],
    updates: dict[bytes, set[bytes]],
) -> None:
    for dll, exports in updates.items():
        if dll in target:
            # Empty set means the entire DLL was removed and supersedes symbol lists.
            if not target[dll] or not exports:
                target[dll] = set()
            else:
                target[dll].update(exports)
        else:
            target[dll] = set(exports)


def diff_package_exports(
    url1: str, url2: str, *, verbose: int = 0
) -> dict[bytes, set[bytes]]:
    exports1 = _exports_for_url(url1, verbose=verbose)
    exports2 = _exports_for_url(url2, verbose=verbose)

    problem_dll_symbols: dict[bytes, set[bytes]] = {}
    for dll, exports in exports1.items():
        dll_key = PurePosixPath(dll).name.encode("ascii", errors="replace").lower()
        if dll not in exports2:
            # Ignore removed non-DLL binaries (e.g. CLI .exe) that exported no symbols.
            if not exports and not dll.lower().endswith(".dll"):
                continue
            merge_problem_dll_symbols(problem_dll_symbols, {dll_key: set()})
        else:
            removed = exports - exports2[dll]
            if removed:
                merge_problem_dll_symbols(problem_dll_symbols, {dll_key: removed})
    return problem_dll_symbols
