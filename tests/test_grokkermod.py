# run with python -m unittest discover -s tests -v

from __future__ import annotations

import io
import os
import struct
import tarfile
import tempfile
import threading
import time
import unittest
import urllib.error
from compression import zstd
from dataclasses import dataclass, field
from email.message import Message
from pathlib import Path
from types import SimpleNamespace
from typing import Self
from unittest import mock

import pefile
from grokker import abi_diff, cli, models, pe_inspect, scanner
from grokker import repo as repo_mod


def patch_sleep(testcase: unittest.TestCase) -> mock.Mock:
    """Silence retry backoff in grokker modules without patching the shared `time` module."""
    sleep = mock.Mock()
    local_time = SimpleNamespace(sleep=sleep, monotonic=time.monotonic)
    for module in (repo_mod, abi_diff, scanner):
        patcher = mock.patch.object(module, "time", local_time)
        patcher.start()
        testcase.addCleanup(patcher.stop)
    return sleep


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
    url: str = "https://mirror.example/mingw64"


@dataclass
class FakePkg:
    name: str
    base: str = ""
    filename: str = ""
    files: list[str] = field(default_factory=lambda: ["mingw64/bin/app.exe"])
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


class DownloadToTempfileTests(unittest.TestCase):
    @mock.patch("grokker.repo.urlopen")
    def test_succeeds_with_matching_content_length(self, mock_urlopen: mock.MagicMock) -> None:
        mock_sleep = patch_sleep(self)
        payload = b"hello world"
        mock_urlopen.return_value = FakeHTTPResponse(
            [b"hello ", b"world"],
            headers={"Content-Length": str(len(payload))},
        )

        with repo_mod.download_to_tempfile("https://example.test/pkg.tar.zst") as tmp:
            self.assertEqual(tmp.read(), payload)
        mock_sleep.assert_not_called()

    @mock.patch("grokker.repo.urlopen")
    def test_retries_truncated_download_then_succeeds(self, mock_urlopen: mock.MagicMock) -> None:
        mock_sleep = patch_sleep(self)
        payload = b"0123456789"
        mock_urlopen.side_effect = [
            FakeHTTPResponse([b"0123"], headers={"Content-Length": "10"}),
            FakeHTTPResponse([payload], headers={"Content-Length": "10"}),
        ]

        with repo_mod.download_to_tempfile("https://example.test/pkg.tar.zst", retries=3) as tmp:
            self.assertEqual(tmp.read(), payload)
        self.assertEqual(mock_urlopen.call_count, 2)
        self.assertEqual(mock_sleep.call_count, 1)

    @mock.patch("grokker.repo.urlopen")
    def test_retries_empty_response_body_then_succeeds(self, mock_urlopen: mock.MagicMock) -> None:
        mock_sleep = patch_sleep(self)
        mock_urlopen.side_effect = [
            FakeHTTPResponse([]),
            FakeHTTPResponse([b"ok"]),
        ]

        with repo_mod.download_to_tempfile("https://example.test/pkg.tar.zst", retries=3) as tmp:
            self.assertEqual(tmp.read(), b"ok")
        self.assertEqual(mock_urlopen.call_count, 2)
        self.assertEqual(mock_sleep.call_count, 1)

    @mock.patch("grokker.repo.urlopen")
    def test_retries_connection_reset_then_succeeds(self, mock_urlopen: mock.MagicMock) -> None:
        mock_sleep = patch_sleep(self)
        mock_urlopen.side_effect = [
            urllib.error.URLError(ConnectionResetError(104, "Connection reset by peer")),
            FakeHTTPResponse([b"ok"]),
        ]

        with repo_mod.download_to_tempfile("https://example.test/pkg.tar.zst", retries=3) as tmp:
            self.assertEqual(tmp.read(), b"ok")
        self.assertEqual(mock_urlopen.call_count, 2)
        self.assertEqual(mock_sleep.call_count, 1)

    @mock.patch("grokker.repo.urlopen")
    def test_exhausts_retries_on_persistent_truncation(self, mock_urlopen: mock.MagicMock) -> None:
        mock_sleep = patch_sleep(self)
        mock_urlopen.side_effect = [FakeHTTPResponse([b"abc"], headers={"Content-Length": "100"}) for _ in range(3)]

        with (
            self.assertRaises(repo_mod.PackageGrokError) as ctx,
            repo_mod.download_to_tempfile("https://example.test/pkg.tar.zst", retries=3),
        ):
            pass

        self.assertIn("got 3/100 bytes", str(ctx.exception))
        self.assertIn("after 3 attempts", str(ctx.exception))
        self.assertEqual(mock_sleep.call_count, 2)

    @mock.patch("grokker.repo.urlopen")
    def test_does_not_retry_http_404(self, mock_urlopen: mock.MagicMock) -> None:
        mock_sleep = patch_sleep(self)
        mock_urlopen.side_effect = urllib.error.HTTPError(
            "https://example.test/missing", 404, "Not Found", Message(), None
        )

        with (
            self.assertRaises(repo_mod.PackageGrokError) as ctx,
            repo_mod.download_to_tempfile("https://example.test/missing", retries=3),
        ):
            pass

        self.assertIn("HTTP 404", str(ctx.exception))
        self.assertEqual(mock_urlopen.call_count, 1)
        mock_sleep.assert_not_called()

    @mock.patch("grokker.repo.urlopen")
    def test_retries_http_503_then_succeeds(self, mock_urlopen: mock.MagicMock) -> None:
        patch_sleep(self)
        mock_urlopen.side_effect = [
            urllib.error.HTTPError("https://example.test/pkg", 503, "Service Unavailable", Message(), None),
            FakeHTTPResponse([b"ok"]),
        ]

        with repo_mod.download_to_tempfile("https://example.test/pkg", retries=3) as tmp:
            self.assertEqual(tmp.read(), b"ok")
        self.assertEqual(mock_urlopen.call_count, 2)


class ArchiveAndExportsTests(unittest.TestCase):
    def test_exports_for_package_reads_zstd_tar_via_stdlib(self) -> None:
        archive = make_tar_zst({"mingw64/bin/not_a_pe.dll": b"not a valid PE"})
        exports = pe_inspect.exports_for_package(io.BytesIO(archive))
        self.assertEqual(exports, {})

    def test_missing_local_file_url_raises_package_grok_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            missing_uri = (Path(tmpdir) / "does-not-exist.pkg.tar.zst").as_uri()
            with self.assertRaises(repo_mod.PackageGrokError):
                abi_diff.diff_package_exports(missing_uri, missing_uri)

    @mock.patch("grokker.repo.urlopen")
    def test_retries_corrupt_remote_archive_then_succeeds(self, mock_urlopen: mock.MagicMock) -> None:
        mock_sleep = patch_sleep(self)
        good_archive = make_tar_zst({"mingw64/bin/not_a_pe.exe": b"not a valid PE"})
        truncated_archive = good_archive[: len(good_archive) // 2]

        mock_urlopen.side_effect = [
            FakeHTTPResponse([truncated_archive]),
            FakeHTTPResponse([good_archive]),
        ]

        searcher = scanner.ProblematicImportSearcher({b"foo.dll": set()})
        pkg = FakePkg(name="foo-app")
        result = searcher(pkg)

        self.assertIsNone(result)
        self.assertEqual(mock_urlopen.call_count, 2)
        self.assertEqual(mock_sleep.call_count, 1)

    @mock.patch("grokker.repo.urlopen")
    def test_fails_cleanly_after_repeated_corrupt_remote_archive(self, mock_urlopen: mock.MagicMock) -> None:
        mock_sleep = patch_sleep(self)
        mock_urlopen.side_effect = [
            FakeHTTPResponse([b"not valid zstd data"]) for _ in range(repo_mod.DEFAULT_TAR_RETRIES)
        ]

        searcher = scanner.ProblematicImportSearcher({b"foo.dll": set()})
        pkg = FakePkg(name="broken-pkg")

        with self.assertRaises(repo_mod.PackageGrokError) as ctx:
            searcher(pkg)

        self.assertIn("corrupt/truncated archive", str(ctx.exception))
        self.assertIn(f"after {repo_mod.DEFAULT_TAR_RETRIES} attempts", str(ctx.exception))
        self.assertEqual(mock_urlopen.call_count, repo_mod.DEFAULT_TAR_RETRIES)
        self.assertEqual(mock_sleep.call_count, repo_mod.DEFAULT_TAR_RETRIES - 1)


class SearcherImmutabilityTests(unittest.TestCase):
    def test_problem_dlls_is_a_frozen_snapshot_of_the_input(self) -> None:
        symbols = {b"gone_sym"}
        source = {b"libfoo.dll": symbols}
        searcher = scanner.ProblematicImportSearcher(source)

        symbols.add(b"added_later")
        source[b"libbar.dll"] = set()

        self.assertEqual(dict(searcher.problem_dlls), {b"libfoo.dll": frozenset({b"gone_sym"})})
        self.assertIsInstance(searcher.problem_dlls[b"libfoo.dll"], frozenset)


class DependencyTreeTests(unittest.TestCase):
    def test_collects_failures_without_losing_other_results(self) -> None:
        repo = FakeRepo(
            [
                FakePkg(
                    name="root",
                    requiredby=["good-dep", "bad-dep"],
                    rdepends_make=["make-dep"],
                ),
                FakePkg(name="good-dep", base="good-base"),
                FakePkg(name="bad-dep", base="bad-base"),
                FakePkg(name="make-dep", base="make-base"),
            ]
        )

        def handler(pkg: FakePkg) -> FakePkg | None:
            if pkg.name == "bad-dep":
                raise repo_mod.PackageGrokError("download truncated (after 4 attempts)")
            if pkg.name in ("good-dep", "make-dep"):
                return pkg
            return None

        failures: list[models.PackageFailure] = []
        affected = set(scanner.grok_dependency_tree(repo, "root", handler, failures=failures))

        self.assertEqual(affected, {"good-base", "make-base"})
        self.assertEqual(len(failures), 1)
        self.assertEqual(failures[0].package, "bad-dep")
        self.assertIn("download truncated", failures[0].reason)

    def test_deduplicates_shared_pkgbase(self) -> None:
        repo = FakeRepo(
            [
                FakePkg(name="root", requiredby=["split-a", "split-b"]),
                FakePkg(name="split-a", base="shared-base"),
                FakePkg(name="split-b", base="shared-base"),
            ]
        )

        affected = list(
            scanner.grok_dependency_tree(
                repo,
                "root",
                lambda p: p if p.name != "root" else None,
            )
        )

        self.assertEqual(affected, ["shared-base"])

    def test_missing_root_package_recorded_in_failures(self) -> None:
        repo = FakeRepo([])
        failures: list[models.PackageFailure] = []
        affected = list(scanner.grok_dependency_tree(repo, "missing-pkg", lambda p: None, failures=failures))

        self.assertEqual(affected, [])
        self.assertEqual(len(failures), 1)
        self.assertEqual(failures[0].package, "missing-pkg")


class RepoAndHelpersTests(unittest.TestCase):
    @mock.patch("grokker.repo.pacdb.Database")
    def test_open_repo_resolves_local_mirror_paths(self, mock_db: mock.MagicMock) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir).resolve()

            _, mingw_mirror = repo_mod.open_repo("clang64", tmpdir)
            self.assertEqual(mingw_mirror, base / "mingw" / "clang64")
            mock_db.assert_called_with(
                "clang64",
                filename=str(base / "mingw" / "clang64" / "clang64.files"),
            )

            _, msys_mirror = repo_mod.open_repo("msys", Path(tmpdir))
            self.assertEqual(msys_mirror, base / "msys" / "x86_64")
            mock_db.assert_called_with(
                "msys",
                filename=str(base / "msys" / "x86_64" / "msys.files"),
            )

    def test_merge_problem_dll_symbols_empty_set_supersedes_symbols(self) -> None:
        target: dict[bytes, set[bytes]] = {}
        abi_diff.merge_problem_dll_symbols(target, {b"a.dll": {b"sym1"}})
        abi_diff.merge_problem_dll_symbols(target, {b"a.dll": {b"sym2"}})
        self.assertEqual(target[b"a.dll"], {b"sym1", b"sym2"})

        abi_diff.merge_problem_dll_symbols(target, {b"a.dll": set()})
        self.assertEqual(target[b"a.dll"], set())

        # Subsequent specific symbol should not downgrade full-DLL removal
        abi_diff.merge_problem_dll_symbols(target, {b"a.dll": {b"sym3"}})
        self.assertEqual(target[b"a.dll"], set())

    def test_pefile_max_import_symbols_thread_safe_restore(self) -> None:
        orig = pefile.MAX_IMPORT_SYMBOLS
        barrier = threading.Barrier(4)

        def worker() -> None:
            with pe_inspect.pefile_set_max_import_symbols(0x10000):
                barrier.wait(timeout=5)
                self.assertGreaterEqual(pefile.MAX_IMPORT_SYMBOLS, 0x10000)

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(pefile.MAX_IMPORT_SYMBOLS, orig)

    def test_report_failures_emits_escaped_gha_annotations(self) -> None:
        failures = [
            models.PackageFailure("pkg-b", "HTTP 503\n100% failed"),
            models.PackageFailure("pkg-a", "download truncated"),
        ]
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()

        with (
            mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}),
            mock.patch("sys.stdout", stdout_buf),
            mock.patch("sys.stderr", stderr_buf),
        ):
            cli.report_failures(failures)

        stderr_text = stderr_buf.getvalue()
        stdout_text = stdout_buf.getvalue()
        self.assertIn("Failed to grok 2 package(s):", stderr_text)
        self.assertLess(stderr_text.index("pkg-a"), stderr_text.index("pkg-b"))
        self.assertIn("::error::Failed to grok pkg-a: download truncated", stdout_text)
        self.assertIn(
            "::error::Failed to grok pkg-b: HTTP 503%0A100%25 failed",
            stdout_text,
        )

    def test_emit_error_emits_stderr_and_gha_annotation(self) -> None:
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()

        with (
            mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}),
            mock.patch("sys.stdout", stdout_buf),
            mock.patch("sys.stderr", stderr_buf),
        ):
            cli.emit_error("repo load failed\n100%")

        self.assertIn("ERROR: repo load failed\n100%", stderr_buf.getvalue())
        self.assertIn("::error::repo load failed%0A100%25", stdout_buf.getvalue())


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


class FastImportPreFilterTests(unittest.TestCase):
    def _full_pefile_match(self, pe_bytes: bytes, problem_dlls: dict[bytes, set[bytes]]) -> bool:
        pe = pefile.PE(data=pe_bytes, fast_load=True)
        try:
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
            for imp_entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", ()):
                problem_symbols = problem_dlls.get(imp_entry.dll.lower())
                if problem_symbols is not None:
                    if not problem_symbols:
                        return True
                    if any(imp.name is not None and imp.name in problem_symbols for imp in imp_entry.imports):
                        return True
            return False
        finally:
            pe.close()

    def test_pe64_and_pe32_removed_dll_match_and_parity(self) -> None:
        problem_dlls = {b"libfoo.dll": set()}
        for pe64 in (True, False):
            with self.subTest(pe64=pe64):
                pe_bytes = make_pe(
                    [
                        (b"KERNEL32.dll", [b"ExitProcess"]),
                        (b"LibFoo.DLL", [b"foo_init"]),
                    ],
                    pe64=pe64,
                )
                pe = pefile.PE(data=pe_bytes, fast_load=True)
                try:
                    fast = pe_inspect._has_problematic_import_fast(pe, problem_dlls)
                finally:
                    pe.close()

                self.assertIs(fast, True)
                self.assertEqual(fast, self._full_pefile_match(pe_bytes, problem_dlls))

    def test_pe64_and_pe32_specific_symbol_match_miss_and_ordinals(self) -> None:
        for pe64 in (True, False):
            pe_bytes = make_pe(
                [
                    (b"KERNEL32.dll", [b"ExitProcess"]),
                    (b"libzstd.dll", [1, b"ZSTD_versionNumber", b"ZSTD_removed_fn"]),
                ],
                pe64=pe64,
            )
            cases = [
                (
                    "matching symbol after ordinal",
                    {b"libzstd.dll": {b"ZSTD_removed_fn"}},
                    True,
                ),
                (
                    "non-matching symbol on same dll",
                    {b"libzstd.dll": {b"ZSTD_other"}},
                    False,
                ),
                ("unrelated dll", {b"libbar.dll": {b"ZSTD_removed_fn"}}, False),
            ]
            for label, problem_dlls, expected in cases:
                with self.subTest(pe64=pe64, case=label):
                    pe = pefile.PE(data=pe_bytes, fast_load=True)
                    try:
                        fast = pe_inspect._has_problematic_import_fast(pe, problem_dlls)
                    finally:
                        pe.close()

                    self.assertIs(fast, expected)
                    self.assertEqual(fast, self._full_pefile_match(pe_bytes, problem_dlls))

    def test_iat_only_descriptor_without_oft(self) -> None:
        pe_bytes = make_pe(
            [(b"libfoo.dll", [b"broken_sym"])],
            pe64=True,
            use_iat_only=True,
        )
        problem_dlls = {b"libfoo.dll": {b"broken_sym"}}
        pe = pefile.PE(data=pe_bytes, fast_load=True)
        try:
            fast = pe_inspect._has_problematic_import_fast(pe, problem_dlls)
        finally:
            pe.close()

        self.assertIs(fast, True)
        self.assertEqual(fast, self._full_pefile_match(pe_bytes, problem_dlls))

    def test_pe_without_import_directory_returns_false(self) -> None:
        pe_bytes = make_pe([], pe64=True)
        pe = pefile.PE(data=pe_bytes, fast_load=True)
        try:
            fast = pe_inspect._has_problematic_import_fast(pe, {b"libfoo.dll": set()})
        finally:
            pe.close()

        self.assertIs(fast, False)

    def test_returns_none_for_fallback_cases(self) -> None:
        # Non-PE / mocked PE without OPTIONAL_HEADER.DATA_DIRECTORY
        self.assertIsNone(pe_inspect._has_problematic_import_fast(mock.Mock(), {b"libfoo.dll": set()}))

        # Empty ILT while IAT holds the real thunks -> defer to pefile
        pe_bytes = make_pe(
            [(b"libfoo.dll", [b"broken_sym"])],
            pe64=True,
            empty_ilt_with_iat=True,
        )
        pe = pefile.PE(data=pe_bytes, fast_load=True)
        try:
            fast = pe_inspect._has_problematic_import_fast(pe, {b"libfoo.dll": {b"broken_sym"}})
        finally:
            pe.close()

        self.assertIsNone(fast)


class ProblematicImportSearcherFastPathTests(unittest.TestCase):
    @mock.patch("grokker.repo.urlopen")
    def test_fast_path_never_calls_parse_data_directories(self, mock_urlopen: mock.MagicMock) -> None:
        hit_pe = make_pe([(b"libfoo.dll", [b"gone_sym"])], pe64=True)
        miss_pe = make_pe([(b"libfoo.dll", [b"kept_sym"])], pe64=True)

        hit_archive = make_tar_zst({"mingw64/bin/app.exe": hit_pe})
        miss_archive = make_tar_zst({"mingw64/bin/app.exe": miss_pe})
        mock_urlopen.side_effect = [
            FakeHTTPResponse([hit_archive]),
            FakeHTTPResponse([miss_archive]),
        ]

        searcher = scanner.ProblematicImportSearcher({b"libfoo.dll": {b"gone_sym"}})
        hit_pkg = FakePkg(name="hit-pkg")
        miss_pkg = FakePkg(name="miss-pkg")

        with mock.patch.object(
            pefile.PE,
            "parse_data_directories",
            side_effect=AssertionError("fast path should not call parse_data_directories"),
        ):
            self.assertIs(searcher(hit_pkg), hit_pkg)
            self.assertIsNone(searcher(miss_pkg))

    @mock.patch("grokker.repo.urlopen")
    def test_falls_back_to_parse_data_directories_when_fast_path_returns_none(
        self, mock_urlopen: mock.MagicMock
    ) -> None:
        hit_pe = make_pe([(b"libfoo.dll", [b"gone_sym"])], pe64=True)
        archive = make_tar_zst({"mingw64/bin/app.exe": hit_pe})
        mock_urlopen.return_value = FakeHTTPResponse([archive])

        searcher = scanner.ProblematicImportSearcher({b"libfoo.dll": {b"gone_sym"}})
        pkg = FakePkg(name="fallback-pkg")

        with (
            mock.patch.object(pe_inspect, "_has_problematic_import_fast", return_value=None),
            mock.patch.object(
                pefile.PE,
                "parse_data_directories",
                wraps=pefile.PE.parse_data_directories,
                autospec=True,
            ) as mock_parse,
        ):
            self.assertIs(searcher(pkg), pkg)
            self.assertEqual(mock_parse.call_count, 1)

    @mock.patch("grokker.repo.urlopen")
    def test_skips_download_when_pkg_files_has_no_pe_binaries(self, mock_urlopen: mock.MagicMock) -> None:
        searcher = scanner.ProblematicImportSearcher({b"libfoo.dll": set()})
        pkg = FakePkg(
            name="docs-only",
            files=["mingw64/share/", "mingw64/share/doc/readme.txt"],
        )

        self.assertIsNone(searcher(pkg))
        mock_urlopen.assert_not_called()

    @mock.patch("grokker.repo.urlopen")
    def test_early_exit_handles_symlinks_and_is_disabled_for_artifacts(self, mock_urlopen: mock.MagicMock) -> None:
        clean_pe = make_pe([(b"KERNEL32.dll", [b"ExitProcess"])], pe64=True)
        bad_pe = make_pe([(b"libfoo.dll", [b"gone_sym"])], pe64=True)

        # Archive has clean app.exe + symlink link.dll first, then an unlisted bad.dll later.
        archive = make_tar_zst_entries(
            [
                ("./mingw64/bin/app.exe", clean_pe, None),
                ("./mingw64/lib/link.dll", None, "../bin/app.exe"),
                ("./mingw64/share/unlisted_bad.dll", bad_pe, None),
            ]
        )
        pkg = FakePkg(
            name="early-exit-pkg",
            files=[
                "mingw64/bin/app.exe",
                "mingw64/lib/link.dll",
                "mingw64/share/doc.txt",
            ],
        )

        # Repo package: stops right after app.exe and symlink link.dll, before unlisted_bad.dll.
        mock_urlopen.return_value = FakeHTTPResponse([archive])
        repo_searcher = scanner.ProblematicImportSearcher({b"libfoo.dll": {b"gone_sym"}})
        self.assertIsNone(repo_searcher(pkg))

        # Local artifact: pkg.files is stale, so early exit is disabled and unlisted_bad.dll is caught.
        with tempfile.TemporaryDirectory() as tmpdir:
            artifact_path = Path(tmpdir) / "early-exit-pkg.pkg.tar.zst"
            artifact_path.write_bytes(archive)
            artifact_searcher = scanner.ProblematicImportSearcher(
                {b"libfoo.dll": {b"gone_sym"}},
                artifacts={pkg.name: str(artifact_path)},
            )
            self.assertIs(artifact_searcher(pkg), pkg)

    @mock.patch("grokker.repo.urlopen")
    def test_retry_keeps_expected_pe_files_intact(self, mock_urlopen: mock.MagicMock) -> None:
        mock_sleep = patch_sleep(self)
        clean_pe = make_pe([(b"KERNEL32.dll", [b"ExitProcess"])], pe64=True)
        bad_pe = make_pe([(b"libfoo.dll", [b"gone_sym"])], pe64=True)

        good_archive = make_tar_zst(
            {
                "mingw64/bin/first.dll": clean_pe,
                "mingw64/bin/second.dll": bad_pe,
            }
        )
        truncated_archive = good_archive[: len(good_archive) // 2]

        mock_urlopen.side_effect = [
            FakeHTTPResponse([truncated_archive]),
            FakeHTTPResponse([good_archive]),
        ]

        searcher = scanner.ProblematicImportSearcher({b"libfoo.dll": {b"gone_sym"}})
        pkg = FakePkg(
            name="retry-pkg",
            files=["mingw64/bin/first.dll", "mingw64/bin/second.dll"],
        )

        self.assertIs(searcher(pkg), pkg)
        self.assertEqual(mock_urlopen.call_count, 2)
        self.assertEqual(mock_sleep.call_count, 1)


if __name__ == "__main__":
    unittest.main()
