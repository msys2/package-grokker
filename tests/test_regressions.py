from __future__ import annotations

import functools
import http.server
import io
import json
import lzma
import sys
import tarfile
import tempfile
import threading
import unittest
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pacdb
import pefile
from grokker import abi_diff, cli, scanner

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


@dataclass
class FakeDB:
    url: str = "http://127.0.0.1:0"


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


class QuietHTTPRequestHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return None


def start_file_server(directory: Path) -> tuple[http.server.ThreadingHTTPServer, str]:
    handler = functools.partial(QuietHTTPRequestHandler, directory=str(directory))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_port}"


class DiffPackageExportsRegressionTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmpdir = Path(self._tmp.name)

        pe_patcher = mock.patch("grokker.pe_inspect.pefile.PE", FakePE)
        pe_patcher.start()
        self.addCleanup(pe_patcher.stop)

    def test_no_removed_exports_returns_empty(self) -> None:
        old_pkg = write_pkg_archive(
            self.tmpdir / "old.pkg.tar.zst",
            {"ucrt64/bin/libfoo-1.dll": make_fake_pe(exports=["foo_a", "foo_b"])},
        )
        new_pkg = write_pkg_archive(
            self.tmpdir / "new.pkg.tar.zst",
            {"ucrt64/bin/libfoo-1.dll": make_fake_pe(exports=["foo_a", "foo_b", "foo_c"])},
        )

        diff = abi_diff.diff_package_exports(old_pkg.as_uri(), new_pkg.as_uri())
        self.assertEqual(diff, {})

    def test_detects_removed_symbols(self) -> None:
        old_pkg = write_pkg_archive(
            self.tmpdir / "old.pkg.tar.zst",
            {"ucrt64/bin/LibFoo-1.dll": make_fake_pe(exports=["foo_keep", "foo_gone_1", "foo_gone_2"])},
        )
        new_pkg = write_pkg_archive(
            self.tmpdir / "new.pkg.tar.zst",
            {"ucrt64/bin/LibFoo-1.dll": make_fake_pe(exports=["foo_keep"])},
        )

        diff = abi_diff.diff_package_exports(old_pkg.as_uri(), new_pkg.as_uri())
        self.assertEqual(diff, {b"libfoo-1.dll": {b"foo_gone_1", b"foo_gone_2"}})

    def test_detects_removed_or_soname_bumped_dll(self) -> None:
        old_pkg = write_pkg_archive(
            self.tmpdir / "old.pkg.tar.zst",
            {"ucrt64/bin/libfoo-1.dll": make_fake_pe(exports=["foo_a"])},
        )
        new_pkg = write_pkg_archive(
            self.tmpdir / "new.pkg.tar.zst",
            {"ucrt64/bin/libfoo-2.dll": make_fake_pe(exports=["foo_a"])},
        )

        diff = abi_diff.diff_package_exports(old_pkg.as_uri(), new_pkg.as_uri())
        self.assertEqual(diff, {b"libfoo-1.dll": set()})

    def test_handles_xz_archives_and_non_pe_files(self) -> None:
        old_pkg = write_pkg_archive(
            self.tmpdir / "old.pkg.tar.xz",
            {
                "ucrt64/bin/libbar.dll": make_fake_pe(exports=["bar_old", "bar_ok"]),
                "ucrt64/bin/fake.dll": b"not actually a PE binary",
                "ucrt64/bin/no_exports.dll": make_fake_pe(exports=None),
                "ucrt64/share/doc/readme.txt": b"docs",
            },
            fmt="xz",
        )
        new_pkg = write_pkg_archive(
            self.tmpdir / "new.pkg.tar.xz",
            {
                "ucrt64/bin/libbar.dll": make_fake_pe(exports=["bar_ok"]),
                "ucrt64/bin/no_exports.dll": make_fake_pe(exports=None),
            },
            fmt="xz",
        )

        diff = abi_diff.diff_package_exports(old_pkg.as_uri(), new_pkg.as_uri())
        self.assertEqual(diff, {b"libbar.dll": {b"bar_old"}})

    def test_diff_over_http(self) -> None:
        write_pkg_archive(
            self.tmpdir / "old.pkg.tar.zst",
            {"ucrt64/bin/libnet.dll": make_fake_pe(exports=["net_v1", "net_v2"])},
        )
        write_pkg_archive(
            self.tmpdir / "new.pkg.tar.zst",
            {"ucrt64/bin/libnet.dll": make_fake_pe(exports=["net_v2"])},
        )

        server, base_url = start_file_server(self.tmpdir)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

        diff = abi_diff.diff_package_exports(
            f"{base_url}/old.pkg.tar.zst",
            f"{base_url}/new.pkg.tar.zst",
        )
        self.assertEqual(diff, {b"libnet.dll": {b"net_v1"}})


class ProblematicImportSearcherRegressionTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmpdir = Path(self._tmp.name)

        pe_patcher = mock.patch("grokker.pe_inspect.pefile.PE", FakePE)
        pe_patcher.start()
        self.addCleanup(pe_patcher.stop)

    def test_matches_whole_removed_dll_case_insensitively(self) -> None:
        pkg = FakePkg(
            name="app",
            files=["ucrt64/bin/app.exe"],
        )
        assert pkg.filename is not None
        write_pkg_archive(
            self.tmpdir / pkg.filename,
            {"ucrt64/bin/app.exe": make_fake_pe(imports={"LIBFOO-1.DLL": ["any_symbol"]})},
        )

        searcher = scanner.ProblematicImportSearcher({b"libfoo-1.dll": set()}, local_mirror=str(self.tmpdir))
        self.assertIs(searcher(pkg), pkg)

    def test_matches_specific_removed_symbol_and_ignores_unrelated_symbols(self) -> None:
        hit_pkg = FakePkg(name="hit", files=["ucrt64/bin/hit.exe"])
        miss_pkg = FakePkg(name="miss", files=["ucrt64/bin/miss.exe"])

        assert hit_pkg.filename is not None
        write_pkg_archive(
            self.tmpdir / hit_pkg.filename,
            {"ucrt64/bin/hit.exe": make_fake_pe(imports={"libfoo-1.dll": ["foo_keep", "foo_removed"]})},
        )
        assert miss_pkg.filename is not None
        write_pkg_archive(
            self.tmpdir / miss_pkg.filename,
            {"ucrt64/bin/miss.exe": make_fake_pe(imports={"libfoo-1.dll": ["foo_keep"]})},
        )

        searcher = scanner.ProblematicImportSearcher({b"libfoo-1.dll": {b"foo_removed"}}, local_mirror=str(self.tmpdir))
        self.assertIs(searcher(hit_pkg), hit_pkg)
        self.assertIsNone(searcher(miss_pkg))

    def test_skips_packages_without_pe_files_without_opening_archive(self) -> None:
        # Archive intentionally does not exist on disk; searcher must skip it.
        pkg = FakePkg(
            name="docs-only",
            files=["ucrt64/share/doc/manual.html", "ucrt64/include/foo.h"],
        )
        searcher = scanner.ProblematicImportSearcher({b"libfoo-1.dll": set()}, local_mirror=str(self.tmpdir))
        self.assertIsNone(searcher(pkg))

    def test_scans_all_supported_pe_extensions(self) -> None:
        for ext in (".dll", ".exe", ".pyd", ".so", ".oct"):
            with self.subTest(ext=ext):
                member = f"ucrt64/lib/mod{ext}"
                pkg = FakePkg(name=f"pkg-{ext[1:]}", files=[member])
                assert pkg.filename is not None
                write_pkg_archive(
                    self.tmpdir / pkg.filename,
                    {member: make_fake_pe(imports={"libfoo.dll": ["bad_sym"]})},
                )
                searcher = scanner.ProblematicImportSearcher(
                    {b"libfoo.dll": {b"bad_sym"}}, local_mirror=str(self.tmpdir)
                )
                self.assertIs(searcher(pkg), pkg)

    def test_ignores_invalid_pe_files_and_continues_scanning(self) -> None:
        pkg = FakePkg(
            name="mixed",
            files=["ucrt64/bin/corrupt.dll", "ucrt64/bin/real.exe"],
        )
        assert pkg.filename is not None
        write_pkg_archive(
            self.tmpdir / pkg.filename,
            {
                "ucrt64/bin/corrupt.dll": b"not a PE",
                "ucrt64/bin/real.exe": make_fake_pe(imports={"libfoo.dll": ["bad_sym"]}),
            },
        )
        searcher = scanner.ProblematicImportSearcher({b"libfoo.dll": {b"bad_sym"}}, local_mirror=str(self.tmpdir))
        self.assertIs(searcher(pkg), pkg)

    def test_prefers_artifact_override_even_if_old_sync_db_had_no_pe_files(self) -> None:
        pkg = FakePkg(name="updated-pkg", files=["ucrt64/share/readme.txt"])
        assert pkg.filename is not None
        artifact_path = write_pkg_archive(
            self.tmpdir / "artifacts" / pkg.filename,
            {"ucrt64/bin/new.exe": make_fake_pe(imports={"libfoo.dll": ["removed_sym"]})},
        )
        searcher = scanner.ProblematicImportSearcher(
            {b"libfoo.dll": {b"removed_sym"}},
            local_mirror=str(self.tmpdir),
            artifacts={pkg.name: artifact_path},
        )
        self.assertIs(searcher(pkg), pkg)

    def test_downloads_remote_package_over_http(self) -> None:
        server, base_url = start_file_server(self.tmpdir)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

        pkg = FakePkg(
            name="remote-app",
            files=["ucrt64/bin/app.exe"],
            db=FakeDB(url=base_url),
        )
        assert pkg.filename is not None
        write_pkg_archive(
            self.tmpdir / pkg.filename,
            {"ucrt64/bin/app.exe": make_fake_pe(imports={"libfoo.dll": ["boom"]})},
        )

        searcher = scanner.ProblematicImportSearcher({b"libfoo.dll": {b"boom"}})
        self.assertIs(searcher(pkg), pkg)


class DependencyTreeRegressionTests(unittest.TestCase):
    def test_traverses_requiredby_and_immediate_makedepends_without_duplicates_or_loops(
        self,
    ) -> None:
        repo = FakeRepo(
            [
                FakePkg(
                    name="root",
                    base="root-base",
                    requiredby=["direct-a", "both-dep"],
                    rdepends_make=["make-only", "both-dep"],
                ),
                FakePkg(
                    name="direct-a",
                    base="direct-a-base",
                    requiredby=["transitive-b"],
                ),
                FakePkg(
                    name="both-dep",
                    base="both-base",
                    requiredby=["transitive-b"],
                ),
                FakePkg(
                    name="transitive-b",
                    base="transitive-base",
                    # Cycle back to direct-a
                    requiredby=["direct-a"],
                ),
                FakePkg(
                    name="make-only",
                    base="make-only-base",
                    # Dependents of makedepends should NOT be pulled in
                    requiredby=["not-checked"],
                ),
                FakePkg(name="not-checked", base="not-checked-base"),
            ]
        )

        seen_lock = threading.Lock()
        call_counts: Counter[str] = Counter()

        def handler(pkg: FakePkg) -> FakePkg | None:
            with seen_lock:
                call_counts[pkg.name] += 1
            if pkg.name in ("transitive-b", "make-only"):
                return pkg
            return None

        results = set(scanner.grok_dependency_tree(repo, "root", handler))

        self.assertEqual(results, {"transitive-base", "make-only-base"})
        self.assertEqual(
            dict(call_counts),
            {
                "root": 1,
                "direct-a": 1,
                "both-dep": 1,
                "transitive-b": 1,
                "make-only": 1,
            },
        )
        self.assertNotIn("not-checked", call_counts)

    def test_accepts_multiple_root_packages(self) -> None:
        repo = FakeRepo(
            [
                FakePkg(name="root1", base="r1", requiredby=["dep1"]),
                FakePkg(name="root2", base="r2", requiredby=["dep2"]),
                FakePkg(name="dep1", base="d1"),
                FakePkg(name="dep2", base="d2"),
            ]
        )

        results = set(
            scanner.grok_dependency_tree(
                repo,
                ["root1", "root2"],
                lambda pkg: pkg if pkg.name.startswith("dep") else None,
            )
        )
        self.assertEqual(results, {"d1", "d2"})


class CLIRegressionTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmpdir = Path(self._tmp.name)

        pe_patcher = mock.patch("grokker.pe_inspect.pefile.PE", FakePE)
        pe_patcher.start()
        self.addCleanup(pe_patcher.stop)

        self.mirror_repo_dir = self.tmpdir / "mirror" / "mingw" / "ucrt64"
        self.mirror_repo_dir.mkdir(parents=True)

        self.lib_pkg = FakePkg(
            name="mingw-w64-ucrt-x86_64-libfoo",
            base="mingw-w64-libfoo",
            filename="mingw-w64-ucrt-x86_64-libfoo-1.0-1-any.pkg.tar.zst",
            files=["ucrt64/bin/libfoo-1.dll"],
            requiredby=[
                "mingw-w64-ucrt-x86_64-consumer-hit",
                "mingw-w64-ucrt-x86_64-consumer-ok",
            ],
        )
        self.hit_pkg = FakePkg(
            name="mingw-w64-ucrt-x86_64-consumer-hit",
            base="mingw-w64-consumer-hit",
            filename="mingw-w64-ucrt-x86_64-consumer-hit-1.0-1-any.pkg.tar.zst",
            files=["ucrt64/bin/hit.exe"],
        )
        self.ok_pkg = FakePkg(
            name="mingw-w64-ucrt-x86_64-consumer-ok",
            base="mingw-w64-consumer-ok",
            filename="mingw-w64-ucrt-x86_64-consumer-ok-1.0-1-any.pkg.tar.zst",
            files=["ucrt64/bin/ok.exe"],
        )
        self.repo = FakeRepo([self.lib_pkg, self.hit_pkg, self.ok_pkg])

        assert self.lib_pkg.filename is not None
        write_pkg_archive(
            self.mirror_repo_dir / self.lib_pkg.filename,
            {"ucrt64/bin/libfoo-1.dll": make_fake_pe(exports=["foo_keep", "foo_removed"])},
        )
        assert self.hit_pkg.filename is not None
        write_pkg_archive(
            self.mirror_repo_dir / self.hit_pkg.filename,
            {"ucrt64/bin/hit.exe": make_fake_pe(imports={"libfoo-1.dll": ["foo_removed"]})},
        )
        assert self.ok_pkg.filename is not None
        write_pkg_archive(
            self.mirror_repo_dir / self.ok_pkg.filename,
            {"ucrt64/bin/ok.exe": make_fake_pe(imports={"libfoo-1.dll": ["foo_keep"]})},
        )

    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        exit_code = 0

        with (
            mock.patch.object(pacdb, "Database", return_value=self.repo),
            mock.patch.object(sys, "stdout", stdout),
            mock.patch.object(sys, "stderr", stderr),
        ):
            try:
                exit_code = cli.main(argv)
            except SystemExit as exc:
                exit_code = 0 if exc.code is None else int(exc.code)

        return exit_code, stdout.getvalue(), stderr.getvalue()

    def test_search_cli_matches_specific_symbol_and_exits_0(self) -> None:
        code, stdout, _stderr = self._run_cli(
            [
                "-e",
                "ucrt64",
                "-l",
                str(self.tmpdir / "mirror"),
                "search",
                "-p",
                "mingw-w64-ucrt-x86_64-libfoo",
                "-d",
                "libfoo-1.dll",
                "foo_removed",
            ],
        )
        self.assertEqual(code, 0)
        self.assertEqual(stdout.strip().splitlines(), ["mingw-w64-consumer-hit"])

    def test_search_cli_without_symbols_matches_any_import_of_the_dll(self) -> None:
        code, stdout, _stderr = self._run_cli(
            [
                "-e",
                "ucrt64",
                "-l",
                str(self.tmpdir / "mirror"),
                "search",
                "-p",
                "mingw-w64-ucrt-x86_64-libfoo",
                "-d",
                "LibFoo-1.dll",
            ],
        )
        self.assertEqual(code, 0)
        self.assertEqual(
            sorted(stdout.strip().splitlines()),
            ["mingw-w64-consumer-hit", "mingw-w64-consumer-ok"],
        )

    def test_search_cli_can_opt_in_to_failing_on_matches(self) -> None:
        code, _stdout, stderr = self._run_cli(
            [
                "--fail-on-rebuild",
                "-e",
                "ucrt64",
                "-l",
                str(self.tmpdir / "mirror"),
                "search",
                "-p",
                "mingw-w64-ucrt-x86_64-libfoo",
                "-d",
                "libfoo-1.dll",
                "foo_removed",
            ],
        )
        self.assertEqual(code, 2)
        self.assertIn("1 package(s) need rebuilding", stderr)

    def test_artifact_dir_cli(self) -> None:
        artifact_dir = self.tmpdir / "artifacts"
        write_pkg_archive(
            artifact_dir / "mingw-w64-ucrt-x86_64-libfoo-2.0-1-any.pkg.tar.zst",
            {"ucrt64/bin/libfoo-1.dll": make_fake_pe(exports=["foo_keep"])},
        )

        code, stdout, stderr = self._run_cli(
            [
                "-e",
                "ucrt64",
                "-l",
                str(self.tmpdir / "mirror"),
                "artifact_dir",
                str(artifact_dir),
            ],
        )
        self.assertEqual(code, 2, msg=f"stderr:\n{stderr}\nstdout:\n{stdout}")
        self.assertEqual(stdout.strip().splitlines(), ["mingw-w64-consumer-hit"])

    def test_compare_urls_cli_with_pkg_placeholder(self) -> None:
        new_pkg = write_pkg_archive(
            self.tmpdir / "mingw-w64-ucrt-x86_64-libfoo-2.0-1-any.pkg.tar.zst",
            {"ucrt64/bin/libfoo-1.dll": make_fake_pe(exports=["foo_keep"])},
        )

        code, stdout, stderr = self._run_cli(
            [
                "-e",
                "ucrt64",
                "-l",
                str(self.tmpdir / "mirror"),
                "compare_urls",
                "-p",
                "mingw-w64-ucrt-x86_64-libfoo",
                "@PKG@",
                new_pkg.as_uri(),
            ],
        )
        self.assertEqual(code, 2, msg=f"stderr:\n{stderr}\nstdout:\n{stdout}")
        self.assertEqual(stdout.strip().splitlines(), ["mingw-w64-consumer-hit"])


if __name__ == "__main__":
    unittest.main()
