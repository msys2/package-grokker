# run with python -m unittest discover -s tests -v

from __future__ import annotations

import io
import os
import tarfile
import tempfile
import threading
import unittest
import urllib.error
from dataclasses import dataclass, field
from email.message import Message
from pathlib import Path
from unittest import mock

import pefile
from compression import zstd

import grokkermod


class FakeHTTPResponse:
    def __init__(self, chunks: list[bytes], headers: dict[str, str] | None = None):
        self._chunks = list(chunks)
        self.headers = Message()
        for k, v in (headers or {}).items():
            self.headers[k] = v

    def read(self, _size: int = -1) -> bytes:
        if self._chunks:
            return self._chunks.pop(0)
        return b""

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


@dataclass
class FakeDB:
    url: str = "https://mirror.example/mingw64"


@dataclass
class FakePkg:
    name: str
    base: str | None = None
    filename: str | None = None
    files: list[str] = field(default_factory=lambda: ["mingw64/bin/app.exe"])
    rdepends_make: list[str] = field(default_factory=list)
    requiredby: list[str] = field(default_factory=list)
    db: FakeDB = field(default_factory=FakeDB)

    def __post_init__(self):
        if self.base is None:
            self.base = self.name
        if self.filename is None:
            self.filename = f"{self.name}-1.0-1-any.pkg.tar.zst"

    def compute_rdepends(self, kind: str) -> list[str]:
        return list(self.rdepends_make) if kind == "makedepends" else []

    def compute_requiredby(self) -> list[str]:
        return list(self.requiredby)


class FakeRepo:
    def __init__(self, pkgs: list[FakePkg]):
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
    @mock.patch("grokkermod.time.sleep")
    @mock.patch("grokkermod.urlopen")
    def test_succeeds_with_matching_content_length(self, mock_urlopen, mock_sleep):
        payload = b"hello world"
        mock_urlopen.return_value = FakeHTTPResponse(
            [b"hello ", b"world"],
            headers={"Content-Length": str(len(payload))},
        )

        with grokkermod.download_to_tempfile("https://example.test/pkg.tar.zst") as tmp:
            self.assertEqual(tmp.read(), payload)
        mock_sleep.assert_not_called()

    @mock.patch("grokkermod.time.sleep")
    @mock.patch("grokkermod.urlopen")
    def test_retries_truncated_download_then_succeeds(self, mock_urlopen, mock_sleep):
        payload = b"0123456789"
        mock_urlopen.side_effect = [
            FakeHTTPResponse([b"0123"], headers={"Content-Length": "10"}),
            FakeHTTPResponse([payload], headers={"Content-Length": "10"}),
        ]

        with grokkermod.download_to_tempfile(
            "https://example.test/pkg.tar.zst", retries=3
        ) as tmp:
            self.assertEqual(tmp.read(), payload)
        self.assertEqual(mock_urlopen.call_count, 2)
        self.assertEqual(mock_sleep.call_count, 1)

    @mock.patch("grokkermod.time.sleep")
    @mock.patch("grokkermod.urlopen")
    def test_retries_empty_response_body_then_succeeds(self, mock_urlopen, mock_sleep):
        mock_urlopen.side_effect = [
            FakeHTTPResponse([]),
            FakeHTTPResponse([b"ok"]),
        ]

        with grokkermod.download_to_tempfile(
            "https://example.test/pkg.tar.zst", retries=3
        ) as tmp:
            self.assertEqual(tmp.read(), b"ok")
        self.assertEqual(mock_urlopen.call_count, 2)
        self.assertEqual(mock_sleep.call_count, 1)

    @mock.patch("grokkermod.time.sleep")
    @mock.patch("grokkermod.urlopen")
    def test_retries_connection_reset_then_succeeds(self, mock_urlopen, mock_sleep):
        mock_urlopen.side_effect = [
            urllib.error.URLError(
                ConnectionResetError(104, "Connection reset by peer")
            ),
            FakeHTTPResponse([b"ok"]),
        ]

        with grokkermod.download_to_tempfile(
            "https://example.test/pkg.tar.zst", retries=3
        ) as tmp:
            self.assertEqual(tmp.read(), b"ok")
        self.assertEqual(mock_urlopen.call_count, 2)
        self.assertEqual(mock_sleep.call_count, 1)

    @mock.patch("grokkermod.time.sleep")
    @mock.patch("grokkermod.urlopen")
    def test_exhausts_retries_on_persistent_truncation(self, mock_urlopen, mock_sleep):
        mock_urlopen.side_effect = [
            FakeHTTPResponse([b"abc"], headers={"Content-Length": "100"})
            for _ in range(3)
        ]

        with (
            self.assertRaises(grokkermod.PackageGrokError) as ctx,
            grokkermod.download_to_tempfile(
                "https://example.test/pkg.tar.zst", retries=3
            ),
        ):
            pass

        self.assertIn("got 3/100 bytes", str(ctx.exception))
        self.assertIn("after 3 attempts", str(ctx.exception))
        self.assertEqual(mock_sleep.call_count, 2)

    @mock.patch("grokkermod.time.sleep")
    @mock.patch("grokkermod.urlopen")
    def test_does_not_retry_http_404(self, mock_urlopen, mock_sleep):
        mock_urlopen.side_effect = urllib.error.HTTPError(
            "https://example.test/missing", 404, "Not Found", Message(), None
        )

        with (
            self.assertRaises(grokkermod.PackageGrokError) as ctx,
            grokkermod.download_to_tempfile("https://example.test/missing", retries=3),
        ):
            pass

        self.assertIn("HTTP 404", str(ctx.exception))
        self.assertEqual(mock_urlopen.call_count, 1)
        mock_sleep.assert_not_called()

    @mock.patch("grokkermod.time.sleep")
    @mock.patch("grokkermod.urlopen")
    def test_retries_http_503_then_succeeds(self, mock_urlopen, mock_sleep):
        mock_urlopen.side_effect = [
            urllib.error.HTTPError(
                "https://example.test/pkg", 503, "Service Unavailable", Message(), None
            ),
            FakeHTTPResponse([b"ok"]),
        ]

        with grokkermod.download_to_tempfile(
            "https://example.test/pkg", retries=3
        ) as tmp:
            self.assertEqual(tmp.read(), b"ok")
        self.assertEqual(mock_urlopen.call_count, 2)


class ArchiveAndExportsTests(unittest.TestCase):
    def test_exports_for_package_reads_zstd_tar_via_stdlib(self):
        archive = make_tar_zst({"mingw64/bin/not_a_pe.dll": b"not a valid PE"})
        exports = grokkermod.exports_for_package(io.BytesIO(archive))
        self.assertEqual(exports, {})

    def test_missing_local_file_url_raises_package_grok_error(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            missing_uri = (Path(tmpdir) / "does-not-exist.pkg.tar.zst").as_uri()
            with self.assertRaises(grokkermod.PackageGrokError):
                grokkermod.diff_package_exports(missing_uri, missing_uri)

    @mock.patch("grokkermod.time.sleep")
    @mock.patch("grokkermod.urlopen")
    def test_retries_corrupt_remote_archive_then_succeeds(
        self, mock_urlopen, mock_sleep
    ):
        good_archive = make_tar_zst({"mingw64/bin/not_a_pe.exe": b"not a valid PE"})
        truncated_archive = good_archive[: len(good_archive) // 2]

        mock_urlopen.side_effect = [
            FakeHTTPResponse([truncated_archive]),
            FakeHTTPResponse([good_archive]),
        ]

        searcher = grokkermod.ProblematicImportSearcher({b"foo.dll": set()})
        pkg = FakePkg(name="foo-app")
        result = searcher(pkg)

        self.assertIsNone(result)
        self.assertEqual(mock_urlopen.call_count, 2)
        self.assertEqual(mock_sleep.call_count, 1)

    @mock.patch("grokkermod.time.sleep")
    @mock.patch("grokkermod.urlopen")
    def test_fails_cleanly_after_repeated_corrupt_remote_archive(
        self, mock_urlopen, mock_sleep
    ):
        mock_urlopen.side_effect = [
            FakeHTTPResponse([b"not valid zstd data"])
            for _ in range(grokkermod.DEFAULT_TAR_RETRIES)
        ]

        searcher = grokkermod.ProblematicImportSearcher({b"foo.dll": set()})
        pkg = FakePkg(name="broken-pkg")

        with self.assertRaises(grokkermod.PackageGrokError) as ctx:
            searcher(pkg)

        self.assertIn("corrupt/truncated archive", str(ctx.exception))
        self.assertIn(
            f"after {grokkermod.DEFAULT_TAR_RETRIES} attempts", str(ctx.exception)
        )
        self.assertEqual(mock_urlopen.call_count, grokkermod.DEFAULT_TAR_RETRIES)
        self.assertEqual(mock_sleep.call_count, grokkermod.DEFAULT_TAR_RETRIES - 1)


class DependencyTreeTests(unittest.TestCase):
    def test_collects_failures_without_losing_other_results(self):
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

        def handler(pkg: FakePkg):
            if pkg.name == "bad-dep":
                raise grokkermod.PackageGrokError(
                    "download truncated (after 4 attempts)"
                )
            if pkg.name in ("good-dep", "make-dep"):
                return pkg
            return None

        failures: list[grokkermod.PackageFailure] = []
        affected = set(
            grokkermod.grok_dependency_tree(repo, "root", handler, failures=failures)
        )

        self.assertEqual(affected, {"good-base", "make-base"})
        self.assertEqual(len(failures), 1)
        self.assertEqual(failures[0].package, "bad-dep")
        self.assertIn("download truncated", failures[0].reason)

    def test_deduplicates_shared_pkgbase(self):
        repo = FakeRepo(
            [
                FakePkg(name="root", requiredby=["split-a", "split-b"]),
                FakePkg(name="split-a", base="shared-base"),
                FakePkg(name="split-b", base="shared-base"),
            ]
        )

        affected = list(
            grokkermod.grok_dependency_tree(
                repo,
                "root",
                lambda p: p if p.name != "root" else None,
            )
        )

        self.assertEqual(affected, ["shared-base"])

    def test_missing_root_package_recorded_in_failures(self):
        repo = FakeRepo([])
        failures: list[grokkermod.PackageFailure] = []
        affected = list(
            grokkermod.grok_dependency_tree(
                repo, "missing-pkg", lambda p: None, failures=failures
            )
        )

        self.assertEqual(affected, [])
        self.assertEqual(len(failures), 1)
        self.assertEqual(failures[0].package, "missing-pkg")


class RepoAndHelpersTests(unittest.TestCase):
    @mock.patch("grokkermod.pacdb.Database")
    def test_open_repo_resolves_local_mirror_paths(self, mock_db):
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir).resolve()

            _, mingw_mirror = grokkermod.open_repo("clang64", tmpdir)
            self.assertEqual(mingw_mirror, base / "mingw" / "clang64")
            mock_db.assert_called_with(
                "clang64",
                filename=str(base / "mingw" / "clang64" / "clang64.files"),
            )

            _, msys_mirror = grokkermod.open_repo("msys", Path(tmpdir))
            self.assertEqual(msys_mirror, base / "msys" / "x86_64")
            mock_db.assert_called_with(
                "msys",
                filename=str(base / "msys" / "x86_64" / "msys.files"),
            )

    def test_merge_problem_dll_symbols_empty_set_supersedes_symbols(self):
        target: dict[bytes, set[bytes]] = {}
        grokkermod.merge_problem_dll_symbols(target, {b"a.dll": {b"sym1"}})
        grokkermod.merge_problem_dll_symbols(target, {b"a.dll": {b"sym2"}})
        self.assertEqual(target[b"a.dll"], {b"sym1", b"sym2"})

        grokkermod.merge_problem_dll_symbols(target, {b"a.dll": set()})
        self.assertEqual(target[b"a.dll"], set())

        # Subsequent specific symbol should not downgrade full-DLL removal
        grokkermod.merge_problem_dll_symbols(target, {b"a.dll": {b"sym3"}})
        self.assertEqual(target[b"a.dll"], set())

    def test_pefile_max_import_symbols_thread_safe_restore(self):
        orig = pefile.MAX_IMPORT_SYMBOLS
        barrier = threading.Barrier(4)

        def worker():
            with grokkermod.pefile_set_max_import_symbols(0x10000):
                barrier.wait(timeout=5)
                self.assertGreaterEqual(pefile.MAX_IMPORT_SYMBOLS, 0x10000)

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(pefile.MAX_IMPORT_SYMBOLS, orig)

    def test_report_failures_emits_escaped_gha_annotations(self):
        failures = [
            grokkermod.PackageFailure("pkg-b", "HTTP 503\n100% failed"),
            grokkermod.PackageFailure("pkg-a", "download truncated"),
        ]
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()

        with (
            mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}),
            mock.patch("sys.stdout", stdout_buf),
            mock.patch("sys.stderr", stderr_buf),
        ):
            grokkermod.report_failures(failures)

        stderr_text = stderr_buf.getvalue()
        stdout_text = stdout_buf.getvalue()
        self.assertIn("Failed to grok 2 package(s):", stderr_text)
        self.assertLess(stderr_text.index("pkg-a"), stderr_text.index("pkg-b"))
        self.assertIn("::error::Failed to grok pkg-a: download truncated", stdout_text)
        self.assertIn(
            "::error::Failed to grok pkg-b: HTTP 503%0A100%25 failed",
            stdout_text,
        )

    def test_emit_error_emits_stderr_and_gha_annotation(self):
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()

        with (
            mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}),
            mock.patch("sys.stdout", stdout_buf),
            mock.patch("sys.stderr", stderr_buf),
        ):
            grokkermod.emit_error("repo load failed\n100%")

        self.assertIn("ERROR: repo load failed\n100%", stderr_buf.getvalue())
        self.assertIn("::error::repo load failed%0A100%25", stdout_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
