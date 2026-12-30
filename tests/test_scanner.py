from __future__ import annotations

import tempfile
import threading
import unittest
from collections import Counter
from pathlib import Path
from unittest import mock

import pacdb
import pefile

from builders import make_fake_pe, make_pe, make_tar_zst, make_tar_zst_entries, write_pkg_archive
from fakes import FakeDB, FakeHTTPResponse, FakePE, FakePkg, FakeRepo
from grokker import models, scanner
from grokker.io import errors
from grokker.models import ImportMatch
from grokker.pe import imports
from grokker.pe.imports import FastCheck
from harness import assert_flags, make_scanner, patch_sleep, start_file_server


class ImportScannerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmpdir = Path(self._tmp.name)

        pe_patcher = mock.patch("pefile.PE", FakePE)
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

        searcher = make_scanner({b"libfoo-1.dll": set()}, local_mirror=str(self.tmpdir))
        assert_flags(self, searcher(pkg), pkg)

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

        searcher = make_scanner({b"libfoo-1.dll": {b"foo_removed"}}, local_mirror=str(self.tmpdir))
        assert_flags(self, searcher(hit_pkg), hit_pkg)
        self.assertIsNone(searcher(miss_pkg))

    def test_skips_packages_without_pe_files_without_opening_archive(self) -> None:
        # Archive intentionally does not exist on disk; searcher must skip it.
        pkg = FakePkg(
            name="docs-only",
            files=["ucrt64/share/doc/manual.html", "ucrt64/include/foo.h"],
        )
        searcher = make_scanner({b"libfoo-1.dll": set()}, local_mirror=str(self.tmpdir))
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
                searcher = make_scanner({b"libfoo.dll": {b"bad_sym"}}, local_mirror=str(self.tmpdir))
                assert_flags(self, searcher(pkg), pkg)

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
        searcher = make_scanner({b"libfoo.dll": {b"bad_sym"}}, local_mirror=str(self.tmpdir))
        assert_flags(self, searcher(pkg), pkg)

    def test_prefers_artifact_override_even_if_old_sync_db_had_no_pe_files(self) -> None:
        pkg = FakePkg(name="updated-pkg", files=["ucrt64/share/readme.txt"])
        assert pkg.filename is not None
        artifact_path = write_pkg_archive(
            self.tmpdir / "artifacts" / pkg.filename,
            {"ucrt64/bin/new.exe": make_fake_pe(imports={"libfoo.dll": ["removed_sym"]})},
        )
        searcher = make_scanner(
            {b"libfoo.dll": {b"removed_sym"}},
            local_mirror=str(self.tmpdir),
            artifacts={pkg.name: artifact_path},
        )
        assert_flags(self, searcher(pkg), pkg)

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

        searcher = make_scanner({b"libfoo.dll": {b"boom"}})
        assert_flags(self, searcher(pkg), pkg)


class ImportScannerFastPathTests(unittest.TestCase):
    @mock.patch("grokker.io.download.urlopen")
    def test_fast_path_never_calls_parse_data_directories(self, mock_urlopen: mock.MagicMock) -> None:
        hit_pe = make_pe([(b"libfoo.dll", [b"gone_sym"])], pe64=True)
        miss_pe = make_pe([(b"libfoo.dll", [b"kept_sym"])], pe64=True)

        hit_archive = make_tar_zst({"ucrt64/bin/app.exe": hit_pe})
        miss_archive = make_tar_zst({"ucrt64/bin/app.exe": miss_pe})
        mock_urlopen.side_effect = [
            FakeHTTPResponse([hit_archive]),
            FakeHTTPResponse([miss_archive]),
        ]

        searcher = make_scanner({b"libfoo.dll": {b"gone_sym"}})
        hit_pkg = FakePkg(name="hit-pkg")
        miss_pkg = FakePkg(name="miss-pkg")

        with mock.patch.object(
            pefile.PE,
            "parse_data_directories",
            side_effect=AssertionError("fast path should not call parse_data_directories"),
        ):
            assert_flags(self, searcher(hit_pkg), hit_pkg)
            self.assertIsNone(searcher(miss_pkg))

    @mock.patch("grokker.io.download.urlopen")
    def test_falls_back_to_parse_data_directories_when_fast_path_is_unsure(self, mock_urlopen: mock.MagicMock) -> None:
        hit_pe = make_pe([(b"libfoo.dll", [b"gone_sym"])], pe64=True)
        archive = make_tar_zst({"ucrt64/bin/app.exe": hit_pe})
        mock_urlopen.return_value = FakeHTTPResponse([archive])

        searcher = make_scanner({b"libfoo.dll": {b"gone_sym"}})
        pkg = FakePkg(name="fallback-pkg")

        with (
            mock.patch.object(imports, "_fast_import_check", return_value=FastCheck.UNSURE),
            mock.patch.object(
                pefile.PE,
                "parse_data_directories",
                wraps=pefile.PE.parse_data_directories,
                autospec=True,
            ) as mock_parse,
        ):
            assert_flags(self, searcher(pkg), pkg)
            self.assertEqual(mock_parse.call_count, 1)

    @mock.patch("grokker.io.download.urlopen")
    def test_skips_download_when_pkg_files_has_no_pe_binaries(self, mock_urlopen: mock.MagicMock) -> None:
        searcher = make_scanner({b"libfoo.dll": set()})
        pkg = FakePkg(
            name="docs-only",
            files=["ucrt64/share/", "ucrt64/share/doc/readme.txt"],
        )

        self.assertIsNone(searcher(pkg))
        mock_urlopen.assert_not_called()

    @mock.patch("grokker.io.download.urlopen")
    def test_early_exit_handles_symlinks_and_is_disabled_for_artifacts(self, mock_urlopen: mock.MagicMock) -> None:
        clean_pe = make_pe([(b"KERNEL32.dll", [b"ExitProcess"])], pe64=True)
        bad_pe = make_pe([(b"libfoo.dll", [b"gone_sym"])], pe64=True)

        # Archive has clean app.exe + symlink link.dll first, then an unlisted bad.dll later.
        archive = make_tar_zst_entries(
            [
                ("./ucrt64/bin/app.exe", clean_pe, None),
                ("./ucrt64/lib/link.dll", None, "../bin/app.exe"),
                ("./ucrt64/share/unlisted_bad.dll", bad_pe, None),
            ]
        )
        pkg = FakePkg(
            name="early-exit-pkg",
            files=[
                "ucrt64/bin/app.exe",
                "ucrt64/lib/link.dll",
                "ucrt64/share/doc.txt",
            ],
        )

        # Repo package: stops right after app.exe and symlink link.dll, before unlisted_bad.dll.
        mock_urlopen.return_value = FakeHTTPResponse([archive])
        repo_searcher = make_scanner({b"libfoo.dll": {b"gone_sym"}})
        self.assertIsNone(repo_searcher(pkg))

        # Local artifact: pkg.files is stale, so early exit is disabled and unlisted_bad.dll is caught.
        with tempfile.TemporaryDirectory() as tmpdir:
            artifact_path = Path(tmpdir) / "early-exit-pkg.pkg.tar.zst"
            artifact_path.write_bytes(archive)
            artifact_searcher = make_scanner(
                {b"libfoo.dll": {b"gone_sym"}},
                artifacts={pkg.name: str(artifact_path)},
            )
            assert_flags(self, artifact_searcher(pkg), pkg)

    @mock.patch("grokker.io.download.urlopen")
    def test_retry_keeps_expected_pe_files_intact(self, mock_urlopen: mock.MagicMock) -> None:
        mock_sleep = patch_sleep(self)
        clean_pe = make_pe([(b"KERNEL32.dll", [b"ExitProcess"])], pe64=True)
        bad_pe = make_pe([(b"libfoo.dll", [b"gone_sym"])], pe64=True)

        good_archive = make_tar_zst(
            {
                "ucrt64/bin/first.dll": clean_pe,
                "ucrt64/bin/second.dll": bad_pe,
            }
        )
        truncated_archive = good_archive[: len(good_archive) // 2]

        mock_urlopen.side_effect = [
            FakeHTTPResponse([truncated_archive]),
            FakeHTTPResponse([good_archive]),
        ]

        searcher = make_scanner({b"libfoo.dll": {b"gone_sym"}})
        pkg = FakePkg(
            name="retry-pkg",
            files=["ucrt64/bin/first.dll", "ucrt64/bin/second.dll"],
        )

        assert_flags(self, searcher(pkg), pkg)
        self.assertEqual(mock_urlopen.call_count, 2)
        self.assertEqual(mock_sleep.call_count, 1)


class ImportScannerExplainTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmpdir = Path(self._tmp.name)
        self.pkg = FakePkg(name="app", files=["ucrt64/bin/app.exe", "ucrt64/bin/other.dll"])
        write_pkg_archive(
            self.tmpdir / self.pkg.filename,
            {
                "ucrt64/bin/other.dll": make_pe([(b"kernel32.dll", [b"ExitProcess"])]),
                "ucrt64/bin/app.exe": make_pe([(b"libfoo.dll", [b"foo_keep", b"foo_gone"])]),
            },
        )
        self.removed = {b"libfoo.dll": {b"foo_gone"}}

    def test_finding_names_the_binary_but_skips_matches_by_default(self) -> None:
        finding = assert_flags(self, make_scanner(self.removed, local_mirror=str(self.tmpdir))(self.pkg), self.pkg)

        self.assertEqual(finding.member, "ucrt64/bin/app.exe")
        self.assertEqual(finding.matches, ())

    def test_explain_adds_the_removed_imports_found(self) -> None:
        scan = make_scanner(self.removed, local_mirror=str(self.tmpdir), explain=True)
        finding = assert_flags(self, scan(self.pkg), self.pkg)

        self.assertEqual(finding.member, "ucrt64/bin/app.exe")
        self.assertEqual(finding.matches, (ImportMatch("libfoo.dll", ("foo_gone",)),))

    def test_explain_never_runs_the_slow_parse_for_clean_packages(self) -> None:
        scan = make_scanner({b"libother.dll": {b"x"}}, local_mirror=str(self.tmpdir), explain=True)

        with mock.patch.object(scanner, "find_removed_imports", side_effect=AssertionError("explained a clean pkg")):
            self.assertIsNone(scan(self.pkg))

    def test_without_explain_the_slow_parse_is_never_used(self) -> None:
        scan = make_scanner(self.removed, local_mirror=str(self.tmpdir))

        with mock.patch.object(scanner, "find_removed_imports", side_effect=AssertionError("explained without flag")):
            self.assertIsNotNone(scan(self.pkg))


class FindAffectedPkgbasesTests(unittest.TestCase):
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

        def handler(pkg: pacdb.Package) -> pacdb.Package | None:
            if pkg.name == "bad-dep":
                raise errors.PackageError("download truncated (after 4 attempts)")
            if pkg.name in ("good-dep", "make-dep"):
                return pkg
            return None

        failures: list[models.PackageFailure] = []
        affected = set(scanner.find_affected_pkgbases(repo, "root", handler, failures=failures))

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
            scanner.find_affected_pkgbases(
                repo,
                "root",
                lambda p: p if p.name != "root" else None,
            )
        )

        self.assertEqual(affected, ["shared-base"])

    def test_missing_root_package_recorded_in_failures(self) -> None:
        repo = FakeRepo([])
        failures: list[models.PackageFailure] = []
        affected = list(scanner.find_affected_pkgbases(repo, "missing-pkg", lambda p: None, failures=failures))

        self.assertEqual(affected, [])
        self.assertEqual(len(failures), 1)
        self.assertEqual(failures[0].package, "missing-pkg")


class FindAffectedPkgbasesTraversalTests(unittest.TestCase):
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

        def handler(pkg: pacdb.Package) -> pacdb.Package | None:
            with seen_lock:
                call_counts[pkg.name] += 1
            if pkg.name in ("transitive-b", "make-only"):
                return pkg
            return None

        results = set(scanner.find_affected_pkgbases(repo, "root", handler))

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
            scanner.find_affected_pkgbases(
                repo,
                ["root1", "root2"],
                lambda pkg: pkg if pkg.name.startswith("dep") else None,
            )
        )
        self.assertEqual(results, {"d1", "d2"})


if __name__ == "__main__":
    unittest.main()
