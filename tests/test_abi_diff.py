from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from builders import make_fake_pe, write_pkg_archive
from fakes import FakePE
from grokker import abi_diff, cli, scanner
from grokker.io import errors
from grokker.models import RemovedExports
from harness import start_file_server
from test_cli import CliHarness

NEW_LIBFOO = "ucrt64/bin/libfoo-1.dll"


class RemovedExportsDiffTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmpdir = Path(self._tmp.name)

        pe_patcher = mock.patch("pefile.PE", FakePE)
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

        diff = abi_diff.removed_exports(old_pkg.as_uri(), new_pkg.as_uri())
        self.assertFalse(diff)

    def test_detects_removed_symbols(self) -> None:
        old_pkg = write_pkg_archive(
            self.tmpdir / "old.pkg.tar.zst",
            {"ucrt64/bin/LibFoo-1.dll": make_fake_pe(exports=["foo_keep", "foo_gone_1", "foo_gone_2"])},
        )
        new_pkg = write_pkg_archive(
            self.tmpdir / "new.pkg.tar.zst",
            {"ucrt64/bin/LibFoo-1.dll": make_fake_pe(exports=["foo_keep"])},
        )

        diff = abi_diff.removed_exports(old_pkg.as_uri(), new_pkg.as_uri())
        self.assertEqual(diff, RemovedExports({b"libfoo-1.dll": {b"foo_gone_1", b"foo_gone_2"}}))

    def test_detects_removed_or_soname_bumped_dll(self) -> None:
        old_pkg = write_pkg_archive(
            self.tmpdir / "old.pkg.tar.zst",
            {"ucrt64/bin/libfoo-1.dll": make_fake_pe(exports=["foo_a"])},
        )
        new_pkg = write_pkg_archive(
            self.tmpdir / "new.pkg.tar.zst",
            {"ucrt64/bin/libfoo-2.dll": make_fake_pe(exports=["foo_a"])},
        )

        diff = abi_diff.removed_exports(old_pkg.as_uri(), new_pkg.as_uri())
        self.assertEqual(diff, RemovedExports({b"libfoo-1.dll": ()}))

    def _diff(self, old: dict[str, bytes], new: dict[str, bytes]) -> RemovedExports:
        old_pkg = write_pkg_archive(self.tmpdir / "old.pkg.tar.zst", old)
        new_pkg = write_pkg_archive(self.tmpdir / "new.pkg.tar.zst", new)
        return abi_diff.removed_exports(old_pkg.as_uri(), new_pkg.as_uri())

    def test_dll_that_only_moved_directory_is_not_removed(self) -> None:
        # zsh 5.9.2 -> 5.9.3: the version is in the plugin directory name
        diff = self._diff(
            {"ucrt64/lib/zsh/5.9.2/zle.dll": make_fake_pe(exports=["zle_a", "zle_b"])},
            {"ucrt64/lib/zsh/5.9.3/zle.dll": make_fake_pe(exports=["zle_a", "zle_b"])},
        )
        self.assertFalse(diff)

    def test_renamed_dll_is_still_removed_while_moved_ones_are_not(self) -> None:
        diff = self._diff(
            {
                "ucrt64/bin/msys-zsh-5.9.2.dll": make_fake_pe(exports=["a"]),
                "ucrt64/lib/zsh/5.9.2/zle.dll": make_fake_pe(exports=["z"]),
                "ucrt64/lib/zsh/5.9.2/complete.dll": make_fake_pe(exports=["c"]),
            },
            {
                "ucrt64/bin/msys-zsh-5.9.3.dll": make_fake_pe(exports=["a"]),
                "ucrt64/lib/zsh/5.9.3/zle.dll": make_fake_pe(exports=["z"]),
                "ucrt64/lib/zsh/5.9.3/complete.dll": make_fake_pe(exports=["c"]),
            },
        )
        self.assertEqual(diff, RemovedExports({b"msys-zsh-5.9.2.dll": ()}))

    def test_symbols_removed_from_a_moved_dll_are_still_reported(self) -> None:
        diff = self._diff(
            {"ucrt64/lib/p/1.0/plugin.dll": make_fake_pe(exports=["keep", "gone"])},
            {"ucrt64/lib/p/2.0/plugin.dll": make_fake_pe(exports=["keep"])},
        )
        self.assertEqual(diff, RemovedExports({b"plugin.dll": {b"gone"}}))

    def test_name_match_ignores_case(self) -> None:
        diff = self._diff(
            {"ucrt64/bin/LibFoo.DLL": make_fake_pe(exports=["a"])},
            {"ucrt64/lib/libfoo.dll": make_fake_pe(exports=["a"])},
        )
        self.assertFalse(diff)

    def test_same_name_in_two_directories_is_merged(self) -> None:
        # Imports resolve by name only, so a symbol still exported by any same-named DLL is not lost.
        old = {"ucrt64/bin/x.dll": make_fake_pe(exports=["a"]), "ucrt64/lib/x.dll": make_fake_pe(exports=["b"])}
        new = {"ucrt64/lib/x.dll": make_fake_pe(exports=["a", "b"])}
        self.assertFalse(self._diff(old, new))

        gone = self._diff(old, {"ucrt64/lib/x.dll": make_fake_pe(exports=["a"])})
        self.assertEqual(gone, RemovedExports({b"x.dll": {b"b"}}))

    def test_removed_exe_without_exports_is_still_ignored_when_it_moves_nowhere(self) -> None:
        diff = self._diff(
            {"ucrt64/bin/tool.exe": make_fake_pe(exports=None), "ucrt64/bin/libfoo.dll": make_fake_pe(exports=["a"])},
            {"ucrt64/bin/libfoo.dll": make_fake_pe(exports=["a"])},
        )
        self.assertFalse(diff)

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

        diff = abi_diff.removed_exports(old_pkg.as_uri(), new_pkg.as_uri())
        self.assertEqual(diff, RemovedExports({b"libbar.dll": {b"bar_old"}}))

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

        diff = abi_diff.removed_exports(
            f"{base_url}/old.pkg.tar.zst",
            f"{base_url}/new.pkg.tar.zst",
        )
        self.assertEqual(diff, RemovedExports({b"libnet.dll": {b"net_v1"}}))

    def test_missing_local_file_url_raises_package_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            missing_uri = (Path(tmpdir) / "does-not-exist.pkg.tar.zst").as_uri()
            with self.assertRaises(errors.PackageError):
                abi_diff.removed_exports(missing_uri, missing_uri)


class AbiDiffGateTests(CliHarness):
    """Only a real export removal may trigger the (expensive) downstream scan."""

    def run_and_capture_scan(self) -> tuple[int, str, mock.MagicMock]:
        with mock.patch.object(cli, "ImportScanner", wraps=scanner.ImportScanner) as searcher_cls:
            code, stdout, _stderr = self.run_update_check(self.action_argv())
        return code, stdout, searcher_cls

    def test_noop_rebuild_skips_downstream_scan(self) -> None:
        self.write_new_libfoo({NEW_LIBFOO: make_fake_pe(exports=["foo_keep", "foo_removed"])})

        code, stdout, searcher_cls = self.run_and_capture_scan()

        self.assertEqual(code, 0)
        searcher_cls.assert_not_called()
        self.assertEqual(stdout.strip().splitlines(), ["=== Removed DLLs/Symbols ===", "(none)"])

    def test_added_symbols_only_skips_downstream_scan(self) -> None:
        self.write_new_libfoo({NEW_LIBFOO: make_fake_pe(exports=["foo_keep", "foo_removed", "foo_new"])})

        code, _stdout, searcher_cls = self.run_and_capture_scan()

        self.assertEqual(code, 0)
        searcher_cls.assert_not_called()

    def test_removed_symbol_triggers_scan_and_flags_only_importers(self) -> None:
        self.write_new_libfoo({NEW_LIBFOO: make_fake_pe(exports=["foo_keep"])})

        code, stdout, searcher_cls = self.run_and_capture_scan()

        self.assertEqual(code, 2)
        searcher_cls.assert_called_once()
        self.assertEqual(stdout.strip().splitlines()[-1], "mingw-w64-consumer-hit")
        self.assertNotIn("consumer-ok", stdout)

    def test_removed_dll_flags_every_importer(self) -> None:
        self.write_new_libfoo({"ucrt64/bin/libfoo-2.dll": make_fake_pe(exports=["foo_keep", "foo_removed"])})

        code, stdout, _searcher_cls = self.run_and_capture_scan()

        self.assertEqual(code, 2)
        self.assertIn("libfoo-1.dll: <entire DLL removed>", stdout)
        self.assertEqual(
            sorted(stdout.strip().splitlines()[-2:]),
            ["mingw-w64-consumer-hit", "mingw-w64-consumer-ok"],
        )

    def test_mixed_noop_and_breaking_artifacts_scan_only_for_breaking_one(self) -> None:
        self.write_new_libfoo({NEW_LIBFOO: make_fake_pe(exports=["foo_keep"])})
        # consumer-ok is rebuilt with identical exports (none): must not widen the scan or be listed.
        ok_artifact = self.artifact_dir / "mingw-w64-ucrt-x86_64-consumer-ok-2.0-1-any.pkg.tar.zst"
        write_pkg_archive(ok_artifact, {"ucrt64/bin/ok.exe": make_fake_pe(imports={"libfoo-1.dll": ["foo_keep"]})})

        code, stdout, _searcher_cls = self.run_and_capture_scan()

        self.assertEqual(code, 2)
        self.assertEqual(stdout.strip().splitlines()[-1], "mingw-w64-consumer-hit")


if __name__ == "__main__":
    unittest.main()
