from __future__ import annotations

import unittest
from unittest import mock

from grokker import cli, scanner

from test_cli_compat import CliHarness
from test_regressions import make_fake_pe, write_pkg_archive

NEW_LIBFOO = "ucrt64/bin/libfoo-1.dll"


class AbiDiffGateTests(CliHarness):
    """Only a real export removal may trigger the (expensive) downstream scan."""

    def run_and_capture_scan(self) -> tuple[int, str, mock.MagicMock]:
        with mock.patch.object(
            cli, "ProblematicImportSearcher", wraps=scanner.ProblematicImportSearcher
        ) as searcher_cls:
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
