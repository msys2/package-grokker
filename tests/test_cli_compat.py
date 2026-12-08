from __future__ import annotations

import io
import runpy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import pacdb

from test_regressions import FakePE, FakePkg, FakeRepo, make_fake_pe, write_pkg_archive

REPO_ROOT = Path(__file__).resolve().parent.parent
UPDATE_CHECK = REPO_ROOT / "package-update-check.py"


class CliHarness(unittest.TestCase):
    """Mirror with libfoo (exports foo_keep/foo_removed) and two consumers of libfoo-1.dll."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmpdir = Path(self._tmp.name)
        self.mirror = self.tmpdir / "mirror"
        self.artifact_dir = self.tmpdir / "artifacts"
        self.artifact_dir.mkdir()

        pe_patcher = mock.patch("grokker.pe_inspect.pefile.PE", FakePE)
        pe_patcher.start()
        self.addCleanup(pe_patcher.stop)

        repo_dir = self.mirror / "mingw" / "mingw64"
        lib = FakePkg(
            name="mingw-w64-x86_64-libfoo",
            base="mingw-w64-libfoo",
            filename="mingw-w64-x86_64-libfoo-1.0-1-any.pkg.tar.zst",
            files=["mingw64/bin/libfoo-1.dll"],
            requiredby=["mingw-w64-x86_64-consumer-hit", "mingw-w64-x86_64-consumer-ok"],
        )
        hit = FakePkg(
            name="mingw-w64-x86_64-consumer-hit",
            base="mingw-w64-consumer-hit",
            filename="mingw-w64-x86_64-consumer-hit-1.0-1-any.pkg.tar.zst",
            files=["mingw64/bin/hit.exe"],
        )
        ok = FakePkg(
            name="mingw-w64-x86_64-consumer-ok",
            base="mingw-w64-consumer-ok",
            filename="mingw-w64-x86_64-consumer-ok-1.0-1-any.pkg.tar.zst",
            files=["mingw64/bin/ok.exe"],
        )
        self.repo = FakeRepo([lib, hit, ok])

        write_pkg_archive(
            repo_dir / lib.filename,
            {"mingw64/bin/libfoo-1.dll": make_fake_pe(exports=["foo_keep", "foo_removed"])},
        )
        write_pkg_archive(
            repo_dir / hit.filename,
            {"mingw64/bin/hit.exe": make_fake_pe(imports={"libfoo-1.dll": ["foo_removed"]})},
        )
        write_pkg_archive(
            repo_dir / ok.filename,
            {"mingw64/bin/ok.exe": make_fake_pe(imports={"libfoo-1.dll": ["foo_keep"]})},
        )

    def write_new_libfoo(self, files: dict[str, bytes]) -> Path:
        return write_pkg_archive(self.artifact_dir / "mingw-w64-x86_64-libfoo-2.0-1-any.pkg.tar.zst", files)

    def run_update_check(self, argv: list[str]) -> tuple[int, str, str]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        exit_code = 0
        with (
            mock.patch.object(pacdb, "Database", return_value=self.repo),
            mock.patch.object(sys, "argv", [str(UPDATE_CHECK), *argv]),
            mock.patch.object(sys, "stdout", stdout),
            mock.patch.object(sys, "stderr", stderr),
        ):
            try:
                runpy.run_path(str(UPDATE_CHECK), run_name="__main__")
            except SystemExit as exc:
                exit_code = 0 if exc.code is None else int(exc.code)
        return exit_code, stdout.getvalue(), stderr.getvalue()

    def action_argv(self, *extra: str) -> list[str]:
        # Same shape as action.yml: [args...] -v -e <repo> artifact_dir <path> (plus -l for the test mirror).
        return [*extra, "-v", "-e", "mingw64", "-l", str(self.mirror), "artifact_dir", str(self.artifact_dir)]


class ActionInvocationTests(CliHarness):
    def setUp(self) -> None:
        super().setUp()
        self.write_new_libfoo({"mingw64/bin/libfoo-1.dll": make_fake_pe(exports=["foo_keep"])})

    def test_default_exits_2_and_lists_affected_pkgbase(self) -> None:
        code, stdout, stderr = self.run_update_check(self.action_argv())

        self.assertEqual(code, 2, msg=stderr)
        self.assertEqual(stdout.strip().splitlines()[-1], "mingw-w64-consumer-hit")
        self.assertIn("1 package(s) need rebuilding in 'mingw64'", stderr)

    def test_no_fail_on_rebuild_exits_0_but_still_prints_affected(self) -> None:
        code, stdout, stderr = self.run_update_check(self.action_argv("--no-fail-on-rebuild"))

        self.assertEqual(code, 0, msg=stderr)
        self.assertEqual(stdout.strip().splitlines()[-1], "mingw-w64-consumer-hit")
        self.assertNotIn("need rebuilding", stderr)

    def test_verbose_prints_removed_symbols_section(self) -> None:
        _code, stdout, _stderr = self.run_update_check(self.action_argv())

        self.assertIn("=== Removed DLLs/Symbols ===", stdout)
        self.assertIn("libfoo-1.dll (1 removed symbol(s)):", stdout)
        self.assertIn("  foo_removed", stdout)

    def test_gha_annotations_when_running_in_actions(self) -> None:
        with mock.patch.dict("os.environ", {"GITHUB_ACTIONS": "true"}):
            _code, stdout, _stderr = self.run_update_check(self.action_argv())

        self.assertIn("::group::Removed DLLs/Symbols", stdout)
        self.assertIn("::endgroup::", stdout)
        self.assertIn("::error::1 package(s) need rebuilding in 'mingw64'", stdout)

    def test_missing_artifact_dir_is_a_usage_error(self) -> None:
        code, _stdout, stderr = self.run_update_check(
            ["-e", "mingw64", "-l", str(self.mirror), "artifact_dir", str(self.tmpdir / "nope")]
        )

        self.assertEqual(code, 2)
        self.assertIn("dir does not exist or is not a directory", stderr)

    def test_export_diff_failure_exits_1(self) -> None:
        corrupt = self.artifact_dir / "mingw-w64-x86_64-libfoo-2.0-1-any.pkg.tar.zst"
        corrupt.write_bytes(b"not a zstd archive")

        code, _stdout, stderr = self.run_update_check(self.action_argv())

        self.assertEqual(code, 1)
        self.assertIn("Failed to grok 1 package(s):", stderr)
        self.assertIn("mingw-w64-x86_64-libfoo: export diff failed:", stderr)


class HelpSignatureTests(unittest.TestCase):
    def test_help_lists_action_flags_and_subcommands(self) -> None:
        result = subprocess.run(
            [sys.executable, "-u", str(UPDATE_CHECK), "--help"],
            capture_output=True,
            text=True,
            check=False,
        )

        self.assertEqual(result.returncode, 0, msg=result.stderr)
        for token in ("-e", "--repo", "-l", "--local-mirror", "-v", "--fail-on-rebuild", "--no-fail-on-rebuild"):
            self.assertIn(token, result.stdout)
        self.assertIn("compare_urls", result.stdout)
        self.assertIn("artifact_dir", result.stdout)

    def test_subcommand_is_required(self) -> None:
        result = subprocess.run(
            [sys.executable, "-u", str(UPDATE_CHECK), "-e", "ucrt64"],
            capture_output=True,
            text=True,
            check=False,
        )

        self.assertEqual(result.returncode, 2)


if __name__ == "__main__":
    unittest.main()
