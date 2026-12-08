from __future__ import annotations

import argparse
import io
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import pacdb
from grokker import cli

from support import FakePE, FakePkg, FakeRepo, make_fake_pe, write_pkg_archive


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

        repo_dir = self.mirror / "mingw" / "ucrt64"
        lib = FakePkg(
            name="mingw-w64-ucrt-x86_64-libfoo",
            base="mingw-w64-libfoo",
            filename="mingw-w64-ucrt-x86_64-libfoo-1.0-1-any.pkg.tar.zst",
            files=["ucrt64/bin/libfoo-1.dll"],
            requiredby=["mingw-w64-ucrt-x86_64-consumer-hit", "mingw-w64-ucrt-x86_64-consumer-ok"],
        )
        hit = FakePkg(
            name="mingw-w64-ucrt-x86_64-consumer-hit",
            base="mingw-w64-consumer-hit",
            filename="mingw-w64-ucrt-x86_64-consumer-hit-1.0-1-any.pkg.tar.zst",
            files=["ucrt64/bin/hit.exe"],
        )
        ok = FakePkg(
            name="mingw-w64-ucrt-x86_64-consumer-ok",
            base="mingw-w64-consumer-ok",
            filename="mingw-w64-ucrt-x86_64-consumer-ok-1.0-1-any.pkg.tar.zst",
            files=["ucrt64/bin/ok.exe"],
        )
        self.repo = FakeRepo([lib, hit, ok])

        write_pkg_archive(
            repo_dir / lib.filename,
            {"ucrt64/bin/libfoo-1.dll": make_fake_pe(exports=["foo_keep", "foo_removed"])},
        )
        write_pkg_archive(
            repo_dir / hit.filename,
            {"ucrt64/bin/hit.exe": make_fake_pe(imports={"libfoo-1.dll": ["foo_removed"]})},
        )
        write_pkg_archive(
            repo_dir / ok.filename,
            {"ucrt64/bin/ok.exe": make_fake_pe(imports={"libfoo-1.dll": ["foo_keep"]})},
        )

    def write_new_libfoo(self, files: dict[str, bytes]) -> Path:
        return write_pkg_archive(self.artifact_dir / "mingw-w64-ucrt-x86_64-libfoo-2.0-1-any.pkg.tar.zst", files)

    def run_update_check(self, argv: list[str]) -> tuple[int, str, str]:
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

    def action_argv(self, *extra: str) -> list[str]:
        # Same shape as action.yml: [args...] -v -e <repo> artifact_dir <path> (plus -l for the test mirror).
        return [*extra, "-v", "-e", "ucrt64", "-l", str(self.mirror), "artifact_dir", str(self.artifact_dir)]


class ActionInvocationTests(CliHarness):
    def setUp(self) -> None:
        super().setUp()
        self.write_new_libfoo({"ucrt64/bin/libfoo-1.dll": make_fake_pe(exports=["foo_keep"])})

    def test_default_exits_2_and_lists_affected_pkgbase(self) -> None:
        code, stdout, stderr = self.run_update_check(self.action_argv())

        self.assertEqual(code, 2, msg=stderr)
        self.assertEqual(stdout.strip().splitlines()[-1], "mingw-w64-consumer-hit")
        self.assertIn("1 package(s) need rebuilding in 'ucrt64'", stderr)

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
        self.assertIn("::error::1 package(s) need rebuilding in 'ucrt64'", stdout)

    def test_missing_artifact_dir_is_a_usage_error(self) -> None:
        code, _stdout, stderr = self.run_update_check(
            ["-e", "ucrt64", "-l", str(self.mirror), "artifact_dir", str(self.tmpdir / "nope")]
        )

        self.assertEqual(code, 2)
        self.assertIn("dir does not exist or is not a directory", stderr)

    def test_export_diff_failure_exits_1(self) -> None:
        corrupt = self.artifact_dir / "mingw-w64-ucrt-x86_64-libfoo-2.0-1-any.pkg.tar.zst"
        corrupt.write_bytes(b"not a zstd archive")

        code, _stdout, stderr = self.run_update_check(self.action_argv())

        self.assertEqual(code, 1)
        self.assertIn("Failed to grok 1 package(s):", stderr)
        self.assertIn("mingw-w64-ucrt-x86_64-libfoo: export diff failed:", stderr)


class ModuleEntrypointTests(unittest.TestCase):
    """Mirrors the action.yml invocation: `python -u -P -m grokker ...` from an unrelated cwd."""

    def run_module(self, *args: str) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory() as cwd:
            return subprocess.run(
                [sys.executable, "-u", "-P", "-m", "grokker", *args],
                capture_output=True,
                text=True,
                check=False,
                cwd=cwd,
            )

    def test_help_lists_action_flags_and_subcommands(self) -> None:
        result = self.run_module("--help")

        self.assertEqual(result.returncode, 0, msg=result.stderr)
        for token in ("--repo", "--local-mirror", "--verbose", "--no-fail-on-rebuild", "compare_urls", "artifact_dir"):
            self.assertIn(token, result.stdout)

    def test_subcommand_is_required(self) -> None:
        self.assertEqual(self.run_module("-e", "ucrt64").returncode, 2)


class CliSubcommandTests(unittest.TestCase):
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

    def _search(self, *dll_args: str) -> list[str]:
        code, stdout, stderr = self._run_cli(
            [
                "-e",
                "ucrt64",
                "-l",
                str(self.tmpdir / "mirror"),
                "search",
                "-p",
                "mingw-w64-ucrt-x86_64-libfoo",
                *dll_args,
            ]
        )
        self.assertEqual(code, 0, msg=stderr)
        return sorted(stdout.strip().splitlines())

    def test_search_dll_with_its_own_symbol_list(self) -> None:
        self.assertEqual(self._search("-d", "libfoo-1.dll:foo_removed"), ["mingw-w64-consumer-hit"])
        self.assertEqual(self._search("-d", "libfoo-1.dll:foo_keep"), ["mingw-w64-consumer-ok"])
        self.assertEqual(
            self._search("-d", "libfoo-1.dll:foo_keep,foo_removed"), ["mingw-w64-consumer-hit", "mingw-w64-consumer-ok"]
        )

    def test_search_each_dll_keeps_its_own_symbols(self) -> None:
        # foo_removed is only searched in libfoo-1.dll, so the libother.dll entry must not widen it
        self.assertEqual(
            self._search("-d", "libfoo-1.dll:foo_removed", "-d", "libother.dll:foo_keep"),
            ["mingw-w64-consumer-hit"],
        )

    def test_search_bare_dll_next_to_one_with_symbols_still_matches_any_import(self) -> None:
        self.assertEqual(
            self._search("-d", "libfoo-1.dll", "-d", "libother.dll:something"),
            ["mingw-w64-consumer-hit", "mingw-w64-consumer-ok"],
        )

    def test_search_positional_symbols_apply_only_to_dlls_without_their_own_list(self) -> None:
        # Positional foo_keep goes to libfoo-1.dll (no list); libother.dll keeps its own
        self.assertEqual(
            self._search("-d", "libfoo-1.dll", "-d", "libother.dll:foo_removed", "foo_keep"),
            ["mingw-w64-consumer-ok"],
        )

    def test_search_dll_with_own_list_ignores_positional_symbols(self) -> None:
        # foo_removed is positional, but libfoo-1.dll has its own list (foo_keep), so only the consumer of foo_keep matches
        self.assertEqual(
            self._search("-d", "libfoo-1.dll:foo_keep", "foo_removed"),
            ["mingw-w64-consumer-ok"],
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


class DllSpecTests(unittest.TestCase):
    def test_bare_name_means_whole_dll_and_is_lowercased(self) -> None:
        self.assertEqual(cli.dll_spec("LibFoo-1.DLL"), (b"libfoo-1.dll", ()))

    def test_symbols_are_comma_separated_and_keep_their_case(self) -> None:
        self.assertEqual(cli.dll_spec("LibFoo.dll:Foo_Init,foo_exit"), (b"libfoo.dll", (b"Foo_Init", b"foo_exit")))

    def test_rejects_missing_name_missing_symbols_and_non_ascii(self) -> None:
        for bad in (":sym", "libfoo.dll:", "libfoo.dll:,", "libfoo.dll:zażółć", "łib.dll"):
            with self.subTest(bad=bad), self.assertRaises(argparse.ArgumentTypeError):
                cli.dll_spec(bad)

    def test_invalid_spec_is_a_usage_error_exit_2(self) -> None:
        with self.assertRaises(SystemExit) as ctx, mock.patch.object(sys, "stderr", io.StringIO()):
            cli.main(["search", "-p", "pkg", "-d", "libfoo.dll:"])
        self.assertEqual(ctx.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
