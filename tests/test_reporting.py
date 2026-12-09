from __future__ import annotations

import io
import os
import unittest
from unittest import mock

from grokker import json_report, models, reporting


class ReportingTests(unittest.TestCase):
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
            reporting.report_failures(failures)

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
            reporting.emit_error("repo load failed\n100%")

        self.assertIn("ERROR: repo load failed\n100%", stderr_buf.getvalue())
        self.assertIn("::error::repo load failed%0A100%25", stdout_buf.getvalue())


def removed_listing(by_dll: dict[bytes, list[bytes]]) -> list[str]:
    stdout_buf = io.StringIO()
    with mock.patch("sys.stdout", stdout_buf):
        reporting.print_removed_exports(models.RemovedExports(by_dll))
    return stdout_buf.getvalue().splitlines()


def symbols(count: int) -> list[bytes]:
    return [f"sym{i:03}".encode() for i in range(count)]


class RemovedExportsListingTests(unittest.TestCase):
    def test_long_symbol_list_shows_first_and_last_three(self) -> None:
        self.assertEqual(
            removed_listing({b"libfoo.dll": symbols(10)}),
            [
                "libfoo.dll (10 removed symbol(s)):",
                "  sym000",
                "  sym001",
                "  sym002",
                "  ... (4 more)",
                "  sym007",
                "  sym008",
                "  sym009",
            ],
        )

    def test_header_still_counts_every_removed_symbol(self) -> None:
        self.assertEqual(removed_listing({b"libfoo.dll": symbols(261)})[0], "libfoo.dll (261 removed symbol(s)):")

    def test_up_to_seven_symbols_are_all_shown(self) -> None:
        for count in (1, 6, 7):
            with self.subTest(count=count):
                lines = removed_listing({b"libfoo.dll": symbols(count)})
                self.assertEqual(lines[1:], [f"  {s.decode()}" for s in symbols(count)])

    def test_eight_symbols_are_the_first_to_be_shortened(self) -> None:
        lines = removed_listing({b"libfoo.dll": symbols(8)})
        self.assertIn("  ... (2 more)", lines)
        self.assertEqual(len(lines), 8)

    def test_symbols_are_sorted_before_picking_the_ends(self) -> None:
        shuffled = list(reversed(symbols(10)))
        self.assertEqual(removed_listing({b"libfoo.dll": shuffled})[1:4], ["  sym000", "  sym001", "  sym002"])

    def test_one_huge_dll_does_not_hide_the_others(self) -> None:
        lines = removed_listing({b"libbig.dll": symbols(5000), b"liba.dll": symbols(2), b"libz.dll": []})

        self.assertEqual(
            [line for line in lines if not line.startswith("  ")],
            [
                "liba.dll (2 removed symbol(s)):",
                "libbig.dll (5000 removed symbol(s)):",
                "libz.dll: <entire DLL removed>",
            ],
        )
        self.assertLess(len(lines), 15)

    def test_nothing_removed(self) -> None:
        self.assertEqual(removed_listing({}), ["(none)"])

    def test_json_report_keeps_every_symbol(self) -> None:
        removed = models.RemovedExports({b"libfoo.dll": symbols(10)})
        report = json_report.build_report(
            repo="ucrt64",
            command="artifact_dir",
            removed=removed,
            start_packages=[],
            affected_pkgbases=[],
            findings=[],
            failures=[],
            exit_code=0,
        )

        self.assertEqual(
            report["removed"], {"libfoo.dll": {"entire_dll": False, "symbols": [s.decode() for s in symbols(10)]}}
        )


if __name__ == "__main__":
    unittest.main()
