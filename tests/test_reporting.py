from __future__ import annotations

import io
import os
import unittest
from unittest import mock

from grokker import models, reporting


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


if __name__ == "__main__":
    unittest.main()
