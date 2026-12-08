from __future__ import annotations

import unittest
from unittest import mock

from builders import make_tar_zst
from fakes import FakeHTTPResponse, FakePkg
from grokker.io import errors, retry
from harness import make_scanner, patch_sleep


class ArchiveReadRetryTests(unittest.TestCase):
    @mock.patch("grokker.io.download.urlopen")
    def test_retries_corrupt_remote_archive_then_succeeds(self, mock_urlopen: mock.MagicMock) -> None:
        mock_sleep = patch_sleep(self)
        good_archive = make_tar_zst({"ucrt64/bin/not_a_pe.exe": b"not a valid PE"})
        truncated_archive = good_archive[: len(good_archive) // 2]

        mock_urlopen.side_effect = [
            FakeHTTPResponse([truncated_archive]),
            FakeHTTPResponse([good_archive]),
        ]

        searcher = make_scanner({b"foo.dll": set()})
        pkg = FakePkg(name="foo-app")
        result = searcher(pkg)

        self.assertIsNone(result)
        self.assertEqual(mock_urlopen.call_count, 2)
        self.assertEqual(mock_sleep.call_count, 1)

    @mock.patch("grokker.io.download.urlopen")
    def test_fails_cleanly_after_repeated_corrupt_remote_archive(self, mock_urlopen: mock.MagicMock) -> None:
        mock_sleep = patch_sleep(self)
        mock_urlopen.side_effect = [
            FakeHTTPResponse([b"not valid zstd data"]) for _ in range(retry.ARCHIVE_READ_ATTEMPTS)
        ]

        searcher = make_scanner({b"foo.dll": set()})
        pkg = FakePkg(name="broken-pkg")

        with self.assertRaises(errors.PackageError) as ctx:
            searcher(pkg)

        self.assertIn("corrupt/truncated archive", str(ctx.exception))
        self.assertIn(f"after {retry.ARCHIVE_READ_ATTEMPTS} attempts", str(ctx.exception))
        self.assertEqual(mock_urlopen.call_count, retry.ARCHIVE_READ_ATTEMPTS)
        self.assertEqual(mock_sleep.call_count, retry.ARCHIVE_READ_ATTEMPTS - 1)


if __name__ == "__main__":
    unittest.main()
