from __future__ import annotations

import unittest
import urllib.error
from email.message import Message
from unittest import mock

from fakes import FakeHTTPResponse
from grokker.io import download, errors
from harness import patch_sleep


class DownloadToTempfileTests(unittest.TestCase):
    @mock.patch("grokker.io.download.urlopen")
    def test_succeeds_with_matching_content_length(self, mock_urlopen: mock.MagicMock) -> None:
        mock_sleep = patch_sleep(self)
        payload = b"hello world"
        mock_urlopen.return_value = FakeHTTPResponse(
            [b"hello ", b"world"],
            headers={"Content-Length": str(len(payload))},
        )

        with download.download_to_tempfile("https://example.test/pkg.tar.zst") as tmp:
            self.assertEqual(tmp.read(), payload)
        mock_sleep.assert_not_called()

    @mock.patch("grokker.io.download.urlopen")
    def test_retries_truncated_download_then_succeeds(self, mock_urlopen: mock.MagicMock) -> None:
        mock_sleep = patch_sleep(self)
        payload = b"0123456789"
        mock_urlopen.side_effect = [
            FakeHTTPResponse([b"0123"], headers={"Content-Length": "10"}),
            FakeHTTPResponse([payload], headers={"Content-Length": "10"}),
        ]

        with download.download_to_tempfile("https://example.test/pkg.tar.zst", attempts=3) as tmp:
            self.assertEqual(tmp.read(), payload)
        self.assertEqual(mock_urlopen.call_count, 2)
        self.assertEqual(mock_sleep.call_count, 1)

    @mock.patch("grokker.io.download.urlopen")
    def test_retries_empty_response_body_then_succeeds(self, mock_urlopen: mock.MagicMock) -> None:
        mock_sleep = patch_sleep(self)
        mock_urlopen.side_effect = [
            FakeHTTPResponse([]),
            FakeHTTPResponse([b"ok"]),
        ]

        with download.download_to_tempfile("https://example.test/pkg.tar.zst", attempts=3) as tmp:
            self.assertEqual(tmp.read(), b"ok")
        self.assertEqual(mock_urlopen.call_count, 2)
        self.assertEqual(mock_sleep.call_count, 1)

    @mock.patch("grokker.io.download.urlopen")
    def test_retries_connection_reset_then_succeeds(self, mock_urlopen: mock.MagicMock) -> None:
        mock_sleep = patch_sleep(self)
        mock_urlopen.side_effect = [
            urllib.error.URLError(ConnectionResetError(104, "Connection reset by peer")),
            FakeHTTPResponse([b"ok"]),
        ]

        with download.download_to_tempfile("https://example.test/pkg.tar.zst", attempts=3) as tmp:
            self.assertEqual(tmp.read(), b"ok")
        self.assertEqual(mock_urlopen.call_count, 2)
        self.assertEqual(mock_sleep.call_count, 1)

    @mock.patch("grokker.io.download.urlopen")
    def test_exhausts_retries_on_persistent_truncation(self, mock_urlopen: mock.MagicMock) -> None:
        mock_sleep = patch_sleep(self)
        mock_urlopen.side_effect = [FakeHTTPResponse([b"abc"], headers={"Content-Length": "100"}) for _ in range(3)]

        with (
            self.assertRaises(errors.PackageError) as ctx,
            download.download_to_tempfile("https://example.test/pkg.tar.zst", attempts=3),
        ):
            pass

        self.assertIn("got 3/100 bytes", str(ctx.exception))
        self.assertIn("after 3 attempts", str(ctx.exception))
        self.assertEqual(mock_sleep.call_count, 2)

    @mock.patch("grokker.io.download.urlopen")
    def test_does_not_retry_http_404(self, mock_urlopen: mock.MagicMock) -> None:
        mock_sleep = patch_sleep(self)
        mock_urlopen.side_effect = urllib.error.HTTPError(
            "https://example.test/missing", 404, "Not Found", Message(), None
        )

        with (
            self.assertRaises(errors.PackageError) as ctx,
            download.download_to_tempfile("https://example.test/missing", attempts=3),
        ):
            pass

        self.assertIn("HTTP 404", str(ctx.exception))
        self.assertEqual(mock_urlopen.call_count, 1)
        mock_sleep.assert_not_called()

    @mock.patch("grokker.io.download.urlopen")
    def test_retries_http_503_then_succeeds(self, mock_urlopen: mock.MagicMock) -> None:
        patch_sleep(self)
        mock_urlopen.side_effect = [
            urllib.error.HTTPError("https://example.test/pkg", 503, "Service Unavailable", Message(), None),
            FakeHTTPResponse([b"ok"]),
        ]

        with download.download_to_tempfile("https://example.test/pkg", attempts=3) as tmp:
            self.assertEqual(tmp.read(), b"ok")
        self.assertEqual(mock_urlopen.call_count, 2)


if __name__ == "__main__":
    unittest.main()
