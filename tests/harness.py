"""Helpers that wire tests to the code under test: local file server, sleep patching, scanner factory."""

from __future__ import annotations

import functools
import http.server
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from fakes import FakePkg
from grokker import scanner
from grokker.io import download, retry
from grokker.models import Finding, RemovedExports


class QuietHTTPRequestHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return None


def start_file_server(directory: Path) -> tuple[http.server.ThreadingHTTPServer, str]:
    handler = functools.partial(QuietHTTPRequestHandler, directory=str(directory))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_port}"


def patch_sleep(testcase: unittest.TestCase) -> mock.Mock:
    """Silence retry backoff in grokker modules without patching the shared `time` module."""
    sleep = mock.Mock()
    local_time = SimpleNamespace(sleep=sleep, monotonic=time.monotonic)
    for module in (download, retry):
        patcher = mock.patch.object(module, "time", local_time)
        patcher.start()
        testcase.addCleanup(patcher.stop)
    return sleep


def make_scanner(removed: dict[bytes, set[bytes]], *args: object, **kwargs: object) -> scanner.ImportScanner:
    return scanner.ImportScanner(RemovedExports(removed), *args, **kwargs)  # ty: ignore[invalid-argument-type]


def assert_flags(testcase: unittest.TestCase, result: Finding | None, pkg: FakePkg) -> Finding:
    """Assert a scan flagged `pkg` and return the Finding for further checks."""
    testcase.assertIsInstance(result, Finding)
    assert result is not None
    testcase.assertEqual((result.name, result.base), (pkg.name, pkg.base))
    return result
