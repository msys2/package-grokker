from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from grokker.io.repo import open_repo


class OpenRepoTests(unittest.TestCase):
    @mock.patch("grokker.io.repo.pacdb.Database")
    def test_open_repo_resolves_local_mirror_paths(self, mock_db: mock.MagicMock) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir).resolve()

            _, mingw_mirror = open_repo("clang64", tmpdir)
            self.assertEqual(mingw_mirror, base / "mingw" / "clang64")
            mock_db.assert_called_with(
                "clang64",
                filename=str(base / "mingw" / "clang64" / "clang64.files"),
            )

            _, msys_mirror = open_repo("msys", Path(tmpdir))
            self.assertEqual(msys_mirror, base / "msys" / "x86_64")
            mock_db.assert_called_with(
                "msys",
                filename=str(base / "msys" / "x86_64" / "msys.files"),
            )


if __name__ == "__main__":
    unittest.main()
