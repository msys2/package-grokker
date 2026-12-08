from __future__ import annotations

import io
import unittest

from builders import make_tar_zst
from grokker.pe import exports


class ExportsTests(unittest.TestCase):
    def test_exports_for_package_reads_zstd_tar_via_stdlib(self) -> None:
        archive = make_tar_zst({"ucrt64/bin/not_a_pe.dll": b"not a valid PE"})
        result = exports.exports_for_package(io.BytesIO(archive))
        self.assertEqual(result, {})


if __name__ == "__main__":
    unittest.main()
