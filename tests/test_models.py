from __future__ import annotations

import unittest

from grokker import scanner
from grokker.models import RemovedExports


class RemovedExportsTests(unittest.TestCase):
    def test_is_a_frozen_snapshot_of_the_input(self) -> None:
        symbols = {b"gone_sym"}
        source = {b"libfoo.dll": symbols}
        removed = RemovedExports(source)

        symbols.add(b"added_later")
        source[b"libbar.dll"] = set()

        self.assertEqual(dict(removed.by_dll), {b"libfoo.dll": frozenset({b"gone_sym"})})
        self.assertIsInstance(removed.by_dll[b"libfoo.dll"], frozenset)
        with self.assertRaises(TypeError):
            removed.by_dll[b"libbar.dll"] = frozenset()  # ty: ignore[invalid-assignment]

    def test_scanner_shares_the_frozen_snapshot(self) -> None:
        removed = RemovedExports({b"libfoo.dll": {b"gone_sym"}})
        self.assertIs(scanner.ImportScanner(removed).removed, removed)

    def test_empty_means_nothing_removed(self) -> None:
        self.assertFalse(RemovedExports())
        self.assertTrue(RemovedExports({b"a.dll": ()}))

    def test_combine_unions_symbols_and_whole_dll_removal_wins(self) -> None:
        combined = RemovedExports.combine(
            [RemovedExports({b"a.dll": {b"sym1"}}), RemovedExports({b"a.dll": {b"sym2"}})]
        )
        self.assertEqual(combined.by_dll[b"a.dll"], {b"sym1", b"sym2"})

        combined = RemovedExports.combine([combined, RemovedExports({b"a.dll": ()})])
        self.assertEqual(combined.by_dll[b"a.dll"], frozenset())

        # A later specific symbol must not downgrade a full-DLL removal.
        combined = RemovedExports.combine([combined, RemovedExports({b"a.dll": {b"sym3"}})])
        self.assertEqual(combined.by_dll[b"a.dll"], frozenset())


if __name__ == "__main__":
    unittest.main()
