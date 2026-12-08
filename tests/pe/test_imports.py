from __future__ import annotations

import threading
import unittest
from unittest import mock

import pefile

from builders import make_pe
from grokker.models import ImportMatch, RemovedExports
from grokker.pe import imports
from grokker.pe.imports import FastCheck


class FastImportPreFilterTests(unittest.TestCase):
    def _full_pefile_match(self, pe_bytes: bytes, removed_by_dll: dict[bytes, set[bytes]]) -> bool:
        pe = pefile.PE(data=pe_bytes, fast_load=True)
        try:
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
            for imp_entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", ()):
                problem_symbols = removed_by_dll.get(imp_entry.dll.lower())
                if problem_symbols is not None:
                    if not problem_symbols:
                        return True
                    if any(imp.name is not None and imp.name in problem_symbols for imp in imp_entry.imports):
                        return True
            return False
        finally:
            pe.close()

    def test_pe64_and_pe32_removed_dll_match_and_parity(self) -> None:
        removed_by_dll = {b"libfoo.dll": set()}
        for pe64 in (True, False):
            with self.subTest(pe64=pe64):
                pe_bytes = make_pe(
                    [
                        (b"KERNEL32.dll", [b"ExitProcess"]),
                        (b"LibFoo.DLL", [b"foo_init"]),
                    ],
                    pe64=pe64,
                )
                pe = pefile.PE(data=pe_bytes, fast_load=True)
                try:
                    fast = imports._fast_import_check(pe, removed_by_dll)
                finally:
                    pe.close()

                self.assertIs(fast, FastCheck.BROKEN)
                self.assertTrue(self._full_pefile_match(pe_bytes, removed_by_dll))

    def test_pe64_and_pe32_specific_symbol_match_miss_and_ordinals(self) -> None:
        for pe64 in (True, False):
            pe_bytes = make_pe(
                [
                    (b"KERNEL32.dll", [b"ExitProcess"]),
                    (b"libzstd.dll", [1, b"ZSTD_versionNumber", b"ZSTD_removed_fn"]),
                ],
                pe64=pe64,
            )
            cases = [
                (
                    "matching symbol after ordinal",
                    {b"libzstd.dll": {b"ZSTD_removed_fn"}},
                    True,
                ),
                (
                    "non-matching symbol on same dll",
                    {b"libzstd.dll": {b"ZSTD_other"}},
                    False,
                ),
                ("unrelated dll", {b"libbar.dll": {b"ZSTD_removed_fn"}}, False),
            ]
            for label, removed_by_dll, expected in cases:
                with self.subTest(pe64=pe64, case=label):
                    pe = pefile.PE(data=pe_bytes, fast_load=True)
                    try:
                        fast = imports._fast_import_check(pe, removed_by_dll)
                    finally:
                        pe.close()

                    self.assertIs(fast, FastCheck.BROKEN if expected else FastCheck.CLEAN)
                    self.assertEqual(expected, self._full_pefile_match(pe_bytes, removed_by_dll))

    def test_iat_only_descriptor_without_oft(self) -> None:
        pe_bytes = make_pe(
            [(b"libfoo.dll", [b"broken_sym"])],
            pe64=True,
            use_iat_only=True,
        )
        removed_by_dll = {b"libfoo.dll": {b"broken_sym"}}
        pe = pefile.PE(data=pe_bytes, fast_load=True)
        try:
            fast = imports._fast_import_check(pe, removed_by_dll)
        finally:
            pe.close()

        self.assertIs(fast, FastCheck.BROKEN)
        self.assertTrue(self._full_pefile_match(pe_bytes, removed_by_dll))

    def test_pe_without_import_directory_returns_false(self) -> None:
        pe_bytes = make_pe([], pe64=True)
        pe = pefile.PE(data=pe_bytes, fast_load=True)
        try:
            fast = imports._fast_import_check(pe, {b"libfoo.dll": set()})
        finally:
            pe.close()

        self.assertIs(fast, FastCheck.CLEAN)

    def test_returns_unsure_for_fallback_cases(self) -> None:
        # Non-PE / mocked PE without OPTIONAL_HEADER.DATA_DIRECTORY
        self.assertIs(imports._fast_import_check(mock.Mock(), {b"libfoo.dll": set()}), FastCheck.UNSURE)

        # Empty ILT while IAT holds the real thunks -> defer to pefile
        pe_bytes = make_pe(
            [(b"libfoo.dll", [b"broken_sym"])],
            pe64=True,
            empty_ilt_with_iat=True,
        )
        pe = pefile.PE(data=pe_bytes, fast_load=True)
        try:
            fast = imports._fast_import_check(pe, {b"libfoo.dll": {b"broken_sym"}})
        finally:
            pe.close()

        self.assertIs(fast, FastCheck.UNSURE)


class ImportLimitTests(unittest.TestCase):
    def test_pefile_max_import_symbols_thread_safe_restore(self) -> None:
        orig = pefile.MAX_IMPORT_SYMBOLS
        barrier = threading.Barrier(4)

        def worker() -> None:
            with imports.pefile_import_limit_at_least(0x10000):
                barrier.wait(timeout=5)
                self.assertGreaterEqual(pefile.MAX_IMPORT_SYMBOLS, 0x10000)

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(pefile.MAX_IMPORT_SYMBOLS, orig)


class FastPathLockTests(unittest.TestCase):
    """The pefile import-limit lock is only for the rare fallback; the fast path must never take it."""

    def test_fast_path_never_takes_the_pefile_lock(self) -> None:
        pe_bytes = make_pe([(b"libfoo.dll", [b"gone_sym"])], pe64=True)
        removed = RemovedExports({b"libfoo.dll": {b"gone_sym"}})

        with mock.patch.object(imports, "pefile_import_limit_at_least", side_effect=AssertionError("lock taken")):
            self.assertTrue(imports.imports_removed_export("app.exe", pe_bytes, removed))
            clean = make_pe([(b"kernel32.dll", [b"ExitProcess"])], pe64=True)
            self.assertFalse(imports.imports_removed_export("app.exe", clean, removed))

    def test_fallback_takes_the_lock_exactly_once(self) -> None:
        pe_bytes = make_pe([(b"libfoo.dll", [b"gone_sym"])], pe64=True, empty_ilt_with_iat=True)
        removed = RemovedExports({b"libfoo.dll": {b"gone_sym"}})

        with mock.patch.object(
            imports, "pefile_import_limit_at_least", wraps=imports.pefile_import_limit_at_least
        ) as lock:
            self.assertTrue(imports.imports_removed_export("app.exe", pe_bytes, removed))
        lock.assert_called_once()


class FindRemovedImportsTests(unittest.TestCase):
    def test_lists_only_the_removed_symbols_the_binary_uses(self) -> None:
        pe_bytes = make_pe(
            [(b"KERNEL32.dll", [b"ExitProcess"]), (b"libfoo.dll", [b"foo_keep", b"foo_gone_b", b"foo_gone_a"])]
        )
        removed = RemovedExports({b"libfoo.dll": {b"foo_gone_a", b"foo_gone_b", b"foo_unused"}})

        self.assertEqual(
            imports.find_removed_imports(pe_bytes, removed),
            (ImportMatch("libfoo.dll", ("foo_gone_a", "foo_gone_b")),),
        )

    def test_whole_removed_dll_has_no_symbol_list(self) -> None:
        pe_bytes = make_pe([(b"LibFoo.DLL", [b"foo_init"])])

        self.assertEqual(
            imports.find_removed_imports(pe_bytes, RemovedExports({b"libfoo.dll": ()})),
            (ImportMatch("libfoo.dll"),),
        )

    def test_reports_every_removed_dll_it_imports(self) -> None:
        pe_bytes = make_pe([(b"liba.dll", [b"a1"]), (b"libb.dll", [b"b1"])])
        removed = RemovedExports({b"liba.dll": (), b"libb.dll": {b"b1"}})

        self.assertEqual(
            imports.find_removed_imports(pe_bytes, removed),
            (ImportMatch("liba.dll"), ImportMatch("libb.dll", ("b1",))),
        )

    def test_no_match_and_invalid_pe_give_empty_result(self) -> None:
        removed = RemovedExports({b"libfoo.dll": {b"gone"}})

        self.assertEqual(imports.find_removed_imports(make_pe([(b"libfoo.dll", [b"kept"])]), removed), ())
        self.assertEqual(imports.find_removed_imports(b"not a PE", removed), ())

    def test_agrees_with_the_fast_check_on_whether_a_binary_is_hit(self) -> None:
        removed = RemovedExports({b"libzstd.dll": {b"ZSTD_removed_fn"}})
        for pe64 in (True, False):
            cases: list[list[bytes | int]] = [[b"ZSTD_removed_fn"], [b"ZSTD_other"], [1, b"ZSTD_removed_fn"]]
            for symbols in cases:
                with self.subTest(pe64=pe64, symbols=symbols):
                    pe_bytes = make_pe([(b"libzstd.dll", symbols)], pe64=pe64)
                    hit = imports.imports_removed_export("a.exe", pe_bytes, removed)
                    self.assertEqual(bool(imports.find_removed_imports(pe_bytes, removed)), hit)


if __name__ == "__main__":
    unittest.main()
