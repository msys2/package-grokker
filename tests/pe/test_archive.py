from __future__ import annotations

import io
import tarfile
import unittest
from contextlib import closing
from typing import TYPE_CHECKING
from unittest import mock

from builders import make_tar_zst_entries
from grokker.pe import archive

if TYPE_CHECKING:
    from _typeshed import WriteableBuffer


class StreamOnly(io.RawIOBase):
    """Wraps bytes but reports itself as non-seekable, like a pipe."""

    def __init__(self, data: bytes) -> None:
        self._buf = io.BytesIO(data)

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return False

    def readinto(self, buffer: WriteableBuffer, /) -> int:
        return self._buf.readinto(buffer)


def tar_bytes(entries: list[tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name, data in entries:
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class OpenTarTests(unittest.TestCase):
    def test_seekable_input_uses_random_access_mode(self) -> None:
        with (
            mock.patch.object(archive.tarfile, "open", wraps=tarfile.open) as opener,
            archive.open_tar(io.BytesIO(tar_bytes([("a.dll", b"x")]))),
        ):
            pass
        self.assertEqual(opener.call_args.kwargs["mode"], "r:*")

    def test_streaming_input_uses_stream_mode(self) -> None:
        with (
            mock.patch.object(archive.tarfile, "open", wraps=tarfile.open) as opener,
            archive.open_tar(io.BufferedReader(StreamOnly(tar_bytes([("a.dll", b"x")])))),
        ):
            pass
        self.assertEqual(opener.call_args.kwargs["mode"], "r|*")

    def test_never_overrides_tarfile_buffer_size(self) -> None:
        # A 1 MiB bufsize doubled runtime on Python 3.14 and is ignored for "r:*" anyway.
        for fileobj in (
            io.BytesIO(tar_bytes([("a.dll", b"x")])),
            io.BufferedReader(StreamOnly(tar_bytes([("a.dll", b"x")]))),
        ):
            with self.subTest(seekable=fileobj.seekable()):
                with (
                    mock.patch.object(archive.tarfile, "open", wraps=tarfile.open) as opener,
                    archive.open_tar(fileobj),
                ):
                    pass
                self.assertNotIn("bufsize", opener.call_args.kwargs)

    def test_streaming_input_still_yields_pe_binaries(self) -> None:
        data = tar_bytes([("mingw/bin/a.dll", b"A"), ("mingw/share/readme.txt", b"B")])
        with closing(archive.iter_pe_binaries(io.BufferedReader(StreamOnly(data)))) as members:
            self.assertEqual(list(members), [("mingw/bin/a.dll", b"A")])


class ExpectedPePathsTests(unittest.TestCase):
    def test_includes_pe_files_outside_bin(self) -> None:
        files = [
            "ucrt64/bin/app.exe",
            "ucrt64/lib/python3.14/site-packages/mod/_native.pyd",
            "ucrt64/lib/octave/pkg.oct",
            "ucrt64/lib/ruby/ext.so",
        ]
        self.assertEqual(archive.expected_pe_paths(files), frozenset(files))

    def test_skips_directories_and_non_pe_files(self) -> None:
        files = ["ucrt64/bin/", "ucrt64/share/doc.txt", "ucrt64/lib/libfoo.dll.a"]
        self.assertEqual(archive.expected_pe_paths(files), frozenset())

    def test_strips_only_the_leading_dot_slash(self) -> None:
        # lstrip("./") would also eat the leading dot of ".hidden.dll".
        self.assertEqual(
            archive.expected_pe_paths(["./ucrt64/bin/a.dll", ".hidden.dll"]), {"ucrt64/bin/a.dll", ".hidden.dll"}
        )


class IterPeBinariesTests(unittest.TestCase):
    def test_names_match_with_and_without_dot_slash_prefix(self) -> None:
        archive_bytes = tar_bytes([("./ucrt64/bin/a.dll", b"A"), ("./ucrt64/bin/never-read.dll", b"B")])
        with closing(archive.iter_pe_binaries(io.BytesIO(archive_bytes), {"ucrt64/bin/a.dll"})) as members:
            self.assertEqual([name for name, _ in members], ["./ucrt64/bin/a.dll"])

    def test_stops_reading_once_every_expected_file_was_seen(self) -> None:
        archive_bytes = tar_bytes([("a.dll", b"A"), ("b.dll", b"B"), ("c.dll", b"C")])
        with closing(archive.iter_pe_binaries(io.BytesIO(archive_bytes), {"a.dll", "b.dll"})) as members:
            self.assertEqual([name for name, _ in members], ["a.dll", "b.dll"])

    def test_listed_symlink_does_not_block_early_exit_and_is_never_returned(self) -> None:
        archive_bytes = make_tar_zst_entries(
            [("a.dll", b"A", None), ("link.dll", None, "a.dll"), ("late.dll", b"L", None)]
        )
        from compression import zstd

        raw = zstd.decompress(archive_bytes)
        with closing(archive.iter_pe_binaries(io.BytesIO(raw), {"a.dll", "link.dll"})) as members:
            self.assertEqual([name for name, _ in members], ["a.dll"])

    def test_unmatched_expected_path_scans_to_the_end(self) -> None:
        archive_bytes = tar_bytes([("a.dll", b"A"), ("b.dll", b"B")])
        with closing(archive.iter_pe_binaries(io.BytesIO(archive_bytes), {"a.dll", "missing.dll"})) as members:
            self.assertEqual([name for name, _ in members], ["a.dll", "b.dll"])

    def test_empty_expected_set_reads_nothing(self) -> None:
        with closing(archive.iter_pe_binaries(io.BytesIO(b"not even a tar"), frozenset())) as members:
            self.assertEqual(list(members), [])

    def test_does_not_mutate_the_callers_set(self) -> None:
        expected = frozenset({"a.dll"})
        archive_bytes = tar_bytes([("a.dll", b"A")])
        for _ in range(2):
            with closing(archive.iter_pe_binaries(io.BytesIO(archive_bytes), expected)) as members:
                self.assertEqual([name for name, _ in members], ["a.dll"])
        self.assertEqual(expected, {"a.dll"})

    def test_without_expected_set_every_pe_file_is_returned(self) -> None:
        archive_bytes = tar_bytes([("a.dll", b"A"), ("b.txt", b"T"), ("c.exe", b"C")])
        with closing(archive.iter_pe_binaries(io.BytesIO(archive_bytes))) as members:
            self.assertEqual([name for name, _ in members], ["a.dll", "c.exe"])


if __name__ == "__main__":
    unittest.main()
