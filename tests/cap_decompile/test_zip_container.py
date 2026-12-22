import io
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from src.cap_decompile.container.cap_container import CAPContainer
from src.cap_decompile.container.zip_reader import ZipLimits, ZipReader
from src.paths import COMPILED_DIR, DEFAULT_CAP, PROJECT_DIR
from src.pipeline import loadCap
from tests.cap_decompile.library_fixture import entriesFor, libraryComponents, writeZip


def corruptMember(path, name):
    with zipfile.ZipFile(path) as archive:
        info = archive.getinfo(name)
    data = bytearray(path.read_bytes())
    name_len, extra_len = struct.unpack_from("<HH", data, info.header_offset + 26)
    start = info.header_offset + 30 + name_len + extra_len
    data[start] ^= 0x01
    path.write_bytes(data)


class ZipReaderTests(unittest.TestCase):
    def setUp(self):
        self.temporary_directory_ = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary_directory_.cleanup)
        self.path_ = Path(self.temporary_directory_.name) / "input.zip"

    def test_list_and_read_apis_preserve_exact_bytes_and_empty_files(self):
        entries = [("pkg/", b""), ("pkg/a", b"abc"), ("pkg/empty", b"")]
        for compression in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            with self.subTest(compression=compression):
                writeZip(self.path_, entries, compression)
                reader = ZipReader(self.path_)
                with patch.object(
                    zipfile.ZipFile, "open", side_effect=AssertionError("payload read")
                ):
                    self.assertEqual(reader.listFiles(), [name for name, _ in entries])
                self.assertEqual(reader.readFile("pkg/a"), b"abc")
                self.assertEqual(reader.readAll(), dict(entries))

    def test_selection_reads_only_requested_members_using_one_archive(self):
        writeZip(self.path_, [("wanted", b"yes"), ("unused", b"no"), ("also_wanted", b"yes too")])
        seen = []
        original = zipfile.ZipFile.open

        def track(archive, info, *args, **kwargs):
            self.assertIsInstance(info, zipfile.ZipInfo)
            seen.append((id(archive), info.filename))
            return original(archive, info, *args, **kwargs)

        with patch.object(zipfile.ZipFile, "open", track):
            result = ZipReader(self.path_).readSelected(lambda names: (names[0], names[2]))
        self.assertEqual(result, {"wanted": b"yes", "also_wanted": b"yes too"})
        self.assertEqual([name for _, name in seen], ["wanted", "also_wanted"])
        self.assertEqual(len({identity for identity, _ in seen}), 1)

    def test_missing_or_duplicate_selection_is_rejected_before_payload(self):
        writeZip(self.path_, [("a", b"yes")])
        with patch.object(zipfile.ZipFile, "open", side_effect=AssertionError("payload read")):
            with self.assertRaises(KeyError):
                ZipReader(self.path_).readFile("absent")
            with self.assertRaises(KeyError):
                ZipReader(self.path_).readSelected(lambda _: ("a", "absent"))
            with self.assertRaisesRegex(ValueError, "duplicate member names"):
                ZipReader(self.path_).readSelected(lambda _: ("a", "a"))

    def test_duplicate_full_names_are_rejected_by_every_public_read_api(self):
        writeZip(self.path_, [("a", b"first"), ("a", b"second")])
        reader = ZipReader(self.path_)
        for call in (reader.listFiles, reader.readAll, lambda: reader.readFile("a")):
            with (
                self.subTest(call=call),
                patch.object(zipfile.ZipFile, "open", side_effect=AssertionError("payload read")),
                self.assertRaisesRegex(ValueError, "Duplicate ZIP member"),
            ):
                call()

    def test_noncanonical_names_are_not_normalized_into_aliases(self):
        names = (
            "/pkg/a",
            "pkg//a",
            "./pkg/a",
            "pkg/../a",
            "pkg/./a",
            "C:/pkg/a",
            "pkg\\a",
            "pkg/a\x00suffix",
            "/",
        )
        for name in names:
            with self.subTest(name=name):
                placeholder = "x" * len(name.encode("utf-8"))
                with zipfile.ZipFile(self.path_, "w") as archive:
                    archive.writestr(zipfile.ZipInfo(placeholder), b"payload")
                raw = self.path_.read_bytes()
                self.assertEqual(raw.count(placeholder.encode()), 2)
                self.path_.write_bytes(raw.replace(placeholder.encode(), name.encode()))
                with (
                    patch.object(
                        zipfile.ZipFile, "open", side_effect=AssertionError("payload read")
                    ),
                    self.assertRaisesRegex(ValueError, "Non-canonical ZIP member"),
                ):
                    ZipReader(self.path_).readAll()

    def test_physical_size_limit_is_checked_before_constructing_zipfile(self):
        writeZip(self.path_, [("a", b"abc")])
        size = self.path_.stat().st_size
        self.assertEqual(
            ZipReader(self.path_, limits=ZipLimits(max_archive_bytes=size)).readFile("a"), b"abc"
        )
        with (
            patch.object(zipfile, "ZipFile", side_effect=AssertionError("catalog read")),
            self.assertRaisesRegex(ValueError, "max_archive_bytes"),
        ):
            ZipReader(self.path_, limits=ZipLimits(max_archive_bytes=size - 1)).listFiles()

    def test_member_count_limit_includes_directory_entries(self):
        writeZip(self.path_, [("pkg/", b""), ("pkg/a", b"1"), ("pkg/b", b"2")])
        self.assertEqual(len(ZipReader(self.path_, limits=ZipLimits(max_members=3)).listFiles()), 3)
        with (
            patch.object(zipfile.ZipFile, "open", side_effect=AssertionError("payload read")),
            self.assertRaisesRegex(ValueError, "max_members"),
        ):
            ZipReader(self.path_, limits=ZipLimits(max_members=2)).readFile("pkg/a")

    def test_member_limit_applies_to_unselected_compressed_entries(self):
        writeZip(self.path_, [("a", b"ok"), ("unused", b"0" * 4096)], zipfile.ZIP_DEFLATED)
        self.assertEqual(
            ZipReader(self.path_, limits=ZipLimits(max_member_bytes=4096)).readFile("a"), b"ok"
        )
        with (
            patch.object(zipfile.ZipFile, "open", side_effect=AssertionError("payload read")),
            self.assertRaisesRegex(ValueError, "max_member_bytes"),
        ):
            ZipReader(self.path_, limits=ZipLimits(max_member_bytes=4095)).readFile("a")

    def test_total_limit_counts_the_whole_archive_before_selection(self):
        writeZip(self.path_, [("a", b"123"), ("b", b"456")])
        self.assertEqual(
            len(ZipReader(self.path_, limits=ZipLimits(max_total_bytes=6)).readAll()), 2
        )
        with (
            patch.object(zipfile.ZipFile, "open", side_effect=AssertionError("payload read")),
            self.assertRaisesRegex(ValueError, "max_total_bytes"),
        ):
            ZipReader(self.path_, limits=ZipLimits(max_total_bytes=5)).readFile("a")

    def test_limit_parameters_cannot_disable_checks_implicitly(self):
        for field in ("max_archive_bytes", "max_members", "max_member_bytes", "max_total_bytes"):
            for value in (0, -1, False, True, 1.5, None, "10"):
                with (
                    self.subTest(field=field, value=value),
                    self.assertRaisesRegex(ValueError, field),
                ):
                    ZipLimits(**{field: value})
        with self.assertRaises(TypeError):
            ZipReader(self.path_, limits={})

    def test_encrypted_member_is_rejected_before_payload(self):
        writeZip(self.path_, [("a", b"abc")])
        raw = bytearray(self.path_.read_bytes())
        central = raw.index(b"PK\x01\x02")
        raw[6] |= 1
        raw[central + 8] |= 1
        self.path_.write_bytes(raw)
        with (
            patch.object(zipfile.ZipFile, "open", side_effect=AssertionError("payload read")),
            self.assertRaisesRegex(ValueError, "Encrypted ZIP member"),
        ):
            ZipReader(self.path_).readAll()

    def test_unsupported_compression_is_rejected_before_payload(self):
        writeZip(self.path_, [("a", b"abc")])
        raw = bytearray(self.path_.read_bytes())
        central = raw.index(b"PK\x01\x02")
        struct.pack_into("<H", raw, 8, zipfile.ZIP_BZIP2)
        struct.pack_into("<H", raw, central + 10, zipfile.ZIP_BZIP2)
        self.path_.write_bytes(raw)
        with (
            patch.object(zipfile.ZipFile, "open", side_effect=AssertionError("payload read")),
            self.assertRaisesRegex(ValueError, "Unsupported ZIP compression"),
        ):
            ZipReader(self.path_).readAll()

    def test_actual_stream_length_is_checked_with_bounded_reads(self):
        writeZip(self.path_, [("a", b"12345")])
        for data, message in ((b"123456", "exceeds declared/allowed"), (b"12", "size mismatch")):
            with self.subTest(data=data):

                class CheckedStream(io.BytesIO):
                    def read(stream, size=-1):
                        self.assertGreater(size, 0)
                        self.assertLessEqual(size, 64 * 1024)
                        return super().read(size)

                with (
                    patch.object(zipfile.ZipFile, "open", return_value=CheckedStream(data)),
                    self.assertRaisesRegex(ValueError, message),
                ):
                    ZipReader(self.path_).readFile("a")

    def test_bad_zip_and_corrupted_member_crc_have_value_error_diagnostics(self):
        self.path_.write_bytes(b"not a ZIP archive")
        with self.assertRaisesRegex(ValueError, "Invalid or unreadable ZIP"):
            ZipReader(self.path_).readAll()
        writeZip(self.path_, [("a", b"abc")])
        corruptMember(self.path_, "a")
        with self.assertRaisesRegex(ValueError, "CRC"):
            ZipReader(self.path_).readAll()


class CAPContainerTests(unittest.TestCase):
    def setUp(self):
        self.temporary_directory_ = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary_directory_.cleanup)
        self.path_ = Path(self.temporary_directory_.name) / "input.cap"
        self.parts_ = libraryComponents()

    def test_one_package_reads_only_direct_cap_components(self):
        entries = entriesFor(self.parts_) + [
            ("META-INF/MANIFEST.MF", b"manifest"),
            ("notes/Header.cap", b"not a component"),
        ]
        writeZip(self.path_, entries, zipfile.ZIP_DEFLATED)
        original, seen = zipfile.ZipFile.open, []

        def track(archive, info, *args, **kwargs):
            seen.append(info.filename)
            return original(archive, info, *args, **kwargs)

        container = CAPContainer(self.path_)
        with patch.object(zipfile.ZipFile, "open", track):
            container.load()
        self.assertEqual(container.component_directory_, "pkg/javacard")
        self.assertEqual(container.components_, self.parts_)
        self.assertEqual(set(seen), {name for name, _ in entriesFor(self.parts_)})

    def test_two_complete_packages_are_rejected_in_either_order(self):
        entries = entriesFor(self.parts_, "a/javacard") + entriesFor(self.parts_, "b/javacard")
        for members in (entries, list(reversed(entries))):
            writeZip(self.path_, members)
            container = CAPContainer(self.path_)
            with (
                patch.object(zipfile.ZipFile, "open", side_effect=AssertionError("payload read")),
                self.assertRaisesRegex(
                    ValueError, "Multiple CAP component directories.*a/javacard, b/javacard"
                ),
            ):
                container.load()
            self.assertEqual(container.components_, {})
            self.assertIsNone(container.component_directory_)

    def test_two_partial_packages_cannot_supply_each_others_components(self):
        items = list(self.parts_.items())
        entries = entriesFor(dict(items[:5]), "a/javacard") + entriesFor(
            dict(items[5:]), "b/javacard"
        )
        writeZip(self.path_, entries)
        with (
            patch.object(zipfile.ZipFile, "open", side_effect=AssertionError("payload read")),
            self.assertRaisesRegex(ValueError, "Multiple CAP component directories"),
        ):
            CAPContainer(self.path_).load()

    def test_repeated_header_in_the_same_directory_is_rejected(self):
        writeZip(
            self.path_, entriesFor(self.parts_) + [("pkg/javacard/Header.cap", b"replacement")]
        )
        with (
            patch.object(zipfile.ZipFile, "open", side_effect=AssertionError("payload read")),
            self.assertRaisesRegex(ValueError, "Duplicate ZIP member.*Header.cap"),
        ):
            CAPContainer(self.path_).load()

    def test_nested_components_cannot_alias_direct_children(self):
        writeZip(
            self.path_,
            entriesFor(self.parts_) + [("pkg/javacard/nested/Header.cap", b"replacement")],
        )
        with (
            patch.object(zipfile.ZipFile, "open", side_effect=AssertionError("payload read")),
            self.assertRaisesRegex(ValueError, "directly inside javacard"),
        ):
            CAPContainer(self.path_).load()

    def test_missing_components_are_detected_before_payload_read(self):
        for entries in (
            [],
            [("META-INF/MANIFEST.MF", b"manifest")],
            [("pkg/javacard/Header.cap", self.parts_["Header.cap"])],
        ):
            with self.subTest(entries=entries):
                writeZip(self.path_, entries)
                with (
                    patch.object(
                        zipfile.ZipFile, "open", side_effect=AssertionError("payload read")
                    ),
                    self.assertRaisesRegex(ValueError, "Missing CAP components:.*Class.cap"),
                ):
                    CAPContainer(self.path_).load()

    def test_successful_reload_replaces_optional_components_and_directory(self):
        source = CAPContainer(DEFAULT_CAP)
        source.load()
        writeZip(self.path_, entriesFor(source.components_, "old/javacard"))
        container = CAPContainer(self.path_)
        container.load()
        self.assertIsNotNone(container.getOptionalComponent("Applet.cap"))
        writeZip(self.path_, entriesFor(self.parts_, "new/javacard"))
        container.load()
        self.assertEqual(container.components_, self.parts_)
        self.assertEqual(container.component_directory_, "new/javacard")
        self.assertIsNone(container.getOptionalComponent("Applet.cap"))

    def test_failed_reload_preserves_last_successful_snapshot(self):
        for failure in ("missing", "crc"):
            with self.subTest(failure=failure):
                writeZip(self.path_, entriesFor(self.parts_))
                container = CAPContainer(self.path_)
                container.load()
                previous = container.components_
                replacement = dict(self.parts_)
                if failure == "missing":
                    replacement.pop("Header.cap")
                writeZip(self.path_, entriesFor(replacement, "new/javacard"))
                if failure == "crc":
                    corruptMember(self.path_, "new/javacard/Directory.cap")
                with self.assertRaises(ValueError):
                    container.load()
                self.assertIs(container.components_, previous)
                self.assertEqual(container.components_, self.parts_)
                self.assertEqual(container.component_directory_, "pkg/javacard")

    def test_unused_member_crc_is_not_read_but_its_size_counts_towards_limits(self):
        writeZip(self.path_, entriesFor(self.parts_) + [("unused.bin", b"abc")])
        corruptMember(self.path_, "unused.bin")
        container = CAPContainer(self.path_)
        container.load()
        total = sum(len(data) for data in self.parts_.values()) + 3
        with (
            patch.object(zipfile.ZipFile, "open", side_effect=AssertionError("payload read")),
            self.assertRaisesRegex(ValueError, "max_total_bytes"),
        ):
            CAPContainer(self.path_, limits=ZipLimits(max_total_bytes=total - 1)).load()

    def test_root_javacard_directory_and_real_applet_packages_remain_readable(self):
        writeZip(self.path_, entriesFor(self.parts_, "javacard"))
        cap = loadCap(self.path_)
        self.assertIsNone(cap.applet)
        self.assertEqual(len(cap.toModel()), 2)
        for fixture, count in (
            (DEFAULT_CAP, 7),
            (COMPILED_DIR / "symdemo" / "symdemo.cap", 11),
            (COMPILED_DIR / "transaction_test" / "transaction_test.cap", 4),
        ):
            with self.subTest(fixture=fixture):
                self.assertEqual(len(loadCap(fixture).toModel()), count)

    def test_cli_reports_duplicate_zip_member_without_traceback(self):
        writeZip(
            self.path_, entriesFor(self.parts_) + [("pkg/javacard/Header.cap", b"replacement")]
        )
        result = subprocess.run(
            [
                sys.executable,
                str(PROJECT_DIR / "main.py"),
                "--cap",
                str(self.path_),
                "--output-root",
                str(Path(self.temporary_directory_.name) / "outputs"),
                "--no-pysoot",
                "--no-png",
                "--quiet",
            ],
            cwd=PROJECT_DIR,
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("Duplicate ZIP member", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertFalse((Path(self.temporary_directory_.name) / "outputs").exists())


if __name__ == "__main__":
    unittest.main()
