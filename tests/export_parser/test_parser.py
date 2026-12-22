import tempfile
import unittest
from pathlib import Path

from src.export_parser import ExportError, loadExport, loadExports, parseExport
from src.export_parser.descriptors import fieldType, methodTypes
from src.paths import COMPILED_DIR
from src.pipeline import loadCap
from tests.export_parser.fixtures import exampleExport


class ExportParserTests(unittest.TestCase):
    def test_project_exports_match_caps(self):
        files = sorted(COMPILED_DIR.glob("*/*.exp"))
        self.assertGreaterEqual(len(files), 13)
        self.assertEqual(
            [file.with_suffix(".cap") for file in files], sorted(COMPILED_DIR.glob("*/*.cap"))
        )
        for file in files:
            with self.subTest(file=file.name):
                export = loadExport(file)
                package = loadCap(file.with_suffix(".cap")).header.package
                self.assertEqual(export.package.aid, package.aid.hex())
                self.assertEqual(
                    export.package.version, (package.major_version, package.minor_version)
                )
                self.assertEqual(export.classes, ())

    def test_format_and_package_versions_are_independent(self):
        for minor in (1, 2, 3):
            export = parseExport(exampleExport(minor=minor, version=(1, 8)))
            self.assertEqual(export.format_version, (2, minor))
            self.assertEqual(export.package.key, "f001020304@1.8")
            self.assertEqual(export.classes[0].supers, ("java.lang.Object",))
            if minor == 3:
                self.assertEqual(export.references[0].key, "a0000000620001@1.0")
                self.assertEqual(export.classes[0].inheritable_method_count, 0)
            else:
                self.assertFalse(export.references)
                self.assertIsNone(export.classes[0].inheritable_method_count)

    def test_field_constant_and_disjoint_token_spaces(self):
        data = exampleExport(
            fields=(
                (0, 1, "value", "S", None),
                (0, 9, "data", "[B", None),
                (255, 25, "MIN", "S", -32768),
                (255, 25, "MAX", "S", 32767),
            ),
            methods=(
                (0, 1, "<init>", "()V"),
                (0, 1, "read", "([BS)S"),
                (1, 9, "open", "(Lsample/Device;)[Lsample/Device;"),
            ),
        )
        cls = parseExport(data).classes[0]
        self.assertFalse(cls.interface)
        self.assertEqual([m.referenceTag(False) for m in cls.methods], [6, 3, 6])
        self.assertEqual(cls.methods[1].parameters, ("byte[]", "short"))
        self.assertEqual(cls.methods[2].returns, "sample.Device[]")
        self.assertEqual(cls.fields[1].type, "byte[]")
        self.assertEqual([f.value for f in cls.fields], [None, None, -32768, 32767])

    def test_interface_method(self):
        cls = parseExport(
            exampleExport(interface=True, methods=((2, 0x401, "get", "()Z"),))
        ).classes[0]
        self.assertTrue(cls.interface)
        self.assertEqual(cls.methods[0].referenceTag(cls.interface), 1)

    def test_truncation_at_every_offset(self):
        data = exampleExport(minor=3, fields=((255, 25, "CONST", "I", 12),))
        for end in range(len(data)):
            with self.subTest(end=end), self.assertRaisesRegex(ExportError, "offset"):
                parseExport(data[:end])

    def test_invalid_headers_and_pool_entries(self):
        data = exampleExport()
        for start, replacement in (
            (0, b"FAIL"),
            (4, b"\x09"),
            (8, b"\xff"),
            (11, b"\xff"),
            (11, b"\x00"),
            (6, b"\x00\x00"),
            (len(data) - 2, b"\xff\xff"),
        ):
            broken = data[:start] + replacement + data[start + len(replacement) :]
            with self.subTest(start=start), self.assertRaises(ExportError):
                parseExport(broken)
        with self.assertRaisesRegex(ExportError, "Trailing bytes"):
            parseExport(data + b"\x00")

    def test_bad_descriptors_are_rejected(self):
        for text in ("V", "[V", "[[B", "Lfoo", "L;", "Lx//y;", "Sx", "J"):
            with self.subTest(text=text), self.assertRaises(ExportError):
                fieldType(text)
        for text in ("(V)V", "(I)", "()VV", "(I", "", "IV"):
            with self.subTest(text=text), self.assertRaises(ExportError):
                methodTypes(text)

    def test_duplicate_tokens_and_invalid_package(self):
        with self.assertRaisesRegex(ExportError, "Duplicate method"):
            parseExport(exampleExport(methods=((0, 1, "get", "()I"), (0, 1, "set", "(I)V"))))
        with self.assertRaisesRegex(ExportError, "AID length"):
            parseExport(exampleExport(aid="f001"))

    def test_recursive_load_ignores_identical_copies_and_rejects_conflicts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            nested = root / "javacard"
            nested.mkdir()
            with self.assertRaisesRegex(ExportError, "No EXP files"):
                loadExports(root)
            one = root / "a.exp"
            two = nested / "b.EXP"
            one.write_bytes(exampleExport())
            two.write_bytes(one.read_bytes())
            self.assertEqual(loadExports([one, root]), (loadExport(one),))
            two.write_bytes(exampleExport(version=(1, 1)))
            self.assertEqual(len(loadExports(root)), 2)
            two.write_bytes(exampleExport(name="sample/Other"))
            with self.assertRaisesRegex(ExportError, "Conflicting exports"):
                loadExports(root)
