import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from src.angr_integration.javacard_api import JavaCardRegistry
from src.cap_decompile.components.constant_pool import ConstantClassReference
from src.cap_decompile.components.method_component import ExceptionHandlerInfo
from src.export_parser import parseExport
from src.paths import COMPILED_DIR, DEFAULT_CAP, DEFAULT_SYMBOLS, PROJECT_DIR
from src.pipeline import buildProgramStages, extractMethods, loadCap, loadSymbols
from src.symbol_resolver import (
    ResolutionError,
    SymbolResolver,
    resolveSymbols,
    saveSymbols,
    symbolConfig,
)
from tests.cap_decompile.library_fixture import entriesFor, libraryComponents, writeZip
from tests.export_parser.fixtures import exampleExport


class ResolverTests(unittest.TestCase):
    def test_all_samples_without_overrides_and_legacy_names(self):
        resolver = SymbolResolver()
        for path in sorted(COMPILED_DIR.glob("*/*.cap")):
            with self.subTest(applet=path.stem):
                cap = loadCap(path)
                known = loadSymbols(DEFAULT_SYMBOLS.parent.parent / path.stem / "symbols.json")
                automatic = resolver.resolve(cap)
                self.assertEqual(known.imports, automatic.imports)
                self.assertEqual(known.interface_signatures, automatic.interface_signatures)
                for key, name in known.method_names.items():
                    if not key.startswith(known.package + ":") or name in (
                        "<init>",
                        "install",
                        "process",
                    ):
                        self.assertEqual(automatic.method_names[key], name)
                stages = buildProgramStages(cap)
                self.assertFalse(stages.program.unresolved_symbols)
                self.assertEqual(automatic, stages.symbols)
                self.assertTrue(
                    known.class_names.items() <= resolver.resolve(cap, known).class_names.items()
                )

    def test_partial_json_and_saved_mapping_round_trip(self):
        cap = loadCap(DEFAULT_CAP)
        config = {
            "class_names": {"112233445566@1.0:o2": "local.MyCard"},
            "method_names": {"112233445566@1.0:internal:t6:o142": "acceptData"},
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "symbols.json"
            path.write_text(json.dumps(config), encoding="utf-8-sig")
            automatic = resolveSymbols(cap, path)
            saveSymbols(automatic, path)
            self.assertEqual(resolveSymbols(cap, path), automatic)
            self.assertEqual(loadSymbols(path), automatic)
            self.assertEqual(len(config["method_names"]), 1)
            self.assertIn("acceptData", automatic.method_names.values())
            self.assertIn("local.MyCard", automatic.class_names.values())

    def test_no_state_leaks_between_resolutions(self):
        cap = loadCap(DEFAULT_CAP)
        resolver = SymbolResolver()
        first = resolver.resolve(cap)
        first.method_names.clear()
        first.class_names.clear()
        next(iter(first.interface_signatures.values()))["parameters"].clear()
        self.assertEqual(resolver.resolve(cap), resolveSymbols(cap))

    def test_mismatch_and_conflicting_manual_signatures(self):
        cap = loadCap(DEFAULT_CAP)
        original = symbolConfig(resolveSymbols(cap))
        wrong = [
            {"package_aid": "F011223344"},
            {"package_version": [1, 9]},
            {"imports": list(reversed(original["imports"]))},
            {"unknown": {}},
            {"class_names": {"a0000000620101@1.5:c3": "forged.Owner"}},
            {"method_names": {"a0000000620101@1.5:c10:t3:m1": "other"}},
            {
                "interface_signatures": {
                    "a0000000620102@1.5:c10:t1:m5": {"parameters": [], "returns": {"kind": "void"}}
                }
            },
        ]
        for config in wrong:
            with self.subTest(config=config), self.assertRaises(ResolutionError):
                resolveSymbols(cap, config)

    def test_exact_package_version_required_for_interface(self):
        cap = loadCap(DEFAULT_CAP)
        cap.import_component.packages[2].minor_version = 9
        overrides = {"class_names": {"a0000000620102@1.9:c0": "javacard.security.Key"}}
        with self.assertRaisesRegex(ResolutionError, r"a0000000620102@1\.9:c10:t1:m5.*\+41"):
            resolveSymbols(cap, overrides)
        export = parseExport(
            exampleExport(
                aid="a0000000620102",
                version=(1, 9),
                name="javacard/security/DESKey",
                token=10,
                interface=True,
                methods=((5, 0x401, "setKey", "([BS)V"),),
            )
        )
        result = resolveSymbols(cap, overrides, exports=export)
        self.assertEqual(result.method_names["a0000000620102@1.9:c10:t1:m5"], "setKey")
        self.assertNotIn("a0000000620102@1.5:c10:t1:m5", result.method_names)

    def test_exp_reference_types_use_cap_import_indices(self):
        cap = loadCap(DEFAULT_CAP)
        cap.import_component.packages[2].minor_version = 9
        overrides = {"class_names": {"a0000000620102@1.9:c0": "javacard.security.Key"}}
        export = parseExport(
            exampleExport(
                aid="a0000000620102",
                version=(1, 9),
                name="sample/Device",
                token=10,
                interface=True,
                methods=(
                    (
                        5,
                        0x401,
                        "copy",
                        "(Lsample/Device;[Ljavacard/framework/APDU;)Lsample/Device;",
                    ),
                ),
            )
        )
        symbols = resolveSymbols(cap, overrides, exports=export)
        signature = symbols.interface_signatures["a0000000620102@1.9:c10:t1:m5"]
        self.assertEqual(
            signature["parameters"],
            [
                {"kind": "reference", "class_ref": 0x820A},
                {"kind": "reference[]", "class_ref": 0x800A},
            ],
        )
        self.assertEqual(signature["returns"]["class_ref"], 0x820A)

    def test_catalog_rejects_mismatched_sdk_method(self):
        bad = parseExport(
            exampleExport(
                aid="a0000000620101",
                version=(1, 5),
                name="javacard/framework/APDU",
                token=10,
                methods=((1, 1, "getBuffer", "()S"),),
            )
        )
        with self.assertRaisesRegex(ResolutionError, r"@1\.5:c10:t3:m1"):
            SymbolResolver(bad)

    def test_library_static_names_from_export_and_stable_fallback(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "other.cap"
            writeZip(path, entriesFor(libraryComponents()))
            cap = loadCap(path)
        exports = parseExport(exampleExport())
        generic = buildProgramStages(cap).program
        self.assertEqual([m.symbol.name for m in generic.methods], ["method_1", "method_4"])
        program = buildProgramStages(cap, exports=exports).program
        self.assertEqual([m.symbol.name for m in program.methods], ["first", "second"])
        self.assertEqual(program.methods[0].symbol.owner, "sample.Device")
        bad = parseExport(exampleExport(methods=((0, 9, "first", "(S)V"),)))
        with self.assertRaisesRegex(ResolutionError, "Signature mismatch"):
            buildProgramStages(cap, exports=bad)

    def test_non_applet_signature_does_not_infer_process(self):
        cap = loadCap(DEFAULT_CAP)
        cap.class_component.classes[0].super_class_ref.class_token = 10
        result = resolveSymbols(cap)
        self.assertNotIn("process", result.method_names.values())

    def test_invalid_install_offset_is_detected(self):
        cap = loadCap(DEFAULT_CAP)
        cap.applet.applets[0].install_method_offset = 60000
        with self.assertRaisesRegex(ResolutionError, "60000"):
            resolveSymbols(cap)

    def test_catch_types_come_from_class_refs(self):
        cap = loadCap(DEFAULT_CAP)
        methods = extractMethods(cap)
        index = len(cap.constant_pool.constant_pool)
        cap.constant_pool.constant_pool.append(
            ConstantClassReference(1, True, package_token=0, class_token=7)
        )
        cap.descriptor.types.constant_pool_types.append(0xFFFF)
        cap.method_component.exception_handlers.append(ExceptionHandlerInfo(0, 1, 1, 1, index))
        table = SymbolResolver().resolve(cap, methods=methods)
        self.assertEqual(table.catch_types[index], "javacard.framework.ISOException")

    def test_empty_registry_manual_interface_fallback(self):
        cap = loadCap(DEFAULT_CAP)
        with self.assertRaisesRegex(ResolutionError, "Missing interface signature"):
            resolveSymbols(cap, registry=JavaCardRegistry([]))
        table = resolveSymbols(cap, DEFAULT_SYMBOLS, registry=JavaCardRegistry([]))
        self.assertEqual(
            table.interface_signatures, loadSymbols(DEFAULT_SYMBOLS).interface_signatures
        )

    def test_cli_with_only_renamed_cap_without_site_packages(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "foreign.cap"
            path.write_bytes((COMPILED_DIR / "ec_test" / "ec_test.cap").read_bytes())
            cmd = [
                sys.executable,
                "-E",
                "-B",
                "-S",
                str(PROJECT_DIR / "main.py"),
                "--cap",
                path,
                "--no-pysoot",
                "--no-png",
                "--quiet",
                "--output-root",
                root / "report",
            ]
            result = subprocess.run(
                cmd, cwd=root, check=False, capture_output=True, text=True, timeout=30
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            saved = loadSymbols(root / "report" / "symbols.json")
            self.assertEqual(saved, resolveSymbols(loadCap(path)))
            self.assertEqual(len(saved.interface_signatures), 11)
            self.assertNotIn("name1.name1", saved.class_names.values())
