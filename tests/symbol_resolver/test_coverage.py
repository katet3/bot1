import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from src.angr_integration.javacard_api import JavaCardRegistry
from src.export_parser import parseExport
from src.paths import COMPILED_DIR, PROJECT_DIR
from src.symbol_resolver.coverage import auditCaps
from tests.export_parser.fixtures import exampleExport


class CoverageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.caps_ = sorted(COMPILED_DIR.glob("*/*.cap"))
        cls.extensions_ = COMPILED_DIR / "extensions_test" / "extensions_test.cap"

    def arrayExport(self, token, method, descriptor="(Ljava/lang/Object;SSLjava/lang/Object;S)S"):
        return parseExport(
            exampleExport(
                aid="a000000062020801",
                name="javacardx/framework/util/ArrayLogic",
                token=token,
                methods=((method, 9, "arrayCopyRepack", descriptor),),
            )
        )

    def test_examples_are_covered(self):
        report = auditCaps(self.caps_)
        self.assertFalse(report["failed"])
        self.assertFalse(report["missing"])
        self.assertGreaterEqual(report["distinct_calls"], 146)
        self.assertGreaterEqual(report["call_sites"], 448)

    def test_most_affected_applets_are_listed_first(self):
        report = auditCaps(self.caps_ * 2, registry=JavaCardRegistry([]))
        self.assertEqual(report["cap_count"], len(self.caps_))
        gaps = report["missing"]
        self.assertGreater(gaps[0]["cap_count"], 1)
        self.assertEqual(
            gaps,
            sorted(gaps, key=lambda item: (-item["cap_count"], -len(item["sites"]), item["key"])),
        )
        self.assertEqual(gaps[0]["status"], "missing_symbol")
        self.assertEqual(set(gaps[0]["sites"][0]), {"cap", "instruction", "method", "offset"})

    def test_exp_provides_a_name_but_no_handler(self):
        export = self.arrayExport(0, 0)
        report = auditCaps([self.extensions_], registry=JavaCardRegistry([]), exports=(export,))
        named = [item for item in report["missing"] if item["status"] == "missing_model"]
        self.assertEqual([item["name"] for item in named], ["arrayCopyRepack"])
        self.assertEqual(named[0]["owner"], "javacardx.framework.util.ArrayLogic")

    def test_wrong_signature_is_a_distinct_error(self):
        export = self.arrayExport(0, 0, "()V")
        report = auditCaps([self.extensions_], exports=(export,))
        self.assertTrue(
            any(
                gap["status"] == "signature_mismatch" and gap["name"] == "arrayCopyRepack"
                for gap in report["missing"]
            )
        )

    def test_exp_resolves_different_token_layout(self):
        export = self.arrayExport(4, 7)
        api = JavaCardRegistry(exports=(export,))
        self.assertEqual(api.models_["a000000062020801@1.0:c4:t6:m7"].name, "arrayCopyRepack")
        self.assertNotIn("a000000062020801@1.0:c0:t6:m0", api.models_)

    def test_broken_file_does_not_hide_other_calls(self):
        with tempfile.TemporaryDirectory() as directory:
            broken = Path(directory) / "bad.cap"
            broken.write_bytes(b"invalid")
            report = auditCaps([self.extensions_, broken])
        self.assertEqual(len(report["failed"]), 1)
        self.assertEqual(report["failed"][0]["cap"], str(broken))
        self.assertGreater(report["call_sites"], 0)

    def test_static_cli_runs_without_angr(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "api_coverage.json"
            args = [
                sys.executable,
                "-E",
                "-S",
                "-B",
                "-m",
                "src.symbol_resolver.coverage",
                str(self.extensions_),
                "--output",
                str(path),
            ]
            result = subprocess.run(args, cwd=PROJECT_DIR, capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(
                json.loads(path.read_text(encoding="utf-8")), auditCaps([self.extensions_])
            )
            result = subprocess.run(
                [*args, str(Path(directory) / "unknown.cap")],
                cwd=PROJECT_DIR,
                capture_output=True,
                timeout=30,
            )
            self.assertEqual(result.returncode, 2, result.stderr)
