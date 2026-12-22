import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from src.paths import PROJECT_DIR


class CommandLineTests(unittest.TestCase):
    def test_default_inputs_are_independent_of_working_directory(self):
        with tempfile.TemporaryDirectory() as working_directory:
            result = subprocess.run(
                [
                    sys.executable,
                    "-E",
                    "-B",
                    "-S",
                    str(PROJECT_DIR / "main.py"),
                    "--no-pysoot",
                    "--no-png",
                    "--quiet",
                    "--output-root",
                    "results",
                ],
                cwd=working_directory,
                check=False,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            output = Path(working_directory) / "results" / "soot_output" / "program.json"
            program = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(len(program["methods"]), 7)
            self.assertEqual(program["methods"][0]["symbol"]["owner"], "name1.name1")
            coverage = Path(working_directory) / "results" / "api_coverage.json"
            report = json.loads(coverage.read_text(encoding="utf-8"))
            self.assertFalse(report["failed"] or report["missing"])
            self.assertEqual(report["distinct_calls"], 17)
            stackless_output = Path(working_directory) / "results" / "stackless_ir_output"
            self.assertEqual(len(list(stackless_output.glob("method_*.json"))), 7)

    def test_stackless_ir_command_produces_the_same_methods_as_the_pipeline(self):
        from src.paths import COMPILED_DIR
        from src.pipeline import buildProgramStages, loadCap

        cap_path = COMPILED_DIR / "symdemo" / "symdemo.cap"
        stages = buildProgramStages(loadCap(cap_path))
        with tempfile.TemporaryDirectory() as working_directory:
            output = Path(working_directory)
            result = subprocess.run(
                [
                    sys.executable,
                    "-E",
                    "-B",
                    "-S",
                    "-m",
                    "src.stackless_ir",
                    str(cap_path),
                    "--output",
                    str(output),
                ],
                cwd=PROJECT_DIR,
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            for index, method in enumerate(stages.stackless_methods):
                with self.subTest(method=index):
                    self.assertEqual(
                        (output / f"method_{index}.json").read_text(encoding="utf-8"),
                        method.toJson(),
                    )
                    self.assertEqual(
                        (output / f"method_{index}.txt").read_text(encoding="utf-8"),
                        method.toText(),
                    )
