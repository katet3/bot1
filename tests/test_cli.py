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
