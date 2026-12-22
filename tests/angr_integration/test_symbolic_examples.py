import unittest
from contextlib import redirect_stdout
from io import StringIO
from runpy import run_module


def runExample(module):
    output = StringIO()
    with redirect_stdout(output):
        run_module(f"examples.symbolic_execution.{module}", run_name="__main__")
    return [" ".join(line.split()) for line in output.getvalue().splitlines()]


class SymbolicExampleTests(unittest.TestCase):
    def test_applet_paths(self):
        results = {
            "card_test": ["P1=00 response=000A", "P1=80 response=FFFE"],
            "crypto_test": ["P1=00 SW=6A86", "P1=01 SW=9000", "P1=02 SW=9000"],
            "dispatch_test": ["P1=7 P2=0", "P1=17 P2=1"],
            "ec_test": ["P1=00 SW=9000", "P1=01 SW=9000", "P1=02 SW=6A86"],
            "exception_test": ["P1=00..00 SW=6A86", "P1=01..FF SW=9000"],
            "extensions_test": ["b'ABCD'"],
            "jcvm_test": ["P1=3 P2=8"],
            "name1": ["P1=00 SW=6A86", "P1=01 SW=6700", "P1=02 SW=9000"],
            "platform_test": ["P1=00..00 response=0001", "P1=01..FF response=0002"],
            "rsa_test": ["P1=00 SW=9000", "P1=01 SW=6984", "P1=02 SW=6A86"],
            "signature_test": ["byte=39 SW=9000", "byte=00 SW=6984"],
            "transaction_test": ["P1=42"],
        }
        for name, expected in results.items():
            with self.subTest(applet=name):
                self.assertCountEqual(runExample(f"{name}.run"), expected)

    def test_target_search(self):
        lines = runExample("symdemo.run")
        inputs = {line for line in lines if line.startswith("targetRare ")}
        self.assertEqual(len(inputs), 8)
        self.assertIn("targetOverflow 2768 .. 10000", lines)
        self.assertIn("targetImpossible 0", lines)

    def test_signed_branches(self):
        for name in ("branching", "memory"):
            with self.subTest(example=name):
                values = [int(line.split()[-1]) for line in runExample(name)]
                self.assertCountEqual(values, [-7, 7])
