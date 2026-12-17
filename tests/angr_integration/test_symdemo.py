import unittest

from examples.symbolic_execution.symdemo.run import (
    analyze,
    fullyChecked,
    inspect,
    loadSymdemo,
    newSession,
)
from src.paths import DEFAULT_CAP, DEFAULT_SYMBOLS


class SymdemoTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.loaded_ = loadSymdemo()

    def test_bundled_symbols_resolve_all_methods(self):
        report = inspect(self.loaded_)
        self.assertEqual(report["unresolved_symbols"], [])
        self.assertEqual(len(report["methods"]), 11)
        self.assertTrue(all(method["execution_ready"] for method in report["methods"]))

    def test_rejects_name1_binary(self):
        with self.assertRaisesRegex(ValueError, "Different symdemo CAP"):
            loadSymdemo(cap_path=DEFAULT_CAP)

    def test_rejects_name1_symbols(self):
        with self.assertRaisesRegex(ValueError, "Expected the compiled class"):
            loadSymdemo(symbols_path=DEFAULT_SYMBOLS)

    def test_rare_branch_has_eight_matching_inputs(self):
        report = analyze(newSession(self.loaded_), "rare")
        self.assertTrue(fullyChecked(report))
        self.assertTrue(report["enumeration_complete"])
        self.assertEqual(len(set(report["matching_apdus"])), 8)
        self.assertEqual(report["replay"]["completed"][0]["response_hex"], "1001")

    def test_overflow_range_and_replay(self):
        report = analyze(newSession(self.loaded_), "overflow")
        self.assertTrue(fullyChecked(report))
        self.assertTrue(report["amount_interval_exact"])
        self.assertEqual(report["unsigned_amount_min"], 2768)
        self.assertEqual(report["unsigned_amount_max"], 10000)
        self.assertEqual(report["replay"]["completed"][0]["response_hex"], "2001")

    def test_impossible_branch_is_unreachable(self):
        report = analyze(newSession(self.loaded_), "impossible")
        self.assertTrue(fullyChecked(report))
        self.assertTrue(report["condition_equivalence_checked"])
        self.assertEqual(report["reachability"], "unreachable_in_model")

    def test_partial_input_cannot_reach_rare_branch(self):
        report = analyze(newSession(self.loaded_), "rare", receive_length=7)
        self.assertTrue(fullyChecked(report))
        self.assertEqual(report["reachability"], "unreachable_in_model")

    def test_incomplete_search_reports_unknown(self):
        report = analyze(newSession(self.loaded_), "rare", max_steps=1)
        self.assertFalse(fullyChecked(report))
        self.assertEqual(report["reachability"], "unknown")
