import unittest

from src.cfg_generator.model.basic_block import BasicBlock
from src.cfg_generator.model.cfg import CFG
from src.verification_engine.engine.rule_base import Rule
from src.verification_engine.engine.rule_engine import RuleEngine
from src.verification_engine.model.verification_error import VerificationError
from src.verification_engine.model.verification_report import VerificationReport
from src.verification_engine.rules.block.empty_block_rule import EmptyBlockRule
from src.verification_engine.rules.consistency.successor_rule import (
    SuccessorConsistencyRule,
)
from src.verification_engine.rules.edge.edge_target_rule import EdgeTargetRule
from src.verification_engine.rules.graph.reachability_rule import ReachabilityRule


class FixedDiagnosticsRule(Rule):
    def __init__(self, errors):
        super().__init__()
        self.errors_ = errors

    def check(self, cfg, context):
        return self.errors_


class RuleEngineTests(unittest.TestCase):
    def setUp(self):
        self.cfg_ = CFG("aggregation", 0, [], [])
        self.first_ = VerificationError("FIRST", "first problem", block_offset=0)
        self.second_ = VerificationError("SECOND", "second problem", instruction_offset=4)
        self.third_ = VerificationError("THIRD", "third problem")

    def runRules(self, *results):
        return RuleEngine([FixedDiagnosticsRule(errors) for errors in results]).run(self.cfg_)

    def assertReport(self, report, expected):
        self.assertEqual(report.errors, expected)
        self.assertTrue(all(isinstance(error, VerificationError) for error in report.errors))
        self.assertEqual(report.success, not expected)
        self.assertEqual(report.hasErrors(), bool(expected))
        summary = (
            f"Verification FAILED ({len(expected)} errors)"
            if expected
            else "Verification PASSED (0 errors)"
        )
        self.assertEqual(report.summary(), summary)
        text = summary
        if expected:
            text += "\n\nErrors:\n" + "\n".join(f" - {error}" for error in expected)
        self.assertEqual(report.toText(), text)

    def test_empty_rules_and_clean_results_pass(self):
        self.assertReport(RuleEngine([]).run(self.cfg_), [])
        self.assertReport(self.runRules([], []), [])

    def test_single_diagnostic_is_not_wrapped_in_a_list(self):
        self.assertReport(self.runRules([self.first_]), [self.first_])

    def test_all_diagnostics_from_one_rule_are_counted(self):
        self.assertReport(self.runRules([self.first_, self.second_]), [self.first_, self.second_])

    def test_rule_order_and_error_order_survive_empty_rules(self):
        report = self.runRules([], [self.first_, self.second_], [], [self.third_], [])
        self.assertReport(report, [self.first_, self.second_, self.third_])

    def test_repeated_runs_have_independent_report_lists(self):
        original = [self.first_, self.second_]
        engine = RuleEngine([FixedDiagnosticsRule(original)])
        first_run = engine.run(self.cfg_)
        second_run = engine.run(self.cfg_)
        self.assertReport(first_run, original)
        self.assertReport(second_run, original)
        first_run.addError(self.third_)
        self.assertReport(first_run, [self.first_, self.second_, self.third_])
        self.assertReport(second_run, [self.first_, self.second_])
        self.assertEqual(original, [self.first_, self.second_])

    def test_real_rules_report_four_violations_as_four_errors(self):
        cfg = CFG(
            "malformed_blocks",
            0,
            [
                BasicBlock(0, 0, 0, [], [1], [], is_entry=True),
                BasicBlock(1, 4, 4, [], [], []),
            ],
            [],
        )
        report = RuleEngine(
            [
                EmptyBlockRule(),
                ReachabilityRule(),
                EdgeTargetRule(),
                SuccessorConsistencyRule(),
            ]
        ).run(cfg)
        self.assertReport(
            report,
            [
                VerificationError("EMPTY_BLOCK", "Block B0 is empty"),
                VerificationError("EMPTY_BLOCK", "Block B1 is empty"),
                VerificationError("UNREACHABLE_BLOCK", "Block B1 is unreachable"),
                VerificationError("SUCCESSOR_MISMATCH", "Block B0: expected set(), actual {1}"),
            ],
        )

    def test_merging_engine_reports_preserves_individual_errors(self):
        left = self.runRules([self.first_, self.second_])
        right = self.runRules([self.third_])
        merged = VerificationReport()
        merged.merge(left)
        merged.merge(right)
        self.assertReport(merged, [self.first_, self.second_, self.third_])
        self.assertReport(left, [self.first_, self.second_])
        self.assertReport(right, [self.third_])

    def test_add_error_and_extend_accept_single_and_multiple_errors(self):
        report = VerificationReport()
        report.addError(self.first_)
        report.extend([self.second_, self.third_])
        self.assertReport(report, [self.first_, self.second_, self.third_])

    def test_empty_extend_does_not_reset_success_or_existing_errors(self):
        report = VerificationReport()
        report.extend([])
        self.assertReport(report, [])
        report.extend([self.first_])
        report.extend([])
        self.assertReport(report, [self.first_])

    def test_merging_clean_report_does_not_reset_failure(self):
        report = VerificationReport()
        report.addError(self.first_)
        report.merge(VerificationReport())
        self.assertReport(report, [self.first_])


if __name__ == "__main__":
    unittest.main()
