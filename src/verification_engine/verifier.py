from src.cfg_generator.builder import buildCfg
from src.cfg_generator.model.cfg import CFG
from src.verification_engine.engine.rule_engine import RuleEngine
from src.verification_engine.model.verification_report import VerificationReport
from src.verification_engine.rules.block.empty_block_rule import EmptyBlockRule
from src.verification_engine.rules.consistency.successor_rule import (
    SuccessorConsistencyRule,
)
from src.verification_engine.rules.edge.edge_target_rule import EdgeTargetRule
from src.verification_engine.rules.graph.reachability_rule import ReachabilityRule


class Verifier:
    def __init__(self):
        self.engine_ = RuleEngine(
            [EmptyBlockRule(), ReachabilityRule(), EdgeTargetRule(), SuccessorConsistencyRule()]
        )

    def verify(self, method) -> VerificationReport:
        return self.verifyGraph(buildCfg(method))

    def verifyGraph(self, graph: CFG) -> VerificationReport:
        return self.engine_.run(graph)
