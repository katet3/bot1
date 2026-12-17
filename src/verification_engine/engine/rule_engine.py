from src.verification_engine.engine.rule_context import RuleContext
from src.verification_engine.model.verification_report import VerificationReport


class RuleEngine:
    def __init__(self, rules):
        self.rules_ = rules

    def run(self, cfg):
        context = self._buildContext(cfg)
        report = VerificationReport()
        for rule in self.rules_:
            report.extend(rule.check(cfg, context))
        return report

    @staticmethod
    def _buildContext(cfg) -> RuleContext:
        """Индексировать корректные рёбра, сохраняя исходный список для диагностики."""
        block_map = {block.id: block for block in cfg.blocks}
        adjacency = {identifier: [] for identifier in block_map}
        reverse = {identifier: [] for identifier in block_map}
        for edge in cfg.edges:
            if edge.source in block_map and edge.target in block_map:
                adjacency[edge.source].append(edge.target)
                reverse[edge.target].append(edge.source)
        return RuleContext(block_map, cfg.edges, adjacency, reverse)
