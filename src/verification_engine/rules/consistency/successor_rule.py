from src.verification_engine.engine.rule_base import Rule
from src.verification_engine.model.verification_error import VerificationError


class SuccessorConsistencyRule(Rule):
    def check(self, cfg, context):
        errors = []

        for block in cfg.blocks:
            expected = set(context.adjacency.get(block.id, []))
            actual = set(getattr(block, "successors", []))

            if expected != actual:
                errors.append(
                    VerificationError(
                        error_type="SUCCESSOR_MISMATCH",
                        message=(f"Block B{block.id}: expected {expected}, actual {actual}"),
                    )
                )

        return errors
