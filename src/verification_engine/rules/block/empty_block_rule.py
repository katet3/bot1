from src.verification_engine.engine.rule_base import Rule
from src.verification_engine.model.verification_error import VerificationError


class EmptyBlockRule(Rule):
    def check(self, cfg, context):
        errors = []

        for block in cfg.blocks:
            if not block.instructions:
                errors.append(
                    VerificationError(
                        error_type="EMPTY_BLOCK", message=f"Block B{block.id} is empty"
                    )
                )

        return errors
