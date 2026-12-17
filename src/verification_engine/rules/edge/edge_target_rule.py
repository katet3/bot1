from src.verification_engine.engine.rule_base import Rule
from src.verification_engine.model.verification_error import VerificationError


class EdgeTargetRule(Rule):
    def check(self, cfg, context):
        errors = []

        block_ids = context.block_map

        for edge in cfg.edges:
            if edge.source not in block_ids:
                errors.append(
                    VerificationError(
                        error_type="INVALID_EDGE_SOURCE", message=f"B{edge.source} does not exist"
                    )
                )

            if edge.target not in block_ids:
                errors.append(
                    VerificationError(
                        error_type="INVALID_EDGE_TARGET", message=f"B{edge.target} does not exist"
                    )
                )

        return errors
