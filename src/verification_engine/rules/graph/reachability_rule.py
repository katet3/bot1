from collections import deque

from src.verification_engine.engine.rule_base import Rule
from src.verification_engine.model.verification_error import VerificationError


class ReachabilityRule(Rule):
    def check(self, cfg, context):
        entry = [block for block in cfg.blocks if block.is_entry]

        if len(entry) != 1:
            return [
                VerificationError(
                    error_type="INVALID_ENTRY", message="Expected exactly one entry block"
                )
            ]

        start = entry[0].id

        visited = set()
        pending = deque([start])

        while pending:
            block_id = pending.popleft()
            if block_id in visited:
                continue
            visited.add(block_id)
            pending.extend(context.adjacency.get(block_id, []))

        errors = []

        for block in cfg.blocks:
            if block.id not in visited:
                errors.append(
                    VerificationError(
                        error_type="UNREACHABLE_BLOCK", message=f"Block B{block.id} is unreachable"
                    )
                )

        return errors
