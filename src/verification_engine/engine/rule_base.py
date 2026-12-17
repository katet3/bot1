from abc import ABC, abstractmethod

from src.cfg_generator.model.cfg import CFG
from src.verification_engine.engine.rule_context import RuleContext
from src.verification_engine.model.verification_error import VerificationError


class Rule(ABC):
    @abstractmethod
    def check(self, cfg: CFG, context: RuleContext) -> list[VerificationError]:
        """Вернуть все нарушения правила для графа."""
