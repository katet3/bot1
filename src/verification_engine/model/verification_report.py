from dataclasses import dataclass, field

from src.verification_engine.model.verification_error import VerificationError


@dataclass
class VerificationReport:
    """Итог проверки и ошибки в порядке выполнения правил."""

    success: bool = True
    errors: list[VerificationError] = field(default_factory=list)

    def addError(self, error: VerificationError) -> None:
        self.success = False
        self.errors.append(error)

    def extend(self, errors: list[VerificationError]) -> None:
        if errors:
            self.success = False
            self.errors.extend(errors)

    def merge(self, other: "VerificationReport") -> None:
        self.success = self.success and other.success
        self.errors.extend(other.errors)

    def hasErrors(self) -> bool:
        return bool(self.errors)

    def summary(self) -> str:
        if self.success:
            return "Verification PASSED (0 errors)"
        return f"Verification FAILED ({len(self.errors)} errors)"

    def toText(self) -> str:
        lines = [self.summary()]
        if self.errors:
            lines.extend(("", "Errors:"))
            lines.extend(f" - {error}" for error in self.errors)
        return "\n".join(lines)

    def __str__(self) -> str:
        return self.toText()
