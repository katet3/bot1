from dataclasses import dataclass


@dataclass
class VerificationError:
    """
    Ошибка верификации CFG.
    """

    error_type: str
    message: str
    block_offset: int | None = None
    instruction_offset: int | None = None
    edge_type: str | None = None
    source_block: int | None = None
    target_block: int | None = None

    def __str__(self) -> str:
        coordinates = (
            ("block=", self.block_offset),
            ("instruction=", self.instruction_offset),
            ("source=B", self.source_block),
            ("target=B", self.target_block),
            ("edge=", self.edge_type),
        )
        parts = [f"{prefix}{value}" for prefix, value in coordinates if value is not None]
        location = f" [{', '.join(parts)}]" if parts else ""
        return f"{self.error_type}{location}: {self.message}"
