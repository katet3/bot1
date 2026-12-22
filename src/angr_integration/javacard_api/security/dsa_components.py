from dataclasses import dataclass


@dataclass(frozen=True, repr=False)
class DSAComponents:
    generator: bytes | None = None
    prime: bytes | None = None
    order: bytes | None = None
    public_value: bytes | None = None
    private_value: bytes | None = None

    @property
    def initialized(self):
        return all((self.generator, self.prime, self.order)) and (
            self.public_value is not None or self.private_value is not None
        )
