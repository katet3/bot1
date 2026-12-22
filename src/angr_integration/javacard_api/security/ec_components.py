from dataclasses import dataclass

EC_PUBLIC_TYPE = 11
EC_PRIVATE_TYPES = frozenset({12, 30, 31})
EC_KEY_TYPES = EC_PRIVATE_TYPES | {EC_PUBLIC_TYPE}


@dataclass(frozen=True, repr=False)
class ECComponents:
    """Параметры кривой и значение одного ключа Java Card."""

    field: bytes | None = None
    coefficient_a: bytes | None = None
    coefficient_b: bytes | None = None
    generator: bytes | None = None
    order: bytes | None = None
    cofactor: int | None = None
    public_point: bytes | None = None
    private_value: bytes | None = None

    @property
    def initialized(self):
        domain = (self.field, self.coefficient_a, self.coefficient_b, self.generator, self.order)
        return all(domain) and (self.public_point is not None or self.private_value is not None)
