from dataclasses import dataclass

PUBLIC_KEY_TYPE = 4
PRIVATE_KEY_TYPES = frozenset({5, 6, 22, 23, 24, 25})
RSA_KEY_TYPES = PRIVATE_KEY_TYPES | {PUBLIC_KEY_TYPE}
Component = bytes | tuple | None


@dataclass(frozen=True, repr=False)
class RSAComponents:
    modulus: Component = None
    exponent: Component = None
    p: Component = None
    q: Component = None
    pq: Component = None
    dp1: Component = None
    dq1: Component = None
    generated_key: object | None = None

    @property
    def initialized(self):
        if self.modulus is not None or self.exponent is not None:
            return self.modulus is not None and self.exponent is not None
        return all(part is not None for part in (self.p, self.q, self.pq, self.dp1, self.dq1))
