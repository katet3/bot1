from dataclasses import dataclass

from ..values import byteValues
from .crypto_exception import CryptoException
from .rsa_components import PUBLIC_KEY_TYPE, RSAComponents
from .rsa_public_key import RSAPublicKey


def rsaAvailable(state):
    return RSAPublicKey.implementation_name_ in state.cap_heap.schema_.classes_


def _number(state, value, label):
    return int.from_bytes(byteValues(state, value, label), "big")


@dataclass(frozen=True, repr=False)
class ImportedPrivateKey:
    """Закрытая операция для импортированных компонентов Java Card без открытой экспоненты."""

    n: int
    exponent: int | None = None
    p: int | None = None
    q: int | None = None
    pq: int | None = None
    dp1: int | None = None
    dq1: int | None = None

    def size_in_bytes(self):
        return (self.n.bit_length() + 7) // 8

    def _decrypt_to_bytes(self, value):
        """Адаптер закрытой операции для интерфейса RSA в PyCryptodome."""
        if not 0 <= value < self.n:
            raise ValueError("Invalid RSA block")
        if self.exponent is not None:
            result = pow(value, self.exponent, self.n)
        else:
            left = pow(value, self.dp1, self.p)
            right = pow(value, self.dq1, self.q)
            result = right + self.q * ((left - right) * self.pq % self.p)
        return result.to_bytes(self.size_in_bytes(), "big")


def _importCrt(state, parts, bits):
    p = _number(state, parts.p, "RSA P")
    q = _number(state, parts.q, "RSA Q")
    pq = _number(state, parts.pq, "RSA PQ")
    dp1 = _number(state, parts.dp1, "RSA DP1")
    dq1 = _number(state, parts.dq1, "RSA DQ1")
    if (
        (p * q).bit_length() != bits
        or p == q
        or p % 2 == 0
        or q % 2 == 0
        or not 0 < pq < p
        or q * pq % p != 1
        or not 0 < dp1 < p - 1
        or not 0 < dq1 < q - 1
        or dp1 % 2 == 0
        or dq1 % 2 == 0
    ):
        raise CryptoException(CryptoException.ILLEGAL_VALUE)
    return ImportedPrivateKey(p * q, p=p, q=q, pq=pq, dp1=dp1, dq1=dq1)


def resolveRSA(state, key):
    """Проверяет тип и однозначность компонентов перед вычислением RSA."""
    from Crypto.PublicKey import RSA

    parts = key.data
    if not key.initialized:
        raise CryptoException(CryptoException.UNINITIALIZED_KEY)
    if not isinstance(parts, RSAComponents):
        raise CryptoException(CryptoException.ILLEGAL_VALUE)
    if parts.generated_key is not None:
        return parts.generated_key
    if parts.modulus is None:
        return _importCrt(state, parts, key.bits)
    modulus = _number(state, parts.modulus, "RSA modulus")
    exponent = _number(state, parts.exponent, "RSA exponent")
    if (
        modulus.bit_length() != key.bits
        or modulus % 2 == 0
        or not 1 < exponent < modulus
        or exponent % 2 == 0
    ):
        raise CryptoException(CryptoException.ILLEGAL_VALUE)
    if key.key_type == PUBLIC_KEY_TYPE:
        try:
            return RSA.construct((modulus, exponent))
        except ValueError as error:
            raise CryptoException(CryptoException.ILLEGAL_VALUE) from error
    return ImportedPrivateKey(modulus, exponent=exponent)
