from dataclasses import dataclass, replace

from .crypto_exception import CryptoException
from .initialized_message_digest import FORMATS
from .message_digest import _createDigest


@dataclass(frozen=True)
class DigestSignatureState:
    """Хеширование сообщения для RSA и ECDSA с независимым контекстом каждой ветви."""

    algorithm: int
    key: object | None = None
    key_version: int = -1
    mode: int = 0
    length: int = 0
    context: object | None = None

    def reset(self):
        return replace(self, context=None)

    def updated(self, state, data):
        return replace(self, context=self.accumulated(data))

    def accumulated(self, data):
        context = (
            _createDigest(self.digest_algorithm) if self.context is None else self.context.copy()
        )
        context.update(data)
        return context

    def digestBytes(self, data, precomputed=False):
        value = data if precomputed else self.accumulated(data).digest()
        if len(value) != FORMATS[self.digest_algorithm].result_size:
            raise CryptoException(CryptoException.ILLEGAL_USE)
        return value
