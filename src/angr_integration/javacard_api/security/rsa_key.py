from dataclasses import replace

from ..values import integer, readByteSlice
from .crypto_exception import CryptoException
from .key import Key
from .rsa_components import RSAComponents


class RSAKey(Key):
    sizes_ = (512, 736, 768, 896, 1024, 1280, 1536, 1984, 2048, 3072, 4096)

    @classmethod
    def _setComponent(cls, state, receiver, name, array, offset, length):
        key = cls._record(state, receiver)
        start = integer(state, offset, "RSA component offset")
        count = integer(state, length, "RSA component length")
        limit = key.bits // (8 if name in ("modulus", "exponent") else 16)
        if not 0 < count <= limit or (name == "modulus" and count != limit):
            raise CryptoException(CryptoException.ILLEGAL_VALUE)
        values = readByteSlice(state, array, start, count)
        parts = replace(key.data or RSAComponents(), generated_key=None, **{name: values})
        state.javacard.storeKey(receiver.allocation_id, key, parts)

    @classmethod
    def _getComponent(cls, state, receiver, name, array, offset):
        key = cls._record(state, receiver)
        data = getattr(key.data, name, None)
        if data is None:
            raise CryptoException(CryptoException.UNINITIALIZED_KEY)
        target = integer(state, offset, "RSA component offset")
        state.cap_heap.validateReference(array, "byte[]", nullable=False)
        state.cap_heap.writeSlice(array, target, data)
        return len(data)


class ModulusKey(RSAKey):
    @classmethod
    def getExponent(cls, state, receiver, array, offset):
        return cls._getComponent(state, receiver, "exponent", array, offset)

    @classmethod
    def getModulus(cls, state, receiver, array, offset):
        return cls._getComponent(state, receiver, "modulus", array, offset)

    @classmethod
    def setExponent(cls, state, receiver, array, offset, length):
        cls._setComponent(state, receiver, "exponent", array, offset, length)

    @classmethod
    def setModulus(cls, state, receiver, array, offset, length):
        cls._setComponent(state, receiver, "modulus", array, offset, length)
