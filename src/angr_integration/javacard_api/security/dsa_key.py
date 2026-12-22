from dataclasses import replace

from ..values import byteValues, integer, readByteSlice
from .crypto_exception import CryptoException
from .dsa_components import DSAComponents
from .key import Key


class DSAKey(Key):
    """Хранилище компонентов DSA для классического профиля 1.5."""

    class_name_ = "javacard.security.DSAKey"
    sizes_ = (512, 768, 1024)

    @classmethod
    def _setComponent(cls, state, receiver, component, array, offset, length):
        key = cls._record(state, receiver)
        start = integer(state, offset, "DSA offset")
        count = integer(state, length, "DSA length")
        limit = 20 if component in ("order", "private_value") else key.bits // 8
        if not 0 < count <= limit:
            raise CryptoException(CryptoException.ILLEGAL_VALUE)
        data = byteValues(state, readByteSlice(state, array, start, count), "DSA component")
        parts = replace(key.data or DSAComponents(), **{component: data})
        state.javacard.storeKey(receiver.allocation_id, key, parts)

    @classmethod
    def _getComponent(cls, state, receiver, component, array, offset):
        key = cls._record(state, receiver)
        data = getattr(key.data, component, None)
        if data is None:
            raise CryptoException(CryptoException.UNINITIALIZED_KEY)
        state.cap_heap.validateReference(array, "byte[]", nullable=False)
        state.cap_heap.writeSlice(array, integer(state, offset, "DSA offset"), data)
        return len(data)

    @classmethod
    def getG(cls, state, receiver, array, offset):
        return cls._getComponent(state, receiver, "generator", array, offset)

    @classmethod
    def getP(cls, state, receiver, array, offset):
        return cls._getComponent(state, receiver, "prime", array, offset)

    @classmethod
    def getQ(cls, state, receiver, array, offset):
        return cls._getComponent(state, receiver, "order", array, offset)

    @classmethod
    def setG(cls, state, receiver, array, offset, length):
        cls._setComponent(state, receiver, "generator", array, offset, length)

    @classmethod
    def setP(cls, state, receiver, array, offset, length):
        cls._setComponent(state, receiver, "prime", array, offset, length)

    @classmethod
    def setQ(cls, state, receiver, array, offset, length):
        cls._setComponent(state, receiver, "order", array, offset, length)


class DSAPrivateKey(DSAKey):
    class_name_ = "javacard.security.DSAPrivateKey"
    implementation_name_ = "cap2soot.api.DSAPrivateKey"

    @classmethod
    def getX(cls, state, receiver, array, offset):
        return cls._getComponent(state, receiver, "private_value", array, offset)

    @classmethod
    def setX(cls, state, receiver, array, offset, length):
        cls._setComponent(state, receiver, "private_value", array, offset, length)


class DSAPublicKey(DSAKey):
    class_name_ = "javacard.security.DSAPublicKey"
    implementation_name_ = "cap2soot.api.DSAPublicKey"

    @classmethod
    def getY(cls, state, receiver, array, offset):
        return cls._getComponent(state, receiver, "public_value", array, offset)

    @classmethod
    def setY(cls, state, receiver, array, offset, length):
        cls._setComponent(state, receiver, "public_value", array, offset, length)
