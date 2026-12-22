from dataclasses import replace

from ..values import byteValues, integer, readByteSlice
from .crypto_exception import CryptoException
from .ec_backend import importPoint, importPrivate
from .ec_components import ECComponents
from .ec_curves import NIST_CURVES
from .key import Key


class ECKey(Key):
    """Параметры именованных кривых NIST над простым полем."""

    class_name_ = "javacard.security.ECKey"
    sizes_ = tuple(NIST_CURVES)

    @classmethod
    def _setComponent(cls, state, receiver, name, array, offset, length):
        key = cls._record(state, receiver)
        start = integer(state, offset, "EC component offset")
        count = integer(state, length, "EC component length")
        width = (key.bits + 7) // 8
        point = name in ("generator", "public_point")
        valid_length = count == 2 * width + 1 if point else 0 < count <= width
        if not valid_length:
            raise CryptoException(CryptoException.ILLEGAL_VALUE)
        data = byteValues(state, readByteSlice(state, array, start, count), "EC component")
        if name == "public_point":
            importPoint(key.bits, data)
        elif name == "private_value":
            importPrivate(key.bits, data)
        else:
            expected = getattr(NIST_CURVES[key.bits], name)
            if data.rjust(len(expected), b"\x00") != expected:
                raise CryptoException(CryptoException.ILLEGAL_VALUE)
        parts = replace(key.data or ECComponents(), **{name: data})
        state.javacard.storeKey(receiver.allocation_id, key, parts)

    @classmethod
    def _getComponent(cls, state, receiver, name, array, offset):
        key = cls._record(state, receiver)
        data = getattr(key.data, name, None)
        if data is None:
            raise CryptoException(CryptoException.UNINITIALIZED_KEY)
        start = integer(state, offset, "EC component offset")
        state.cap_heap.validateReference(array, "byte[]", nullable=False)
        state.cap_heap.writeSlice(array, start, data)
        return len(data)

    @classmethod
    def setFieldFP(cls, state, receiver, array, offset, length):
        cls._setComponent(state, receiver, "field", array, offset, length)

    @classmethod
    def setFieldF2M(cls, state, receiver, *exponents):
        cls._record(state, receiver)
        raise CryptoException(CryptoException.ILLEGAL_VALUE)

    @classmethod
    def getField(cls, state, receiver, array, offset):
        return cls._getComponent(state, receiver, "field", array, offset)

    @classmethod
    def setA(cls, state, receiver, array, offset, length):
        cls._setComponent(state, receiver, "coefficient_a", array, offset, length)

    @classmethod
    def getA(cls, state, receiver, array, offset):
        return cls._getComponent(state, receiver, "coefficient_a", array, offset)

    @classmethod
    def setB(cls, state, receiver, array, offset, length):
        cls._setComponent(state, receiver, "coefficient_b", array, offset, length)

    @classmethod
    def getB(cls, state, receiver, array, offset):
        return cls._getComponent(state, receiver, "coefficient_b", array, offset)

    @classmethod
    def setG(cls, state, receiver, array, offset, length):
        cls._setComponent(state, receiver, "generator", array, offset, length)

    @classmethod
    def getG(cls, state, receiver, array, offset):
        return cls._getComponent(state, receiver, "generator", array, offset)

    @classmethod
    def setR(cls, state, receiver, array, offset, length):
        cls._setComponent(state, receiver, "order", array, offset, length)

    @classmethod
    def getR(cls, state, receiver, array, offset):
        return cls._getComponent(state, receiver, "order", array, offset)

    @classmethod
    def setK(cls, state, receiver, cofactor):
        key = cls._record(state, receiver)
        value = integer(state, cofactor, "EC cofactor")
        if value != NIST_CURVES[key.bits].cofactor:
            raise CryptoException(CryptoException.ILLEGAL_VALUE)
        parts = replace(key.data or ECComponents(), cofactor=value)
        state.javacard.storeKey(receiver.allocation_id, key, parts)

    @classmethod
    def getK(cls, state, receiver):
        key = cls._record(state, receiver)
        if key.data is None or key.data.cofactor is None:
            raise CryptoException(CryptoException.UNINITIALIZED_KEY)
        return key.data.cofactor
