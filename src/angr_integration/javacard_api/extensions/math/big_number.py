from dataclasses import dataclass, replace

from ...values import integer, readByteSlice
from ..common import arithmeticError, compare, readBytes, requireInitialized, writeBytes
from .bcd_util import FORMAT_BCD, FORMAT_HEX, MAX_BYTES, decodeNumber, encodeNumber


@dataclass(frozen=True)
class NumberState:
    capacity: int
    maximum: int
    value: int = 0


class BigNumber:
    """Беззнаковое число с проверкой верхней границы перед каждой записью."""

    class_name_ = "javacardx.framework.math.BigNumber"
    FORMAT_BCD = FORMAT_BCD
    FORMAT_HEX = FORMAT_HEX

    @staticmethod
    def initialize(state, receiver, max_bytes):
        size = integer(state, max_bytes, "number capacity")
        if not 1 <= size <= MAX_BYTES:
            arithmeticError("Unsupported BigNumber capacity")
        limit = (1 << (size * 8)) - 1
        state.javacard.numbers_[receiver.allocation_id] = NumberState(size, limit)

    @staticmethod
    def getMaxBytesSupported(state):
        return MAX_BYTES

    @staticmethod
    def _record(state, receiver):
        return requireInitialized(state, receiver, state.javacard.numbers_)

    @staticmethod
    def _operand(state, array, offset, length, encoding):
        data = readBytes(state, array, offset, length)
        return decodeNumber(data, integer(state, encoding, "number format"))

    @staticmethod
    def _set(state, receiver, value):
        record = BigNumber._record(state, receiver)
        if not 0 <= value <= record.maximum:
            arithmeticError("BigNumber outside configured range")
        state.javacard.numbers_[receiver.allocation_id] = replace(record, value=value)

    @staticmethod
    def setMaximum(state, receiver, array, offset, length, encoding):
        number = BigNumber._operand(state, array, offset, length, encoding)
        record = BigNumber._record(state, receiver)
        if number < record.value or number.bit_length() > record.capacity * 8:
            arithmeticError("Invalid BigNumber maximum")
        state.javacard.numbers_[receiver.allocation_id] = replace(record, maximum=number)

    @staticmethod
    def init(state, receiver, array, offset, length, encoding):
        BigNumber._set(state, receiver, BigNumber._operand(state, array, offset, length, encoding))

    @staticmethod
    def add(state, receiver, array, offset, length, encoding):
        value = BigNumber._record(state, receiver).value
        BigNumber._set(
            state, receiver, value + BigNumber._operand(state, array, offset, length, encoding)
        )

    @staticmethod
    def subtract(state, receiver, array, offset, length, encoding):
        value = BigNumber._record(state, receiver).value
        BigNumber._set(
            state, receiver, value - BigNumber._operand(state, array, offset, length, encoding)
        )

    @staticmethod
    def multiply(state, receiver, array, offset, length, encoding):
        value = BigNumber._record(state, receiver).value
        BigNumber._set(
            state, receiver, value * BigNumber._operand(state, array, offset, length, encoding)
        )

    @staticmethod
    def compareTo(state, receiver, other):
        return compare(
            BigNumber._record(state, receiver).value, BigNumber._record(state, other).value
        )

    @staticmethod
    def compareBytes(state, receiver, array, offset, length, encoding):
        return compare(
            BigNumber._record(state, receiver).value,
            BigNumber._operand(state, array, offset, length, encoding),
        )

    @staticmethod
    def _encoded(state, receiver, encoding):
        return encodeNumber(
            BigNumber._record(state, receiver).value, integer(state, encoding, "number format")
        )

    @staticmethod
    def toBytes(state, receiver, array, offset, length, encoding):
        count = integer(state, length, "output length")
        start = integer(state, offset, "output offset")
        readByteSlice(state, array, start, count)
        data = BigNumber._encoded(state, receiver, encoding)
        if len(data) > count:
            arithmeticError("Insufficient output width")
        writeBytes(state, array, start, data.rjust(count, b"\0"))

    @staticmethod
    def getByteLength(state, receiver, encoding):
        return len(BigNumber._encoded(state, receiver, encoding))

    @staticmethod
    def reset(state, receiver):
        BigNumber._set(state, receiver, 0)
