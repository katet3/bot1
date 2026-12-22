from ...values import integer, readByteSlice
from ..common import arithmeticError, readBytes, writeBytes

MAX_BYTES = 64
FORMAT_BCD = 1
FORMAT_HEX = 2


def decodeNumber(data, format_code):
    if not data:
        arithmeticError("Empty numeric operand")
    if format_code == FORMAT_HEX:
        return int.from_bytes(data, "big")
    if format_code != FORMAT_BCD:
        arithmeticError("Unknown number format")
    number = 0
    for value in data:
        high, low = divmod(value, 16)
        if high > 9 or low > 9:
            arithmeticError("Invalid BCD digit")
        number = number * 100 + high * 10 + low
        if number.bit_length() > MAX_BYTES * 8:
            arithmeticError("BCD operand exceeds supported precision")
    return number


def encodeNumber(number, format_code):
    if format_code == FORMAT_HEX:
        return number.to_bytes(max(1, (number.bit_length() + 7) // 8), "big")
    if format_code != FORMAT_BCD:
        arithmeticError("Unknown number format")
    digits = str(number)
    return bytes.fromhex(digits.zfill(len(digits) + len(digits) % 2))


class BCDUtil:
    class_name_ = "javacardx.framework.math.BCDUtil"

    @staticmethod
    def initialize(state, receiver):
        state.cap_heap.validateReference(receiver, BCDUtil.class_name_, nullable=False)

    @staticmethod
    def getMaxBytesSupported(state):
        return MAX_BYTES

    @staticmethod
    def convertToHex(state, source, offset, length, destination, target):
        number = decodeNumber(readBytes(state, source, offset, length), FORMAT_BCD)
        return writeBytes(state, destination, target, encodeNumber(number, FORMAT_HEX))

    @staticmethod
    def convertToBCD(state, source, offset, length, destination, target):
        data = readBytes(state, source, offset, length)
        if len(data) > MAX_BYTES:
            arithmeticError("Hex operand exceeds supported precision")
        return writeBytes(
            state, destination, target, encodeNumber(decodeNumber(data, FORMAT_HEX), FORMAT_BCD)
        )

    @staticmethod
    def isBCDFormat(state, source, offset, length):
        from angr import claripy

        values = readByteSlice(
            state,
            source,
            integer(state, offset, "BCD offset"),
            integer(state, length, "BCD length"),
        )
        if not values:
            arithmeticError("Empty BCD value")
        valid = claripy.And(*(value[7:4].ULE(9) & value[3:0].ULE(9) for value in values))
        return claripy.If(valid, claripy.BVV(1, 32), claripy.BVV(0, 32))
