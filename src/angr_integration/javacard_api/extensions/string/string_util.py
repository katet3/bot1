import re

from ....errors import HeapError
from ...values import integer
from ..common import compare, readBytes, writeBytes
from .encoding import move, offsets, transcode
from .string_exception import StringException


def _number(data, bits):
    if not re.fullmatch(rb"-?(?:[0-9]+|(?:0[xX]|#)[0-9a-fA-F]+)", data):
        raise StringException(StringException.ILLEGAL_NUMBER_FORMAT)
    sign = -1 if data.startswith(b"-") else 1
    digits = data.removeprefix(b"-")
    hexadecimal = digits.startswith((b"#", b"0x", b"0X"))
    digits = digits.removeprefix(b"#").removeprefix(b"0x").removeprefix(b"0X").lstrip(b"0")
    if len(digits) > 20:
        raise StringException(StringException.ILLEGAL_NUMBER_FORMAT)
    value = int(digits or b"0", 16 if hexadecimal else 10) * sign
    if not -(1 << (bits - 1)) <= value < 1 << (bits - 1):
        raise StringException(StringException.ILLEGAL_NUMBER_FORMAT)
    return value


def _portion(state, array, offset, length, count):
    data = readBytes(state, array, offset, length)
    size = integer(state, count, "code point count")
    return data if size < 0 else data[: move(data, 0, size)]


class StringUtil:
    """Операции с UTF-8 в массивах Java Card. Индексы отсчитываются от начала среза."""

    class_name_ = "javacardx.framework.string.StringUtil"
    UTF_8 = 1
    UTF_16 = 2
    UTF_16_LE = 3
    UTF_16_BE = 4
    UCS_2 = 5
    GSM_7 = 6
    ISO_8859_1 = 7
    PROP_ENCODING_EXT = 64

    @staticmethod
    def codePointCount(state, array, offset, length):
        return len(offsets(readBytes(state, array, offset, length))) - 1

    @staticmethod
    def codePointAt(state, array, offset, length, index, destination, target):
        data = readBytes(state, array, offset, length)
        start = integer(state, index, "byte index")
        return writeBytes(state, destination, target, data[start : move(data, start, 1)])

    @staticmethod
    def codePointBefore(state, array, offset, length, index, destination, target):
        data = readBytes(state, array, offset, length)
        end = integer(state, index, "byte index")
        return writeBytes(state, destination, target, data[move(data, end, -1) : end])

    @staticmethod
    def offsetByCodePoints(state, array, offset, length, index, count):
        return move(
            readBytes(state, array, offset, length),
            integer(state, index, "byte index"),
            integer(state, count, "code point count"),
        )

    @staticmethod
    def compare(
        state, ignore_case, left, left_offset, left_length, right, right_offset, right_length
    ):
        first = readBytes(state, left, left_offset, left_length)
        second = readBytes(state, right, right_offset, right_length)
        if integer(state, ignore_case, "ignore case"):
            return compare(
                first.decode("utf-8", "surrogateescape").casefold(),
                second.decode("utf-8", "surrogateescape").casefold(),
            )
        return compare(first, second)

    @staticmethod
    def indexOf(state, array, offset, length, pattern, pattern_offset, pattern_length):
        return readBytes(state, array, offset, length).find(
            readBytes(state, pattern, pattern_offset, pattern_length)
        )

    @staticmethod
    def replace(
        state,
        array,
        offset,
        length,
        pattern,
        pattern_offset,
        pattern_length,
        replacement,
        replacement_offset,
        replacement_length,
        destination,
        target,
    ):
        data = readBytes(state, array, offset, length)
        old = readBytes(state, pattern, pattern_offset, pattern_length)
        new = readBytes(state, replacement, replacement_offset, replacement_length)
        size = len(data) + data.count(old) * (len(new) - len(old))
        state.cap_heap.readSlice(destination, integer(state, target, "output offset"), size)
        return writeBytes(state, destination, target, data.replace(old, new))

    @staticmethod
    def toLowerCase(state, array, offset, length, destination, target):
        text = readBytes(state, array, offset, length).decode("utf-8", "surrogateescape")
        return writeBytes(
            state, destination, target, text.lower().encode("utf-8", "surrogateescape")
        )

    @staticmethod
    def toUpperCase(state, array, offset, length, destination, target):
        text = readBytes(state, array, offset, length).decode("utf-8", "surrogateescape")
        return writeBytes(
            state, destination, target, text.upper().encode("utf-8", "surrogateescape")
        )

    @staticmethod
    def trim(state, array, offset, length, destination, target):
        return writeBytes(
            state,
            destination,
            target,
            readBytes(state, array, offset, length).strip(bytes(range(33))),
        )

    @staticmethod
    def valueOfBoolean(state, value, destination, target):
        return writeBytes(
            state, destination, target, b"true" if integer(state, value, "boolean") else b"false"
        )

    @staticmethod
    def parseBoolean(state, array, offset, length):
        from archinfo.arch_soot import SootNullConstant

        if isinstance(array, SootNullConstant):
            return 0
        return int(readBytes(state, array, offset, length).lower() == b"true")

    @staticmethod
    def valueOfShort(state, value, destination, target):
        return writeBytes(
            state, destination, target, str(integer(state, value, "short value")).encode()
        )

    @staticmethod
    def parseShortInteger(state, array, offset, length):
        return _number(readBytes(state, array, offset, length), 16)

    @staticmethod
    def valueOfLong(state, array, destination, target):
        state.cap_heap.validateReference(array, "short[]", nullable=False)
        count = integer(state, state.cap_heap.arrayLength(array), "word count")
        if not 1 <= count <= 4:
            raise StringException(StringException.ILLEGAL_NUMBER_FORMAT)
        words = state.cap_heap.readSlice(array, 0, count)
        value = integer(state, words[0], "high word")
        for word in words[1:]:
            value = (value << 16) | (integer(state, word, "word") & 0xFFFF)
        return writeBytes(state, destination, target, str(value).encode())

    @staticmethod
    def parseLongInteger(state, array, offset, length, destination, target):
        value = _number(readBytes(state, array, offset, length), 64)
        state.cap_heap.validateReference(destination, "short[]", nullable=False)
        words = [(value >> shift) & 0xFFFF for shift in (48, 32, 16, 0)]
        while len(words) > 1 and not words[0] and words[1] < 0x8000:
            words.pop(0)
        state.cap_heap.writeSlice(destination, integer(state, target, "word offset"), words)
        return len(words)

    @staticmethod
    def convertTo(state, array, offset, length, destination, target, encoding):
        data = readBytes(state, array, offset, length)
        return writeBytes(
            state,
            destination,
            target,
            transcode(data, 1, integer(state, encoding, "output encoding")),
        )

    @staticmethod
    def convertFrom(state, array, offset, length, destination, target, encoding):
        data = readBytes(state, array, offset, length)
        return writeBytes(
            state,
            destination,
            target,
            transcode(data, integer(state, encoding, "input encoding"), 1),
        )

    @staticmethod
    def check(state, array, offset, length):
        try:
            readBytes(state, array, offset, length).decode("utf-8")
        except UnicodeDecodeError:
            return 0
        return 1

    @staticmethod
    def startsWith(state, array, offset, length, prefix, prefix_offset, prefix_length, count):
        return int(
            readBytes(state, array, offset, length).startswith(
                _portion(state, prefix, prefix_offset, prefix_length, count)
            )
        )

    @staticmethod
    def endsWith(state, array, offset, length, suffix, suffix_offset, suffix_length, count):
        return int(
            readBytes(state, array, offset, length).endswith(
                _portion(state, suffix, suffix_offset, suffix_length, count)
            )
        )

    @staticmethod
    def substring(state, array, offset, length, begin, end, destination, target):
        data = readBytes(state, array, offset, length)
        bounds = offsets(data)
        first, last = integer(state, begin, "begin"), integer(state, end, "end")
        if not 0 <= first <= last < len(bounds):
            raise HeapError("string_index", "Invalid substring bounds")
        return writeBytes(state, destination, target, data[bounds[first] : bounds[last]])
