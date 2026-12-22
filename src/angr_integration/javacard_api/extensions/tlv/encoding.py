from dataclasses import dataclass

from ...values import integer, readByteSlice
from .tlv_exception import TLVException

MAX_DEPTH = 32
MAX_SIZE = 32767


def readTail(state, array, offset):
    start = integer(state, offset, "BER offset")
    length = integer(state, state.cap_heap.arrayLength(array), "array length")
    return readByteSlice(state, array, start, length - start)


def octet(state, data, index):
    if index >= len(data):
        raise TLVException(TLVException.MALFORMED_TLV)
    value = data[index]
    return value if type(value) is int else integer(state, value, "BER header") & 255


def readTag(state, data, start=0):
    if start >= len(data):
        raise TLVException(TLVException.MALFORMED_TAG)
    first = octet(state, data, start)
    if first & 31 != 31:
        return bytes([first])
    tag = bytearray([first])
    while start + len(tag) < len(data):
        value = octet(state, data, start + len(tag))
        if len(tag) == 1 and value & 127 == 0:
            raise TLVException(TLVException.MALFORMED_TAG)
        tag.append(value)
        if len(tag) > 127:
            raise TLVException(TLVException.ILLEGAL_SIZE)
        if not value & 128:
            return bytes(tag)
    raise TLVException(TLVException.MALFORMED_TAG)


def tagNumber(tag):
    if len(tag) == 1:
        return tag[0] & 31
    number = 0
    for value in tag[1:]:
        number = (number << 7) | (value & 127)
        if number > MAX_SIZE:
            raise TLVException(TLVException.TAG_NUMBER_GREATER_THAN_32767)
    return number


def makeTag(category, constructed, number):
    if not (0 <= category <= 3 and 0 <= number <= MAX_SIZE):
        raise TLVException(TLVException.INVALID_PARAM)
    first = (category << 6) | (32 if constructed else 0)
    if number < 31:
        return bytes([first | number])
    parts = [number & 127]
    while number > 127:
        number >>= 7
        parts.append(128 | (number & 127))
    return bytes([first | 31, *reversed(parts)])


def lengthBytes(count):
    if count > MAX_SIZE:
        raise TLVException(TLVException.TLV_LENGTH_GREATER_THAN_32767)
    if count < 128:
        return bytes([count])
    width = 1 if count < 256 else 2
    return bytes([128 | width]) + count.to_bytes(width, "big")


def header(state, data, start=0):
    try:
        tag = readTag(state, data, start)
    except TLVException as error:
        raise TLVException(TLVException.MALFORMED_TLV) from error
    offset = start + len(tag)
    first = octet(state, data, offset)
    offset += 1
    if first < 128:
        return tag, offset, first
    width = first & 127
    if not width or width == 127 or offset + width > len(data):
        raise TLVException(TLVException.MALFORMED_TLV)
    count = 0
    for index in range(offset, offset + width):
        count = (count << 8) | octet(state, data, index)
        if count > MAX_SIZE:
            raise TLVException(TLVException.TLV_LENGTH_GREATER_THAN_32767)
    return tag, offset + width, count


def encode(tag, value):
    prefix = tag + lengthBytes(len(value))
    if len(prefix) + len(value) > MAX_SIZE:
        raise TLVException(TLVException.TLV_SIZE_GREATER_THAN_32767)
    return (*prefix, *value)


@dataclass(frozen=True)
class ParsedTLV:
    tag: bytes
    start: int
    end: int
    value: tuple
    children: tuple


def parse(state, data, start=0, depth=0):
    if depth >= MAX_DEPTH:
        raise TLVException(TLVException.ILLEGAL_SIZE)
    tag, offset, size = header(state, data, start)
    end = offset + size
    if end > len(data):
        raise TLVException(TLVException.MALFORMED_TLV)
    if end - start > MAX_SIZE:
        raise TLVException(TLVException.TLV_SIZE_GREATER_THAN_32767)
    value = tuple(data[offset:end])
    children = sequence(state, data, offset, end, depth + 1) if tag[0] & 32 else ()
    return ParsedTLV(tag, start, end, value, children)


def sequence(state, data, start, end, depth=0):
    children = []
    while start < end:
        child = parse(state, data, start, depth)
        if child.end > end:
            raise TLVException(TLVException.MALFORMED_TLV)
        children.append(child)
        start = child.end
    return tuple(children)


def parseExact(state, data):
    parsed = parse(state, data)
    if parsed.end != len(data):
        raise TLVException(TLVException.MALFORMED_TLV)
    return parsed
