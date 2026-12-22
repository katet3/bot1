from ....errors import HeapError
from .string_exception import StringException


def offsets(data):
    """Границы кодовых точек в байтах. Неполная последовательность занимает одну позицию."""
    result = [0]
    index = 0
    while index < len(data):
        first = data[index]
        width = 1 if first < 0xC0 else 2 if first < 0xE0 else 3 if first < 0xF0 else 4
        end = index + 1
        while end < min(index + width, len(data)) and data[end] & 0xC0 == 0x80:
            end += 1
        result.append(end)
        index = end
    return result


def move(data, index, count):
    if not 0 <= index <= len(data):
        raise HeapError("string_index", "Invalid byte index")
    positions = offsets(data[index:] if count >= 0 else data[:index])
    if abs(count) >= len(positions):
        raise HeapError("string_index", "Code point offset outside string")
    return index + positions[count] if count >= 0 else positions[count - 1]


def transcode(data, source, target):
    encodings = {
        1: "utf-8",
        2: "utf-16-be",
        3: "utf-16-le",
        4: "utf-16-be",
        5: "utf-16-be",
        7: "latin-1",
    }
    if source not in encodings or target not in encodings:
        raise StringException(StringException.UNSUPPORTED_ENCODING)
    if source == 2 and data[:2] in (b"\xfe\xff", b"\xff\xfe"):
        source = 3 if data[:2] == b"\xff\xfe" else 4
        data = data[2:]
    try:
        text = data.decode(encodings[source])
        if 5 in (source, target) and any(ord(char) > 65535 for char in text):
            raise StringException(StringException.INVALID_BYTE_SEQUENCE)
        return (b"\xfe\xff" if target == 2 else b"") + text.encode(encodings[target])
    except UnicodeError as error:
        raise StringException(StringException.INVALID_BYTE_SEQUENCE) from error
