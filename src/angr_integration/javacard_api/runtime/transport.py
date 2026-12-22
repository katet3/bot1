from dataclasses import dataclass

from angr import claripy

from ...errors import LoaderError

CHANNEL_COUNT = 20
BUFFER_SIZE = 260
MAX_LENGTH = 32767


def checkChannel(channel):
    if type(channel) is not int or not 0 <= channel < CHANNEL_COUNT:
        raise LoaderError("Logical channel must be in 0..19")
    return channel


class InvalidPacket(ValueError):
    """Некорректная длина команды, переданной в виде байтов."""


def commandByte(value):
    if type(value) is int and 0 <= value <= 255:
        return value
    if isinstance(value, claripy.ast.BV) and value.size() == 8:
        return value if value.symbolic else value.concrete_value
    raise LoaderError("APDU bytes must be integers 0..255 or 8-bit bitvectors")


def decodeChannel(cla):
    if isinstance(cla, claripy.ast.BV):
        reserved = (cla == 0xFF) | ((cla & 0xE0) == 0x20)
        channel = claripy.If((cla & 0x40) != 0, (cla & 15) + 4, cla & 3)
        return claripy.If(reserved, claripy.BVV(0, 8), channel)
    if cla == 0xFF or cla & 0xE0 == 0x20:
        return 0
    return 4 + (cla & 15) if cla & 0x40 else cla & 3


def encodeChannel(cla, channel):
    checkChannel(channel)
    if decodeChannel(cla) == channel:
        return cla
    secure = (cla & 0x20) if cla & 0x40 else (cla & 0x0C)
    if channel < 4:
        return (cla & 0x90) | (0x0C if secure else 0) | channel
    encoded = (cla & 0x90) | 0x40 | (0x20 if secure else 0) | (channel - 4)
    if encoded == 0xFF:
        raise LoaderError("This CLA cannot encode channel 19")
    return encoded


@dataclass(frozen=True)
class Command:
    cla: object
    instruction: object
    p1: object
    p2: object
    data: tuple | bytes
    extended: bool = False
    expected_length: int = 256
    receive_length: int | None = None

    def selectsByName(self):
        return (
            type(self.p1) is int and self.p1 == 4 and type(self.p2) is int and self.p2 & 0xE3 == 0
        )

    def header(self):
        length = len(self.data)
        prefix = (self.cla, self.instruction, self.p1, self.p2)
        if self.extended:
            value = length or self.expected_length
            return (*prefix, 0, value >> 8, value & 255)
        return (*prefix, length or self.expected_length & 255)


def buildCommand(
    cla, instruction, p1, p2, data, channel, extended, expected_length, receive_length
):
    cla, instruction, p1, p2 = map(commandByte, (cla, instruction, p1, p2))
    if type(cla) is int:
        if channel is None:
            channel = decodeChannel(cla)
        else:
            cla = encodeChannel(cla, channel)
    elif channel is None:
        channel = 0
    checkChannel(channel)
    if expected_length is not None and (
        type(expected_length) is not int or not 1 <= expected_length <= MAX_LENGTH
    ):
        raise LoaderError("expected_length must be in 1..32767")
    data = tuple(map(commandByte, data))
    if receive_length is not None and (
        type(receive_length) is not int or not 0 <= receive_length <= len(data)
    ):
        raise LoaderError("receive_length must be between zero and the supplied data length")
    if extended is None:
        extended = len(data) > 255 or (expected_length or 0) > 256
    if type(extended) is not bool:
        raise LoaderError("extended must be a boolean")
    if expected_length is None:
        expected_length = MAX_LENGTH if extended else 256
    if len(data) > (MAX_LENGTH if extended else 255) or (not extended and expected_length > 256):
        raise LoaderError("Incoming data or expected_length exceeds APDU format")
    return Command(
        cla, instruction, p1, p2, data, extended, expected_length, receive_length
    ), channel


def parseCommand(packet):
    """Разбирает короткие и расширенные APDU форматов 1, 2, 3 и 4."""
    if not isinstance(packet, (bytes, bytearray)):
        raise LoaderError("Raw APDU must be bytes")
    packet = bytes(packet)
    if len(packet) < 4:
        raise InvalidPacket("Incomplete header")
    header, body = packet[:4], packet[4:]
    if not body:
        return Command(*header, b"")
    if len(body) == 1:
        return Command(*header, b"", False, body[0] or 256)
    extended = body[0] == 0
    width = 2 if extended else 1
    start = 3 if extended else 1
    limit = MAX_LENGTH if extended else 256
    if len(body) < start:
        raise InvalidPacket("Incomplete extended length")
    length = int.from_bytes(body[start - width : start], "big")
    if extended and len(body) == 3:
        return Command(*header, b"", True, min(length or limit, limit))
    end = start + length
    if not 1 <= length <= MAX_LENGTH or len(body) not in (end, end + width):
        raise InvalidPacket("Inconsistent APDU length")
    expected = int.from_bytes(body[end:], "big") or limit
    return Command(*header, body[start:end], extended, min(expected, limit))
