import struct


class BinaryParseError(ValueError):
    """Ошибка формата с координатами и размером требуемого диапазона."""

    def __init__(
        self,
        message: str,
        *,
        offset,
        context: str,
        needed: int | None = None,
        available: int | None = None,
    ):
        self.offset = offset
        self.context = context
        self.needed = needed
        self.available = available
        detail = f"{context} at offset {offset}: {message}"
        if needed is not None:
            detail += f" (need {needed} bytes, available {available})"
        super().__init__(detail)


def requireRange(data: bytes, offset: int, length: int, *, context: str):
    """Проверить диапазон, допуская чтение нулевой длины в конце данных."""
    if type(offset) is not int or not 0 <= offset <= len(data):
        raise BinaryParseError(f"Invalid offset {offset!r}", offset=offset, context=context)
    if type(length) is not int or length < 0:
        raise BinaryParseError(f"Invalid length {length!r}", offset=offset, context=context)
    available = len(data) - offset
    if length > available:
        raise BinaryParseError(
            "Truncated input", offset=offset, context=context, needed=length, available=available
        )


class BinaryReader:
    """Чтение в порядке big-endian с сохранением позиции при ошибках."""

    def __init__(self, data: bytes):
        self.data_ = data
        self.offset_ = 0

    def readUnsignedByte(self) -> int:
        requireRange(self.data_, self.offset_, 1, context="readUnsignedByte")
        value = self.data_[self.offset_]
        self.offset_ += 1
        return value

    def readUnsignedShort(self) -> int:
        requireRange(self.data_, self.offset_, 2, context="readUnsignedShort")
        value = struct.unpack_from(">H", self.data_, self.offset_)[0]
        self.offset_ += 2
        return value

    def readUnsignedInt(self) -> int:
        requireRange(self.data_, self.offset_, 4, context="readUnsignedInt")
        value = struct.unpack_from(">I", self.data_, self.offset_)[0]
        self.offset_ += 4
        return value

    def readBytes(self, length: int) -> bytes:
        requireRange(self.data_, self.offset_, length, context="readBytes")
        value = self.data_[self.offset_ : self.offset_ + length]
        self.offset_ += length
        return value

    def remaining(self) -> int:
        return len(self.data_) - self.offset_

    def tell(self) -> int:
        return self.offset_

    def seek(self, offset: int):
        requireRange(self.data_, offset, 0, context="seek")
        self.offset_ = offset

    def skip(self, length: int):
        requireRange(self.data_, self.offset_, length, context="skip")
        self.offset_ += length
