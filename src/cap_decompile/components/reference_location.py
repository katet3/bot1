from dataclasses import dataclass

from .base import CAPComponent
from .binary_reader import BinaryReader
from .header import CAPVersion


@dataclass
class ReferenceLocationComponent(CAPComponent):
    COMPONENT_TAG = 9

    byte_index_count: int
    offsets_to_byte_indices: list[int]
    byte2_index_count: int
    offsets_to_byte2_indices: list[int]

    @classmethod
    def parseFromBytes(cls, data: bytes, cap_version: CAPVersion):
        reader = BinaryReader(data)

        tag = reader.readUnsignedByte()
        if tag != cls.COMPONENT_TAG:
            raise ValueError(f"Invalid ReferenceLocation tag: {tag}")

        size = reader.readUnsignedShort()
        if size <= 0:
            raise ValueError("ReferenceLocation component size must be > 0")

        start_remaining = reader.remaining()

        if cap_version not in (CAPVersion.V21, CAPVersion.V22):
            raise ValueError(f"Unsupported CAP version {cap_version.major}.{cap_version.minor}")

        byte_index_count = reader.readUnsignedShort()

        offsets_to_byte_indices = list(reader.readBytes(byte_index_count))
        byte2_index_count = reader.readUnsignedShort()
        offsets_to_byte2_indices = list(reader.readBytes(byte2_index_count))
        bytes_read = start_remaining - reader.remaining()

        if bytes_read != size:
            raise ValueError(
                f"ReferenceLocation component size mismatch: expected {size}, got {bytes_read}"
            )

        if reader.remaining() != 0:
            raise ValueError("ReferenceLocation parsing incomplete")

        return cls(
            tag=tag,
            size=size,
            byte_index_count=byte_index_count,
            offsets_to_byte_indices=offsets_to_byte_indices,
            byte2_index_count=byte2_index_count,
            offsets_to_byte2_indices=offsets_to_byte2_indices,
        )
