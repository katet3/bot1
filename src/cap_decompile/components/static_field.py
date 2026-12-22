from dataclasses import dataclass

from .base import CAPComponent
from .binary_reader import BinaryReader
from .header import CAPVersion

ELEMENT_SIZES = {2: 1, 3: 1, 4: 2, 5: 4}


@dataclass
class ArrayInitInfo:
    array_type: int
    count: int
    values: bytes


@dataclass
class StaticFieldComponent(CAPComponent):
    COMPONENT_TAG = 8

    image_size: int
    reference_count: int
    array_init_count: int
    array_init: list[ArrayInitInfo]
    default_value_count: int
    non_default_value_count: int
    non_default_values: bytes

    @classmethod
    def parseFromBytes(cls, data: bytes, cap_version: CAPVersion):
        reader = BinaryReader(data)

        tag = reader.readUnsignedByte()
        if tag != cls.COMPONENT_TAG:
            raise ValueError(f"Invalid StaticField tag: {tag}")

        size = reader.readUnsignedShort()
        if size <= 0:
            raise ValueError("StaticField component size must be > 0")

        start_remaining = reader.remaining()

        if cap_version not in (CAPVersion.V21, CAPVersion.V22):
            raise ValueError(f"Unsupported CAP version {cap_version.major}.{cap_version.minor}")

        image_size = reader.readUnsignedShort()
        reference_count = reader.readUnsignedShort()

        array_init_count = reader.readUnsignedShort()
        array_init = []

        for _ in range(array_init_count):
            array_type = reader.readUnsignedByte()

            if array_type not in ELEMENT_SIZES:
                raise ValueError(f"Invalid array_init type: {array_type}")

            count = reader.readUnsignedShort()
            values = reader.readBytes(count)

            element_size = ELEMENT_SIZES[array_type]
            if count % element_size != 0:
                raise ValueError(f"Invalid array_init count {count} for type {array_type}")

            array_init.append(ArrayInitInfo(array_type=array_type, count=count, values=values))

        default_value_count = reader.readUnsignedShort()
        non_default_value_count = reader.readUnsignedShort()

        non_default_values = reader.readBytes(non_default_value_count)

        expected_image_size = reference_count * 2 + default_value_count + non_default_value_count

        if image_size != expected_image_size:
            raise ValueError(
                f"Invalid image_size: expected {expected_image_size}, got {image_size}"
            )

        bytes_read = start_remaining - reader.remaining()
        if bytes_read != size:
            raise ValueError(
                f"StaticField component size mismatch: expected {size}, got {bytes_read}"
            )

        if reader.remaining() != 0:
            raise ValueError("StaticField parsing incomplete")

        return cls(
            tag=tag,
            size=size,
            image_size=image_size,
            reference_count=reference_count,
            array_init_count=array_init_count,
            array_init=array_init,
            default_value_count=default_value_count,
            non_default_value_count=non_default_value_count,
            non_default_values=non_default_values,
        )
