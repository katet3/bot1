from dataclasses import dataclass

from .base import CAPComponent
from .binary_reader import BinaryReader
from .header import CAPVersion

CONSTANT_CLASS_REFERENCE = 1
CONSTANT_INSTANCE_FIELD_REFERENCE = 2
CONSTANT_VIRTUAL_METHOD_REFERENCE = 3
CONSTANT_SUPER_METHOD_REFERENCE = 4
CONSTANT_STATIC_FIELD_REFERENCE = 5
CONSTANT_STATIC_METHOD_REFERENCE = 6


@dataclass
class ConstantPoolEntry:
    tag: int


@dataclass
class ConstantClassReference(ConstantPoolEntry):
    is_external: bool
    internal_offset: int | None = None
    package_token: int | None = None
    class_token: int | None = None


def parseClassReference(info_bytes: bytes):
    first_byte, second_byte, _ = info_bytes

    if not first_byte & 0x80:
        internal_offset = (first_byte << 8) | second_byte
        return ConstantClassReference(
            tag=CONSTANT_CLASS_REFERENCE, is_external=False, internal_offset=internal_offset
        )
    package_token = first_byte & 0x7F
    class_token = second_byte
    return ConstantClassReference(
        tag=CONSTANT_CLASS_REFERENCE,
        is_external=True,
        package_token=package_token,
        class_token=class_token,
    )


@dataclass
class ConstantFieldOrMethodRef(ConstantPoolEntry):
    is_external_class: bool
    class_internal_offset: int | None = None
    package_token: int | None = None
    class_token: int | None = None
    token: int | None = None


def parseFieldOrMethod(tag: int, info_bytes: bytes):
    first_byte, second_byte, third_byte = info_bytes

    if not first_byte & 0x80:
        class_internal_offset = (first_byte << 8) | second_byte
        token = third_byte
        return ConstantFieldOrMethodRef(
            tag=tag,
            is_external_class=False,
            class_internal_offset=class_internal_offset,
            token=token,
        )
    package_token = first_byte & 0x7F
    class_token = second_byte
    token = third_byte
    return ConstantFieldOrMethodRef(
        tag=tag,
        is_external_class=True,
        package_token=package_token,
        class_token=class_token,
        token=token,
    )


@dataclass
class ConstantStaticRef(ConstantPoolEntry):
    is_external: bool
    internal_offset: int | None = None
    package_token: int | None = None
    class_token: int | None = None
    token: int | None = None


def parseStaticRef(tag: int, info_bytes: bytes):
    first_byte, second_byte, third_byte = info_bytes

    if not first_byte & 0x80:
        offset = (second_byte << 8) | third_byte
        return ConstantStaticRef(tag=tag, is_external=False, internal_offset=offset)
    package_token = first_byte & 0x7F
    class_token = second_byte
    token = third_byte
    return ConstantStaticRef(
        tag=tag, is_external=True, package_token=package_token, class_token=class_token, token=token
    )


@dataclass
class ConstantPoolComponent(CAPComponent):
    COMPONENT_TAG = 5

    count: int
    constant_pool: list[ConstantPoolEntry]

    @classmethod
    def parseFromBytes(cls, data: bytes, cap_version: CAPVersion):
        reader = BinaryReader(data)

        tag = reader.readUnsignedByte()
        if tag != cls.COMPONENT_TAG:
            raise ValueError(f"Invalid ConstantPool tag: {tag}")

        size = reader.readUnsignedShort()
        start_remaining = reader.remaining()
        if size <= 0:
            raise ValueError("ConstantPool size must be > 0")

        count = reader.readUnsignedShort()

        if cap_version not in (CAPVersion.V21, CAPVersion.V22):
            raise ValueError(f"Unsupported CAP version {cap_version.major}.{cap_version.minor}")

        constant_pool = []
        for _ in range(count):
            entry_tag = reader.readUnsignedByte()
            info = reader.readBytes(3)

            if entry_tag == CONSTANT_CLASS_REFERENCE:
                entry = parseClassReference(info)

            elif entry_tag in (
                CONSTANT_INSTANCE_FIELD_REFERENCE,
                CONSTANT_VIRTUAL_METHOD_REFERENCE,
                CONSTANT_SUPER_METHOD_REFERENCE,
            ):
                entry = parseFieldOrMethod(entry_tag, info)

            elif entry_tag in (
                CONSTANT_STATIC_FIELD_REFERENCE,
                CONSTANT_STATIC_METHOD_REFERENCE,
            ):
                entry = parseStaticRef(entry_tag, info)

            else:
                raise ValueError(f"Unknown constant pool tag {entry_tag}")

            constant_pool.append(entry)

        bytes_read = start_remaining - reader.remaining()
        if bytes_read != size:
            raise ValueError(f"ConstantPool size mismatch: expected {size}, got {bytes_read}")

        if reader.remaining() != 0:
            raise ValueError("ConstantPool parsing incomplete")

        return cls(tag=tag, size=size, count=count, constant_pool=constant_pool)
