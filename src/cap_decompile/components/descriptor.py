from dataclasses import dataclass

from .base import CAPComponent
from .binary_reader import BinaryReader
from .header import CAPVersion


@dataclass
class FieldRef:
    class_ref: int
    token: int


@dataclass
class FieldDescriptorInfo:
    token: int
    access_flags: int
    is_static: bool
    field_ref: FieldRef
    is_primitive: bool
    type_value: int


@dataclass
class MethodDescriptorInfo:
    token: int
    access_flags: int
    method_offset: int
    type_offset: int
    bytecode_count: int
    exception_handler_count: int
    exception_handler_index: int


@dataclass
class ClassDescriptorInfo:
    token: int
    access_flags: int
    this_class_ref: int
    interface_count: int
    field_count: int
    method_count: int
    interfaces: list[int]
    fields: list[FieldDescriptorInfo]
    methods: list[MethodDescriptorInfo]


@dataclass
class TypeDescriptorInfo:
    constant_pool_count: int
    constant_pool_types: list[int]
    raw_types: bytes


@dataclass
class DescriptorComponent(CAPComponent):
    COMPONENT_TAG = 11

    class_count: int
    classes: list[ClassDescriptorInfo]
    types: TypeDescriptorInfo

    @classmethod
    def parseFromBytes(cls, data: bytes, cap_version: CAPVersion):
        reader = BinaryReader(data)

        tag = reader.readUnsignedByte()
        if tag != cls.COMPONENT_TAG:
            raise ValueError(f"Invalid Descriptor tag: {tag}")

        size = reader.readUnsignedShort()
        start_remaining = reader.remaining()

        class_count = reader.readUnsignedByte()

        classes = []
        for _ in range(class_count):
            classes.append(cls._parseClassDescriptor(reader))

        types = cls._parseTypeDescriptor(reader)

        bytes_read = start_remaining - reader.remaining()
        if bytes_read != size:
            raise ValueError(f"Descriptor size mismatch: expected {size}, got {bytes_read}")

        if reader.remaining() != 0:
            raise ValueError("Descriptor parsing incomplete")

        return cls(tag=tag, size=size, class_count=class_count, classes=classes, types=types)

    @staticmethod
    def _parseClassDescriptor(reader: BinaryReader) -> ClassDescriptorInfo:
        token = reader.readUnsignedByte()
        access_flags = reader.readUnsignedByte()
        this_class_ref = reader.readUnsignedShort()

        interface_count = reader.readUnsignedByte()
        field_count = reader.readUnsignedShort()
        method_count = reader.readUnsignedShort()

        interfaces = [reader.readUnsignedShort() for _ in range(interface_count)]

        fields = [DescriptorComponent._parseFieldDescriptor(reader) for _ in range(field_count)]

        methods = [DescriptorComponent._parseMethodDescriptor(reader) for _ in range(method_count)]

        return ClassDescriptorInfo(
            token=token,
            access_flags=access_flags,
            this_class_ref=this_class_ref,
            interface_count=interface_count,
            field_count=field_count,
            method_count=method_count,
            interfaces=interfaces,
            fields=fields,
            methods=methods,
        )

    @staticmethod
    def _parseFieldDescriptor(reader: BinaryReader) -> FieldDescriptorInfo:
        token = reader.readUnsignedByte()
        access_flags = reader.readUnsignedByte()

        is_static = (access_flags & 0x08) != 0

        class_ref = reader.readUnsignedShort()
        token_field = reader.readUnsignedByte()

        field_ref = FieldRef(class_ref=class_ref, token=token_field)

        type_value = reader.readUnsignedShort()
        is_primitive = (type_value & 0x8000) != 0

        return FieldDescriptorInfo(
            token=token,
            access_flags=access_flags,
            is_static=is_static,
            field_ref=field_ref,
            is_primitive=is_primitive,
            type_value=type_value,
        )

    @staticmethod
    def _parseMethodDescriptor(reader: BinaryReader) -> MethodDescriptorInfo:
        token = reader.readUnsignedByte()
        access_flags = reader.readUnsignedByte()
        method_offset = reader.readUnsignedShort()
        type_offset = reader.readUnsignedShort()
        bytecode_count = reader.readUnsignedShort()
        exception_handler_count = reader.readUnsignedShort()
        exception_handler_index = reader.readUnsignedShort()

        return MethodDescriptorInfo(
            token=token,
            access_flags=access_flags,
            method_offset=method_offset,
            type_offset=type_offset,
            bytecode_count=bytecode_count,
            exception_handler_count=exception_handler_count,
            exception_handler_index=exception_handler_index,
        )

    @staticmethod
    def _parseTypeDescriptor(reader: BinaryReader) -> TypeDescriptorInfo:
        constant_pool_count = reader.readUnsignedShort()

        constant_pool_types = [reader.readUnsignedShort() for _ in range(constant_pool_count)]

        raw_types = reader.readBytes(reader.remaining())

        return TypeDescriptorInfo(
            constant_pool_count=constant_pool_count,
            constant_pool_types=constant_pool_types,
            raw_types=raw_types,
        )
