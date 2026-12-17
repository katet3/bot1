from dataclasses import dataclass

from .base import CAPComponent
from .binary_reader import BinaryReader
from .header import CAPVersion


@dataclass
class ClassRef:
    is_external: bool
    internal_offset: int | None = None
    package_token: int | None = None
    class_token: int | None = None


def readClassReference(reader: BinaryReader) -> ClassRef:
    high_byte = reader.readUnsignedByte()
    low_byte = reader.readUnsignedByte()

    if high_byte == 0xFF and low_byte == 0xFF:
        return ClassRef(is_external=False, internal_offset=0xFFFF)

    if not high_byte & 0x80:
        internal_offset = (high_byte << 8) | low_byte
        return ClassRef(False, internal_offset=internal_offset)
    package_token = high_byte & 0x7F
    class_token = low_byte
    return ClassRef(True, package_token=package_token, class_token=class_token)


@dataclass
class TypeDescriptor:
    nibble_count: int
    raw_bytes: bytes


def parseTypeDescriptor(reader: BinaryReader) -> TypeDescriptor:
    nibble_count = reader.readUnsignedByte()
    byte_length = (nibble_count + 1) // 2
    data = reader.readBytes(byte_length)

    return TypeDescriptor(nibble_count, data)


@dataclass
class InterfaceInfo:
    flags: int
    interface_count: int
    superinterfaces: list[ClassRef]
    interface_name: bytes | None
    offset: int | None = None


def parseInterfaceInfo(reader: BinaryReader):
    bitfield = reader.readUnsignedByte()

    flags = (bitfield >> 4) & 0xF
    interface_count = bitfield & 0xF

    superinterfaces = [readClassReference(reader) for _ in range(interface_count)]

    is_remote = (flags & 0x2) != 0

    if is_remote:
        length = reader.readUnsignedByte()
        name = reader.readBytes(length)
    else:
        name = None

    return InterfaceInfo(flags, interface_count, superinterfaces, name)


@dataclass
class ImplementedInterfaceInfo:
    interface: ClassRef
    count: int
    index: list[int]


def parseImplementedInterface(reader: BinaryReader):
    interface = readClassReference(reader)
    count = reader.readUnsignedByte()
    index = [reader.readUnsignedByte() for _ in range(count)]
    return ImplementedInterfaceInfo(interface, count, index)


@dataclass
class RemoteMethodInfo:
    remote_method_hash: int
    signature_offset: int
    virtual_method_token: int


@dataclass
class RemoteInterfaceInfo:
    remote_methods: list[RemoteMethodInfo]
    hash_modifier: bytes
    class_name: bytes
    remote_interfaces: list[ClassRef]


def parseRemoteInterfaceInfo(reader: BinaryReader, is_remote: bool):
    if not is_remote:
        return None

    remote_methods_count = reader.readUnsignedByte()

    remote_methods = []
    for _ in range(remote_methods_count):
        method_hash = reader.readUnsignedShort()
        signature_offset = reader.readUnsignedShort()
        virtual_method_token = reader.readUnsignedByte()
        remote_methods.append(RemoteMethodInfo(method_hash, signature_offset, virtual_method_token))

    hash_modifier_length = reader.readUnsignedByte()
    hash_modifier = reader.readBytes(hash_modifier_length)

    class_name_length = reader.readUnsignedByte()
    class_name = reader.readBytes(class_name_length)

    remote_interfaces_count = reader.readUnsignedByte()
    remote_interfaces = [readClassReference(reader) for _ in range(remote_interfaces_count)]

    return RemoteInterfaceInfo(remote_methods, hash_modifier, class_name, remote_interfaces)


@dataclass
class ClassInfo:
    flags: int
    interface_count: int
    super_class_ref: ClassRef
    declared_instance_size: int
    first_reference_token: int
    reference_count: int
    public_method_table_base: int
    public_method_table_count: int
    package_method_table_base: int
    package_method_table_count: int
    public_virtual_method_table: list[int]
    package_virtual_method_table: list[int]
    interfaces: list[ImplementedInterfaceInfo]
    remote_info: RemoteInterfaceInfo | None
    offset: int | None = None


def parseClassInfo(reader: BinaryReader):
    bitfield = reader.readUnsignedByte()

    flags = (bitfield >> 4) & 0xF
    interface_count = bitfield & 0xF

    super_class_ref = readClassReference(reader)

    declared_instance_size = reader.readUnsignedByte()
    first_reference_token = reader.readUnsignedByte()
    reference_count = reader.readUnsignedByte()

    public_base = reader.readUnsignedByte()
    public_count = reader.readUnsignedByte()

    package_base = reader.readUnsignedByte()
    package_count = reader.readUnsignedByte()

    public_table = [reader.readUnsignedShort() for _ in range(public_count)]

    package_table = [reader.readUnsignedShort() for _ in range(package_count)]

    interfaces = [parseImplementedInterface(reader) for _ in range(interface_count)]

    is_remote = (flags & 0x2) != 0
    remote_info = parseRemoteInterfaceInfo(reader, is_remote)

    return ClassInfo(
        flags,
        interface_count,
        super_class_ref,
        declared_instance_size,
        first_reference_token,
        reference_count,
        public_base,
        public_count,
        package_base,
        package_count,
        public_table,
        package_table,
        interfaces,
        remote_info,
    )


@dataclass
class ClassComponent(CAPComponent):
    COMPONENT_TAG = 6

    signature_pool: list[TypeDescriptor]
    interfaces: list[InterfaceInfo]
    classes: list[ClassInfo]

    @classmethod
    def parseFromBytes(cls, data: bytes, cap_version: CAPVersion):
        if len(data) < 3:
            raise ValueError("Truncated Class component")
        reader = BinaryReader(data)

        tag = reader.readUnsignedByte()
        if tag != cls.COMPONENT_TAG:
            raise ValueError(f"Invalid Class component tag {tag}")

        size = reader.readUnsignedShort()
        if size != len(data) - 3:
            raise ValueError("Class component size mismatch")
        component_end = reader.offset_ + size

        signature_pool = []
        if cap_version != CAPVersion.V21:
            if reader.remaining() < 2:
                raise ValueError("Missing signature_pool_length in CAP 2.2+ Class")
            signature_pool_length = reader.readUnsignedShort()
            signature_end = reader.offset_ + signature_pool_length
            if signature_end > component_end:
                raise ValueError("Truncated Class signature pool")

            while reader.offset_ < signature_end:
                signature_pool.append(parseTypeDescriptor(reader))

            if reader.offset_ != signature_end:
                raise ValueError("Signature pool size mismatch")

        interfaces = []
        classes = []

        while reader.offset_ < component_end:
            position = reader.offset_
            bitfield = reader.readUnsignedByte()
            reader.offset_ = position

            flags = (bitfield >> 4) & 0xF
            is_interface = (flags & 0x8) != 0

            if is_interface:
                interface = parseInterfaceInfo(reader)
                interface.offset = position - 3
                interfaces.append(interface)
            else:
                class_info = parseClassInfo(reader)
                class_info.offset = position - 3
                classes.append(class_info)

        if reader.offset_ != component_end:
            raise ValueError("Class component size mismatch")

        return cls(tag, size, signature_pool, interfaces, classes)
