from dataclasses import dataclass

from .base import CAPComponent
from .binary_reader import BinaryReader
from .header import CAPVersion


@dataclass
class StaticFieldSizeInfo:
    image_size: int
    array_init_count: int
    array_init_size: int


@dataclass
class CustomComponentInfo:
    component_tag: int
    size: int
    aid: bytes


@dataclass
class DirectoryComponent(CAPComponent):
    COMPONENT_TAG = 2

    component_sizes: list[int]
    static_field_size: StaticFieldSizeInfo
    import_count: int
    applet_count: int
    custom_count: int
    custom_components: list[CustomComponentInfo]

    @classmethod
    def parseFromBytes(cls, data: bytes, cap_version: CAPVersion):
        component_count = 11 if cap_version == CAPVersion.V21 else 12
        if len(data) < 3 + 2 * component_count + 9:
            raise ValueError("Truncated Directory component")
        reader = BinaryReader(data)

        tag = reader.readUnsignedByte()
        if tag != cls.COMPONENT_TAG:
            raise ValueError(f"Invalid Directory tag. Tag is {tag}")

        size = reader.readUnsignedShort()
        if size != len(data) - 3:
            raise ValueError("Directory component size mismatch")

        component_sizes = [reader.readUnsignedShort() for _ in range(component_count)]

        image_size = reader.readUnsignedShort()
        array_init_count = reader.readUnsignedShort()
        array_init_size = reader.readUnsignedShort()

        static_field_size = StaticFieldSizeInfo(
            image_size=image_size,
            array_init_count=array_init_count,
            array_init_size=array_init_size,
        )

        import_count = reader.readUnsignedByte()

        applet_count = reader.readUnsignedByte()
        custom_count = reader.readUnsignedByte()
        if custom_count > 127:
            raise ValueError("Invalid custom component count")
        custom_components = []

        for _ in range(custom_count):
            if reader.remaining() < 4:
                raise ValueError("Truncated custom component descriptor")
            component_tag = reader.readUnsignedByte()
            component_size = reader.readUnsignedShort()
            aid_length = reader.readUnsignedByte()
            if component_tag < 128 or not 5 <= aid_length <= 16:
                raise ValueError("Invalid custom component tag or AID length")
            if reader.remaining() < aid_length:
                raise ValueError("Truncated custom component AID")
            aid = reader.readBytes(aid_length)
            custom_components.append(
                CustomComponentInfo(component_tag=component_tag, size=component_size, aid=aid)
            )

        if reader.remaining() != 0:
            raise ValueError("Directory parsing incomplete")

        return cls(
            tag=tag,
            size=size,
            component_sizes=component_sizes,
            static_field_size=static_field_size,
            import_count=import_count,
            applet_count=applet_count,
            custom_count=custom_count,
            custom_components=custom_components,
        )
