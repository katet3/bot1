from dataclasses import dataclass

from .base import CAPComponent
from .binary_reader import BinaryReader
from .header import CAPVersion


@dataclass
class AppletInfo:
    aid: bytes
    install_method_offset: int


@dataclass
class AppletComponent(CAPComponent):
    COMPONENT_TAG = 3

    count: int
    applets: list[AppletInfo]

    @classmethod
    def parseFromBytes(cls, data: bytes, cap_version: CAPVersion):
        reader = BinaryReader(data)

        tag = reader.readUnsignedByte()
        if tag != cls.COMPONENT_TAG:
            raise ValueError(f"Invalid Applet tag: {tag}")

        size = reader.readUnsignedShort()
        start_remaining = reader.remaining()

        count = reader.readUnsignedByte()
        if count == 0:
            raise ValueError("Applet component present but count == 0")

        if cap_version not in (CAPVersion.V21, CAPVersion.V22):
            raise ValueError(f"Unsupported CAP version {cap_version.major}.{cap_version.minor}")

        applets = []
        for _ in range(count):
            aid_length = reader.readUnsignedByte()
            if not (5 <= aid_length <= 16):
                raise ValueError(f"Invalid AID length: {aid_length}")

            aid = reader.readBytes(aid_length)
            install_method_offset = reader.readUnsignedShort()

            applets.append(AppletInfo(aid, install_method_offset))

        if reader.remaining() != 0:
            raise ValueError("Applet parsing incomplete")

        if (start_remaining - reader.remaining()) != size:
            raise ValueError("Applet component size mismatch")

        return cls(tag=tag, size=size, count=count, applets=applets)
