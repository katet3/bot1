from dataclasses import dataclass

from .base import CAPComponent
from .binary_reader import BinaryReader
from .header import CAPVersion, PackageInfo


@dataclass
class ImportComponent(CAPComponent):
    COMPONENT_TAG = 4

    count: int
    packages: list[PackageInfo]

    @classmethod
    def parseFromBytes(cls, data: bytes, cap_version: CAPVersion):
        reader = BinaryReader(data)

        tag = reader.readUnsignedByte()
        if tag != cls.COMPONENT_TAG:
            raise ValueError(f"Invalid Import tag: {tag}")

        size = reader.readUnsignedShort()
        start_remaining = reader.remaining()

        count = reader.readUnsignedByte()
        if not (0 <= count <= 128):
            raise ValueError(f"Invalid import count: {count}")

        if cap_version not in (CAPVersion.V21, CAPVersion.V22):
            raise ValueError(f"Unsupported CAP version {cap_version.major}.{cap_version.minor}")

        packages = []
        for _ in range(count):
            minor_version = reader.readUnsignedByte()
            major_version = reader.readUnsignedByte()
            aid_length = reader.readUnsignedByte()
            aid = reader.readBytes(aid_length)

            packages.append(
                PackageInfo(minor_version=minor_version, major_version=major_version, aid=aid)
            )

        bytes_read = start_remaining - reader.remaining()
        if bytes_read != size:
            raise ValueError(f"Import component size mismatch: expected {size}, got {bytes_read}")

        if reader.remaining() != 0:
            raise ValueError("Import parsing incomplete")

        return cls(tag=tag, size=size, count=count, packages=packages)
