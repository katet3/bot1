from dataclasses import dataclass
from enum import Enum

from .base import CAPComponent
from .binary_reader import BinaryReader


class CAPVersion(Enum):
    V21 = (2, 1)
    V22 = (2, 2)
    V23 = (2, 3)

    @property
    def major(self):
        return self.value[0]

    @property
    def minor(self):
        return self.value[1]

    @classmethod
    def fromNumbers(cls, major: int, minor: int):
        for version in cls:
            if version.value == (major, minor):
                return version
        raise ValueError(f"Unsupported CAP version {major}.{minor}")


@dataclass
class PackageInfo:
    minor_version: int
    major_version: int
    aid: bytes


@dataclass
class HeaderComponent(CAPComponent):
    COMPONENT_TAG = 1

    magic: int
    minor_version: int
    major_version: int
    flags: int
    package: PackageInfo
    cap_version: CAPVersion
    package_name: bytes | None = None

    @classmethod
    def parseFromBytes(cls, data: bytes):
        if len(data) < 13:
            raise ValueError("Truncated Header component")
        reader = BinaryReader(data)

        tag = reader.readUnsignedByte()
        if tag != cls.COMPONENT_TAG:
            raise ValueError(f"Invalid Header tag: {tag}")

        size = reader.readUnsignedShort()
        if size != len(data) - 3:
            raise ValueError("Header component size mismatch")

        magic = reader.readUnsignedInt()
        if magic != 0xDECAFFED:
            raise ValueError(f"Invalid CAP magic: {magic}")

        minor_version = reader.readUnsignedByte()
        major_version = reader.readUnsignedByte()
        if major_version != 2:
            raise ValueError(f"Unsupported CAP major version {major_version}")

        cap_version = CAPVersion.fromNumbers(major_version, minor_version)

        flags = reader.readUnsignedByte()

        package_minor = reader.readUnsignedByte()
        package_major = reader.readUnsignedByte()

        aid_length = reader.readUnsignedByte()
        if not 5 <= aid_length <= 16 or reader.remaining() < aid_length:
            raise ValueError("Invalid or truncated package AID in Header")
        aid = reader.readBytes(aid_length)

        package = PackageInfo(aid=aid, minor_version=package_minor, major_version=package_major)

        package_name = None
        if cap_version != CAPVersion.V21:
            if reader.remaining() < 1:
                raise ValueError("Missing package_name_info in CAP 2.2+ Header")
            name_length = reader.readUnsignedByte()
            if reader.remaining() < name_length:
                raise ValueError("Truncated package name in Header")
            package_name = reader.readBytes(name_length)

        if reader.remaining() != 0:
            raise ValueError("Header parsing incomplete")

        return cls(
            tag=tag,
            size=size,
            magic=magic,
            minor_version=minor_version,
            major_version=major_version,
            flags=flags,
            package=package,
            cap_version=cap_version,
            package_name=package_name,
        )
