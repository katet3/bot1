from dataclasses import dataclass

from .base import CAPComponent
from .binary_reader import BinaryReader
from .header import CAPVersion


@dataclass
class ExceptionHandlerInfo:
    start_offset: int
    stop_bit: int
    active_length: int
    handler_offset: int
    catch_type_index: int


@dataclass
class MethodHeaderInfo:
    flags: int
    max_stack: int
    nargs: int
    max_locals: int


@dataclass
class ExtendedMethodHeaderInfo(MethodHeaderInfo):
    """Заголовок с отдельным байтом на каждый предел размера."""


@dataclass
class MethodInfo:
    offset: int
    header: MethodHeaderInfo | ExtendedMethodHeaderInfo
    bytecodes: bytes
    exception_handlers: list[ExceptionHandlerInfo]


@dataclass
class MethodComponent(CAPComponent):
    COMPONENT_TAG = 7

    handler_count: int
    exception_handlers: list[ExceptionHandlerInfo]
    methods_data: bytes
    methods: list[MethodInfo]

    @classmethod
    def parseFromBytes(cls, data: bytes, cap_version: CAPVersion):
        reader = BinaryReader(data)

        tag = reader.readUnsignedByte()
        if tag != cls.COMPONENT_TAG:
            raise ValueError(f"Invalid Method tag: {tag}")

        size = reader.readUnsignedShort()
        start_remaining = reader.remaining()

        handler_count = reader.readUnsignedByte()

        exception_handlers = []

        for _ in range(handler_count):
            start_offset = reader.readUnsignedShort()

            bitfield = reader.readUnsignedShort()
            stop_bit = (bitfield >> 15) & 0x1
            active_length = bitfield & 0x7FFF

            handler_offset = reader.readUnsignedShort()
            catch_type_index = reader.readUnsignedShort()

            exception_handlers.append(
                ExceptionHandlerInfo(
                    start_offset=start_offset,
                    stop_bit=stop_bit,
                    active_length=active_length,
                    handler_offset=handler_offset,
                    catch_type_index=catch_type_index,
                )
            )

        bytes_read = start_remaining - reader.remaining()
        remaining_size = size - bytes_read

        if remaining_size < 0:
            raise ValueError("Invalid Method component size")

        methods_data = reader.readBytes(remaining_size)

        total_read = start_remaining - reader.remaining()
        if total_read != size:
            raise ValueError(f"Method component size mismatch: expected {size}, got {total_read}")

        return cls(
            tag=tag,
            size=size,
            handler_count=handler_count,
            exception_handlers=exception_handlers,
            methods_data=methods_data,
            methods=[],
        )

    def linkWithDescriptor(self, descriptor_component):
        """Связать тела методов с дескрипторами, сохранив смещения заголовков."""
        reader = BinaryReader(self.methods_data)
        linked_methods = []

        for class_descriptor in descriptor_component.classes:
            if getattr(class_descriptor, "access_flags", 0) & 0x40:
                continue
            for method_descriptor in class_descriptor.methods:
                method_offset = reader.tell()
                header = self._parseMethodHeader(reader)

                bytecode_count = method_descriptor.bytecode_count
                if type(bytecode_count) is not int or bytecode_count < 0:
                    raise ValueError(
                        f"Invalid bytecode_count {bytecode_count!r} at blob offset {method_offset}"
                    )
                if bytecode_count > reader.remaining():
                    raise ValueError(
                        f"Truncated method bytecodes at blob offset {method_offset}: "
                        f"expected {bytecode_count} bytes, available {reader.remaining()}"
                    )
                bytecodes = reader.readBytes(bytecode_count)

                start_index = method_descriptor.exception_handler_index
                end_index = start_index + method_descriptor.exception_handler_count
                handlers = self.exception_handlers[start_index:end_index]

                linked_methods.append(
                    MethodInfo(
                        offset=method_offset,
                        header=header,
                        bytecodes=bytecodes,
                        exception_handlers=handlers,
                    )
                )

        self.methods = linked_methods

    @staticmethod
    def _parseMethodHeader(reader: BinaryReader):
        """Decode the 2-byte or 4-byte structural header, independently of IR support."""
        header_offset = reader.tell()
        if reader.remaining() < 1:
            raise ValueError(
                f"Truncated method header at blob offset {header_offset}: missing first byte"
            )
        first = reader.readUnsignedByte()
        flags = (first >> 4) & 0xF

        is_extended = (flags & 0x8) != 0

        if is_extended and first & 0xF:
            raise ValueError(
                f"Invalid padding in extended method header at blob offset {header_offset}"
            )

        header_size = 4 if is_extended else 2
        if reader.remaining() < header_size - 1:
            kind = "extended method" if is_extended else "method"
            raise ValueError(
                f"Truncated {kind} header at blob offset {header_offset}: "
                f"expected {header_size} bytes, available {reader.remaining() + 1}"
            )

        if is_extended:
            max_stack = reader.readUnsignedByte()
            nargs = reader.readUnsignedByte()
            max_locals = reader.readUnsignedByte()

            return ExtendedMethodHeaderInfo(
                flags=flags, max_stack=max_stack, nargs=nargs, max_locals=max_locals
            )
        max_stack = first & 0xF

        second = reader.readUnsignedByte()
        nargs = (second >> 4) & 0xF
        max_locals = second & 0xF

        return MethodHeaderInfo(
            flags=flags, max_stack=max_stack, nargs=nargs, max_locals=max_locals
        )
