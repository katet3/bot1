from dataclasses import dataclass

from .model import Handler, IRValidationError, Signature
from .resolver import ReferenceResolver


@dataclass
class MethodInput:
    """Canonical decoded input with method metadata and method-local handlers."""

    name: str
    token: int
    offset: int
    bytecodes: bytes
    instructions: list
    max_stack: int
    nargs: int
    max_locals: int
    exception_handlers: tuple[Handler, ...]
    signature: Signature
    is_static: bool


def methodsFromCap(cap_file, decode=None):
    """Связывает методы с дескрипторами и переводит смещения в координаты байткода."""
    if decode is None:
        from src.cap_decompile.model.method_info import parseBytecode

        decode = parseBytecode
    resolver = ReferenceResolver(cap_file)
    component = cap_file.method_component
    blob_base = 1 + 8 * component.handler_count
    by_offset = {
        linked_method.offset + blob_base: linked_method for linked_method in component.methods
    }
    if len(by_offset) != len(component.methods):
        raise IRValidationError("Duplicate method offsets")
    result = []
    seen = set()
    for cls in cap_file.descriptor.classes:
        interface = bool(getattr(cls, "access_flags", 0) & 0x40)
        if interface:
            tokens = sorted(method.token for method in cls.methods)
            if len(tokens) > 128 or tokens != list(range(len(tokens))):
                raise IRValidationError("Invalid interface method tokens")
        for descriptor in cls.methods:
            abstract = bool(descriptor.access_flags & 0x40)
            if abstract and (
                descriptor.bytecode_count
                or descriptor.exception_handler_count
                or descriptor.access_flags & (0x02 | 0x08 | 0x10 | 0x80)
            ):
                raise IRValidationError("Abstract methods cannot have a body or incompatible flags")
            if interface:
                if descriptor.access_flags != 0x41 or descriptor.method_offset != 0:
                    raise IRValidationError("Invalid interface method declaration")
                resolver.types_.signature(descriptor.type_offset)
                continue
            if descriptor.method_offset not in by_offset:
                raise IRValidationError(
                    f"Method offset {descriptor.method_offset} not linked; fix CAP linker"
                )
            if descriptor.method_offset in seen:
                raise IRValidationError(f"Duplicate method offset {descriptor.method_offset}")
            linked_method = by_offset[descriptor.method_offset]
            seen.add(descriptor.method_offset)
            flags = linked_method.header.flags
            if flags & ~0xC or bool(flags & 0x4) != abstract:
                raise IRValidationError(f"Unsupported method header flags: {flags:#x}")
            if len(linked_method.bytecodes) != descriptor.bytecode_count:
                raise IRValidationError("Method bytecode length differs from Descriptor")
            signature = resolver.types_.signature(descriptor.type_offset)
            static = bool(descriptor.access_flags & 0x08)
            nargs = sum(parameter_type.slots for parameter_type in signature.parameters) + (
                0 if static else 1
            )
            if nargs != linked_method.header.nargs:
                raise IRValidationError(
                    f"Method {descriptor.method_offset}: signature/header nargs mismatch"
                )
            if abstract:
                if not getattr(cls, "access_flags", 0) & 0x80:
                    raise IRValidationError("Abstract methods require an abstract class")
                continue
            start = descriptor.exception_handler_index
            stop = start + descriptor.exception_handler_count
            if not 0 <= start <= stop <= len(component.exception_handlers):
                raise IRValidationError("Invalid method exception handler slice")
            bytecode_base = descriptor.method_offset + (4 if flags == 0x8 else 2)
            handlers = tuple(
                Handler(
                    handler.start_offset - bytecode_base,
                    handler.start_offset + handler.active_length - bytecode_base,
                    handler.handler_offset - bytecode_base,
                    handler.catch_type_index,
                    bool(handler.stop_bit),
                )
                for handler in component.exception_handlers[start:stop]
            )
            name = f"{cap_file.header.package.aid.hex()}/class_{cls.this_class_ref}/method_{descriptor.method_offset}"
            result.append(
                MethodInput(
                    name,
                    descriptor.token,
                    descriptor.method_offset,
                    linked_method.bytecodes,
                    decode(linked_method.bytecodes),
                    linked_method.header.max_stack,
                    linked_method.header.nargs,
                    linked_method.header.max_locals,
                    handlers,
                    signature,
                    static,
                )
            )
    if seen != set(by_offset):
        raise IRValidationError("Unmatched linked methods")
    return result
