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
    """Join linked methods with Descriptor metadata for the typed pipeline.

    CAPFile.toModel delegates here; both entry points return MethodInput objects.
    Supports the supplied linker's blob-relative MethodInfo.offset convention.
    The typed pipeline accepts only ordinary concrete headers. Structural decoding
    of extended headers by the CAP linker does not enable their lowering here.
    """
    if decode is None:
        from src.cap_decompile.model.method_info import parseBytecode

        decode = parseBytecode
    resolver = ReferenceResolver(cap_file)
    component = cap_file.method_component
    blob_base = 1 + 8 * component.handler_count
    by_offset = {linked_method.offset + blob_base: linked_method for linked_method in component.methods}
    if len(by_offset) != len(component.methods):
        raise IRValidationError("Duplicate method offsets")
    result = []
    seen = set()
    for cls in cap_file.descriptor.classes:
        for descriptor in cls.methods:
            if descriptor.access_flags & 0x40:
                raise IRValidationError("Abstract methods require upstream linker support")
            if descriptor.method_offset not in by_offset:
                raise IRValidationError(
                    f"Method offset {descriptor.method_offset} not linked; fix CAP linker"
                )
            linked_method = by_offset[descriptor.method_offset]
            seen.add(descriptor.method_offset)
            if linked_method.header.flags:
                raise IRValidationError(
                    "Only ordinary concrete method headers are supported by this adapter"
                )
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
            start = descriptor.exception_handler_index
            stop = start + descriptor.exception_handler_count
            if not 0 <= start <= stop <= len(component.exception_handlers):
                raise IRValidationError("Invalid method exception handler slice")
            bytecode_base = descriptor.method_offset + 2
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
