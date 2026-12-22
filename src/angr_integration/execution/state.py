from dataclasses import dataclass

from ..errors import LoaderError
from ..memory.schema import PRIMITIVES, isReferenceType


@dataclass(frozen=True)
class SymbolicArgument:
    name: str

    def __post_init__(self):
        if not isinstance(self.name, str) or not self.name:
            raise LoaderError("Symbolic argument must have a nonempty name")


def encodeArgument(value, data_type, dependencies):
    if data_type not in PRIMITIVES:
        raise LoaderError(f"Arguments of type {data_type} need an explicit heap/API model")
    bits = PRIMITIVES[data_type]
    claripy = dependencies.claripy
    if isinstance(value, SymbolicArgument):
        raw = claripy.BVS(value.name, bits, explicit_name=True)
    elif isinstance(value, int):
        minimum, maximum = (
            (0, 1) if data_type == "boolean" else (-(1 << (bits - 1)), (1 << (bits - 1)) - 1)
        )
        if not minimum <= value <= maximum:
            raise LoaderError(
                f"Argument {value} is outside the {data_type} range [{minimum}, {maximum}]"
            )
        raw = claripy.BVV(value & ((1 << bits) - 1), bits)
    elif isinstance(value, claripy.ast.BV):
        if value.size() != bits:
            raise LoaderError(
                f"A {data_type} argument requires a {bits}-bit bitvector, got {value.size()}"
            )
        raw = value
    else:
        raise LoaderError(f"Unsupported {data_type} argument: {type(value).__name__}")
    if bits == 32:
        normalized = raw
    elif data_type == "boolean":
        normalized = raw.zero_extend(32 - bits)
    else:
        normalized = raw.sign_extend(32 - bits)
    return dependencies.arch.SootArgument(normalized, data_type), raw


def createCallState(loaded, method_key, args=(), *, receiver=None, base_state=None):
    method = loaded.index.method(method_key)
    if method.name == "<clinit>":
        raise LoaderError("Class initializers cannot be called directly")
    if len(args) != len(method.params):
        raise LoaderError(f"{method_key} expects {len(method.params)} arguments, got {len(args)}")
    if base_state is not None and base_state.project is not loaded.project:
        raise LoaderError("base_state belongs to another angr project")
    if base_state is not None and not base_state.has_plugin("cap_heap"):
        raise LoaderError("base_state must contain a CAP heap; use createHeapState()")
    is_static = "STATIC" in method.attrs
    if is_static and receiver is not None:
        raise LoaderError("Static methods do not take a receiver")
    if not is_static:
        if receiver is None:
            raise LoaderError(f"An explicit receiver of type {method.class_name} is required")
        if base_state is None:
            raise LoaderError("Pass the base_state containing the receiver's heap")
        base_state.cap_heap.validateReference(receiver, method.class_name, nullable=False)

    loaded.readiness.require(method_key)
    names = [
        argument_value.name
        for argument_value in args
        if isinstance(argument_value, SymbolicArgument)
    ]
    if len(names) != len(set(names)):
        raise LoaderError(
            "Symbolic argument names must be unique (reuse a BV explicitly for aliasing)"
        )
    encoded, inputs = [], []
    if receiver is not None:
        encoded.append(
            loaded.dependencies.arch.SootArgument(receiver, method.class_name, is_this_ref=True)
        )
    for value, data_type in zip(args, method.params, strict=True):
        if isReferenceType(data_type):
            null_type = loaded.dependencies.arch.SootNullConstant
            raw = null_type() if value is None else value
            if not isinstance(raw, null_type):
                if base_state is None:
                    raise LoaderError(
                        "Reference arguments need the base_state containing their heap"
                    )
                base_state.cap_heap.validateReference(raw, data_type)
            argument = loaded.dependencies.arch.SootArgument(raw, data_type)
        else:
            argument, raw = encodeArgument(value, data_type, loaded.dependencies)
        encoded.append(argument)
        inputs.append(raw)
    kwargs = {} if base_state is None else {"base_state": base_state}

    state = loaded.project.factory.call_state(
        loaded.methodAddress(method_key),
        *encoded,
        ret_addr=loaded.dependencies.arch.SootAddressTerminator(),
        **kwargs,
    )
    state.globals["cap2soot.entry_key"] = method_key
    state.globals["cap2soot.inputs"] = tuple(inputs)
    return state
