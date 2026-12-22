from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from enum import Enum

from src.jcvm_ir import Handler, Reference, Signature, Type
from src.jcvm_ir.local_slots import slotCount

REFERENCE_OPERATIONS = frozenset(
    {
        "load_field",
        "store_field",
        "array_load",
        "array_store",
        "array_length",
        "new_object",
        "new_array",
        "call",
        "checkcast",
        "instanceof",
    }
)
THROWING_ARITHMETIC = frozenset({"div", "rem"})
THROWING_OPERATIONS = REFERENCE_OPERATIONS | THROWING_ARITHMETIC


def handlersAt(handlers, offset):
    return tuple(
        index for index, handler in enumerate(handlers) if handler.start <= offset < handler.end
    )


class LoweringError(ValueError):
    """The supplied JCVM IR cannot be represented safely by this stage."""


class ValueType(str, Enum):
    SHORT = "short"
    INT = "int"
    REFERENCE = "reference"

    @property
    def bits(self) -> int | None:
        return {"short": 16, "int": 32, "reference": None}[self.value]

    @property
    def slots(self) -> int:
        return slotCount(self.value)

    @classmethod
    def of(cls, value_type: Type) -> ValueType:
        try:
            return cls(value_type.stack_kind)
        except ValueError as exc:
            raise LoweringError(f"Unsupported computation type {value_type.kind}") from exc


@dataclass(frozen=True)
class Value:
    name: str
    type: ValueType


@dataclass(frozen=True)
class Constant:
    value: int | None
    type: ValueType


Operand = Value | Constant


@dataclass(frozen=True)
class Argument:
    slot: int
    declared_type: Type
    is_receiver: bool = False


@dataclass(frozen=True)
class Statement:
    id: str
    offset: int
    op: str
    operands: tuple[Operand, ...] = ()
    result: Value | None = None
    semantic_type: Type | None = None
    local_index: int | None = None
    reference: Reference | None = None
    mode: str | None = None
    may_throw: bool = False
    handler_indices: tuple[int, ...] = ()


@dataclass(frozen=True)
class Terminator:
    offset: int
    kind: str
    operands: tuple[Operand, ...] = ()
    relation: str | None = None
    handler_indices: tuple[int, ...] = ()


@dataclass(frozen=True)
class Edge:
    source: int
    target: int
    kind: str
    arguments: tuple[Operand, ...] = ()
    case_value: int | None = None
    handler_index: int | None = None


@dataclass(frozen=True)
class Block:
    id: int
    start_offset: int
    parameters: tuple[Value, ...]
    statements: tuple[Statement, ...]
    terminator: Terminator
    source_offsets: tuple[int, ...]


@dataclass(frozen=True)
class Method:
    name: str
    entry: int
    signature: Signature
    arguments: tuple[Argument, ...]
    local_slot_count: int
    blocks: tuple[Block, ...]
    edges: tuple[Edge, ...]
    handlers: tuple[Handler, ...]
    warnings: tuple[str, ...] = ()
    schema_version: int = 1

    def toJson(self) -> str:
        return json.dumps(asdict(self), ensure_ascii=False, indent=2)

    def toText(self) -> str:
        from .text import formatMethod

        return formatMethod(self)

    def validate(self) -> None:
        from .validation import validate

        validate(self)


@dataclass(frozen=True)
class ExpandedMethod(Method):
    bytecode_size: int = 0
