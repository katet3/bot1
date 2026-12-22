from __future__ import annotations

import json
from dataclasses import asdict, dataclass

NUMERIC = frozenset({"byte", "short", "boolean", "int"})


@dataclass(frozen=True)
class Local:
    name: str
    type: str


@dataclass(frozen=True)
class Value:
    kind: str
    type: str
    name: str | None = None
    value: int | None = None
    index: int | None = None


@dataclass(frozen=True)
class MethodRef:
    key: str
    owner: str
    name: str
    params: tuple[str, ...]
    returns: str
    is_static: bool
    resolved: bool = True

    @property
    def signature(self):
        return f"<{self.owner}: {self.returns} {self.name}({','.join(self.params)})>"


@dataclass(frozen=True)
class FieldRef:
    key: str
    owner: str
    name: str
    type: str
    is_static: bool
    resolved: bool = True

    @property
    def signature(self):
        return f"<{self.owner}: {self.type} {self.name}>"


@dataclass(frozen=True)
class Expr:
    kind: str
    type: str
    operands: tuple[Value, ...] = ()
    operator: str | None = None
    method: MethodRef | None = None
    field: FieldRef | None = None
    mode: str | None = None


@dataclass(frozen=True, kw_only=True)
class InstanceOfExpr(Expr):
    check_type: str


@dataclass(frozen=True)
class Unit:
    label: int
    kind: str
    offset: int | None
    source_block: int | None
    source_statement: str | None = None
    left: Value | Expr | None = None
    right: Value | Expr | None = None
    target: int | None = None
    cases: tuple[tuple[int, int], ...] = ()
    default_target: int | None = None
    handlers: tuple[int, ...] = ()


@dataclass(frozen=True)
class Block:
    index: int
    label: int
    unit_labels: tuple[int, ...]
    successors: tuple[int, ...]
    exceptional_successors: tuple[int, ...]


@dataclass(frozen=True)
class Trap:
    begin: int
    end: int
    handler: int
    exception_type: str
    priority: int
    stop_bit: bool


@dataclass(frozen=True)
class Method:
    source_name: str
    symbol: MethodRef
    locals: tuple[Local, ...]
    units: tuple[Unit, ...]
    blocks: tuple[Block, ...]
    traps: tuple[Trap, ...]
    source_map: tuple[tuple[int, tuple[int, ...]], ...]
    warnings: tuple[str, ...] = ()
    required_backend_features: tuple[str, ...] = ()
    schema: str = "cap2soot.soot_ir.method/1"

    def toJson(self, **kwargs):
        return json.dumps(asdict(self), ensure_ascii=False, indent=2, **kwargs)

    def toText(self):
        from .text import methodText

        return methodText(self)

    def validate(self):
        from .validation import validate

        validate(self)


@dataclass(frozen=True)
class Program:
    methods: tuple[Method, ...]
    unresolved_symbols: tuple[str, ...]
    schema: str = "cap2soot.soot_ir.program/1"

    def toJson(self, **kwargs):
        return json.dumps(asdict(self), ensure_ascii=False, indent=2, **kwargs)

    def requireResolvedSymbols(self):
        if self.unresolved_symbols:
            raise ValueError("Symbol bindings required: " + ", ".join(self.unresolved_symbols))
