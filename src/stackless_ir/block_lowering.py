from collections import Counter

from src.jcvm_ir import INT, REF, SHORT, IRValidationError, Op
from src.jcvm_ir.stack import applyStackOperation

from .model import (
    REFERENCE_OPERATIONS,
    THROWING_OPERATIONS,
    Block,
    Constant,
    LoweringError,
    Statement,
    Terminator,
    Value,
    ValueType,
    handlersAt,
)


class BlockLowering:
    """Убирает стек одного блока и сохраняет смещения исходных инструкций."""

    def __init__(self, block, parameters, handlers, has_receiver):
        self.block_ = block
        self.parameters_ = parameters
        self.handlers_ = handlers
        self.has_receiver_ = has_receiver
        self.stack_ = list(parameters)
        self.statements_ = []

    def build(self, edges, blocks):
        block = self.block_
        if not block.operations:
            raise LoweringError(f"Empty block B{block.id}")
        normal = [edge for edge in edges if edge.kind != "EXCEPTION"]
        terminator = None
        for operation in block.operations:
            if terminator is not None:
                raise LoweringError(f"Instructions after terminator in B{block.id}")
            if operation.op == Op.STACK:
                self.rearrange(operation)
                continue
            values = self.popOperands(operation)
            if operation.op in (Op.BRANCH, Op.GOTO, Op.SWITCH, Op.RETURN, Op.THROW):
                terminator = self.terminator(operation, values)
                self._checkTargets(operation, normal, blocks)
            else:
                value = self.lower(operation, values)
                if value is not None:
                    self.push(operation, value)
        if terminator is None:
            if len(normal) != 1 or normal[0].kind != "FALLTHROUGH":
                raise LoweringError(f"B{block.id}: expected one fallthrough edge")
            terminator = Terminator(block.operations[-1].offset, "goto")
        result = Block(
            block.id,
            block.start,
            self.parameters_,
            tuple(self.statements_),
            terminator,
            tuple(item.offset for item in block.operations),
        )
        return result, tuple(self.stack_)

    def rearrange(self, operation):
        try:
            applyStackOperation(self.stack_, operation, lambda value: value.type.slots)
        except IRValidationError as error:
            raise LoweringError(str(error)) from error

    def popOperands(self, operation):
        count = len(operation.pops)
        if not count:
            return []
        values = self.stack_[-count:]
        if tuple(value.type for value in values) != tuple(
            ValueType.of(kind) for kind in operation.pops
        ):
            raise LoweringError(
                f"B{self.block_.id} @{operation.offset}: invalid stack operands for {operation.op}"
            )
        del self.stack_[-count:]
        return values

    def push(self, operation, value):
        if len(operation.pushes) != 1 or value.type != ValueType.of(operation.pushes[0]):
            raise LoweringError(f"@{operation.offset}: invalid result type for {operation.op}")
        self.stack_.append(value)

    def emit(self, name, operation, operands=(), result_type=None, **metadata):
        identifier = f"b{self.block_.id}_{len(self.statements_)}"
        result = Value("%" + identifier, result_type) if result_type else None
        throwing = name in THROWING_OPERATIONS
        self.statements_.append(
            Statement(
                identifier,
                operation.offset,
                name,
                tuple(operands),
                result,
                may_throw=throwing,
                handler_indices=handlersAt(self.handlers_, operation.offset) if throwing else (),
                **metadata,
            )
        )
        return result

    def lower(self, operation, values):
        match operation.op:
            case Op.NOP:
                return None
            case Op.CONST:
                return Constant(operation.args[0], ValueType.of(operation.value_type))
            case Op.LOAD | Op.STORE | Op.INCREMENT:
                return self.local(operation, values)
            case Op.BINARY | Op.UNARY:
                return self.arithmetic(operation, values)
            case Op.CONVERT:
                mode = operation.args[0]
                if mode not in ("s2b", "s2i", "i2b", "i2s"):
                    raise LoweringError(f"Unsupported conversion {mode}")
                return self.emit(
                    "convert",
                    operation,
                    values,
                    ValueType.of(operation.pushes[0]),
                    semantic_type=operation.value_type,
                    mode=mode,
                )
            case Op.COMPARE:
                return self.emit(
                    "compare_signed", operation, values, ValueType.SHORT, semantic_type=SHORT
                )
            case _ if operation.op in REFERENCE_OPERATIONS:
                return self.referenceOperation(operation, values)
            case _:
                raise LoweringError(f"Unsupported JCVM IR operation {operation.op}")

    def local(self, operation, values):
        index = operation.args[0]
        kind = operation.value_type
        value_type = ValueType.of(kind)
        if operation.op != Op.STORE:
            previous = self.emit(
                "load_local",
                operation,
                result_type=value_type,
                local_index=index,
                semantic_type=kind,
            )
            if operation.op == Op.LOAD:
                return previous
            increment = Constant(operation.args[1], value_type)
            updated = self.emit(
                "add", operation, (previous, increment), value_type, semantic_type=kind
            )
            values = (updated,)
        return self.emit("store_local", operation, values, local_index=index, semantic_type=kind)

    def arithmetic(self, operation, values):
        name = operation.args[0]
        if name == "ushr" and operation.value_type.kind == "short":
            widened = tuple(
                self.emit(
                    "convert", operation, (operand,), ValueType.INT, semantic_type=INT, mode="s2i"
                )
                for operand in values
            )
            shifted = self.emit(name, operation, widened, ValueType.INT, semantic_type=INT)
            return self.emit(
                "convert", operation, (shifted,), ValueType.SHORT, semantic_type=SHORT, mode="i2s"
            )
        return self.emit(
            name,
            operation,
            values,
            ValueType.of(operation.value_type),
            semantic_type=operation.value_type,
        )

    def referenceOperation(self, operation, values):
        mode = None
        if operation.op in (Op.FIELD_LOAD, Op.FIELD_STORE):
            mode = operation.args[0]
            if mode == "this":
                if not self.has_receiver_:
                    raise LoweringError("Implicit this used in a static method")
                receiver = self.emit(
                    "load_local",
                    operation,
                    result_type=ValueType.REFERENCE,
                    local_index=0,
                    semantic_type=REF,
                )
                values.insert(0, receiver)
                mode = "object"
            if mode not in ("object", "static"):
                raise LoweringError(f"Invalid field access mode {mode}")
        elif operation.op == Op.CALL:
            mode = operation.args[0]
        elif operation.op == Op.NEW_ARRAY:
            mode = operation.args[0] if operation.args else "reference"
        result_type = ValueType.of(operation.pushes[0]) if operation.pushes else None
        return self.emit(
            operation.op.value,
            operation,
            values,
            result_type,
            semantic_type=operation.value_type,
            reference=operation.reference,
            mode=mode,
        )

    def terminator(self, operation, values):
        relation = None
        if operation.op == Op.BRANCH:
            relation, mode = operation.args
            if mode == "zero":
                values.append(Constant(0, ValueType.SHORT))
            elif mode == "null":
                values.append(Constant(None, ValueType.REFERENCE))
            elif mode != "pair":
                raise LoweringError(f"Invalid branch mode {mode}")
        handlers = handlersAt(self.handlers_, operation.offset) if operation.op == Op.THROW else ()
        return Terminator(operation.offset, operation.op.value, tuple(values), relation, handlers)

    @staticmethod
    def _checkTargets(operation, edges, by_id):
        expected = []
        if operation.op == Op.BRANCH:
            true_edges = [edge for edge in edges if edge.kind == "CONDITIONAL_TRUE"]
            false_edges = [edge for edge in edges if edge.kind == "CONDITIONAL_FALSE"]
            if len(edges) != 2 or len(true_edges) != 1 or len(false_edges) != 1:
                raise LoweringError("A branch must have true and false edges")
            if by_id[true_edges[0].target].start != operation.targets[0]:
                raise LoweringError("Conditional target differs from its edge")
            return
        if operation.op == Op.GOTO:
            expected = [("GOTO", operation.targets[0], None)]
        elif operation.op == Op.SWITCH:
            expected = [("SWITCH_DEFAULT", operation.targets[0], None)]
            expected += [("SWITCH_CASE", target, value) for value, target in operation.cases]
        actual = [(edge.kind, by_id[edge.target].start, edge.case_value) for edge in edges]
        if Counter(expected) != Counter(actual):
            raise LoweringError(f"@{operation.offset}: edges disagree with {operation.op.value}")
