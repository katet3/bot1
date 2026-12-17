from __future__ import annotations

from src.jcvm_ir import Op, Type

from .model import (
    Argument,
    Block,
    Constant,
    Edge,
    LoweringError,
    Method,
    Statement,
    Terminator,
    Value,
    ValueType,
)

_ENDS = {Op.BRANCH, Op.GOTO, Op.SWITCH, Op.RETURN, Op.THROW}
_THROWS = {
    Op.FIELD_LOAD,
    Op.FIELD_STORE,
    Op.ARRAY_LOAD,
    Op.ARRAY_STORE,
    Op.ARRAY_LENGTH,
    Op.NEW,
    Op.NEW_ARRAY,
    Op.CALL,
    Op.CHECKCAST,
}


class JVMLikeIRBuilder:
    def build(self, source) -> Method:
        if source.signature is None:
            raise LoweringError("Method signature is required; use methodsFromCap()")
        if not source.blocks or source.entry is None:
            raise LoweringError("Empty method body is unsupported")
        blocks = {current_block.id: current_block for current_block in source.blocks}
        if len(blocks) != len(source.blocks) or source.entry not in blocks:
            raise LoweringError("Invalid or duplicate block IDs")
        if any(
            current_block.input_stack is None or current_block.output_stack is None
            for current_block in source.blocks
        ):
            raise LoweringError("Unverified/unreachable block: stack types are required for every block")
        if blocks[source.entry].input_stack:
            raise LoweringError("The method entry stack must be empty")
        capacity = source.nargs + source.max_locals
        arguments = self._arguments(source)
        parameters = {
            current_block.id: tuple(
                Value(f"%b{current_block.id}_p{index}", ValueType(kind))
                for index, kind in enumerate(current_block.input_stack)
            )
            for current_block in source.blocks
        }
        outgoing = {current_block.id: [] for current_block in source.blocks}
        for edge in source.edges:
            if edge.source not in blocks or edge.target not in blocks:
                raise LoweringError("Unknown edge endpoint")
            outgoing[edge.source].append(edge)
        output_blocks = []
        output_edges = []
        for block in source.blocks:
            lowered, remaining = self._block(block, parameters[block.id], source, arguments)
            output_blocks.append(lowered)
            expected = tuple(block.output_stack)
            if tuple(stack_value.type.value for stack_value in remaining) != expected:
                raise LoweringError(f"B{block.id}: output stack disagrees with jcvm_ir")
            for edge in outgoing[block.id]:
                values = () if edge.kind == "EXCEPTION" else tuple(remaining)
                output_edges.append(
                    Edge(
                        edge.source, edge.target, edge.kind, values, edge.case_value, edge.handler_index
                    )
                )
        result = Method(
            source.name,
            source.entry,
            source.signature,
            arguments,
            capacity,
            tuple(output_blocks),
            tuple(output_edges),
            tuple(source.handlers),
            tuple(source.warnings),
        )
        result.validate()
        return result

    @staticmethod
    def _arguments(source):
        words = sum(parameter_type.slots for parameter_type in source.signature.parameters)
        receiver_words = source.nargs - words
        if receiver_words not in (0, 1):
            raise LoweringError("Signature and nargs disagree about the receiver")
        args = [Argument(0, Type("reference"), True)] if receiver_words else []
        slot = receiver_words
        for value_type in source.signature.parameters:
            if value_type.kind == "void":
                raise LoweringError("Void parameter")
            args.append(Argument(slot, value_type))
            slot += value_type.slots
        return tuple(args)

    def _block(self, block, parameters, method, arguments):
        if not block.operations:
            raise LoweringError(f"Empty block B{block.id}")
        stack = list(parameters)
        statements = []
        terminator = None
        serial = 0
        normal_edges = [
            edge for edge in method.edges if edge.source == block.id and edge.kind != "EXCEPTION"
        ]
        by_id = {current_block.id: current_block for current_block in method.blocks}
        receiver = next((argument for argument in arguments if argument.is_receiver), None)

        def traps(offset):
            return tuple(
                index
                for index, handler in enumerate(method.handlers)
                if handler.start <= offset < handler.end
            )

        def emit(current_operation, source_op, operands=(), result_type=None, **kwargs):
            nonlocal serial
            statement_id = f"b{block.id}_{serial}"
            serial += 1
            value = Value("%" + statement_id, result_type) if result_type else None
            throwing = kwargs.get("may_throw", False)
            statements.append(
                Statement(
                    statement_id,
                    source_op.offset,
                    current_operation,
                    tuple(operands),
                    value,
                    handler_indices=traps(source_op.offset) if throwing else (),
                    **kwargs,
                )
            )
            return value

        def popTypes(current_operation):
            pop_count = len(current_operation.pops)
            values = stack[-pop_count:] if pop_count else []
            if len(stack) < pop_count or tuple(item_value.type for item_value in values) != tuple(
                ValueType.of(parameter_type) for parameter_type in current_operation.pops
            ):
                raise LoweringError(
                    f"B{block.id} @{current_operation.offset}: invalid stack operands for {current_operation.op}"
                )
            if pop_count:
                del stack[-pop_count:]
            return values

        def push(current_operation, value):
            if len(current_operation.pushes) != 1 or value.type != ValueType.of(
                current_operation.pushes[0]
            ):
                raise LoweringError(
                    f"@{current_operation.offset}: invalid result type for {current_operation.op}"
                )
            stack.append(value)

        for current_operation in block.operations:
            if terminator is not None:
                raise LoweringError(f"Instructions after terminator in B{block.id}")
            if current_operation.op == Op.STACK:
                name = current_operation.args[0]
                if name not in ("dup", "dup2", "pop", "pop2"):
                    raise LoweringError(f"Unsupported stack operation {name}")
                count = 2 if name.endswith("2") else 1
                values = []
                words = 0
                while stack and words < count:
                    stack_value = stack.pop()
                    values.insert(0, stack_value)
                    words += stack_value.type.slots
                if words != count:
                    raise LoweringError(
                        f"@{current_operation.offset}: stack manipulation splits an int or underflows"
                    )
                if name.startswith("dup"):
                    stack.extend(values + values)
                continue
            values = popTypes(current_operation)
            if current_operation.op == Op.NOP:
                continue
            if current_operation.op == Op.CONST:
                value = Constant(current_operation.args[0], ValueType.of(current_operation.value_type))
                push(current_operation, value)
            elif current_operation.op == Op.LOAD:
                value = emit(
                    "load_local",
                    current_operation,
                    result_type=ValueType.of(current_operation.value_type),
                    local_index=current_operation.args[0],
                    semantic_type=current_operation.value_type,
                )
                push(current_operation, value)
            elif current_operation.op == Op.STORE:
                emit(
                    "store_local",
                    current_operation,
                    values,
                    local_index=current_operation.args[0],
                    semantic_type=current_operation.value_type,
                )
            elif current_operation.op == Op.INCREMENT:
                value_type = ValueType.of(current_operation.value_type)
                previous = emit(
                    "load_local",
                    current_operation,
                    result_type=value_type,
                    local_index=current_operation.args[0],
                    semantic_type=current_operation.value_type,
                )
                updated = emit(
                    "add",
                    current_operation,
                    (previous, Constant(current_operation.args[1], value_type)),
                    result_type=value_type,
                    semantic_type=current_operation.value_type,
                )
                emit(
                    "store_local",
                    current_operation,
                    (updated,),
                    local_index=current_operation.args[0],
                    semantic_type=current_operation.value_type,
                )
            elif (
                current_operation.op == Op.BINARY
                and current_operation.args[0] == "ushr"
                and current_operation.value_type.kind == "short"
            ):
                left = emit(
                    "convert",
                    current_operation,
                    (values[0],),
                    result_type=ValueType.INT,
                    semantic_type=Type("int"),
                    mode="s2i",
                )
                right = emit(
                    "convert",
                    current_operation,
                    (values[1],),
                    result_type=ValueType.INT,
                    semantic_type=Type("int"),
                    mode="s2i",
                )
                shifted = emit(
                    "ushr",
                    current_operation,
                    (left, right),
                    result_type=ValueType.INT,
                    semantic_type=Type("int"),
                )
                value = emit(
                    "convert",
                    current_operation,
                    (shifted,),
                    result_type=ValueType.SHORT,
                    semantic_type=Type("short"),
                    mode="i2s",
                )
                push(current_operation, value)
            elif current_operation.op in (Op.BINARY, Op.UNARY):
                value = emit(
                    current_operation.args[0],
                    current_operation,
                    values,
                    result_type=ValueType.of(current_operation.value_type),
                    semantic_type=current_operation.value_type,
                    may_throw=current_operation.op == Op.BINARY
                    and current_operation.args[0] in ("div", "rem"),
                )
                push(current_operation, value)
            elif current_operation.op == Op.CONVERT:
                mode = current_operation.args[0]
                if mode not in ("s2b", "s2i", "i2b", "i2s"):
                    raise LoweringError(f"Unsupported conversion {mode}")
                value = emit(
                    "convert",
                    current_operation,
                    values,
                    result_type=ValueType.of(current_operation.pushes[0]),
                    semantic_type=current_operation.value_type,
                    mode=mode,
                )
                push(current_operation, value)
            elif current_operation.op == Op.COMPARE:
                value = emit(
                    "compare_signed",
                    current_operation,
                    values,
                    result_type=ValueType.SHORT,
                    semantic_type=Type("short"),
                )
                push(current_operation, value)
            elif current_operation.op in _THROWS:
                operands = list(values)
                mode = None
                if current_operation.op in (Op.FIELD_LOAD, Op.FIELD_STORE):
                    mode = current_operation.args[0]
                    if mode == "this":
                        if receiver is None:
                            raise LoweringError("Implicit this used in a static method")
                        instance = emit(
                            "load_local",
                            current_operation,
                            result_type=ValueType.REFERENCE,
                            local_index=0,
                            semantic_type=Type("reference"),
                        )
                        operands.insert(0, instance)
                        mode = "object"
                    if mode not in ("object", "static"):
                        raise LoweringError(f"Invalid field access mode {mode}")
                elif current_operation.op == Op.CALL:
                    mode = current_operation.args[0]
                elif current_operation.op == Op.NEW_ARRAY:
                    mode = current_operation.args[0] if current_operation.args else "reference"
                result_type = (
                    ValueType.of(current_operation.pushes[0]) if current_operation.pushes else None
                )
                value = emit(
                    current_operation.op.value,
                    current_operation,
                    operands,
                    result_type=result_type,
                    semantic_type=current_operation.value_type,
                    reference=current_operation.reference,
                    mode=mode,
                    may_throw=True,
                )
                if value:
                    push(current_operation, value)
            elif current_operation.op in _ENDS:
                relation = None
                kind = current_operation.op.value
                if current_operation.op == Op.BRANCH:
                    relation, mode = current_operation.args
                    if mode in ("zero", "null"):
                        values.append(
                            Constant(
                                None if mode == "null" else 0,
                                ValueType.REFERENCE if mode == "null" else ValueType.SHORT,
                            )
                        )
                    elif mode != "pair":
                        raise LoweringError(f"Invalid branch mode {mode}")
                terminator = Terminator(
                    current_operation.offset,
                    kind,
                    tuple(values),
                    relation,
                    traps(current_operation.offset) if current_operation.op == Op.THROW else (),
                )
                self._checkTargets(current_operation, normal_edges, by_id)
            else:
                raise LoweringError(f"Unsupported JCVM IR operation {current_operation.op}")
        if terminator is None:
            if len(normal_edges) != 1 or normal_edges[0].kind != "FALLTHROUGH":
                raise LoweringError(f"B{block.id}: expected one fallthrough edge")
            terminator = Terminator(block.operations[-1].offset, "goto")
        return Block(
            block.id,
            block.start,
            parameters,
            tuple(statements),
            terminator,
            tuple(operation.offset for operation in block.operations),
        ), tuple(stack)

    @staticmethod
    def _checkTargets(operation, edges, by_id):
        from collections import Counter

        expected = []
        if operation.op == Op.BRANCH:
            true = [edge for edge in edges if edge.kind == "CONDITIONAL_TRUE"]
            false = [edge for edge in edges if edge.kind == "CONDITIONAL_FALSE"]
            if len(edges) != 2 or len(true) != 1 or len(false) != 1:
                raise LoweringError("A branch must have true and false edges")
            if by_id[true[0].target].start != operation.targets[0]:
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
