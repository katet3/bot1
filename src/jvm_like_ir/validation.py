from collections import deque

from .model import Constant, LoweringError, Value, ValueType

_BINARY = {"add", "sub", "mul", "div", "rem", "and", "or", "xor", "shl", "shr", "ushr"}
_NUMERIC = {ValueType.SHORT, ValueType.INT}


def require(condition, message):
    if not condition:
        raise LoweringError(message)


def _validateOperand(value, known, block_id):
    if isinstance(value, Constant):
        if value.type is ValueType.REFERENCE:
            require(value.value is None, "Only null may be an immediate reference")
        else:
            bits = value.type.bits
            require(
                isinstance(value.value, int) and -(1 << (bits - 1)) <= value.value < (1 << (bits - 1)),
                "Integer constant is outside its signed width",
            )
    elif isinstance(value, Value):
        require(
            known.get(value.name) == value.type,
            f"B{block_id}: undefined, forward or mistyped value {value.name}",
        )
    else:
        raise LoweringError("Invalid operand")


def validate(method):
    blocks = {current_block.id: current_block for current_block in method.blocks}
    require(len(blocks) == len(method.blocks) and method.entry in blocks, "Invalid block IDs or entry")
    require(not blocks[method.entry].parameters, "Entry must have no block parameters")
    require(method.local_slot_count >= 0, "Negative local slot count")
    edges_by_block = {current_block.id: [] for current_block in method.blocks}
    for edge in method.edges:
        require(edge.source in blocks and edge.target in blocks, "Invalid edge endpoint")
        edges_by_block[edge.source].append(edge)
    occupied = set()
    for current_argument in method.arguments:
        value_type = ValueType.of(current_argument.declared_type)
        slots = set(range(current_argument.slot, current_argument.slot + value_type.slots))
        require(
            current_argument.slot >= 0
            and current_argument.slot + value_type.slots <= method.local_slot_count,
            "Argument outside local slot array",
        )
        require(not occupied & slots, "Overlapping argument slots")
        occupied.update(slots)
        require(
            not current_argument.is_receiver
            or (current_argument.slot == 0 and value_type is ValueType.REFERENCE),
            "Invalid receiver",
        )
    declared = tuple(argument.declared_type for argument in method.arguments if not argument.is_receiver)
    require(declared == method.signature.parameters, "Arguments disagree with signature")
    require(sum(argument.is_receiver for argument in method.arguments) <= 1, "Multiple receivers")
    all_names = set()
    statement_ids = set()
    starts = {current_block.start_offset: current_block.id for current_block in method.blocks}
    require(len(starts) == len(blocks), "Duplicate block start offsets")
    for handler_index, handler in enumerate(method.handlers):
        require(
            handler.start < handler.end and handler.target in starts, f"Invalid handler {handler_index}"
        )
    for block in method.blocks:
        require(
            block.source_offsets and block.start_offset == block.source_offsets[0],
            "Missing source locations",
        )
        require(
            tuple(sorted(set(block.source_offsets))) == block.source_offsets,
            "Source offsets out of order",
        )
        known = {}
        for value in block.parameters:
            require(value.name not in all_names, f"Duplicate value {value.name}")
            all_names.add(value.name)
            known[value.name] = value.type

        for statement in block.statements:
            require(statement.id not in statement_ids, f"Duplicate statement {statement.id}")
            statement_ids.add(statement.id)
            require(statement.offset in block.source_offsets, "Statement lost source offset")
            for value in statement.operands:
                _validateOperand(value, known, block.id)
            _statementTypes(statement, method.local_slot_count)
            expected_handlers = (
                tuple(
                    index
                    for index, exception_handler in enumerate(method.handlers)
                    if exception_handler.start <= statement.offset < exception_handler.end
                )
                if statement.may_throw
                else ()
            )
            require(statement.handler_indices == expected_handlers, "Invalid statement handler ordering")
            if statement.result:
                require(
                    statement.result.name not in all_names, f"Redefinition of {statement.result.name}"
                )
                all_names.add(statement.result.name)
                known[statement.result.name] = statement.result.type
        terminator = block.terminator
        require(terminator.offset in block.source_offsets, "Terminator lost source offset")
        for value in terminator.operands:
            _validateOperand(value, known, block.id)
        normal = [
            current_edge for current_edge in edges_by_block[block.id] if current_edge.kind != "EXCEPTION"
        ]
        kinds = [current_edge.kind for current_edge in normal]
        types = tuple(operand_value.type for operand_value in terminator.operands)
        if terminator.kind == "branch":
            require(sorted(kinds) == ["CONDITIONAL_FALSE", "CONDITIONAL_TRUE"], "Invalid branch edges")
            require(len(types) == 2 and types[0] == types[1], "Invalid branch operands")
            require(
                terminator.relation in ("eq", "ne", "lt", "le", "gt", "ge"), "Invalid branch relation"
            )
            require(
                types[0] is not ValueType.REFERENCE or terminator.relation in ("eq", "ne"),
                "Ordered reference comparison",
            )
        elif terminator.kind == "switch":
            require(types in ((ValueType.SHORT,), (ValueType.INT,)), "Invalid switch selector")
            require(
                kinds.count("SWITCH_DEFAULT") == 1 and set(kinds) <= {"SWITCH_CASE", "SWITCH_DEFAULT"},
                "Invalid switch edges",
            )
            keys = [
                current_edge.case_value for current_edge in normal if current_edge.kind == "SWITCH_CASE"
            ]
            require(len(keys) == len(set(keys)), "Duplicate case value")
            for key in keys:
                _validateOperand(Constant(key, types[0]), known, block.id)
        elif terminator.kind == "goto":
            require(
                not types and len(normal) == 1 and normal[0].kind in ("GOTO", "FALLTHROUGH"),
                "Invalid goto",
            )
        elif terminator.kind == "return":
            expected = (
                ()
                if method.signature.returns.kind == "void"
                else (ValueType.of(method.signature.returns),)
            )
            require(types == expected and not normal, "Invalid return type or successor")
        elif terminator.kind == "throw":
            require(types == (ValueType.REFERENCE,) and not normal, "Invalid throw")
        else:
            raise LoweringError(f"Unknown terminator {terminator.kind}")
        traps = tuple(
            index
            for index, exception_handler in enumerate(method.handlers)
            if exception_handler.start <= terminator.offset < exception_handler.end
        )
        require(
            terminator.handler_indices == (traps if terminator.kind == "throw" else ()),
            "Invalid throw handler ordering",
        )
        exception_indices = []
        for edge in edges_by_block[block.id]:
            target = blocks[edge.target]
            if edge.kind == "EXCEPTION":
                require(
                    edge.handler_index is not None and 0 <= edge.handler_index < len(method.handlers),
                    "Invalid exception edge",
                )
                handler = method.handlers[edge.handler_index]
                require(
                    handler.start <= block.start_offset < handler.end
                    and target.start_offset == handler.target,
                    "Exception edge disagrees with handler",
                )
                require(
                    not edge.arguments
                    and tuple(operand_value.type for operand_value in target.parameters)
                    == (ValueType.REFERENCE,),
                    "Exception edge must deliver one runtime exception reference",
                )
                exception_indices.append(edge.handler_index)
            else:
                for value in edge.arguments:
                    _validateOperand(value, known, block.id)
                require(
                    tuple(operand_value.type for operand_value in edge.arguments)
                    == tuple(operand_value.type for operand_value in target.parameters),
                    f"B{block.id} -> B{target.id}: invalid block arguments",
                )
        expected_indices = [
            index
            for index, exception_handler in enumerate(method.handlers)
            if exception_handler.start <= block.start_offset < exception_handler.end
        ]
        require(
            exception_indices == expected_indices, "Missing or reordered conservative exception edges"
        )
    _validateLocals(method, blocks, edges_by_block)


def _statementTypes(statement, capacity):
    types = tuple(operand_value.type for operand_value in statement.operands)
    result = statement.result.type if statement.result else None
    semantic = (
        ValueType.of(statement.semantic_type)
        if statement.semantic_type and statement.semantic_type.kind != "void"
        else None
    )
    if statement.op in ("load_local", "store_local"):
        require(statement.local_index is not None and semantic is not None, "Missing local metadata")
        require(
            0 <= statement.local_index and statement.local_index + semantic.slots <= capacity,
            "Local access out of bounds",
        )
        if statement.op == "load_local":
            require(not types and result == semantic, "Invalid local load")
        else:
            require(types == (semantic,) and result is None, "Invalid local store")
    elif statement.op in _BINARY:
        require(
            semantic in _NUMERIC and types == (semantic, semantic) and result == semantic,
            "Invalid arithmetic types",
        )
        require(
            statement.op != "ushr" or semantic is ValueType.INT,
            "Short ushr must be widened to int before shifting",
        )
    elif statement.op == "neg":
        require(semantic in _NUMERIC and types == (semantic,) and result == semantic, "Invalid negation")
    elif statement.op == "convert":
        conversions = {
            "s2b": (ValueType.SHORT, ValueType.SHORT),
            "s2i": (ValueType.SHORT, ValueType.INT),
            "i2b": (ValueType.INT, ValueType.SHORT),
            "i2s": (ValueType.INT, ValueType.SHORT),
        }
        require(statement.mode in conversions, "Unknown conversion")
        source_type, destination_type = conversions[statement.mode]
        require(types == (source_type,) and result == destination_type, "Invalid conversion types")
    elif statement.op == "checkcast":
        require(
            types == (ValueType.REFERENCE,)
            and result is ValueType.REFERENCE
            and semantic is ValueType.REFERENCE,
            "Invalid reference cast",
        )
        if statement.semantic_type.kind in ("reference", "reference[]"):
            require(
                statement.reference is not None and statement.reference.tag == 1,
                "Missing cast class reference",
            )
    elif statement.op == "compare_signed":
        require(types == (ValueType.INT, ValueType.INT) and result is ValueType.SHORT, "Invalid icmp")
    elif statement.op in ("load_field", "store_field"):
        require(
            statement.reference is not None
            and statement.reference.field_type == statement.semantic_type,
            "Missing/mismatched field reference",
        )
        require(statement.mode in ("static", "object"), "Field receiver must be explicit")
        require(
            statement.reference.tag == (5 if statement.mode == "static" else 2),
            "Incorrect field reference tag",
        )
        receiver = () if statement.mode == "static" else (ValueType.REFERENCE,)
        if statement.op == "load_field":
            require(types == receiver and result == semantic, "Invalid field load")
        else:
            require(types == receiver + (semantic,) and result is None, "Invalid field store")
    elif statement.op in ("array_load", "array_store"):
        prefix = (ValueType.REFERENCE, ValueType.SHORT)
        require(semantic is not None, "Array element type missing")
        if statement.op == "array_load":
            require(types == prefix and result == semantic, "Invalid array load")
        else:
            require(types == prefix + (semantic,) and result is None, "Invalid array store")
    elif statement.op == "array_length":
        require(types == (ValueType.REFERENCE,) and result is ValueType.SHORT, "Invalid array length")
    elif statement.op == "new_object":
        require(
            not types
            and result is ValueType.REFERENCE
            and statement.reference is not None
            and statement.reference.tag == 1,
            "Invalid object allocation",
        )
    elif statement.op == "new_array":
        require(
            types == (ValueType.SHORT,) and result is ValueType.REFERENCE, "Invalid array allocation"
        )
        require(
            statement.mode in ("boolean", "byte", "short", "int", "reference"),
            "Invalid array component type",
        )
        if statement.mode == "reference":
            require(
                statement.reference is not None and statement.reference.tag == 1,
                "Missing reference-array class",
            )
    elif statement.op == "call":
        require(
            statement.reference is not None and statement.reference.signature is not None,
            "Missing call signature",
        )
        require(
            statement.mode in ("invokevirtual", "invokespecial", "invokestatic", "invokeinterface"),
            "Invalid invocation kind",
        )
        signature = statement.reference.signature
        expected = (() if statement.mode == "invokestatic" else (ValueType.REFERENCE,)) + tuple(
            ValueType.of(value_type) for value_type in signature.parameters
        )
        output = None if signature.returns.kind == "void" else ValueType.of(signature.returns)
        require(
            types == expected and result == output and statement.semantic_type == signature.returns,
            "Invalid call operands/result",
        )
    else:
        raise LoweringError(f"Unknown statement {statement.op}")
    must_throw = statement.op in {
        "load_field",
        "store_field",
        "array_load",
        "array_store",
        "array_length",
        "new_object",
        "new_array",
        "call",
        "checkcast",
        "div",
        "rem",
    }
    require(statement.may_throw == must_throw, "Incorrect may_throw annotation")


def _store(state, index, kind):
    """Invalidate overlapping two-word locals, then write a logical value."""
    data = list(state)
    size = 2 if kind == "int" else 1
    for slot in range(index, index + size):
        if data[slot] == "int" and slot + 1 < len(data):
            data[slot + 1] = None
        if data[slot] == "tail" and slot > 0:
            data[slot - 1] = None
        data[slot] = None
    data[index] = kind
    if size == 2:
        data[index + 1] = "tail"
    return tuple(data)


def _validateLocals(method, blocks, outgoing):
    initial = (None,) * method.local_slot_count
    for argument in method.arguments:
        initial = _store(initial, argument.slot, ValueType.of(argument.declared_type).value)
    incoming = {key: None for key in blocks}
    incoming[method.entry] = initial
    queue = deque([method.entry])

    def merge(target, state):
        old = incoming[target]
        new = (
            state
            if old is None
            else tuple(
                argument_value if argument_value == block else None
                for argument_value, block in zip(old, state)
            )
        )
        if old != new:
            incoming[target] = new
            queue.append(target)

    def exceptionStates(indices, state):
        for handler_index in indices:
            handler = method.handlers[handler_index]
            target = next(block.id for block in method.blocks if block.start_offset == handler.target)
            merge(target, state)

    while queue:
        block_id = queue.popleft()
        block = blocks[block_id]
        state = incoming[block_id]
        for statement in block.statements:
            exceptionStates(statement.handler_indices, state)
            if statement.op == "store_local":
                state = _store(state, statement.local_index, statement.operands[0].type.value)
        exceptionStates(block.terminator.handler_indices, state)
        for edge in outgoing[block_id]:
            if edge.kind != "EXCEPTION":
                merge(edge.target, state)
    for block_id, block in blocks.items():
        state = incoming[block_id]

        if state is None:
            continue
        for statement in block.statements:
            if statement.op == "load_local":
                index = statement.local_index
                value_type = statement.result.type
                require(
                    state[index] == value_type.value
                    and (value_type is not ValueType.INT or state[index + 1] == "tail"),
                    f"B{block_id} @{statement.offset}: uninitialized/incompatible local[{index}]",
                )
            elif statement.op == "store_local":
                state = _store(state, statement.local_index, statement.operands[0].type.value)
