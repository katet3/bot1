from collections import deque

from .input import LoweringError, operationName, stackKind, terminatorKind


def validateSource(method):
    def fail(message):
        raise LoweringError(f"{method['name']}: {message}")

    blocks = {source_block["id"]: source_block for source_block in method["blocks"]}
    if len(blocks) != len(method["blocks"]) or not blocks or method["entry"] not in blocks:
        fail("Missing entry, duplicate blocks, or empty method")
    if any(type(block_id) is not int or block_id < 0 for block_id in blocks):
        fail("Block ids must be non-negative integers")
    starts = {source_block["start_offset"] for source_block in blocks.values()}
    if len(starts) != len(blocks):
        fail("Duplicate source block offsets")
    if blocks[method["entry"]]["parameters"]:
        fail("Method entry stack must be empty")
    nlocals = method["local_slot_count"]
    if type(nlocals) is not int or nlocals < 0:
        fail("Invalid local_slot_count")
    handlers = method["handlers"]
    handler_blocks = {}
    for index, handler in enumerate(handlers):
        if not (0 <= handler["start"] < handler["end"]) or handler["target"] not in starts:
            fail("Invalid handler interval or target")
        target = next(
            source_block
            for source_block in blocks.values()
            if source_block["start_offset"] == handler["target"]
        )
        if len(target["parameters"]) != 1 or stackKind(target["parameters"][0]["type"]) != "reference":
            fail("Handler needs a single reference parameter")
        handler_blocks[index] = target["id"]

    def annotations(operation):
        indices = operation.get("handler_indices", [])
        if list(indices) != sorted(set(indices)):
            fail("Handler annotations must preserve table order, without duplicates")
        for index in indices:
            if type(index) is not int or not 0 <= index < len(handlers):
                fail("Unknown handler index")
            exception_handler = handlers[index]
            if not exception_handler["start"] <= operation["offset"] < exception_handler["end"]:
                fail("Handler annotation outside protected interval")
        throws = operation.get("may_throw", False) or (
            "kind" in operation and terminatorKind(operation) == "throw"
        )
        if throws:
            expected = [
                position_index
                for position_index, exception_handler in enumerate(handlers)
                if exception_handler["start"] <= operation["offset"] < exception_handler["end"]
            ]
            if list(indices) != expected:
                fail("Throwing operation is missing an applicable handler annotation")

    def operandKind(operand, defined):
        result = stackKind(operand["type"])
        if result == "void":
            fail("Void operand")
        if "name" in operand:
            if defined.get(operand["name"]) != result:
                fail(f"Undefined, mistyped or cross-block value: {operand['name']}")
        elif "value" not in operand:
            fail("Operand needs name or value")
        return result

    normal = {block_id: [] for block_id in blocks}
    exceptional = set()
    for edge in method["edges"]:
        if edge["source"] not in blocks or edge["target"] not in blocks:
            fail("Dangling edge")
        if edge["kind"] == "EXCEPTION":
            index = edge.get("handler_index")
            if (
                index not in handler_blocks
                or handler_blocks[index] != edge["target"]
                or edge.get("arguments")
            ):
                fail("Malformed exceptional edge")
            exceptional.add((edge["source"], index))
        else:
            normal[edge["source"]].append(edge)
    for block_id, block in blocks.items():
        defined = {}
        for param in block["parameters"]:
            if param["name"] in defined:
                fail("Duplicate block parameter")
            defined[param["name"]] = stackKind(param["type"])
        statement_ids = set()
        for statement in block["statements"]:
            if statement["id"] in statement_ids:
                fail("Duplicate statement id within block")
            statement_ids.add(statement["id"])
            for operand in statement.get("operands", []):
                operandKind(operand, defined)
            operation = operationName(statement)
            requires_throw_flag = operation in (
                "load_field",
                "store_field",
                "array_load",
                "array_store",
                "array_length",
                "new_object",
                "new_array",
                "call",
                "div",
                "rem",
            ) or (operation == "binary" and statement.get("mode") in ("div", "rem"))
            if requires_throw_flag and not statement.get("may_throw", False):
                fail(f"{operation} must be marked may_throw; exception semantics cannot be dropped")
            annotations(statement)
            if statement.get("may_throw"):
                for index in statement.get("handler_indices", []):
                    if (block_id, index) not in exceptional:
                        fail("Missing exception edge for throwing statement")
            result = statement.get("result")
            if result is not None:
                if result["name"] in defined:
                    fail("A value is defined twice")
                defined[result["name"]] = stackKind(result["type"])
        terminator = block["terminator"]
        for operand in terminator.get("operands", []):
            operandKind(operand, defined)
        annotations(terminator)
        if terminatorKind(terminator) == "throw":
            for index in terminator.get("handler_indices", []):
                if (block_id, index) not in exceptional:
                    fail("Missing exception edge for throw")
        for edge in normal[block_id]:
            arguments, parameters = edge.get("arguments", []), blocks[edge["target"]]["parameters"]
            if len(arguments) != len(parameters):
                fail("Edge argument count mismatch")
            for current_argument, param in zip(arguments, parameters):
                if operandKind(current_argument, defined) != stackKind(param["type"]):
                    fail("Edge argument type mismatch")

    initial = [None] * nlocals
    receivers = [
        argument_descriptor
        for argument_descriptor in method["arguments"]
        if argument_descriptor["is_receiver"]
    ]
    if (
        len(receivers) > 1
        or receivers
        and (receivers[0]["slot"] != 0 or method["arguments"][0] != receivers[0])
    ):
        fail("Invalid receiver placement")
    expected_args = method["signature"]["parameters"]
    actual_args = [
        argument_descriptor["declared_type"]
        for argument_descriptor in method["arguments"]
        if not argument_descriptor["is_receiver"]
    ]
    if actual_args != expected_args:
        fail("Arguments disagree with signature")
    next_slot = 0
    for argument in method["arguments"]:
        stack_kind = stackKind(argument["declared_type"])
        width = 2 if stack_kind == "int" else 1
        slot = argument["slot"]
        if (
            slot != next_slot
            or slot + width > nlocals
            or stack_kind == "void"
            or argument["is_receiver"]
            and stack_kind != "reference"
        ):
            fail("Invalid argument slot layout")
        initial[slot] = stack_kind
        if width == 2:
            initial[slot + 1] = "tail"
        next_slot += width

    def overwrite(state, slot, stack_kind):
        width = 2 if stack_kind == "int" else 1
        if type(slot) is not int or slot < 0 or slot + width > nlocals:
            fail(f"Local slot {slot} out of bounds")
        for index in range(slot, slot + width):
            if state[index] == "tail" and index:
                state[index - 1] = None
            if state[index] == "int" and index + 1 < nlocals:
                state[index + 1] = None
            state[index] = None
        state[slot] = stack_kind
        if width == 2:
            state[slot + 1] = "tail"

    entries = {method["entry"]: tuple(initial)}
    queue = deque([method["entry"]])

    def propagate(target, state):
        state = tuple(state)
        if target in entries:
            state = tuple(
                argument_value if argument_value == current_block else None
                for argument_value, current_block in zip(entries[target], state)
            )
        if entries.get(target) != state:
            entries[target] = state
            queue.append(target)

    while queue:
        block_id = queue.popleft()
        state = list(entries[block_id])
        block = blocks[block_id]
        for statement in block["statements"]:
            if statement.get("may_throw"):
                for index in statement.get("handler_indices", []):
                    propagate(handler_blocks[index], state)
            operation = operationName(statement)
            if operation == "load_local":
                index, stack_kind = statement["local_index"], stackKind(statement["result"]["type"])
                if (
                    type(index) is not int
                    or not 0 <= index < nlocals
                    or state[index] != stack_kind
                    or (stack_kind == "int" and (index + 1 >= nlocals or state[index + 1] != "tail"))
                ):
                    fail(f"B{block_id} @{statement['offset']}: uninitialized or mistyped local {index}")
            elif operation == "store_local":
                stack_kind = stackKind(statement["semantic_type"])
                if (
                    len(statement["operands"]) != 1
                    or stackKind(statement["operands"][0]["type"]) != stack_kind
                ):
                    fail("Local store type mismatch")
                overwrite(state, statement["local_index"], stack_kind)
        if terminatorKind(block["terminator"]) == "throw":
            for index in block["terminator"].get("handler_indices", []):
                propagate(handler_blocks[index], state)
        for edge in normal[block_id]:
            propagate(edge["target"], state)
