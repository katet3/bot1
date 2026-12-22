from .input import operationName, stackKind


def inferReferenceTypes(source, symbols, owner):
    values, slots = {}, {}

    def join(old, new):
        if old is None:
            return new
        if new is None or old == new:
            return old
        return "java.lang.Object"

    def operandType(block, operand):
        return values.get((block, operand["name"])) if "name" in operand else None

    def put(table, key, value):
        merged = join(table.get(key), value)
        if merged is not None and table.get(key) != merged:
            table[key] = merged
            return True
        return False

    for argument in source["arguments"]:
        if stackKind(argument["declared_type"]) == "reference":
            slots[argument["slot"]] = (
                owner if argument["is_receiver"] else symbols.typeName(argument["declared_type"])
            )
    blocks = {block["id"]: block for block in source["blocks"]}
    by_offset = {block["start_offset"]: block for block in blocks.values()}
    for handler in source["handlers"]:
        block = by_offset[handler["target"]]
        put(
            values,
            (block["id"], block["parameters"][0]["name"]),
            symbols.catchType(handler["catch_type_index"]),
        )
    changed = True
    while changed:
        changed = False
        for block in source["blocks"]:
            block_id = block["id"]
            for statement in block["statements"]:
                operation, result = operationName(statement), statement.get("result")
                if (
                    operation == "store_local"
                    and stackKind(statement["semantic_type"]) == "reference"
                ):
                    changed |= put(
                        slots,
                        statement["local_index"],
                        operandType(block_id, statement["operands"][0]),
                    )
                if result is None or stackKind(result["type"]) != "reference":
                    continue
                data_type = None
                if operation == "load_local":
                    data_type = slots.get(statement["local_index"])
                elif operation == "new_object":
                    data_type = symbols.referenceClass(statement["reference"])
                elif operation in ("new_array", "array_load", "checkcast"):
                    data_type = symbols.typeName(statement["semantic_type"])
                elif operation == "load_field":
                    data_type = symbols.typeName(statement["reference"]["field_type"])
                elif operation == "call":
                    data_type = symbols.typeName(statement["reference"]["signature"]["returns"])
                elif operation in ("copy", "const"):
                    data_type = operandType(block_id, statement["operands"][0])
                changed |= put(values, (block_id, result["name"]), data_type)
        for edge in source["edges"]:
            if edge["kind"] == "EXCEPTION":
                continue
            for current_argument, param in zip(
                edge.get("arguments", ()), blocks[edge["target"]]["parameters"], strict=True
            ):
                if stackKind(param["type"]) == "reference":
                    changed |= put(
                        values,
                        (edge["target"], param["name"]),
                        operandType(edge["source"], current_argument),
                    )
    return slots, values
