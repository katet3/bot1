from .model import Constant


def operand(value):
    if isinstance(value, Constant):
        return "null" if value.value is None else str(value.value)
    return value.name


def reference(reference_info):
    if reference_info is None:
        return ""
    if reference_info.external:
        target = f"{reference_info.package_aid}/class_token_{reference_info.class_token}"
        if reference_info.member_token is not None:
            target += f"/token_{reference_info.member_token}"
    else:
        target = reference_info.package_aid
        if reference_info.class_offset is not None:
            target += f"/class_{reference_info.class_offset}"
        if reference_info.internal_offset is not None:
            target += f"/offset_{reference_info.internal_offset}"
        if reference_info.member_token is not None:
            target += f"/token_{reference_info.member_token}"
    return f"cp#{reference_info.cp_index}[{target}]"


def formatStatement(statement):
    values = ", ".join(operand(operand_value) for operand_value in statement.operands)
    prefix = f"{statement.result.name}:{statement.result.type.value} = " if statement.result else ""
    value_type = f"<{statement.semantic_type.kind}>" if statement.semantic_type else ""
    if statement.op == "load_local":
        body = f"local[{statement.local_index}]"
    elif statement.op == "store_local":
        body = f"local[{statement.local_index}] = {values}"
    else:
        reference_info = reference(statement.reference)
        extras = ", ".join(part for part in (values, reference_info) if part)
        mode = f".{statement.mode}" if statement.mode else ""
        body = f"{statement.op}{mode}{value_type}({extras})"
    traps = f" handlers={statement.handler_indices}" if statement.handler_indices else ""
    return f"{prefix}{body}{traps}"


def formatMethod(method):
    params = ", ".join(
        f"local[{argument.slot}]:{argument.declared_type.kind}"
        + (" this" if argument.is_receiver else "")
        for argument in method.arguments
    )
    lines = [
        f"method {method.name} ({params}) -> {method.signature.returns.kind}",
        f"local_slots={method.local_slot_count}",
    ]
    outgoing = {current_block.id: [] for current_block in method.blocks}
    for edge in method.edges:
        outgoing[edge.source].append(edge)
    for block in method.blocks:
        params = ", ".join(
            f"{operand_value.name}:{operand_value.type.value}" for operand_value in block.parameters
        )
        lines.append(f"B{block.id}({params}) @{block.start_offset}:")
        for statement in block.statements:
            lines.append(f"  @{statement.offset} {formatStatement(statement)}")
        terminator = block.terminator
        args = ", ".join(operand(operand_value) for operand_value in terminator.operands)
        relation = f".{terminator.relation}" if terminator.relation else ""
        lines.append(f"  @{terminator.offset} {terminator.kind}{relation}({args})")
        for edge in outgoing[block.id]:
            values = ", ".join(operand(operand_value) for operand_value in edge.arguments)
            label = edge.kind
            if edge.kind == "SWITCH_CASE":
                label += f" {edge.case_value}"
            if edge.kind == "EXCEPTION":
                label += f" handler={edge.handler_index} argument=@exception"
            lines.append(f"    {label} -> B{edge.target}({values})")
    lines.extend(f"WARNING: {warning}" for warning in method.warnings)
    return "\n".join(lines)
