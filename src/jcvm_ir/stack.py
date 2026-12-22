from .model import IRValidationError


def stackParameters(name, operand):
    """Проверяет размеры групп слов в операнде dup_x или swap_x."""
    top, depth = divmod(operand, 16)
    if name == "dup_x":
        if 1 <= top <= 4 and (depth == 0 or top <= depth <= top + 4):
            return name, top, depth
    elif name == "swap_x" and 1 <= top <= 2 and 1 <= depth <= 2:
        return name, top, depth
    raise IRValidationError(f"{name}: invalid stack operand {operand:#x}")


def applyStackOperation(stack, operation, width):
    """Переставляет целые значения, считая глубину стека в 16-битных словах."""
    name, *parameters = operation.args

    def groupStart(end, words):
        start = end
        while words > 0 and start > 0:
            start -= 1
            words -= width(stack[start])
        if words or end - start > 2:
            raise IRValidationError(f"Invalid stack manipulation at {operation.offset}: {name}")
        return start

    if name in ("dup", "dup2", "pop", "pop2"):
        top = 2 if name.endswith("2") else 1
        below = 0
    elif name in ("dup_x", "swap_x") and len(parameters) == 2:
        top, depth = parameters
        below = depth if name == "swap_x" else max(0, depth - top)
    else:
        raise IRValidationError(f"Unsupported stack operation {name} at {operation.offset}")

    middle = groupStart(len(stack), top)
    start = groupStart(middle, below)
    if name in ("pop", "pop2"):
        del stack[middle:]
    elif name == "swap_x":
        stack[start:] = stack[middle:] + stack[start:middle]
    else:
        stack[start:start] = stack[middle:]
