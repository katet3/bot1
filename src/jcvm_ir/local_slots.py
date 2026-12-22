def slotCount(kind):
    return 2 if kind == "int" else 1


def validSlot(capacity, index, kind):
    return type(index) is int and 0 <= index <= capacity - slotCount(kind) and kind != "void"


def hasLocal(slots, index, kind):
    return (
        validSlot(len(slots), index, kind)
        and slots[index] == kind
        and (kind != "int" or slots[index + 1] == "tail")
    )


def storeLocal(slots, index, kind):
    """Записывает значение и сбрасывает перекрывающиеся части двухслотовых int."""
    if not validSlot(len(slots), index, kind):
        raise IndexError(f"Local slot {index} out of bounds")
    data = list(slots)
    width = slotCount(kind)
    for position in range(index, index + width):
        if data[position] == "int":
            data[position + 1] = None
        elif data[position] == "tail":
            data[position - 1] = None
    data[index] = kind
    if width == 2:
        data[index + 1] = "tail"
    return tuple(data)


def mergeLocals(previous, incoming):
    """В точке слияния оставляет значения с одним типом на всех входящих путях."""
    if previous is None:
        return incoming
    return tuple(
        left if left == right else None for left, right in zip(previous, incoming, strict=True)
    )
