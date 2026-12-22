def byteWidth(kind):
    return {"boolean": 1, "byte": 1, "short": 2, "int": 4}.get(kind, 2)


def availableBytes(state, memory_type):
    """Верхняя граница свободной памяти без учёта заголовков объектов и фрагментации."""
    card, heap = state.javacard, state.cap_heap
    config = card.configuration_
    capacity = (config.persistent_bytes, config.reset_bytes, config.deselect_bytes)[memory_type]
    used = sum(
        len(array.values) * byteWidth(array.element_type)
        for identifier, array in heap.arrays_.items()
        if card.transient_events_.get(identifier, 0) == memory_type
    )
    if memory_type == 0:
        widths = {
            (cls.name, field.name): byteWidth(field.type)
            for cls in heap.schema_.classes_.values()
            for field in cls.fields
        }
        used += sum(widths[(owner, name)] for _, owner, name in heap.fields_)
        for key in heap.static_fields_:
            field = key[1] if isinstance(key[1], tuple) else key
            used += widths[field]
    return max(0, capacity - used)
