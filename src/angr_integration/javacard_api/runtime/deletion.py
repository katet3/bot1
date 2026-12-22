from ...errors import HeapError
from ...memory.heap import HeapReference
from .context import APPLET_EVENT, methodFor
from .result import CommandRun, combine, statusResult


def _stores(card):
    return (
        card.numbers_,
        card.tlvs_,
        card.tags_,
        card.pins_,
        card.aids_,
        card.exception_reasons_,
        card.keys_,
        card.key_pairs_,
        card.key_agreements_,
        card.random_generators_,
        card.digests_,
        card.ciphers_,
        card.checksums_,
        card.signatures_,
        card.transient_events_,
    )


def _externalReferences(heap, card, owned):
    yield from heap.static_fields_.values()
    for (identifier, _, _), value in heap.fields_.items():
        if identifier not in owned:
            yield value
    for identifier, array in heap.arrays_.items():
        if identifier not in owned and array.element_type not in (
            "boolean",
            "byte",
            "short",
            "int",
        ):
            yield from array.values
    for objects in (card.signatures_, card.ciphers_, card.key_agreements_):
        for identifier, item in objects.items():
            if identifier not in owned:
                yield item.key
    for identifier, item in card.tlvs_.items():
        if identifier not in owned and item is not None:
            yield item.tag
            yield from item.children
    for identifier, pair in card.key_pairs_.items():
        if identifier not in owned:
            yield pair.private_key
            yield pair.public_key


def _release(heap, card, aid, owned):
    for identifier in owned:
        heap.references_.pop(identifier)
        heap.arrays_.pop(identifier, None)
        del card.owners_[identifier]
        for objects in _stores(card):
            objects.pop(identifier, None)
    heap.fields_ = {key: value for key, value in heap.fields_.items() if key[0] not in owned}
    if card.isolate_instances_:
        for images in (heap.static_fields_, heap.initializers_):
            for key in tuple(images):
                if isinstance(key, tuple) and key[0] == aid:
                    del images[key]
    for registrations in (
        card.application_states_,
        card.registrations_,
        card.installed_from_,
        card.contexts_,
        card.registered_aids_,
    ):
        registrations.pop(aid, None)


def _finish(state, aid, selected):
    card, heap = state.javacard, state.cap_heap
    card.channels_[0] = selected
    card.startOperation(selected, 0)
    owned = {identifier for identifier, owner in card.owners_.items() if owner == aid}
    for value in _externalReferences(heap, card, owned):
        if isinstance(value, HeapReference) and value.allocation_id in owned:
            return statusResult(state, 0x6985)
    _release(heap, card, aid, owned)
    return statusResult(state, 0x9000)


def uninstall(execution, state, aid, max_steps):
    """Вызывает AppletEvent до проверки зависимостей и удаляет один экземпляр."""
    card, schema = state.javacard, state.cap_heap.schema_
    selected = card.channels_[0]
    card.startOperation(selected, 0)
    receiver = card.registrations_.get(aid)
    if receiver is None:
        return statusResult(state, 0x6A82)
    if any(
        active and card.contexts_[active] == card.contexts_[aid]
        for active in card.channels_.values()
    ):
        return statusResult(state, 0x6985)
    if not schema.assignable(receiver.type, APPLET_EVENT):
        return _finish(state, aid, selected)
    mapping = next(
        (
            entry
            for cls in schema.lineage(receiver.type)
            for entry in cls.interface_mappings
            if entry.interface == APPLET_EVENT
        ),
        None,
    )
    if mapping is None or len(mapping.virtual_tokens) != 1:
        raise HeapError("applet_callback", "Invalid AppletEvent interface map")
    key = methodFor(schema, receiver, mapping.virtual_tokens[0], (), "void")
    if key is None:
        raise HeapError("applet_callback", "Missing uninstall() implementation")
    card.channels_[0] = aid
    card.startOperation(aid, 0)
    base = execution.baseState(key, state)
    entry = execution.loaded_.createCallState(key, [], receiver=receiver, base_state=base)
    run = execution.run(entry, max_steps=max_steps)
    results = [_finish(end, aid, selected) for end in run.completed]
    errors = []
    for fault in run.errored:
        if (
            getattr(fault.error, "exception_class_", None)
            or getattr(fault.error, "code", None) == "uncommitted_transaction"
        ):
            results.append(_finish(fault.state, aid, selected))
        else:
            errors.append(fault)
    return combine([CommandRun((), tuple(errors), run.active), *results])
