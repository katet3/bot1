from dataclasses import dataclass

from ...errors import LoaderError
from .context import MULTI_SELECTABLE


def aidBytes(value):
    """Принимает AID в виде байтов или шестнадцатеричной строки."""
    if isinstance(value, str):
        try:
            value = bytes.fromhex(value.replace(":", ""))
        except ValueError as error:
            raise LoaderError("Invalid hexadecimal AID") from error
    if not isinstance(value, (bytes, bytearray)) or not 5 <= len(value) <= 16:
        raise LoaderError("AID must contain 5..16 bytes")
    return bytes(value)


def installationData(aid, control_info, parameters):
    fields = aid, control_info, parameters
    if any(not isinstance(value, (bytes, bytearray)) for value in fields):
        raise LoaderError("Installation parameters and control info must be bytes")
    if sum(map(len, fields)) + 3 > 127:
        raise LoaderError("Installation data exceeds 127 bytes")
    return b"".join(bytes([len(value)]) + bytes(value) for value in fields)


@dataclass(frozen=True)
class Installation:
    source: bytes
    aid: bytes
    data: bytes
    select: bool

    @classmethod
    def create(
        cls, execution, previous, applet_aid, instance_aid, parameters, control_info, select
    ):
        applets = execution.applets_
        if applet_aid is None:
            if len(applets) != 1:
                raise LoaderError("Specify applet_aid for a CAP with multiple applets")
            applet_aid = next(iter(applets))
        source = aidBytes(applet_aid)
        if source not in applets:
            raise LoaderError("Unknown CAP applet AID")
        aid = source if instance_aid is None else aidBytes(instance_aid)
        if previous is not None and aid in previous.javacard.registrations_:
            raise LoaderError("Applet instance AID is already installed in this session")
        if select is None:
            select = len(applets) == 1 and (
                previous is None or not previous.javacard.registrations_
            )
        if type(select) is not bool:
            raise LoaderError("select must be a boolean")
        return cls(source, aid, installationData(aid, control_info, parameters), select)

    def _prepare(self, execution, previous):
        loaded = execution.loaded_
        key = execution.applets_[self.source].install_method_key
        base = execution.baseState(key, previous)
        card, heap = base.javacard, base.cap_heap
        context = execution.contextFor(self.aid, self.source)
        context_active = any(
            owner and card.contexts_[owner] == context for owner in card.channels_.values()
        )
        if context_active and not heap.schema_.assignable(
            loaded.index.method(key).class_name, MULTI_SELECTABLE
        ):
            raise LoaderError("Deselect the non-multiselectable package before installation")
        card.contexts_[self.aid] = context
        card.startOperation(None, 0)
        array = heap.newArray("byte", len(self.data))
        card.global_references_ |= {array.allocation_id}
        heap.writeSlice(array, 0, self.data)
        card.setOwner(self.aid)
        if execution.isolate_instances_:
            heap.initializeContext()
        card.installing_, card.install_aid_, card.install_registered_ = True, self.aid, None
        state = loaded.createCallState(key, [array, 0, len(self.data)], base_state=base)
        return state, array

    def execute(self, execution, previous, max_steps):
        entry, array = self._prepare(execution, previous)
        result = execution.run(entry, max_steps=max_steps)
        end = result.uniqueState()
        if end is None:
            raise LoaderError(f"Installation did not complete: {result.summary()}")
        card = end.javacard
        if card.exception_ or card.install_registered_ != self.aid:
            raise LoaderError("install failed or registered an unexpected AID")
        execution.processKey(card, self.aid)
        end.cap_heap.clearArray(array)
        card.global_references_ -= {array.allocation_id}
        del end.cap_heap.arrays_[array.allocation_id], end.cap_heap.references_[array.allocation_id]
        card.installed_from_[self.aid] = self.source
        card.installing_ = False
        card.install_aid_ = card.install_registered_ = None
        card.constructed_ = frozenset()
        card.setOwner(card.channels_[0])
        return result
