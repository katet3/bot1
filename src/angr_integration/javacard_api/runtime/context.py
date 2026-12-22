from dataclasses import dataclass

from ...errors import HeapError

APPLET_EVENT = "javacard.framework.AppletEvent"
SHAREABLE = "javacard.framework.Shareable"
MULTI_SELECTABLE = "javacard.framework.MultiSelectable"
EXTENDED_LENGTH = "javacardx.apdu.ExtendedLength"
CALLER = "cap.card_caller"


@dataclass(frozen=True)
class ShareableRequest:
    receiver: object
    method_key: str
    client: object
    parameter: object


def methodFor(schema, receiver, token, parameters, returns):
    """Ищет унаследованный метод по токену и сигнатуре из таблицы CAP."""
    for cls in schema.lineage(receiver.type):
        for method in cls.methods:
            if method.token != token or {"STATIC", "PRIVATE", "CONSTRUCTOR"}.intersection(
                method.attrs
            ):
                continue
            if (method.params, method.returns) != (
                parameters,
                returns,
            ) or "PUBLIC" not in method.attrs:
                raise HeapError("applet_callback", f"Invalid callback signature: {method.key}")
            if "ABSTRACT" in method.attrs:
                raise HeapError("applet_callback", f"Abstract callback: {method.key}")
            return method.key
    return None


def selectionMethod(schema, receiver, *, selecting, multiple):
    if not multiple:
        token = 6 if selecting else 4
        parameters = ()
    else:
        mapping = next(
            (
                entry
                for cls in schema.lineage(receiver.type)
                for entry in cls.interface_mappings
                if entry.interface == MULTI_SELECTABLE
            ),
            None,
        )
        if mapping is None or len(mapping.virtual_tokens) != 2:
            raise HeapError("applet_callback", "Missing MultiSelectable token map")
        token = mapping.virtual_tokens[0 if selecting else 1]
        parameters = ("boolean",)
    key = methodFor(schema, receiver, token, parameters, "boolean" if selecting else "void")
    if multiple and key is None:
        raise HeapError("applet_callback", "Missing MultiSelectable implementation")
    return key


def checkInvocation(state, receiver, interface):
    if not state.has_plugin("javacard") or receiver is None:
        return
    card = state.javacard
    if not card.foreign(receiver):
        return
    if interface and state.cap_heap.schema_.assignable(interface, SHAREABLE):
        owner = card.owners_[receiver.allocation_id]
        other_channels = (aid for number, aid in card.channels_.items() if number != card.channel_)
        if owner in other_channels and not state.cap_heap.schema_.assignable(
            card.registrations_[owner].type, MULTI_SELECTABLE
        ):
            raise HeapError("context_access", "Server already active on another channel")
        return
    raise HeapError(
        "context_access", f"Cannot call a private object of {receiver.type} across contexts"
    )


def enterCall(state, receiver):
    """Сохраняет владельца в кадре даже при вложенном вызове внутри пакета."""
    if not state.has_plugin("javacard"):
        return
    card = state.javacard
    state.callstack.locals[CALLER] = card.owner_aid_, card.previous_aid_
    owner = card.owners_.get(receiver.allocation_id) if receiver is not None else None
    if owner is not None and owner != card.owner_aid_:
        if card.foreign(receiver):
            card.previous_aid_ = card.current_aid_
        card.setOwner(owner)


def leaveCall(state):
    saved = state.callstack.locals.get(CALLER)
    if saved is not None:
        owner, previous = saved
        state.javacard.setOwner(owner)
        state.javacard.previous_aid_ = previous
