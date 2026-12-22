from __future__ import annotations

from dataclasses import dataclass, replace
from typing import TYPE_CHECKING

from ...errors import HeapError
from ..values import integer, readByteSlice

if TYPE_CHECKING:
    from angr import claripy


@dataclass(frozen=True)
class PINState:
    try_limit: int
    max_size: int
    tries_remaining: claripy.ast.BV
    validated: claripy.ast.Bool
    value: tuple | None = None


class PIN:
    """Общие операции PIN для реализаций с отдельным состоянием на каждом пути."""

    class_name_ = "javacard.framework.PIN"

    @staticmethod
    def _record(state, receiver):
        state.cap_heap.validateReference(receiver, PIN.class_name_, nullable=False)
        try:
            return state.javacard.pins_[receiver.allocation_id]
        except KeyError as error:
            raise HeapError("api_object", "Uninitialized PIN") from error

    @staticmethod
    def _setStatus(state, receiver, remaining, validated):
        """Сохраняет счётчик и признак проверки независимо от отката значения PIN."""
        card = state.javacard
        key = receiver.allocation_id
        card.pins_[key] = replace(card.pins_[key], tries_remaining=remaining, validated=validated)
        if card.pin_snapshot_ is not None:
            card.pin_snapshot_[key] = replace(
                card.pin_snapshot_[key], tries_remaining=remaining, validated=validated
            )

    @staticmethod
    def getTriesRemaining(state, receiver):
        return PIN._record(state, receiver).tries_remaining

    @staticmethod
    def isValidated(state, receiver):
        from angr import claripy

        return claripy.If(
            PIN._record(state, receiver).validated, claripy.BVV(1, 32), claripy.BVV(0, 32)
        )

    @staticmethod
    def check(state, receiver, array, offset, length):
        from angr import claripy

        pin = PIN._record(state, receiver)
        start = integer(state, offset, "PIN offset")
        count = integer(state, length, "PIN length")
        available = pin.tries_remaining != 0
        remaining = claripy.If(available, pin.tries_remaining - 1, pin.tries_remaining)
        try:
            candidate = readByteSlice(state, array, start, count)
        except HeapError as error:
            if error.code in {"array_bounds", "null_reference"}:
                PIN._setStatus(state, receiver, remaining, claripy.false())
            raise
        matches = claripy.false()
        if pin.value is not None and count == len(pin.value):
            matches = claripy.And(
                available,
                *(left == right for left, right in zip(pin.value, candidate, strict=True)),
            )
        PIN._setStatus(state, receiver, claripy.If(matches, pin.try_limit, remaining), matches)
        return PIN.isValidated(state, receiver)

    @staticmethod
    def reset(state, receiver):
        from angr import claripy

        pin = PIN._record(state, receiver)
        if claripy.is_false(pin.validated):
            return
        remaining = claripy.If(pin.validated, pin.try_limit, pin.tries_remaining)
        PIN._setStatus(state, receiver, remaining, claripy.false())
