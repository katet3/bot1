from dataclasses import replace

from ...errors import HeapError
from ..values import integer, readByteSlice
from .pin import PIN, PINState
from .pin_exception import PINException


class OwnerPIN(PIN):
    class_name_ = "javacard.framework.OwnerPIN"

    @staticmethod
    def initialize(state, receiver, try_limit, max_size):
        from angr import claripy

        state.cap_heap.validateReference(receiver, OwnerPIN.class_name_, nullable=False)
        limit = integer(state, try_limit, "PIN try limit")
        size = integer(state, max_size, "maximum PIN size")
        if not 1 <= limit <= 127 or not 1 <= size <= 127:
            raise PINException(PINException.ILLEGAL_VALUE)
        if receiver.allocation_id in state.javacard.pins_:
            raise HeapError("api_object", "OwnerPIN is already initialized")
        if state.javacard.transaction_ is not None:
            raise HeapError(
                "transaction_allocation", "OwnerPIN initialization during a transaction"
            )
        state.javacard.pins_[receiver.allocation_id] = PINState(
            limit, size, claripy.BVV(limit, 32), claripy.false()
        )

    @staticmethod
    def update(state, receiver, array, offset, length):
        from angr import claripy

        pin = PIN._record(state, receiver)
        start = integer(state, offset, "PIN offset")
        count = integer(state, length, "PIN length")
        if count > pin.max_size:
            raise PINException(PINException.ILLEGAL_VALUE)
        value = readByteSlice(state, array, start, count)
        state.javacard.pins_[receiver.allocation_id] = replace(
            pin,
            value=value,
            tries_remaining=claripy.BVV(pin.try_limit, 32),
            validated=claripy.false(),
        )

    @staticmethod
    def resetAndUnblock(state, receiver):
        from angr import claripy

        pin = PIN._record(state, receiver)
        PIN._setStatus(state, receiver, claripy.BVV(pin.try_limit, 32), claripy.false())

    @staticmethod
    def setValidatedFlag(state, receiver, value):
        remaining = PIN.getTriesRemaining(state, receiver)
        PIN._setStatus(state, receiver, remaining, state.cap_heap.normalize(value, "boolean") != 0)

    @staticmethod
    def getValidatedFlag(state, receiver):
        return PIN.isValidated(state, receiver)
