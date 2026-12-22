from ...errors import HeapError
from ..values import integer, readByteSlice
from .system_exception import SystemException


class AID:
    """Неизменяемый идентификатор апплета длиной от 5 до 16 байт."""

    class_name_ = "javacard.framework.AID"

    @staticmethod
    def initialize(state, receiver, array, offset, length):
        start = integer(state, offset, "AID offset")
        count = integer(state, length, "AID length")
        if not 5 <= count <= 16:
            raise SystemException(SystemException.ILLEGAL_VALUE)
        state.cap_heap.validateReference(receiver, AID.class_name_, nullable=False)
        if receiver.allocation_id in state.javacard.aids_:
            raise HeapError("api_object", "AID is already initialized")
        state.javacard.aids_[receiver.allocation_id] = readByteSlice(state, array, start, count)

    @staticmethod
    def registered(state, aid):
        reference = state.cap_heap.newObject(AID.class_name_)
        state.javacard.owners_.pop(reference.allocation_id, None)
        state.javacard.aids_[reference.allocation_id] = tuple(
            state.cap_heap.normalize(value, "byte") for value in aid
        )
        return reference

    @staticmethod
    def _value(state, receiver):
        state.cap_heap.validateReference(receiver, AID.class_name_, nullable=False)
        try:
            return state.javacard.aids_[receiver.allocation_id]
        except KeyError as error:
            raise HeapError("api_object", "Uninitialized AID") from error

    @staticmethod
    def _compare(left, right):
        from angr import claripy

        if len(left) != len(right):
            return 0
        matches = claripy.And(*(first == second for first, second in zip(left, right, strict=True)))
        return claripy.If(matches, claripy.BVV(1, 32), claripy.BVV(0, 32))

    @staticmethod
    def equalsObject(state, receiver, other):
        from archinfo.arch_soot import SootNullConstant

        state.cap_heap.validateReference(other)
        if isinstance(other, SootNullConstant) or other.type != AID.class_name_:
            return 0
        return AID._compare(AID._value(state, receiver), AID._value(state, other))

    @staticmethod
    def ridEquals(state, receiver, other):
        from archinfo.arch_soot import SootNullConstant

        if isinstance(other, SootNullConstant):
            return 0
        return AID._compare(AID._value(state, receiver)[:5], AID._value(state, other)[:5])

    @staticmethod
    def equals(state, receiver, array, offset, length):
        from archinfo.arch_soot import SootNullConstant

        if isinstance(array, SootNullConstant):
            return 0
        start = integer(state, offset, "AID offset")
        count = integer(state, length, "AID length")
        return AID._compare(AID._value(state, receiver), readByteSlice(state, array, start, count))

    @staticmethod
    def partialEquals(state, receiver, array, offset, length):
        from archinfo.arch_soot import SootNullConstant

        if isinstance(array, SootNullConstant):
            return 0
        start = integer(state, offset, "AID prefix offset")
        count = integer(state, length, "AID prefix length")
        return AID._compare(
            AID._value(state, receiver)[:count], readByteSlice(state, array, start, count)
        )

    @staticmethod
    def getBytes(state, receiver, destination, offset):
        return AID.getPartialBytes(state, receiver, 0, destination, offset, 0)

    @staticmethod
    def getPartialBytes(state, receiver, aid_offset, destination, offset, length):
        value = AID._value(state, receiver)
        start = integer(state, aid_offset, "AID offset")
        target = integer(state, offset, "destination offset")
        count = integer(state, length, "AID length")
        if not 0 <= start <= len(value) or count < 0:
            raise HeapError("array_bounds", "Invalid AID range")
        result = value[start : start + count] if count else value[start:]
        state.cap_heap.validateReference(destination, "byte[]", nullable=False)
        state.cap_heap.writeSlice(destination, target, result)
        return len(result)
