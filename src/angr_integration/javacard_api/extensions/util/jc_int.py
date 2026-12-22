from ...framework import JCSystem
from ...values import integer, readByteSlice
from .array_logic import repack


class JCint:
    class_name_ = "javacardx.framework.util.intx.JCint"

    @staticmethod
    def makeInt(state, first, second, third=None, fourth=None):
        if third is None and fourth is None:
            values = tuple(state.cap_heap.normalize(value, "short") for value in (first, second))
            return repack(values, 2, 4)[0]
        values = tuple(
            state.cap_heap.normalize(value, "byte") for value in (first, second, third, fourth)
        )
        return repack(values, 1, 4)[0]

    @staticmethod
    def getInt(state, array, offset):
        start = integer(state, offset, "int offset")
        return repack(readByteSlice(state, array, start, 4), 1, 4)[0]

    @staticmethod
    def setInt(state, array, offset, value):
        start = integer(state, offset, "int offset")
        state.cap_heap.validateReference(array, "byte[]", nullable=False)
        state.cap_heap.writeSlice(
            array, start, repack((state.cap_heap.normalize(value, "int"),), 4, 1)
        )
        return start + 4

    @staticmethod
    def makeTransientIntArray(state, length, event):
        return JCSystem._makeTransientArray(state, "int", length, event)
