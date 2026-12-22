from ..values import integer, readByteSlice


class Util:
    class_name_ = "javacard.framework.Util"

    @staticmethod
    def _copy(state, source, source_offset, destination, destination_offset, length, *, atomic):
        start = integer(state, source_offset, "copy source offset")
        target = integer(state, destination_offset, "copy destination offset")
        count = integer(state, length, "copy length")
        values = readByteSlice(state, source, start, count)
        state.cap_heap.validateReference(destination, "byte[]", nullable=False)
        state.cap_heap.writeSlice(destination, target, values, atomic=atomic)
        return target + count

    @staticmethod
    def arrayCopy(state, source, source_offset, destination, destination_offset, length):
        return Util._copy(
            state, source, source_offset, destination, destination_offset, length, atomic=True
        )

    @staticmethod
    def arrayCopyNonAtomic(state, source, source_offset, destination, destination_offset, length):
        return Util._copy(
            state, source, source_offset, destination, destination_offset, length, atomic=False
        )

    @staticmethod
    def arrayFillNonAtomic(state, array, offset, length, value):
        start = integer(state, offset, "fill offset")
        count = integer(state, length, "fill length")
        readByteSlice(state, array, start, count)
        state.cap_heap.writeSlice(array, start, (value,) * count, atomic=False)
        return start + count

    @staticmethod
    def arrayCompare(state, left, left_offset, right, right_offset, length):
        from angr import claripy

        count = integer(state, length, "comparison length")
        first = readByteSlice(state, left, integer(state, left_offset, "first offset"), count)
        second = readByteSlice(state, right, integer(state, right_offset, "second offset"), count)
        result = claripy.BVV(0, 32)
        for index in reversed(range(count)):
            first_byte, second_byte = first[index][7:0], second[index][7:0]
            comparison = claripy.If(
                first_byte.ULT(second_byte), claripy.BVV(-1, 32), claripy.BVV(1, 32)
            )
            result = claripy.If(first_byte == second_byte, result, comparison)
        return result

    @staticmethod
    def makeShort(state, high, low):
        from angr import claripy

        first = state.cap_heap.normalize(high, "byte")[7:0]
        second = state.cap_heap.normalize(low, "byte")[7:0]
        return claripy.Concat(first, second).sign_extend(16)

    @staticmethod
    def getShort(state, array, offset):
        start = integer(state, offset, "short offset")
        return Util.makeShort(state, *readByteSlice(state, array, start, 2))

    @staticmethod
    def setShort(state, array, offset, value):
        start = integer(state, offset, "short offset")
        state.cap_heap.validateReference(array, "byte[]", nullable=False)
        number = state.cap_heap.normalize(value, "short")
        state.cap_heap.writeSlice(array, start, (number[15:8], number[7:0]))
        return start + 2
