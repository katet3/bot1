from ...runtime.resources import byteWidth
from ...values import integer, readByteSlice
from .util_exception import UtilException


def _elementType(state, reference):
    state.cap_heap.validateReference(reference, nullable=False)
    if reference.type not in ("byte[]", "short[]", "int[]"):
        raise UtilException(UtilException.ILLEGAL_VALUE)
    return reference.type[:-2]


def _sameType(state, left, right):
    kind = _elementType(state, left)
    if kind != _elementType(state, right):
        raise UtilException(UtilException.TYPE_MISMATCHED)
    return kind


def repack(values, source_width, target_width):
    """Перегруппировывает старшие байты первыми без конкретизации данных."""
    from angr import claripy

    if source_width == target_width:
        return values
    if len(values) * source_width % target_width:
        raise UtilException(UtilException.ILLEGAL_VALUE)
    pieces = [
        value[index * 8 + 7 : index * 8]
        for value in values
        for index in reversed(range(source_width))
    ]
    if target_width == 1:
        return pieces
    return [
        claripy.Concat(*pieces[start : start + target_width])
        for start in range(0, len(pieces), target_width)
    ]


class ArrayLogic:
    class_name_ = "javacardx.framework.util.ArrayLogic"

    @staticmethod
    def _copy(state, source, source_offset, length, destination, destination_offset, *, atomic):
        first = byteWidth(_elementType(state, source))
        second = byteWidth(_elementType(state, destination))
        start = integer(state, source_offset, "source offset")
        target = integer(state, destination_offset, "destination offset")
        count = integer(state, length, "source length")
        values = state.cap_heap.readSlice(source, start, count)
        result = repack(values, first, second)
        state.cap_heap.writeSlice(destination, target, result, atomic=atomic)
        return target + len(result)

    @staticmethod
    def arrayCopyRepack(state, source, source_offset, length, destination, destination_offset):
        return ArrayLogic._copy(
            state, source, source_offset, length, destination, destination_offset, atomic=True
        )

    @staticmethod
    def arrayCopyRepackNonAtomic(
        state, source, source_offset, length, destination, destination_offset
    ):
        return ArrayLogic._copy(
            state, source, source_offset, length, destination, destination_offset, atomic=False
        )

    @staticmethod
    def arrayFillGenericNonAtomic(state, target, offset, length, source, source_offset):
        _sameType(state, target, source)
        start = integer(state, offset, "fill offset")
        count = integer(state, length, "fill length")
        value = state.cap_heap.readArray(source, source_offset)
        state.cap_heap.readSlice(target, start, count)
        state.cap_heap.writeSlice(target, start, (value,) * count, atomic=False)
        return start + count

    @staticmethod
    def arrayCompareGeneric(state, left, left_offset, right, right_offset, length):
        from angr import claripy

        _sameType(state, left, right)
        count = integer(state, length, "comparison length")
        first = state.cap_heap.readSlice(left, integer(state, left_offset, "left offset"), count)
        second = state.cap_heap.readSlice(
            right, integer(state, right_offset, "right offset"), count
        )
        result = claripy.BVV(0, 32)
        for a, b in zip(reversed(first), reversed(second), strict=True):
            different = claripy.If(a.SLT(b), claripy.BVV(-1, 32), claripy.BVV(1, 32))
            result = claripy.If(a == b, result, different)
        return result

    @staticmethod
    def arrayFindGeneric(state, array, offset, pattern, pattern_offset):
        from angr import claripy

        kind = _elementType(state, array)
        width = byteWidth(kind)
        start = integer(state, offset, "search offset")
        size = integer(state, state.cap_heap.arrayLength(array), "array length")
        data = readByteSlice(
            state, pattern, integer(state, pattern_offset, "pattern offset"), width
        )
        needle = state.cap_heap.normalize(repack(data, 1, width)[0], kind)
        values = state.cap_heap.readSlice(array, start, size - start)
        result = claripy.BVV(-1, 32)
        for index in reversed(range(len(values))):
            result = claripy.If(values[index] == needle, claripy.BVV(start + index, 32), result)
        return result
