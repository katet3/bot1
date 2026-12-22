from ..errors import HeapError


def integer(state, value, label, *, signed=True):
    from angr import claripy

    if type(value) is int:
        return value
    if not isinstance(value, claripy.ast.BV):
        raise HeapError("api_argument", f"{label}: expected integer bitvector")
    possible = state.solver.eval_upto(value, 2)
    if len(possible) != 1:
        raise HeapError(
            "symbolic_api_argument",
            f"{label} must be uniquely determined; no concretization performed",
        )
    result = possible[0]
    return result - (1 << value.size()) if signed and result & (1 << (value.size() - 1)) else result


def byteValues(state, values, label):
    from angr import claripy

    return bytes(
        integer(
            state, value[7:0] if isinstance(value, claripy.ast.BV) else value, label, signed=False
        )
        & 255
        for value in values
    )


def readByteSlice(state, array, offset, length):
    state.cap_heap.validateReference(array, "byte[]", nullable=False)
    return state.cap_heap.readSlice(array, offset, length)
