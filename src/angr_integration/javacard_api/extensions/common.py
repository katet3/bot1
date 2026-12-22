from ...errors import HeapError
from ..values import byteValues, integer, readByteSlice


def readBytes(state, array, offset, length):
    start = integer(state, offset, "input offset")
    count = integer(state, length, "input length")
    return byteValues(state, readByteSlice(state, array, start, count), "input data")


def writeBytes(state, destination, offset, data):
    start = integer(state, offset, "output offset")
    state.cap_heap.validateReference(destination, "byte[]", nullable=False)
    state.cap_heap.writeSlice(destination, start, data)
    return len(data)


def arithmeticError(message):
    raise HeapError("arithmetic_error", message)


def compare(left, right):
    return int(left > right) - int(left < right)


def requireInitialized(state, receiver, records):
    state.cap_heap.validateReference(receiver, nullable=False)
    try:
        return records[receiver.allocation_id]
    except KeyError as error:
        raise HeapError("api_object", f"Uninitialized {receiver.type}") from error
