from ...values import integer, readByteSlice


class ParityBit:
    class_name_ = "javacardx.framework.math.ParityBit"

    @staticmethod
    def initialize(state, receiver):
        state.cap_heap.validateReference(receiver, ParityBit.class_name_, nullable=False)

    @staticmethod
    def set(state, array, offset, length, even):
        from angr import claripy

        start = integer(state, offset, "parity offset")
        data = readByteSlice(state, array, start, integer(state, length, "parity length"))
        initial = ~state.cap_heap.normalize(even, "boolean")[0:0]
        output = []
        for value in data:
            parity = initial
            for index in range(1, 8):
                parity ^= value[index:index]
            output.append(claripy.Concat(value[7:1], parity))
        state.cap_heap.writeSlice(array, start, output)
