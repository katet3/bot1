from angr import claripy

from examples.source_code.memory import OWNER, buildExample
from src.angr_integration import AngrLoader


def main():
    program = AngrLoader().load(buildExample())
    value = claripy.BVS("value", 16)
    base = program.createHeapState()
    receiver = base.cap_heap.newObject(OWNER)
    initial = program.createCallState(args=[value], receiver=receiver, base_state=base)
    manager = program.project.factory.simgr(initial)
    manager.run()

    for state in manager.deadended:
        field = state.cap_heap.readField(receiver, OWNER, "value", "short")
        result = state.solver.eval(field, cast_to=bytes)
        print(state.solver.constraints, int.from_bytes(result, signed=True))


if __name__ == "__main__":
    main()
