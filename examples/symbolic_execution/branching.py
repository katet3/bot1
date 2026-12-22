from angr import claripy

from examples.source_code.branching import buildExample
from src.angr_integration import AngrLoader


def main():
    program = AngrLoader().load(buildExample())
    value = claripy.BVS("value", 16)
    initial = program.createCallState(args=[value])
    manager = program.project.factory.simgr(initial)
    manager.run()

    for state in manager.deadended:
        result = state.solver.eval(state.regs.invoke_return_value, cast_to=bytes)
        print(state.solver.constraints, int.from_bytes(result, signed=True))


if __name__ == "__main__":
    main()
