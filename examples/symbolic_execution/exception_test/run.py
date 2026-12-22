from angr import claripy

from examples.symbolic_execution.apdu import statusWord
from src.angr_integration.javacard_api import JavaCardSession
from src.paths import COMPILED_DIR
from src.pipeline import loadApplet


def main():
    applet = loadApplet(COMPILED_DIR / "exception_test" / "exception_test.cap")
    card = JavaCardSession(applet)
    card.install()

    divisor = claripy.BVS("divisor", 8)
    initial = card.prepareCommand(0x10, p1=divisor)
    manager = applet.project.factory.simgr(initial)
    manager.run()

    for state in manager.deadended:
        first = state.solver.min(divisor)
        last = state.solver.max(divisor)
        print(f"P1={first:02X}..{last:02X}  SW={statusWord(state):04X}")


if __name__ == "__main__":
    main()
