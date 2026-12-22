from angr import claripy

from examples.symbolic_execution.apdu import responseValue
from src.angr_integration.javacard_api import JavaCardSession
from src.paths import COMPILED_DIR
from src.pipeline import loadApplet


def main():
    applet = loadApplet(COMPILED_DIR / "platform_test" / "platform_test.cap")
    card = JavaCardSession(applet)
    card.install()

    parameter = claripy.BVS("p1", 8)
    initial = card.prepareCommand(0x12, p1=parameter)
    manager = applet.project.factory.simgr(initial)
    manager.run()

    for state in manager.deadended:
        first = state.solver.min(parameter)
        last = state.solver.max(parameter)
        result = state.solver.eval(responseValue(state))
        print(f"P1={first:02X}..{last:02X}  response={result:04X}")


if __name__ == "__main__":
    main()
