from angr import claripy

from examples.symbolic_execution.apdu import responseValue
from src.angr_integration.javacard_api import JavaCardSession
from src.paths import COMPILED_DIR
from src.pipeline import loadApplet


def main():
    applet = loadApplet(COMPILED_DIR / "dispatch_test" / "dispatch_test.cap")
    card = JavaCardSession(applet)
    card.install()

    value = claripy.BVS("value", 8)
    selector = claripy.BVS("selector", 8)
    initial = card.prepareCommand(0x10, p1=value, p2=selector)
    manager = applet.project.factory.simgr(initial)
    manager.run()

    for state in manager.deadended:
        state.solver.add(responseValue(state) == 12)
        print(f"P1={state.solver.eval(value)}  P2={state.solver.min(selector)}")


if __name__ == "__main__":
    main()
