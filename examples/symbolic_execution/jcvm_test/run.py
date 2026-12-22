from angr import claripy

from examples.symbolic_execution.apdu import responseValue
from src.angr_integration.javacard_api import JavaCardSession
from src.paths import COMPILED_DIR
from src.pipeline import loadApplet


def main():
    applet = loadApplet(COMPILED_DIR / "jcvm_test" / "jcvm_test.cap")
    card = JavaCardSession(applet)
    card.install()

    value = claripy.BVS("value", 8)
    distance = claripy.BVS("distance", 8)
    initial = card.prepareCommand(0x10, p1=value, p2=distance)
    manager = applet.project.factory.simgr(initial)
    manager.run()

    for state in manager.deadended:
        state.solver.add(responseValue(state) == 0x0300)
        pair = state.solver.min(claripy.Concat(value, distance)).to_bytes(2, "big")
        print(f"P1={pair[0]}  P2={pair[1]}")


if __name__ == "__main__":
    main()
