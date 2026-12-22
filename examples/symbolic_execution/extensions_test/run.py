from angr import claripy

from examples.symbolic_execution.apdu import responseValue
from src.angr_integration.javacard_api import JavaCardSession
from src.paths import COMPILED_DIR
from src.pipeline import loadApplet


def main():
    applet = loadApplet(COMPILED_DIR / "extensions_test" / "extensions_test.cap")
    card = JavaCardSession(applet)
    card.install()

    data = claripy.BVS("data", 32)
    initial = card.prepareCommand(0x10, data=data.chop(8))
    manager = applet.project.factory.simgr(initial)
    manager.run()

    for state in manager.deadended:
        state.solver.add(responseValue(state) == 0x41424344)
        print(state.solver.eval(data, cast_to=bytes))


if __name__ == "__main__":
    main()
