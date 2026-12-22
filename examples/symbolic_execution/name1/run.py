from angr import claripy

from examples.symbolic_execution.apdu import statusWord
from src.angr_integration.javacard_api import JavaCardSession
from src.paths import COMPILED_DIR
from src.pipeline import loadApplet


def main():
    applet = loadApplet(COMPILED_DIR / "name1" / "name1.cap")
    card = JavaCardSession(applet)
    card.install()

    key_type = claripy.BVS("key_type", 8)
    initial = card.prepareCommand(0x20, p1=key_type, data=bytes(24))
    manager = applet.project.factory.simgr(initial)
    manager.run()

    for state in manager.deadended:
        print(f"P1={state.solver.min(key_type):02X}  SW={statusWord(state):04X}")


if __name__ == "__main__":
    main()
