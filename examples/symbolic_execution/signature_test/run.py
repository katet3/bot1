from angr import claripy

from examples.symbolic_execution.apdu import statusWord
from src.angr_integration.javacard_api import JavaCardSession
from src.paths import COMPILED_DIR
from src.pipeline import loadApplet


def main():
    applet = loadApplet(COMPILED_DIR / "signature_test" / "signature_test.cap")
    card = JavaCardSession(applet)
    card.install()

    last_byte = claripy.BVS("last_byte", 8)
    initial = card.prepareCommand(0x32, cla=0x80, data=(*b"12345678", last_byte))
    manager = applet.project.factory.simgr(initial)
    manager.run()

    for state in manager.deadended:
        print(f"byte={state.solver.min(last_byte):02X}  SW={statusWord(state):04X}")


if __name__ == "__main__":
    main()
