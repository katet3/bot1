from angr import claripy

from examples.symbolic_execution.apdu import statusWord
from src.angr_integration.javacard_api import JavaCardSession
from src.paths import COMPILED_DIR
from src.pipeline import loadApplet


def main():
    applet = loadApplet(COMPILED_DIR / "rsa_test" / "rsa_test.cap")
    card = JavaCardSession(applet)
    card.install()
    message = b"Java Card"
    card.transmit(0x10, cla=0x80)
    card.transmit(0x20, cla=0x80, data=message)

    mode = claripy.BVS("mode", 8)
    initial = card.prepareCommand(0x21, p1=mode, cla=0x80, data=message)
    manager = applet.project.factory.simgr(initial)
    manager.run()

    for state in manager.deadended:
        print(f"P1={state.solver.min(mode):02X}  SW={statusWord(state):04X}")


if __name__ == "__main__":
    main()
