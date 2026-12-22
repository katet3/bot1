from angr import claripy

from examples.symbolic_execution.apdu import statusWord
from src.angr_integration.javacard_api import JavaCardSession
from src.paths import COMPILED_DIR
from src.pipeline import loadApplet


def main():
    applet = loadApplet(COMPILED_DIR / "crypto_test" / "crypto_test.cap")
    card = JavaCardSession(applet)
    card.install()
    card.transmit(0x10, cla=0x80, data=bytes(16))

    mode = claripy.BVS("mode", 8)
    iv, blocks = bytes(16), bytes(32)
    initial = card.prepareCommand(0x11, p1=mode, cla=0x80, data=iv + blocks)
    manager = applet.project.factory.simgr(initial)
    manager.run()

    for state in manager.deadended:
        print(f"P1={state.solver.min(mode):02X}  SW={statusWord(state):04X}")


if __name__ == "__main__":
    main()
