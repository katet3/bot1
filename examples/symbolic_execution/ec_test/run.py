from angr import claripy
from Crypto.PublicKey import ECC

from examples.symbolic_execution.apdu import statusWord
from src.angr_integration.javacard_api import JavaCardSession
from src.paths import COMPILED_DIR
from src.pipeline import loadApplet


def main():
    applet = loadApplet(COMPILED_DIR / "ec_test" / "ec_test.cap")
    card = JavaCardSession(applet)
    card.install()
    card.transmit(0x10, cla=0x80)
    point = ECC.generate(curve="P-256").public_key().export_key(format="SEC1")

    mode = claripy.BVS("mode", 8)
    initial = card.prepareCommand(0x30, p1=mode, cla=0x80, data=point)
    manager = applet.project.factory.simgr(initial)
    manager.run()

    for state in manager.deadended:
        print(f"P1={state.solver.min(mode):02X}  SW={statusWord(state):04X}")


if __name__ == "__main__":
    main()
