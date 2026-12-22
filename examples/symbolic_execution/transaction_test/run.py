from pathlib import Path

from angr import claripy

from src.angr_integration.javacard_api import JavaCardSession
from src.paths import COMPILED_DIR
from src.pipeline import loadApplet


def main():
    applet = loadApplet(
        COMPILED_DIR / "transaction_test" / "transaction_test.cap",
        symbols=Path(__file__).with_name("symbols.json"),
    )
    card = JavaCardSession(applet)
    card.install()

    fill = claripy.BVS("fill", 8)
    initial = card.prepareCommand(0x04, p1=fill)
    manager = applet.project.factory.simgr(initial)
    manager.run()

    for state in manager.deadended:
        receiver = state.javacard.registrations_[card.aid_]
        array = state.cap_heap.readField(receiver, receiver.type, "array", "byte[]")
        state.solver.add(state.cap_heap.readArray(array, 4095) == 42)
        print(f"P1={state.solver.eval(fill)}")


if __name__ == "__main__":
    main()
