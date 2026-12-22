from pathlib import Path

from angr import claripy

from src.angr_integration.javacard_api import JavaCardSession
from src.paths import COMPILED_DIR
from src.pipeline import loadApplet


def findTarget(card, instruction, data, method_name):
    initial = card.prepareCommand(instruction, cla=0x80, data=data.chop(8))
    manager = initial.project.factory.simgr(initial)
    manager.explore(find=lambda state: state.addr.method.name == method_name)
    return manager.found


def main():
    applet = loadApplet(
        COMPILED_DIR / "symdemo" / "symdemo.cap", symbols=Path(__file__).with_name("symbols.json")
    )
    card = JavaCardSession(applet)
    card.install()

    data = claripy.BVS("data", 64)
    for state in findTarget(card, 0x10, data, "targetRare"):
        for value in sorted(state.solver.eval_upto(data, 16, cast_to=bytes)):
            print("targetRare", value.hex(" "))

    amount = claripy.BVS("amount", 16)
    for state in findTarget(card, 0x20, amount, "targetOverflow"):
        print("targetOverflow", state.solver.min(amount), "..", state.solver.max(amount))

    print("targetImpossible", len(findTarget(card, 0x30, amount, "targetImpossible")))


if __name__ == "__main__":
    main()
