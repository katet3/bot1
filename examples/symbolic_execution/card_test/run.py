from angr import claripy

from examples.symbolic_execution.apdu import responseValue
from src.angr_integration.javacard_api import JavaCardSession
from src.paths import COMPILED_DIR
from src.pipeline import loadApplet


def main():
    applet = loadApplet(COMPILED_DIR / "card_test" / "card_test.cap")
    card = JavaCardSession(applet)
    server, client = card.availableAids()
    card.install(server, parameters=b"\x0a")
    card.install(client, parameters=server)
    card.select(server)
    card.openChannel(5)
    card.select(client, channel=5)

    amount = claripy.BVS("amount", 8)
    initial = card.prepareCommand(0x21, p1=amount, p2=1, channel=5)
    manager = applet.project.factory.simgr(initial)
    manager.run()

    for state in manager.deadended:
        request = state.solver.min(amount)
        state.solver.add(amount == request)
        result = state.solver.eval(responseValue(state))
        print(f"P1={request:02X}  response={result:04X}")


if __name__ == "__main__":
    main()
