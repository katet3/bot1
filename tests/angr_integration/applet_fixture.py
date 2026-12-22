from angr import claripy

from src.angr_integration.javacard_api import byteValues, integer
from src.paths import COMPILED_DIR, EXAMPLES_DIR
from src.pipeline import loadApplet


def capPath(name):
    return COMPILED_DIR / name / f"{name}.cap"


def symbolsPath(name):
    return EXAMPLES_DIR / "symbolic_execution" / name / "symbols.json"


def loadProfile(name):
    return loadApplet(capPath(name), symbols=symbolsPath(name), api_profile=name)


def receiveCommand(session, instruction, data=b"", *, mode=0, status=0x9000):
    run = session.transmit(instruction, p1=mode, data=data, cla=0x80)
    state = run.uniqueState()
    if state is None:
        raise AssertionError(f"INS {instruction:02X} did not complete")
    actual = integer(state, state.javacard.status_, "status", signed=False)
    if actual != status:
        raise AssertionError(f"INS {instruction:02X} expected SW {status:04X}, got {actual:04X}")
    return byteValues(state, state.javacard.response_, "response")


def checkCommand(session, instruction, data=b"", *, mode=0, status=0x9000, expected=b""):
    response = receiveCommand(session, instruction, data, mode=mode, status=status)
    if response != expected:
        raise AssertionError(f"Unexpected response for INS {instruction:02X}")


def assertBytePaths(case, run, parameter, expected):
    """Проверяет непересекающиеся множества входов, статусы и конкретные ответы."""
    case.assertFalse(run.active or run.errored)
    case.assertEqual(len(run.completed), len(expected))
    covered = set()
    for state in run.completed:
        possible = frozenset(state.solver.eval_upto(parameter, 256))
        case.assertIn(possible, expected)
        case.assertTrue(covered.isdisjoint(possible))
        covered.update(possible)
        status, response = expected[possible]
        case.assertEqual(integer(state, state.javacard.status_, "status", signed=False), status)
        case.assertEqual(byteValues(state, state.javacard.response_, "response"), response)
    case.assertEqual(covered, set(range(256)))


def assertShortPaths(case, run, expected, count):
    """Сверяет символьный ответ для всех входов и проверяет полноту ветвления."""
    case.assertFalse(run.active or run.errored)
    case.assertEqual(len(run.completed), count)
    covered = claripy.false()
    for state in run.completed:
        high, low = state.javacard.response_
        response = claripy.Concat(high[7:0], low[7:0])
        mismatch = (state.javacard.status_ != 0x9000) | (response != expected)
        case.assertFalse(state.solver.satisfiable(extra_constraints=[mismatch]))
        case.assertFalse(state.solver.satisfiable(extra_constraints=[covered]))
        covered |= claripy.And(*state.solver.constraints)
    case.assertFalse(claripy.Solver().satisfiable(extra_constraints=[~covered]))
