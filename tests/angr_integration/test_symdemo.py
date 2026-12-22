import unittest

from angr import claripy

from src.angr_integration.javacard_api import JavaCardSession
from src.paths import DEFAULT_CAP, DEFAULT_SYMBOLS
from src.pipeline import loadApplet
from src.symbol_resolver import ResolutionError
from tests.angr_integration.applet_fixture import capPath, loadProfile, symbolsPath


class SymdemoTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.loaded_ = loadProfile("symdemo")

    def setUp(self):
        self.card_ = JavaCardSession(self.loaded_)
        self.card_.install()

    def search(self, instruction, data, target, *, receive_length=None, steps=500):
        initial = self.card_.prepareCommand(
            instruction, cla=0x80, data=data.chop(8), receive_length=receive_length
        )
        manager = self.loaded_.project.factory.simgr(initial)
        manager.explore(find=lambda state: state.addr.method.name == target, n=steps, num_find=2)
        self.assertFalse(manager.errored)
        if steps == 500:
            self.assertFalse(manager.active)
        return manager

    def replay(self, instruction, data, response):
        run = self.card_.transmit(instruction, cla=0x80, data=data)
        self.assertIsNotNone(run.uniqueState())
        result = run.summary()["completed"][0]
        self.assertEqual((result["sw"], result["response_hex"]), ("9000", response))

    def test_bundled_symbols_resolve_all_methods(self):
        report = self.loaded_.toDict()
        self.assertEqual(report["unresolved_symbols"], [])
        self.assertEqual(len(report["methods"]), 11)
        self.assertTrue(all(method["execution_ready"] for method in report["methods"]))

    def test_rejects_name1_binary_for_symdemo_symbols(self):
        with self.assertRaisesRegex(ResolutionError, "differs from CAP"):
            loadApplet(DEFAULT_CAP, symbols=symbolsPath("symdemo"))

    def test_rejects_name1_symbols(self):
        with self.assertRaisesRegex(ResolutionError, "differs from CAP"):
            loadApplet(capPath("symdemo"), symbols=DEFAULT_SYMBOLS)

    def test_rare_branch_has_eight_matching_inputs(self):
        data = claripy.BVS("data", 64)
        (state,) = self.search(0x10, data, "targetRare").found
        solutions = state.solver.eval_upto(data, 9, cast_to=bytes)
        self.assertEqual(len(set(solutions)), 8)
        expected = set()
        for first in range(256):
            second = 220 - first
            third = second ^ 0x58
            fourth = 303 - third
            fifth = fourth ^ 0xDB
            sixth = 253 - fifth
            seventh = sixth ^ 0xB6
            eighth = 221 - seventh
            values = (first, second, third, fourth, fifth, sixth, seventh, eighth)
            if (
                min(values) >= 0
                and max(values) <= 255
                and first ^ eighth == 0x2C
                and sum(values) == 997
            ):
                expected.add(bytes(values))
        self.assertEqual(set(solutions), expected)
        for value in solutions:
            self.replay(0x10, value, "1001")

    def test_overflow_range_and_replay(self):
        amount = claripy.BVS("amount", 16)
        (state,) = self.search(0x20, amount, "targetOverflow").found
        expected = amount.UGE(2768) & amount.ULE(10000)
        reached = claripy.And(*state.solver.constraints)
        self.assertFalse(claripy.Solver().satisfiable(extra_constraints=[expected != reached]))
        self.assertEqual((state.solver.min(amount), state.solver.max(amount)), (2768, 10000))
        self.replay(0x20, b"\x0a\xd0", "2001")

    def test_impossible_branch_is_unreachable(self):
        manager = self.search(0x30, claripy.BVS("data", 16), "targetImpossible")
        self.assertFalse(manager.found)

    def test_partial_input_cannot_reach_rare_branch(self):
        manager = self.search(0x10, claripy.BVS("data", 64), "targetRare", receive_length=7)
        self.assertFalse(manager.found)

    def test_limited_search_keeps_active_states(self):
        manager = self.search(0x10, claripy.BVS("data", 64), "targetRare", steps=1)
        self.assertFalse(manager.found)
        self.assertTrue(manager.active)
