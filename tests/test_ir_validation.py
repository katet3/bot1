import unittest

from src.jcvm_ir.local_slots import hasLocal, mergeLocals, storeLocal
from src.soot_ir import Expr, Local, LoweringError, Method, MethodRef, Trap, Unit, Value
from src.soot_ir.analysis import makeBlocks, successors


class LocalSlotTests(unittest.TestCase):
    def test_integer_overlaps_two_previous_integers(self):
        slots = storeLocal((None,) * 4, 0, "int")
        original = storeLocal(slots, 2, "int")
        updated = storeLocal(original, 1, "int")
        self.assertEqual(original, ("int", "tail", "int", "tail"))
        self.assertEqual(updated, (None, "int", "tail", None))
        self.assertTrue(hasLocal(updated, 1, "int"))

    def test_overwriting_either_half_invalidates_integer(self):
        slots = storeLocal((None, None), 0, "int")
        for index in (0, 1):
            with self.subTest(index=index):
                updated = storeLocal(slots, index, "short")
                self.assertFalse(hasLocal(updated, 0, "int"))
                self.assertTrue(hasLocal(updated, index, "short"))
                self.assertIsNone(updated[1 - index])

    def test_invalid_writes_are_rejected(self):
        slots = (None, None)
        for index, kind in ((-1, "short"), (True, "short"), (1, "int"), (0, "void")):
            with self.subTest(index=index, kind=kind), self.assertRaises(IndexError):
                storeLocal(slots, index, kind)

    def test_merge_requires_same_type_on_all_incoming_paths(self):
        first = ("reference", "int", "tail", "short")
        second = ("reference", "short", None, "reference")
        merged = mergeLocals(mergeLocals(None, first), second)
        self.assertEqual(merged, ("reference", None, None, None))
        self.assertEqual(mergeLocals(merged, first), merged)


class ControlFlowTests(unittest.TestCase):
    def test_conditional_and_unconditional_targets(self):
        branch = Unit(0, "if", None, None, target=2)
        jump = Unit(1, "goto", None, None, target=0)
        self.assertEqual(tuple(successors(branch, 3)), (2, 1))
        self.assertEqual(tuple(successors(jump, 3)), (0,))
        for kind in ("return", "return_void", "throw"):
            self.assertEqual(tuple(successors(Unit(2, kind, None, None), 3)), ())

    def test_switch_preserves_cases_but_shares_target_blocks(self):
        switch = Unit(0, "switch", None, None, cases=((5, 2), (6, 2)), default_target=1)
        units = (switch, Unit(1, "return_void", None, None), Unit(2, "return_void", None, None))
        self.assertEqual(tuple(successors(switch, len(units))), (2, 2, 1))
        self.assertEqual(makeBlocks(units, ())[0].successors, (2, 1))

    def test_final_instruction_cannot_fall_through(self):
        with self.assertRaisesRegex(LoweringError, "falls off"):
            makeBlocks((Unit(0, "if", None, None, target=0),), ())

    def test_handlers_follow_priority_and_exclude_end_offset(self):
        units = tuple(Unit(label, "return_void", None, None) for label in range(3))
        traps = (
            Trap(0, 1, 1, "java.lang.Throwable", 1, True),
            Trap(0, 1, 2, "java.lang.ArithmeticException", 0, False),
        )
        blocks = makeBlocks(units, traps)
        self.assertEqual(blocks[0].exceptional_successors, (2, 1))
        self.assertEqual(blocks[1].exceptional_successors, ())

    def test_branch_skipping_assignment_cannot_read_local(self):
        zero = Value("constant", "int", value=0)
        result = Value("local", "int", name="result")
        condition = Expr("condition", "boolean", (zero, zero), "eq")
        units = (
            Unit(0, "if", None, None, right=condition, target=2),
            Unit(1, "assign", None, None, left=result, right=zero),
            Unit(2, "return", None, None, right=result),
        )
        method = Method(
            "branch",
            MethodRef("key", "Test", "run", (), "int", True),
            (Local("result", "int"),),
            units,
            makeBlocks(units, ()),
            (),
            (),
        )
        with self.assertRaisesRegex(LoweringError, "Use before definition at Unit 2"):
            method.validate()
