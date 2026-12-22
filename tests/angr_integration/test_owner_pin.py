import unittest

from angr import claripy
from archinfo.arch_soot import SootNullConstant

from src.angr_integration import HeapError
from src.angr_integration.javacard_api import JavaCardSession, integer
from src.angr_integration.javacard_api.framework import (
    PIN,
    JCSystem,
    OwnerPIN,
    PINException,
)
from tests.angr_integration.applet_fixture import loadProfile


class OwnerPINTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        session = JavaCardSession(loadProfile("transaction_test"))
        session.install()
        cls.base_ = session.prepareCommand(0)

    def setUp(self):
        self.state_ = self.base_.copy()
        heap = self.state_.cap_heap
        self.pin_ = heap.newObject(OwnerPIN.class_name_)
        OwnerPIN.initialize(self.state_, self.pin_, 3, 5)
        self.data_ = heap.newArray("byte", 6)
        heap.writeSlice(self.data_, 0, (0, 0x80, 0xFF, 2, 0, 1))
        OwnerPIN.update(self.state_, self.pin_, self.data_, 1, 3)

    def assertStatus(self, remaining, validated, state=None):
        state = self.state_ if state is None else state
        self.assertEqual(
            integer(state, PIN.getTriesRemaining(state, self.pin_), "tries"), remaining
        )
        self.assertEqual(
            integer(state, PIN.isValidated(state, self.pin_), "validated"), int(validated)
        )

    def check(self, offset, expected, length=3):
        value = PIN.check(self.state_, self.pin_, self.data_, offset, length)
        self.assertEqual(integer(self.state_, value, "result"), int(expected))

    def test_limit_and_size_are_positive_java_bytes(self):
        for limit, size in ((0, 1), (3, -1), (3, 0), (128, 5), (2, 128)):
            with self.subTest(limit=limit, size=size), self.assertRaises(PINException) as raised:
                OwnerPIN.initialize(
                    self.state_, self.state_.cap_heap.newObject(OwnerPIN.class_name_), limit, size
                )
            self.assertEqual(raised.exception.reason_, PINException.ILLEGAL_VALUE)

    def test_uninitialized_value_is_never_validated(self):
        receiver = self.state_.cap_heap.newObject(OwnerPIN.class_name_)
        OwnerPIN.initialize(self.state_, receiver, 3, 4)
        result = OwnerPIN.check(self.state_, receiver, self.data_, 0, 0)
        self.assertEqual(integer(self.state_, result, "result"), 0)

    def test_blocking_reset_and_unblock(self):
        self.assertStatus(3, False)
        for tries in (2, 1, 0):
            self.check(0, False)
            PIN.reset(self.state_, self.pin_)
            self.assertStatus(tries, False)
        self.check(1, False)
        self.assertStatus(0, False)
        OwnerPIN.resetAndUnblock(self.state_, self.pin_)
        self.assertStatus(3, False)
        self.check(1, True)
        self.assertStatus(3, True)
        PIN.reset(self.state_, self.pin_)
        self.assertStatus(3, False)

    def test_check_resets_counter_and_invalidates_on_failure(self):
        self.check(1, False, 2)
        self.assertStatus(2, False)
        self.check(1, True)
        self.assertStatus(3, True)
        self.check(0, False)
        self.assertStatus(2, False)

    def test_update_copies_value_and_rejects_oversize_without_changes(self):
        self.state_.cap_heap.writeArray(self.data_, 1, 0)
        self.check(1, False)
        with self.assertRaises(PINException):
            OwnerPIN.update(self.state_, self.pin_, self.data_, 0, 6)
        self.assertStatus(2, False)
        self.state_.cap_heap.writeArray(self.data_, 1, 0x80)
        self.check(1, True)
        OwnerPIN.update(self.state_, self.pin_, self.data_, 2, 2)
        self.assertStatus(3, False)
        self.check(2, True, 2)

    def test_invalid_ranges_and_null_consume_attempts(self):
        self.check(1, True)
        for array, offset, expected, tries in (
            (self.data_, -1, "array_bounds", 2),
            (self.data_, 5, "array_bounds", 1),
            (SootNullConstant(), 0, "null_reference", 0),
        ):
            with self.assertRaisesRegex(HeapError, expected):
                PIN.check(self.state_, self.pin_, array, offset, 3)
            self.assertStatus(tries, False)

    def test_check_and_unblock_persist_while_update_is_rolled_back(self):
        state = self.state_
        self.check(0, False)
        JCSystem.beginTransaction(state)
        OwnerPIN.update(state, self.pin_, self.data_, 0, 3)
        self.assertStatus(3, False)
        JCSystem.abortTransaction(state)
        self.assertStatus(2, False)
        JCSystem.beginTransaction(state)
        sibling = state.copy()
        self.check(0, False)
        JCSystem.abortTransaction(state)
        JCSystem.abortTransaction(sibling)
        self.assertStatus(1, False)
        self.assertStatus(2, False, sibling)
        JCSystem.beginTransaction(state)
        OwnerPIN.resetAndUnblock(state, self.pin_)
        JCSystem.abortTransaction(state)
        self.assertStatus(3, False)
        self.check(1, True)

    def test_card_reset_clears_flag_but_keeps_tries(self):
        state = self.state_
        self.check(0, False)
        OwnerPIN.setValidatedFlag(state, self.pin_, 1)
        self.assertEqual(integer(state, OwnerPIN.getValidatedFlag(state, self.pin_), "flag"), 1)
        state.javacard.reset()
        self.assertStatus(2, False)
        self.check(1, True)

    def test_symbolic_byte_is_preserved_in_both_paths(self):
        state = self.state_
        symbolic = claripy.BVS("test_byte", 8)
        state.cap_heap.writeArray(self.data_, 2, symbolic)
        result = PIN.check(state, self.pin_, self.data_, 1, 3)
        self.assertTrue(result.symbolic)
        accepted, rejected = state.copy(), state.copy()
        accepted.solver.add(symbolic == 0xFF)
        rejected.solver.add(symbolic != 0xFF)
        self.assertStatus(3, True, accepted)
        self.assertStatus(2, False, rejected)
        self.assertTrue(state.solver.satisfiable(extra_constraints=[result == 0]))
        self.assertTrue(state.solver.satisfiable(extra_constraints=[result == 1]))

    def test_interface_dispatch_matches_owner_methods(self):
        state = self.state_
        api = state.project.loader.main_object.cap_api_
        for method_token, name, args in (
            (0, "check", (self.data_, 1, 3)),
            (1, "getTriesRemaining", ()),
            (2, "isValidated", ()),
            (3, "reset", ()),
        ):
            model = api.models_[f"a0000000620101@1.3:c1:t1:m{method_token}"]
            self.assertEqual(model.name, name)
            self.assertTrue(api.acceptsReceiver(model, self.pin_.type, state.cap_heap.schema_))
            api.invoke(state, model, self.pin_, args)
        self.assertStatus(3, False)

    def test_reset_does_not_change_snapshot_when_pin_is_not_validated(self):
        self.check(0, False)
        JCSystem.beginTransaction(self.state_)
        OwnerPIN.update(self.state_, self.pin_, self.data_, 0, 3)
        PIN.reset(self.state_, self.pin_)
        JCSystem.abortTransaction(self.state_)
        self.assertStatus(2, False)
        self.check(1, True)

    def test_pin_update_commit_and_isolation(self):
        original = self.state_.copy()
        JCSystem.beginTransaction(self.state_)
        OwnerPIN.update(self.state_, self.pin_, self.data_, 0, 3)
        JCSystem.commitTransaction(self.state_)
        self.check(0, True)
        self.assertStatus(3, False, original)
        self.assertEqual(
            integer(original, PIN.check(original, self.pin_, self.data_, 1, 3), "result"), 1
        )

    def test_interface_check_executes_through_angr(self):
        from src.soot_ir import Expr, MethodRef, Value
        from tests.angr_integration.test_heap import const, load, local, method, unit

        pin = local("pin", PIN.class_name_)
        data = local("data", "byte[]")
        result = local("result", "boolean")
        check = MethodRef(
            "a0000000620101@1.3:c1:t1:m0",
            PIN.class_name_,
            "check",
            ("byte[]", "short", "byte"),
            "boolean",
            False,
        )
        caller = method(
            [
                unit(0, "identity", left=pin, right=Value("parameter", pin.type, index=0)),
                unit(1, "identity", left=data, right=Value("parameter", data.type, index=1)),
                unit(
                    2,
                    "assign",
                    left=result,
                    right=Expr(
                        "invoke",
                        "boolean",
                        (pin, data, const(0, "short"), const(1, "byte")),
                        method=check,
                        mode="interface",
                    ),
                ),
                unit(3, "return", right=result),
            ],
            (pin, data, result),
            params=(pin.type, data.type),
            return_type="boolean",
        )
        loaded = load(caller, api_profile="transaction_test")
        base = loaded.createHeapState()
        receiver = base.cap_heap.newObject(OwnerPIN.class_name_)
        array = base.cap_heap.newArray("byte", 1)
        OwnerPIN.initialize(base, receiver, 3, 5)
        OwnerPIN.update(base, receiver, array, 0, 1)
        base.cap_heap.writeArray(array, 0, 1)
        state = loaded.createCallState(args=[receiver, array], base_state=base)
        manager = loaded.project.factory.simgr(state).run(n=10)
        self.assertFalse(manager.errored or manager.active)
        self.assertEqual(len(manager.deadended), 1)
        end = manager.deadended[0]
        self.assertEqual(integer(end, end.regs.invoke_return_value, "checked"), 0)
        self.assertEqual(integer(end, OwnerPIN.getTriesRemaining(end, receiver), "remaining"), 2)
        self.assertEqual(integer(base, OwnerPIN.getTriesRemaining(base, receiver), "base"), 3)
