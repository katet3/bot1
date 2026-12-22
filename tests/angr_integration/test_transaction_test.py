import unittest

from angr import claripy
from archinfo.arch_soot import SootNullConstant

from src.angr_integration import HeapError
from src.angr_integration.javacard_api import (
    JavaCardSession,
    TransactionTestAPI,
    byteValues,
    integer,
)
from src.angr_integration.javacard_api.framework import Applet, JCSystem, OwnerPIN, SystemException
from src.cap_decompile.components.static_field import ArrayInitInfo
from src.jcvm_ir.model import IRValidationError
from src.jcvm_ir.resolver import ReferenceResolver
from src.pipeline import buildAdaptedProgram, loadAngrProgram, loadCap, loadSymbols
from src.pysoot_adapter.errors import AdapterError
from tests.angr_integration.applet_fixture import capPath, loadProfile, symbolsPath


class TransactionTestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.loaded_ = loadProfile("transaction_test")

    def setUp(self):
        self.session_ = JavaCardSession(self.loaded_)
        self.session_.install()
        self.state_ = self.session_.state_
        self.receiver_ = self.state_.javacard.registrations_[self.session_.aid_]

    def test_all_external_signatures_and_installation(self):
        api = self.loaded_.readiness.api_
        self.assertIsInstance(api, TransactionTestAPI)
        self.assertEqual(len(self.loaded_.program.external_methods), 16)
        self.assertEqual(len(self.loaded_.program.methods), 4)
        self.assertEqual(self.loaded_.program.unresolved_symbols, ())
        for method in self.loaded_.program.external_methods:
            self.assertIsNotNone(api.lookup(method))
        for key in self.loaded_.program.methods:
            self.loaded_.readiness.require(key)
        self.assertEqual(self.session_.aid_, bytes.fromhex("010203040501"))
        self.assertEqual(len(self.state_.javacard.registrations_), 1)
        with self.assertRaisesRegex(SystemException, "ILLEGAL_AID"):
            Applet.registerDefault(self.state_, self.receiver_)

    def test_end_to_end_command_results(self):
        session = self.session_
        self.assertEqual(
            session.transmit(0, selecting=True).summary()["completed"][0]["sw"], "9000"
        )
        self.assertEqual(session.transmit(3, cla=0x80).summary()["completed"][0]["sw"], "6E00")
        expected_faults = {
            1: ("arithmetic_zero", 81),
            6: ("array_bounds", 242),
            10: ("apdu_illegal_use", 322),
        }
        parameter = claripy.BVS("p1", 8)
        for instruction in range(1, 13):
            with self.subTest(instruction=instruction):
                run = session.transmit(
                    instruction, p1=parameter if instruction == 4 else 0, max_steps=3000
                )
                self.assertFalse(run.active)
                if instruction in expected_faults:
                    self.assertFalse(run.completed)
                    (error,) = run.summary()["errors"]
                    self.assertEqual(
                        (error["code"], error["source"]["cap_offset"]), expected_faults[instruction]
                    )
                    if instruction == 10:
                        self.assertEqual(
                            (error["exception"], error["reason"]),
                            ("javacard.framework.APDUException", 1),
                        )
                    continue
                state = run.uniqueState()
                self.assertIsNotNone(state)
                result = run.summary()["completed"][0]
                self.assertEqual(
                    (result["sw"], result["response_hex"]),
                    ("9000", "0000" if instruction == 3 else ""),
                )
                heap = state.cap_heap
                owner = self.receiver_.type
                pin = heap.readStaticField(owner, "pin", OwnerPIN.class_name_)
                record = state.javacard.pins_[pin.allocation_id]
                self.assertEqual((record.try_limit, record.max_size), (3, 5))
                static = heap.readStaticField(owner, "stat_array", "byte[]")
                self.assertEqual(
                    byteValues(state, heap.readSlice(static, 0, 5), "static"), b"\4\0\0\0\0"
                )
                if instruction in (4, 5):
                    self.checkFilledArray(state, parameter, 0 if instruction == 4 else 256)
        self.assertTrue(session.state_.javacard.deletion_requested_)
        self.assertEqual(
            integer(
                session.state_,
                session.state_.cap_heap.readStaticField(owner, "static_var", "short"),
                "value",
            ),
            0,
        )

    def checkFilledArray(self, state, parameter, start):
        heap = state.cap_heap
        array = heap.readField(self.receiver_, self.receiver_.type, "array", "byte[]")
        if start:
            copied = heap.readSlice(array, 0, start)
            self.assertEqual(byteValues(state, copied, "copy"), bytes(range(255)) + b"\0")
        tail = heap.readSlice(array, start, 4096 - start)
        self.assertEqual(len(state.solver.eval_upto(parameter, 256)), 256)
        mismatch = claripy.Or(*(item[7:0] != parameter for item in tail))
        self.assertFalse(state.solver.satisfiable(extra_constraints=[mismatch]))

    def test_static_fields_are_shared_between_commands_but_isolated_between_paths(self):
        heap = self.state_.cap_heap
        owner = self.receiver_.type
        self.assertIsInstance(
            heap.readStaticField(owner, "pin", OwnerPIN.class_name_), SootNullConstant
        )
        heap.writeStaticField(owner, "static_var", "short", 0xABCD)
        sibling = self.state_.copy()
        run = self.session_.transmit(0x0C)
        self.assertEqual(len(run.completed), 1)
        changed = run.completed[0]
        self.assertEqual(
            integer(
                changed, changed.cap_heap.readStaticField(owner, "static_var", "short"), "short"
            ),
            0,
        )
        self.assertEqual(
            integer(
                sibling, sibling.cap_heap.readStaticField(owner, "static_var", "short"), "short"
            ),
            -21555,
        )
        pin = changed.cap_heap.readStaticField(owner, "pin", OwnerPIN.class_name_)
        self.assertEqual(integer(changed, OwnerPIN.getTriesRemaining(changed, pin), "tries"), 3)
        self.assertNotIn(pin.allocation_id, sibling.javacard.pins_)

    def test_rollback_restores_references_and_rejects_global_buffer(self):
        state = self.session_.prepareCommand(0x02)
        heap = state.cap_heap
        owner = self.receiver_.type
        with self.assertRaisesRegex(HeapError, "global_reference"):
            heap.writeStaticField(owner, "stat_array", "byte[]", state.javacard.buffer_)
        array = heap.newArray("byte", 2)
        JCSystem.beginTransaction(state)
        heap.writeStaticField(owner, "stat_array", "byte[]", array)
        heap.writeStaticField(owner, "static_var", "short", 42)
        JCSystem.abortTransaction(state)
        self.assertIsInstance(heap.readStaticField(owner, "stat_array", "byte[]"), SootNullConstant)
        self.assertEqual(
            integer(state, heap.readStaticField(owner, "static_var", "short"), "value"), 0
        )

    def test_arithmetic_fault_rolls_back_active_transaction_and_keeps_last_session_state(self):
        state = self.session_.prepareCommand(1)
        JCSystem.beginTransaction(state)
        state.cap_heap.writeStaticField(self.receiver_.type, "static_var", "short", 42)
        run = self.session_.run(state)
        self.assertEqual(run.errored[0].error.code, "arithmetic_zero")
        failed = run.errored[0].state
        self.assertEqual(JCSystem.getTransactionDepth(failed), 0)
        self.assertEqual(
            integer(
                failed,
                failed.cap_heap.readStaticField(self.receiver_.type, "static_var", "short"),
                "value",
            ),
            0,
        )
        self.assertIs(self.session_.state_, self.state_)

    def test_short_response_respects_applet_byte_order(self):
        self.state_.cap_heap.writeField(self.receiver_, self.receiver_.type, "var", "short", 0x89AB)
        report = self.session_.transmit(3).summary()
        self.assertEqual(report["completed"][0]["response_hex"], "AB89")

    def test_default_static_names_and_nonzero_initial_image(self):
        cap, symbols = (
            loadCap(capPath("transaction_test")),
            loadSymbols(symbolsPath("transaction_test")),
        )
        symbols.field_names.clear()
        component = cap.static_field
        component.default_value_count = 0
        component.non_default_value_count = 2
        component.non_default_values = bytes.fromhex("FEFE")
        program = buildAdaptedProgram(cap, symbols)
        loaded = loadAngrProgram(program, api_profile="transaction_test")
        session = JavaCardSession(loaded)
        session.install()
        state = session.state_
        self.assertEqual(
            integer(
                state,
                state.cap_heap.readStaticField(self.receiver_.type, "field_static_4", "short"),
                "value",
            ),
            -258,
        )
        self.assertEqual(session.transmit(0x0C).summary()["completed"][0]["sw"], "9000")

    def test_invalid_static_metadata_is_rejected(self):
        cap = loadCap(capPath("transaction_test"))
        fields = cap.descriptor.classes[0].fields
        duplicate = next(field for field in fields if field.is_static)
        fields.append(duplicate)
        with self.assertRaisesRegex(IRValidationError, "Ambiguous static field"):
            ReferenceResolver(cap)
        fields.pop()
        cap.static_field.image_size = 4
        with self.assertRaisesRegex(AdapterError, "outside CAP image"):
            buildAdaptedProgram(cap, loadSymbols(symbolsPath("transaction_test")))

    def test_array_initializer_is_applied_once_per_new_heap(self):
        cap = loadCap(capPath("transaction_test"))
        cap.static_field.array_init_count = 1
        cap.static_field.array_init = [ArrayInitInfo(3, 2, bytes((0x80, 1)))]
        program = buildAdaptedProgram(cap, loadSymbols(symbolsPath("transaction_test")))
        loaded = loadAngrProgram(program, api_profile="transaction_test")
        session = JavaCardSession(loaded)
        session.install()
        state = session.state_
        array = state.cap_heap.readStaticField(self.receiver_.type, "stat_array", "byte[]")
        self.assertEqual(integer(state, state.cap_heap.readArray(array, 0), "first"), -128)
        state.cap_heap.writeArray(array, 0, 9)
        next_state = session.prepareCommand(3)
        self.assertEqual(integer(next_state, next_state.cap_heap.readArray(array, 0), "first"), 9)

    def test_budget_exhaustion_does_not_commit_partial_state(self):
        result = self.session_.transmit(5, max_steps=1)
        self.assertEqual(len(result.active), 1)
        self.assertFalse(result.errored or result.completed)
        self.assertIs(self.session_.state_, self.state_)

    def test_incomplete_response_is_rejected(self):
        from src.angr_integration.javacard_api.framework import APDU

        state = self.session_.prepareCommand(7)
        APDU.setOutgoing(state, state.javacard.apdu_)
        APDU.setOutgoingLength(state, state.javacard.apdu_, 2)
        APDU.sendBytes(state, state.javacard.apdu_, 0, 1)
        result = self.session_.run(state)
        self.assertFalse(result.completed or result.active)
        self.assertEqual(result.errored[0].error.code, "apdu_incomplete")
