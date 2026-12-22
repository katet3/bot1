import unittest
from dataclasses import replace

from angr import claripy
from archinfo.arch_soot import SootNullConstant
from Crypto.Cipher import DES3

from src.angr_integration.errors import HeapError
from src.angr_integration.javacard_api import (
    JavaCardSession,
    byteValues,
    desCrypt,
    integer,
)
from src.angr_integration.javacard_api.crypto import Cipher
from src.angr_integration.javacard_api.framework import Util
from src.angr_integration.javacard_api.security import DESKey
from src.paths import DEFAULT_CAP
from src.pipeline import loadApplet
from tests.angr_integration.applet_fixture import assertBytePaths, loadProfile

KEY = bytes.fromhex("0123456789abcdef23456789abcdef01456789abcdef0123")
PLAIN = bytes.fromhex("54686520717566636b2062726f776e20666f78206a756d70")
ECB = bytes.fromhex("a826fd8ce53b855fcce21c8112256fe668d5c05dd9b6b900")
IV = bytes.fromhex("0102030405060708")


class JavaCardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.loaded_ = loadProfile("name1")

    def setUp(self):
        self.session_ = JavaCardSession(self.loaded_)
        self.session_.install()

    def field(self, state, name, value_type):
        reference = state.javacard.registrations_[self.session_.aid_]
        return state.cap_heap.readField(reference, reference.type, name, value_type)

    def send(self, *args, status_word=0x9000, **kwargs):
        run = self.session_.transmit(*args, **kwargs)
        self.assertEqual(run.errored, (), run.summary())
        self.assertEqual(run.active, ())
        self.assertEqual(len(run.completed), 1)
        state = run.completed[0]
        self.assertEqual(integer(state, state.javacard.status_, "sw", signed=False), status_word)
        return state

    def test_install_executes_constructor_and_registers_original_applet(self):
        state = self.session_.state_
        self.assertEqual(tuple(state.javacard.registrations_), (bytes.fromhex("11223344556600"),))
        self.assertTrue(state.javacard.deletion_requested_)
        self.assertFalse(state.javacard.installing_)
        self.assertIsInstance(
            self.field(state, "tempDesKey2", "javacard.security.Key"), SootNullConstant
        )
        self.assertEqual(state.solver.eval(self.field(state, "desKeyLen", "byte")), 0)
        self.assertEqual(
            state.solver.eval(state.cap_heap.arrayLength(self.field(state, "desKey", "byte[]"))), 32
        )
        self.assertEqual(
            sorted(class_info.algorithm for class_info in state.javacard.ciphers_.values()), [1, 5]
        )
        self.assertEqual([identifier.bits for identifier in state.javacard.keys_.values()], [192])
        self.assertTrue(
            all(identifier.data is None for identifier in state.javacard.keys_.values())
        )

    def test_commands_after_iso_exception_enter_fresh_java_frames(self):
        self.send(0xA4, selecting=True)
        self.send(0x7F, status_word=0x6D00)
        self.send(0x22, data=bytes(8), status_word=0x6985)
        self.send(0x20, 2, data=KEY)
        state = self.send(0x22, data=PLAIN)
        self.assertEqual(byteValues(state, state.javacard.response_, "out"), ECB)
        self.assertIsNone(state.javacard.exception_)

    def test_ecb_known_answer_and_cbc_match_independent_cipher_api(self):
        self.send(0x20, 2, data=KEY)
        self.send(0x21, data=IV)
        for p2, expected in ((0, ECB), (1, DES3.new(KEY, DES3.MODE_CBC, iv=IV).encrypt(PLAIN))):
            with self.subTest(p2=p2):
                state = self.send(0x22, 0, p2, PLAIN)
                self.assertEqual(byteValues(state, state.javacard.response_, "out"), expected)
                state = self.send(0x22, 1, p2, expected)
                self.assertEqual(byteValues(state, state.javacard.response_, "out"), PLAIN)

    def test_status_words_and_partial_receive_preserve_key(self):
        for args, kwargs, status_word in (
            ((0x20, 3), {"data": KEY}, 0x6A86),
            ((0x20, 2), {"data": KEY[:16]}, 0x6700),
            ((0x21,), {"data": IV[:7]}, 0x6700),
            ((0x22,), {"data": PLAIN[:7]}, 0x6700),
            ((0x20, 2), {"data": KEY, "receive_length": 8}, 0x6700),
        ):
            with self.subTest(args=args, kwargs=kwargs):
                end = self.send(*args, **kwargs, status_word=status_word)
                self.assertEqual(end.solver.eval(self.field(end, "desKeyLen", "byte")), 0)
                self.assertEqual(
                    byteValues(
                        end,
                        end.cap_heap.readSlice(self.field(end, "desKey", "byte[]"), 0, 32),
                        "key",
                    ),
                    bytes(32),
                )

        prepared = self.session_.prepareCommand(0x7F)
        self.assertEqual(
            byteValues(
                prepared, prepared.cap_heap.readSlice(prepared.javacard.buffer_, 5, 255), "tail"
            ),
            bytes(255),
        )

    def test_real_null_key_fault_has_exact_cap_location(self):
        self.send(0x20, 1, data=KEY[:16])
        previous = self.session_.state_
        run = self.session_.transmit(0x22, data=PLAIN[:8])
        self.assertEqual((len(run.completed), len(run.active), len(run.errored)), (0, 0, 1))
        error = run.errored[0].error
        self.assertEqual(error.code, "null_reference")
        self.assertEqual(
            (error.source.method_key, error.source.cap_offset),
            ("112233445566@1.0:internal:t6:o256", 41),
        )
        self.assertIs(self.session_.state_, previous)

    def test_symbolic_p1_explores_all_values_and_isolates_persistent_writes(self):
        p1 = claripy.BVS("test_key_p1", 8, explicit_name=True)
        previous = self.session_.state_
        run = self.session_.transmit(0x20, p1, data=KEY)
        self.assertEqual((len(run.completed), len(run.active), len(run.errored)), (3, 0, 0))
        self.assertIs(self.session_.state_, previous)
        by_status = {
            integer(
                completed_state, completed_state.javacard.status_, "SW", signed=False
            ): completed_state
            for completed_state in run.completed
        }
        self.assertEqual(set(by_status), {0x9000, 0x6700, 0x6A86})
        for status_word, condition in (
            (0x9000, p1 == 2),
            (0x6700, p1 == 1),
            (0x6A86, (p1 != 1) & (p1 != 2)),
        ):
            state = by_status[status_word]
            self.assertFalse(state.solver.satisfiable(extra_constraints=[~condition]))
            self.assertFalse(
                previous.solver.satisfiable(
                    extra_constraints=[condition, ~claripy.And(*state.solver.constraints)]
                )
            )
            self.assertEqual(
                state.solver.eval(self.field(state, "desKeyLen", "byte")),
                24 if status_word == 0x9000 else 0,
            )
        self.assertEqual(previous.solver.eval(self.field(previous, "desKeyLen", "byte")), 0)

    def test_symbolic_crypto_data_is_rejected_unless_uniquely_constrained(self):
        self.send(0x20, 2, data=KEY)
        item = claripy.BVS("plaintext_byte", 8, explicit_name=True)
        payload = (item, *PLAIN[1:])
        run = self.session_.transmit(0x22, data=payload)
        self.assertFalse(run.completed)
        self.assertEqual(len(run.errored), 1)
        self.assertEqual(run.errored[0].error.code, "symbolic_api_argument")
        state = self.session_.prepareCommand(0x22, data=payload)
        state.solver.add(item == PLAIN[0])
        run = self.session_.run(state)
        self.assertFalse(run.errored)
        self.assertEqual(len(run.completed), 1)
        end = run.completed[0]
        self.assertEqual(byteValues(end, end.javacard.response_, "out"), ECB)

    def test_transaction_rollback_excludes_transient_buffer_and_key_data(self):
        state = self.session_.prepareCommand(0x7F)
        heap, card = state.cap_heap, state.javacard
        receiver = card.registrations_[self.session_.aid_]
        array = self.field(state, "desKey", "byte[]")
        key = self.field(state, "tempDesKey3", "javacard.security.Key")
        card.begin()
        heap.writeSlice(array, 0, KEY)
        heap.writeField(receiver, receiver.type, "desKeyLen", "byte", 24)
        heap.writeSlice(card.buffer_, 5, b"X")
        DESKey.setKey(state, key, array, 0)
        card.abort()
        self.assertEqual(byteValues(state, heap.readSlice(array, 0, 32), "key"), bytes(32))
        self.assertEqual(state.solver.eval(self.field(state, "desKeyLen", "byte")), 0)
        self.assertEqual(byteValues(state, heap.readSlice(card.buffer_, 5, 1), "buffer"), b"X")
        self.assertEqual(
            byteValues(state, card.keys_[key.allocation_id].data, "transient key"), KEY
        )

    def test_transaction_snapshots_are_independent_and_commit_persists(self):
        base = self.session_.prepareCommand(0x7F)
        base.javacard.begin()
        left, right = base.copy(), base.copy()
        for state, byte in ((left, 7), (right, 9)):
            state.cap_heap.writeSlice(self.field(state, "desKey", "byte[]"), 0, [byte])
        left.javacard.abort()
        right.javacard.commit()
        for state, expected in ((base, 0), (left, 0), (right, 9)):
            self.assertEqual(
                state.solver.eval(
                    state.cap_heap.readArray(self.field(state, "desKey", "byte[]"), 0)
                ),
                expected,
            )
        self.assertIsNotNone(base.javacard.transaction_)

    def test_unfinished_transaction_aborts_at_command_boundary(self):
        state = self.session_.prepareCommand(0x7F)
        state.javacard.begin()
        state.cap_heap.writeSlice(self.field(state, "desKey", "byte[]"), 0, [17])
        run = self.session_.run(state)
        self.assertFalse(run.errored)
        end = run.completed[0]
        self.assertEqual(integer(end, end.javacard.status_, "SW", signed=False), 0x6D00)
        self.assertIsNone(end.javacard.transaction_)
        self.assertEqual(
            end.solver.eval(end.cap_heap.readArray(self.field(end, "desKey", "byte[]"), 0)), 0
        )

    def test_transaction_allocation_nesting_and_invalid_commit_fail_explicitly(self):
        state = self.session_.state_.copy()
        with self.assertRaisesRegex(HeapError, "transaction_not_in_progress"):
            state.javacard.commit()
        state.javacard.begin()
        with self.assertRaisesRegex(HeapError, "transaction_in_progress"):
            state.javacard.begin()
        with self.assertRaisesRegex(HeapError, "transaction_allocation"):
            state.cap_heap.newArray("byte", 8)

    def test_normal_return_with_open_transaction_is_not_success(self):
        state = self.session_.prepareCommand(0xA4, selecting=True)
        state.javacard.begin()
        state.cap_heap.writeSlice(self.field(state, "desKey", "byte[]"), 0, [17])
        run = self.session_.run(state)
        self.assertFalse(run.completed)
        self.assertEqual(len(run.errored), 1)
        self.assertEqual(run.errored[0].error.code, "uncommitted_transaction")
        end = run.errored[0].state
        self.assertIsNone(end.javacard.status_)
        self.assertIsNone(end.javacard.transaction_)
        self.assertEqual(
            end.solver.eval(end.cap_heap.readArray(self.field(end, "desKey", "byte[]"), 0)), 0
        )

    def test_api_arraycopy_overlap_and_failure_atomicity(self):
        state = self.session_.state_.copy()
        array = state.cap_heap.newArray("byte", 8)
        state.cap_heap.writeSlice(array, 0, range(8))
        self.assertEqual(Util.arrayCopy(state, array, 0, array, 2, 6), 8)
        expected = bytes([0, 1, 0, 1, 2, 3, 4, 5])
        self.assertEqual(
            byteValues(state, state.cap_heap.readSlice(array, 0, 8), "array"), expected
        )
        with self.assertRaisesRegex(HeapError, "array_bounds"):
            Util.arrayCopy(state, array, 0, array, 2, 7)
        self.assertEqual(
            byteValues(state, state.cap_heap.readSlice(array, 0, 8), "array"), expected
        )

    def test_global_apdu_references_cannot_escape_to_persistent_fields(self):
        state = self.session_.prepareCommand(0x7F)
        receiver = state.javacard.registrations_[self.session_.aid_]
        with self.assertRaisesRegex(HeapError, "global_reference"):
            state.cap_heap.writeField(
                receiver, receiver.type, "desKey", "byte[]", state.javacard.buffer_
            )
        references = state.cap_heap.newArray("javacard.framework.APDU", 1)
        with self.assertRaisesRegex(HeapError, "global_reference"):
            state.cap_heap.writeArray(references, 0, state.javacard.apdu_)

    def test_api_binding_identity_and_unsupported_algorithms_are_checked(self):
        api = self.loaded_.readiness.api_
        reference = next(
            method for method in self.loaded_.program.external_methods if method.name == "setKey"
        )
        with self.assertRaisesRegex(HeapError, "api_binding"):
            api.lookup(replace(reference, name="wrongName"))
        with self.assertRaisesRegex(HeapError, "api_unsupported"):
            Cipher.getInstance(self.session_.state_.copy(), 99, 0)

    def test_unmodeled_interface_implementation_requires_cap_token_map(self):
        from src.angr_integration.execution.calls import CallResolver
        from src.angr_integration.loading.readiness import walk
        from src.angr_integration.memory.schema import HeapSchema
        from src.pysoot_adapter import ClassMetadata

        api = self.loaded_.readiness.api_
        schema = HeapSchema(
            self.loaded_.program,
            (
                *api.classes_,
                ClassMetadata("custom.DESKey", "java.lang.Object", ("javacard.security.DESKey",)),
            ),
        )
        resolver = CallResolver(self.loaded_.program, self.loaded_.index, schema, api)
        node = next(
            count
            for method in self.loaded_.program.methods.values()
            for block in method.blocks
            for completed_state in block.statements
            for count in walk(completed_state)
            if type(count).__name__ == "SootInterfaceInvokeExpr"
        )
        with self.assertRaisesRegex(HeapError, "interface_dispatch"):
            resolver.resolve(node, "custom.DESKey")

    def test_dofinal_iv_reset_deselect_and_key_change_guard(self):
        self.send(0x20, 2, data=KEY)
        self.send(0x21, data=IV)
        end = self.send(0x22, 0, 1, PLAIN)
        cipher_ref = self.field(end, "desCbcCipher", "javacardx.crypto.Cipher")
        self.assertEqual(end.javacard.ciphers_[cipher_ref.allocation_id].iv, (0,) * 8)
        key_ref = self.field(end, "tempDesKey3", "javacard.security.Key")
        copied = end.copy()
        DESKey.setKey(copied, key_ref, self.field(copied, "desKey", "byte[]"), 0)
        with self.assertRaisesRegex(HeapError, "api_unspecified"):
            Cipher.doFinal(
                copied, cipher_ref, copied.javacard.buffer_, 0, 8, copied.javacard.buffer_, 0
            )
        copied.javacard.deselect()
        self.assertIsNone(copied.javacard.keys_[key_ref.allocation_id].data)
        self.assertIsNotNone(end.javacard.keys_[key_ref.allocation_id].data)

    def test_step_budget_never_reports_success_or_updates_card_state(self):
        previous = self.session_.state_
        run = self.session_.transmit(0x7F, max_steps=1)
        self.assertTrue(run.active)
        self.assertFalse(run.completed)
        self.assertIs(self.session_.state_, previous)

    def test_single_two_three_key_des_and_degenerate_key(self):
        key, plain, expected = (
            bytes.fromhex(completed_state)
            for completed_state in ("133457799BBCDFF1", "0123456789ABCDEF", "85E813540F0AB405")
        )
        for expanded in (key, key * 2, key * 3):
            self.assertEqual(desCrypt(plain, expanded, 2, 5, bytes(8)), expected)
            self.assertEqual(desCrypt(expected, expanded, 1, 5, bytes(8)), plain)
        self.assertEqual(desCrypt(PLAIN, KEY, 2, 5, bytes(8)), ECB)
        for key in (KEY[:16], KEY):
            self.assertEqual(
                desCrypt(PLAIN, key, 2, 1, IV), DES3.new(key, DES3.MODE_CBC, iv=IV).encrypt(PLAIN)
            )

    def test_auto_profile_preserves_key_selection_statuses(self):
        session = JavaCardSession(loadApplet(DEFAULT_CAP))
        session.install()
        mode = claripy.BVS("key_type", 8)
        run = session.transmit(0x20, mode, data=bytes(24))
        assertBytePaths(
            self,
            run,
            mode,
            {
                frozenset({1}): (0x6700, b""),
                frozenset({2}): (0x9000, b""),
                frozenset(range(256)) - {1, 2}: (0x6A86, b""),
            },
        )


if __name__ == "__main__":
    unittest.main()
