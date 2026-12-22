import hashlib
import unittest
from unittest.mock import patch

from angr import claripy

from src.angr_integration import DependencyError, HeapError, LoaderError
from src.angr_integration.javacard_api import JavaCardSession, createProfile
from src.angr_integration.javacard_api.security import AESKey, DESKey
from tests.angr_integration.applet_fixture import (
    assertBytePaths,
    checkCommand,
    loadProfile,
    receiveCommand,
)
from tests.angr_integration.crypto_fixture import CIPHERTEXT, INITIAL_VECTOR, PLAINTEXT, TEST_KEY


class CryptoTestAppletTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.loaded_ = loadProfile("crypto_test")

    def test_all_cap_references_are_resolved(self):
        loaded = self.loaded_
        self.assertEqual(len(loaded.program.methods), 5)
        self.assertEqual(len(loaded.program.external_methods), 25)
        self.assertFalse(loaded.program.unresolved_symbols)
        for key in loaded.program.methods:
            loaded.readiness.require(key)
        for reference in loaded.program.external_methods:
            self.assertIsNotNone(loaded.readiness.api_.lookup(reference))

    def test_command_sequence_and_complete_mode_coverage(self):
        session = JavaCardSession(self.loaded_)
        session.install()
        self.assertEqual(session.aid_.hex().upper(), "F043525950544F01")
        checkCommand(session, 0x13, expected=bytes.fromhex("0e008000"))
        checkCommand(session, 0x11, mode=2, status=0x6985)
        checkCommand(session, 0x10, TEST_KEY[:-1], status=0x6700)
        checkCommand(session, 0x10, TEST_KEY)
        checkCommand(session, 0x13, expected=bytes.fromhex("0e008001"))
        checkCommand(session, 0x11, INITIAL_VECTOR + PLAINTEXT, mode=2, expected=CIPHERTEXT)
        checkCommand(session, 0x11, INITIAL_VECTOR + CIPHERTEXT, mode=1, expected=PLAINTEXT)
        mode = claripy.BVS("mode", 8)
        payload = tuple(
            claripy.If(mode == 1, claripy.BVV(encrypted, 8), claripy.BVV(plain, 8))
            for encrypted, plain in zip(CIPHERTEXT, PLAINTEXT, strict=True)
        )
        run = session.transmit(0x11, p1=mode, cla=0x80, data=(*INITIAL_VECTOR, *payload))
        assertBytePaths(
            self,
            run,
            mode,
            {
                frozenset({1}): (0x9000, PLAINTEXT),
                frozenset({2}): (0x9000, CIPHERTEXT),
                frozenset(range(256)) - {1, 2}: (0x6A86, b""),
            },
        )
        checkCommand(session, 0x12)
        checkCommand(session, 0x13, expected=bytes.fromhex("0e008000"))
        checkCommand(session, 0x11, mode=1, status=0x6985)
        checkCommand(session, 0x7F, status=0x6D00)

    def test_digest_continuation_reset_and_random_bytes(self):
        session = JavaCardSession(self.loaded_)
        session.install()
        checkCommand(session, 0x20, b"a")
        checkCommand(session, 0x21, b"bc", expected=hashlib.sha256(b"abc").digest())
        checkCommand(session, 0x20, b"ignored")
        checkCommand(session, 0x22)
        checkCommand(session, 0x21, expected=hashlib.sha256().digest())
        self.assertEqual(len(receiveCommand(session, 0x30)), 16)

    def test_key_deselection_and_partial_command(self):
        session = JavaCardSession(self.loaded_)
        session.install()

        def send(instruction, data=b"", **options):
            run = session.transmit(instruction, cla=0x80, data=data, **options)
            self.assertFalse(run.errored or run.active)
            return run.summary()["completed"][0]["sw"]

        self.assertEqual(send(0x10, TEST_KEY), "9000")
        self.assertEqual(send(0x11, INITIAL_VECTOR + PLAINTEXT, p1=2, receive_length=16), "6700")
        self.assertEqual(send(0x11, INITIAL_VECTOR + PLAINTEXT, p1=2), "9000")
        session.state_.javacard.deselect()
        self.assertEqual(send(0x11, INITIAL_VECTOR + PLAINTEXT, p1=2), "6985")
        self.assertEqual(send(0x10, TEST_KEY), "9000")
        self.assertEqual(send(0x11, INITIAL_VECTOR + PLAINTEXT, p1=1), "9000")

    def test_random_response_is_symbolic_only_when_requested(self):
        with self.assertRaises(LoaderError):
            JavaCardSession(self.loaded_, symbolic_random=1)
        session = JavaCardSession(self.loaded_, symbolic_random=True)
        session.install()
        run = session.transmit(0x30, cla=0x80)
        with self.assertRaisesRegex(HeapError, "symbolic_api_argument"):
            run.summary()
        values = run.completed[0].javacard.response_
        self.assertEqual(len(values), 16)
        self.assertTrue(all(value.symbolic for value in values))
        self.assertEqual(len({name for value in values for name in value.variables}), 16)

    def test_interface_bindings_match_exported_order(self):
        api = self.loaded_.readiness.api_
        self.assertEqual(len(api.models_), 134)
        for token, implementation, set_token, get_token in ((10, DESKey, 5, 4), (20, AESKey, 4, 5)):
            self.assertEqual(
                api.models_[f"a0000000620102@1.5:c{token}:t1:m{set_token}"].handler,
                implementation.setKey,
            )
            self.assertEqual(
                api.models_[f"a0000000620102@1.5:c{token}:t1:m{get_token}"].handler,
                implementation.getKey,
            )
        self.assertEqual(
            api.models_["a0000000620201@1.5:c1:t6:m2"].params, ("byte", "byte", "boolean")
        )
        self.assertEqual(
            api.models_["a0000000620102@1.5:c13:t6:m1"].params, ("byte", "byte", "short", "boolean")
        )
        self.assertNotIn("a0000000620102@1.5:c20:t1:m4", createProfile("name1").models_)
        self.assertEqual(len(createProfile("transaction_test").models_), 96)

    def test_optional_dependencies_are_checked_per_profile(self):
        with patch(
            "src.angr_integration.javacard_api.profiles.import_module", side_effect=ImportError
        ):
            self.assertIsNotNone(createProfile("transaction_test"))
            self.assertIsNotNone(createProfile("symdemo"))
            with self.assertRaisesRegex(DependencyError, "requirements-javacard.txt"):
                createProfile("crypto_test")

    def test_partial_input_cannot_replace_a_key_or_change_digest(self):
        session = JavaCardSession(self.loaded_)
        session.install()
        for instruction, data, count in (
            (0x10, TEST_KEY + b"x", 16),
            (0x20, b"ab", 1),
            (0x21, b"abc", 2),
        ):
            with self.subTest(instruction=instruction):
                result = session.transmit(instruction, cla=0x80, data=data, receive_length=count)
                self.assertEqual(result.summary()["completed"][0]["sw"], "6700")
        status = session.transmit(0x13, cla=0x80)
        self.assertEqual(status.summary()["completed"][0]["response_hex"], "0E008000")
        final = session.transmit(0x21, cla=0x80, data=b"abc")
        self.assertEqual(
            final.summary()["completed"][0]["response_hex"],
            hashlib.sha256(b"abc").hexdigest().upper(),
        )
