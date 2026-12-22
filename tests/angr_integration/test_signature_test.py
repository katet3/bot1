import hashlib
import hmac
import unittest

from angr import claripy

from src.angr_integration.javacard_api import (
    JavaCardSession,
    byteValues,
    createProfile,
    integer,
)
from src.angr_integration.javacard_api.security import (
    HMACKey,
    InitializedMessageDigest,
    Key,
    MessageDigest,
    Signature,
)
from tests.angr_integration.applet_fixture import assertBytePaths, loadProfile
from tests.angr_integration.signature_fixture import (
    CRC_MESSAGE,
    SHA256_PREFIX,
    SHA256_STATE,
    TEST_KEY,
    TEST_MESSAGE,
    TEST_TAG,
)


class SignatureAppletTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.loaded_ = loadProfile("signature_test")

    def setUp(self):
        self.session_ = JavaCardSession(self.loaded_)
        self.session_.install()

    def send(self, instruction, data=b"", status=0x9000, **options):
        run = self.session_.transmit(instruction, cla=0x80, data=data, **options)
        self.assertFalse(run.active or run.errored)
        self.assertEqual(len(run.completed), 1)
        state = run.completed[0]
        self.assertEqual(integer(state, state.javacard.status_, "status", signed=False), status)
        return byteValues(state, state.javacard.response_, "response")

    def test_api_subset_and_resolved_calls(self):
        api = self.loaded_.readiness.api_
        self.assertEqual(len(api.models_), 163)
        self.assertEqual(len(createProfile("crypto_test").models_), 134)
        self.assertEqual(len(self.loaded_.program.methods), 6)
        self.assertEqual(len(self.loaded_.program.external_methods), 28)
        self.assertFalse(self.loaded_.program.unresolved_symbols)
        for method in self.loaded_.program.methods:
            self.loaded_.readiness.require(method)
        for reference in self.loaded_.program.external_methods:
            self.assertIsNotNone(api.lookup(reference))
        for token, tag, method, handler in (
            (23, 1, 4, HMACKey.setKey),
            (23, 1, 5, HMACKey.getKey),
            (15, 3, 7, Signature.verify),
            (26, 3, 6, InitializedMessageDigest.setInitialDigest),
            (11, 6, 2, MessageDigest.getInitializedMessageDigestInstance),
        ):
            self.assertEqual(
                api.models_[f"a0000000620102@1.5:c{token}:t{tag}:m{method}"].handler, handler
            )

    def test_inherited_dispatch_and_type_checks(self):
        state = self.session_.state_
        api = self.loaded_.readiness.api_
        schema = state.cap_heap.schema_
        for method, implementation in (
            ("c0:t1:m1", HMACKey),
            ("c4:t1:m0", HMACKey),
            ("c11:t3:m1", InitializedMessageDigest),
        ):
            model = api.models_["a0000000620102@1.5:" + method]
            self.assertTrue(api.acceptsReceiver(model, implementation.implementation_name_, schema))
            self.assertFalse(api.acceptsReceiver(model, Signature.implementation_name_, schema))
        key = next(iter(state.javacard.keys_))
        self.assertEqual(Key.getSize(state, state.cap_heap.references_[key]), 160)

    def test_hmac_and_invalid_inputs(self):
        self.assertEqual(self.session_.aid_.hex().upper(), "F05349474E415401")
        self.send(0x20, TEST_MESSAGE, 0x6985)
        self.send(0x10, TEST_KEY[:-1], 0x6700)
        self.send(0x10, TEST_KEY)
        self.assertEqual(self.send(0x20, TEST_MESSAGE), TEST_TAG)
        changed = TEST_TAG[:-1] + bytes([TEST_TAG[-1] ^ 1])
        self.send(0x21, TEST_MESSAGE + TEST_TAG)
        self.send(0x21, TEST_MESSAGE + changed, 0x6984)
        self.send(0x21, TEST_TAG[:-1], 0x6700)
        self.send(0x21, TEST_MESSAGE + TEST_TAG)
        self.send(0x11)
        self.send(0x21, TEST_MESSAGE + TEST_TAG, 0x6985)
        self.send(0x40, SHA256_STATE, 0x6700)
        self.send(0x7F, status=0x6D00)

    def test_checksum_values_and_symbolic_last_byte(self):
        self.assertEqual(self.send(0x30, b"\xff" * 2 + CRC_MESSAGE), bytes.fromhex("D64E"))
        self.assertEqual(self.send(0x31, b"\xff" * 4 + CRC_MESSAGE), bytes.fromhex("CBF43926"))
        self.send(0x31, b"\xff" * 3, 0x6700)
        self.send(0x32, CRC_MESSAGE)
        self.send(0x32, CRC_MESSAGE[:-1] + b"0", 0x6984)
        last_byte = claripy.BVS("last_byte", 8)
        run = self.session_.transmit(0x32, cla=0x80, data=(*CRC_MESSAGE[:-1], last_byte))
        assertBytePaths(
            self,
            run,
            last_byte,
            {
                frozenset({CRC_MESSAGE[-1]}): (0x9000, b""),
                frozenset(range(256)) - {CRC_MESSAGE[-1]}: (0x6984, b""),
            },
        )

    def test_incomplete_replacement_and_deselection(self):
        self.send(0x10, TEST_KEY)
        self.send(0x10, bytes(20), 0x6700, receive_length=19)
        self.assertEqual(self.send(0x20, TEST_MESSAGE), TEST_TAG)
        self.session_.state_.javacard.deselect()
        self.send(0x20, TEST_MESSAGE, 0x6985)
        self.send(0x10, TEST_KEY)
        self.send(0x21, TEST_MESSAGE + TEST_TAG)
        self.session_.state_.javacard.reset()
        self.send(0x21, TEST_MESSAGE + TEST_TAG, 0x6985)

    def test_short_apdu_limits_and_overlap(self):
        self.send(0x10, TEST_KEY)
        for size in (0, 1, 31, 32, 63, 128, 223, 255):
            message = bytes(range(size))
            expected = hmac.digest(TEST_KEY, message, "sha256")
            self.assertEqual(self.send(0x20, message), expected)
            if size + len(expected) <= 255:
                self.send(0x21, message + expected)
            self.assertEqual(self.send(0x41, message), hashlib.sha256(message).digest())

    def test_continuation_across_multiple_blocks(self):
        header = SHA256_STATE + len(SHA256_PREFIX).to_bytes(8, "big")
        for size in (0, 55, 56, 64, 127, 215):
            suffix = bytes(range(size))
            result = self.send(0x40, header + suffix)
            self.assertEqual(result, hashlib.sha256(SHA256_PREFIX + suffix).digest())

    def test_bad_import_reports_reason_and_preserves_session(self):
        before = self.session_.state_
        run = self.session_.transmit(0x40, cla=0x80, data=SHA256_STATE + bytes(8))
        self.assertFalse(run.completed or run.active)
        self.assertEqual(len(run.errored), 1)
        self.assertEqual(run.summary()["errors"][0]["reason"], 1)
        self.assertIs(self.session_.state_, before)
        self.assertEqual(self.send(0x41, b"abc"), hashlib.sha256(b"abc").digest())

    def test_symbolic_mac_input_is_not_silently_concretized(self):
        self.send(0x10, TEST_KEY)
        byte = claripy.BVS("message_input", 8)
        run = self.session_.transmit(0x20, cla=0x80, data=(byte,))
        self.assertEqual(run.summary()["errors"][0]["code"], "symbolic_api_argument")
        self.assertFalse(run.completed or run.active)
        self.assertEqual(self.send(0x20, TEST_MESSAGE), TEST_TAG)
