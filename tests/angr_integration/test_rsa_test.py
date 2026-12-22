import hashlib
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from angr import claripy
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15, pss

from src.angr_integration.javacard_api import (
    JavaCardSession,
    byteValues,
    createProfile,
    integer,
)
from src.angr_integration.javacard_api.crypto import Cipher
from src.angr_integration.javacard_api.security import (
    CryptoException,
    KeyBuilder,
    KeyPair,
    RSAPrivateCrtKey,
    RSAPublicKey,
    Signature,
)
from tests.angr_integration.applet_fixture import assertBytePaths, loadProfile

TEST_MESSAGE = b"Java Card RSA signature test"


class RSAAppletTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.loaded_ = loadProfile("rsa_test")
        session = JavaCardSession(cls.loaded_)
        session.install()
        generation = session.transmit(0x10, cla=0x80)
        if generation.errored or generation.active or len(generation.completed) != 1:
            raise RuntimeError("Generation failed")
        cls.generated_ = generation.completed[0]

    def setUp(self):
        self.session_ = JavaCardSession(self.loaded_)
        self.session_.install()
        self.session_.choose(self.generated_)

    def send(self, instruction, data=b"", mode=0, status=0x9000, **options):
        run = self.session_.transmit(instruction, cla=0x80, data=data, p1=mode, **options)
        self.assertFalse(run.active or run.errored)
        self.assertEqual(len(run.completed), 1)
        state = run.completed[0]
        self.assertEqual(integer(state, state.javacard.status_, "status", signed=False), status)
        return byteValues(state, state.javacard.response_, "response")

    def test_api_bindings_and_ready_methods(self):
        api = self.loaded_.readiness.api_
        self.assertEqual(len(api.models_), 206)
        self.assertEqual(len(self.loaded_.program.methods), 7)
        self.assertEqual(len(self.loaded_.program.external_methods), 30)
        self.assertFalse(self.loaded_.program.unresolved_symbols)
        for key in self.loaded_.program.methods:
            self.loaded_.readiness.require(key)
        for reference in self.loaded_.program.external_methods:
            self.assertIsNotNone(api.lookup(reference))
        for token, tag, method, handler in (
            (16, 6, 0, KeyPair.initialize),
            (16, 6, 1, KeyPair.initializeWithKeys),
            (7, 1, 12, RSAPrivateCrtKey.setPQ),
            (9, 1, 5, RSAPublicKey.getModulus),
        ):
            self.assertEqual(
                api.models_[f"a0000000620102@1.5:c{token}:t{tag}:m{method}"].handler, handler
            )

    def test_symbolic_signature_modes(self):
        self.assertEqual(self.session_.aid_.hex().upper(), "F052534154455301")
        self.assertEqual(len(self.send(0x11)), 256)
        self.assertEqual(self.send(0x12), bytes.fromhex("010001"))
        self.send(0x21, TEST_MESSAGE, status=0x6985)
        self.send(0x20, TEST_MESSAGE, mode=2, status=0x6A86)
        self.assertEqual(len(self.send(0x20, TEST_MESSAGE)), 256)
        self.send(0x21, TEST_MESSAGE + b"!", status=0x6984)
        self.send(0x22, bytes(31), status=0x6700)
        mode = claripy.BVS("mode", 8)
        run = self.session_.transmit(0x21, cla=0x80, p1=mode, data=TEST_MESSAGE)
        assertBytePaths(
            self,
            run,
            mode,
            {
                frozenset({0}): (0x9000, b""),
                frozenset({1}): (0x6984, b""),
                frozenset(range(2, 256)): (0x6A86, b""),
            },
        )
        self.send(0x20, TEST_MESSAGE, mode=1)
        self.send(0x21, TEST_MESSAGE, status=0x6984)

    def test_round_trip_input_limits_and_key_clear(self):
        for data in (b"", TEST_MESSAGE, bytes(range(214))):
            self.assertEqual(self.send(0x30, data), data)
        self.send(0x30, bytes(215), status=0x6700)
        self.send(0x13)
        self.send(0x11, status=0x6985)
        self.send(0x12, status=0x6985)
        self.send(0x20, TEST_MESSAGE, status=0x6985)
        self.send(0x7F, status=0x6D00)

    def test_partial_commands_do_not_overwrite_previous_signature(self):
        signature = self.send(0x20, TEST_MESSAGE)
        self.assertEqual(len(signature), 256)
        self.send(0x20, TEST_MESSAGE + b"!", status=0x6700, receive_length=len(TEST_MESSAGE))
        self.send(0x22, bytes(32), status=0x6700, receive_length=31)
        self.send(0x30, TEST_MESSAGE, status=0x6700, receive_length=1)
        self.send(0x21, TEST_MESSAGE)

    def test_deselection_and_reset_clear_only_cached_result(self):
        modulus = self.send(0x11)
        for event in ("deselect", "reset"):
            self.send(0x20, TEST_MESSAGE)
            getattr(self.session_.state_.javacard, event)()
            self.assertEqual(self.send(0x11), modulus)
            self.send(0x21, TEST_MESSAGE, status=0x6985)
            self.send(0x20, TEST_MESSAGE)
            self.send(0x21, TEST_MESSAGE)

    def test_regeneration_and_branch_independence(self):
        old_modulus = self.send(0x11)
        self.send(0x20, TEST_MESSAGE)
        before = self.session_.state_
        self.send(0x10)
        self.assertNotEqual(self.send(0x11), old_modulus)
        self.send(0x21, TEST_MESSAGE, status=0x6985)
        self.send(0x13)
        self.send(0x20, TEST_MESSAGE, status=0x6985)
        self.session_.choose(before)
        self.assertEqual(self.send(0x11), old_modulus)
        self.send(0x21, TEST_MESSAGE)

    def test_external_verification_for_both_schemes(self):
        public = RSA.construct(
            (int.from_bytes(self.send(0x11), "big"), int.from_bytes(self.send(0x12), "big"))
        )
        for mode, scheme in ((0, pkcs1_15), (1, pss)):
            for message in (b"", b"x", bytes(range(255))):
                signature = self.send(0x20, message, mode=mode)
                scheme.new(public).verify(SHA256.new(message), signature)
                precomputed = self.send(0x22, hashlib.sha256(message).digest(), mode=mode)
                scheme.new(public).verify(SHA256.new(message), precomputed)
                self.send(0x21, message, mode=mode)
                if mode == 0:
                    self.assertEqual(signature, precomputed)

    def test_symbolic_unconstrained_message_stops_only_current_command(self):
        previous = self.session_.state_
        run = self.session_.transmit(0x20, cla=0x80, data=(claripy.BVS("message", 8),))
        self.assertFalse(run.completed or run.active)
        self.assertEqual(run.summary()["errors"][0]["code"], "symbolic_api_argument")
        self.assertIs(self.session_.state_, previous)
        self.assertEqual(self.send(0x30, TEST_MESSAGE), TEST_MESSAGE)

    def test_previous_profiles_are_unchanged(self):

        session = JavaCardSession(loadProfile("signature_test"))
        session.install()
        state = session.prepareCommand(0x30, cla=0x80)
        self.assertEqual(len(createProfile("signature_test").models_), 163)
        self.assertNotIn(KeyPair.class_name_, state.cap_heap.schema_.classes_)
        with self.assertRaisesRegex(CryptoException, "NO_SUCH_ALGORITHM"):
            KeyBuilder.buildKey(state, 4, 2048, 0)
        for factory, algorithm in ((Signature, 40), (Cipher, 15)):
            with self.assertRaisesRegex(CryptoException, "NO_SUCH_ALGORITHM"):
                factory.getInstance(state, algorithm, 0)

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL is not installed")
    def test_signatures_with_openssl(self):
        public = RSA.construct(
            (int.from_bytes(self.send(0x11), "big"), int.from_bytes(self.send(0x12), "big"))
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "public.pem").write_bytes(public.export_key())
            for instruction, data in (
                (0x20, TEST_MESSAGE),
                (0x22, hashlib.sha256(TEST_MESSAGE).digest()),
            ):
                for mode in (0, 1):
                    with self.subTest(instruction=instruction, mode=mode):
                        signature = self.send(instruction, data, mode=mode)
                        (root / "signature.bin").write_bytes(signature)
                        options = (
                            []
                            if mode == 0
                            else [
                                "-sigopt",
                                "rsa_padding_mode:pss",
                                "-sigopt",
                                "rsa_pss_saltlen:32",
                            ]
                        )
                        result = subprocess.run(
                            [
                                "openssl",
                                "dgst",
                                "-sha256",
                                "-verify",
                                "public.pem",
                                "-signature",
                                "signature.bin",
                                *options,
                            ],
                            cwd=root,
                            input=TEST_MESSAGE,
                            capture_output=True,
                            check=False,
                            timeout=15,
                        )
                        self.assertEqual(result.returncode, 0, result.stderr)
