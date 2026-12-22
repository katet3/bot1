import hashlib
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from angr import claripy
from Crypto.Hash import SHA256
from Crypto.Protocol.DH import key_agreement
from Crypto.PublicKey import ECC
from Crypto.Signature import DSS

from src.angr_integration.javacard_api import JavaCardSession, createProfile, integer
from src.angr_integration.javacard_api.security import (
    CryptoException,
    ECKey,
    ECPrivateKey,
    ECPublicKey,
    KeyAgreement,
    KeyBuilder,
    Signature,
)
from src.angr_integration.javacard_api.security.ec_curves import NIST_CURVES
from src.pipeline import buildProgramStages, loadCap, loadSymbols
from tests.angr_integration.applet_fixture import (
    assertBytePaths,
    capPath,
    loadProfile,
    receiveCommand,
    symbolsPath,
)

TEST_MESSAGE = b"Java Card EC signature test"


class ECAppletTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.loaded_ = loadProfile("ec_test")

    def setUp(self):
        self.session_ = JavaCardSession(self.loaded_)
        self.session_.install()

    def send(self, instruction, data=b"", **options):
        return receiveCommand(self.session_, instruction, data, **options)

    def test_api_bindings_and_ready_methods(self):
        api = self.loaded_.readiness.api_
        program = self.loaded_.program
        self.assertEqual(len(api.models_), 264)
        self.assertEqual(len(program.methods), 8)
        self.assertEqual(len(program.external_methods), 38)
        self.assertFalse(program.unresolved_symbols)
        for key in program.methods:
            self.loaded_.readiness.require(key)
        for reference in program.external_methods:
            self.assertIsNotNone(api.lookup(reference))
        for token, tag, method, handler in (
            (17, 1, 0, ECKey.setFieldFP),
            (17, 1, 13, ECKey.getK),
            (18, 1, 18, ECPrivateKey.setS),
            (19, 1, 19, ECPublicKey.getW),
            (22, 6, 0, KeyAgreement.getInstance),
            (22, 3, 3, KeyAgreement.generateSecret),
        ):
            self.assertEqual(
                api.models_[f"a0000000620102@1.5:c{token}:t{tag}:m{method}"].handler, handler
            )

    def test_cast_and_key_pair_share_the_same_reference_slot(self):
        program = buildProgramStages(
            loadCap(capPath("ec_test")), loadSymbols(symbolsPath("ec_test"))
        ).program
        method = next(item for item in program.methods if item.symbol.name == "sendParameter")
        local = next(item for item in method.locals if item.name == "l5_reference")
        self.assertEqual(local.type, "java.lang.Object")
        self.send(0x10)
        self.assertEqual(len(self.send(0x11)), 65)
        domain = NIST_CURVES[256]
        for mode, value in enumerate(
            (
                domain.field,
                domain.coefficient_a,
                domain.coefficient_b,
                domain.generator,
                domain.order,
                domain.cofactor.to_bytes(2, "big"),
            )
        ):
            self.assertEqual(self.send(0x14, mode=mode), value)

    def test_symbolic_agreement_modes_and_responses(self):
        self.assertEqual(self.session_.aid_.hex().upper(), "F045435445535401")
        self.send(0x11, status=0x6985)
        self.send(0x30, status=0x6985)
        self.send(0x10)
        signing, agreement = self.send(0x11), self.send(0x12)
        self.assertNotEqual(signing, agreement)
        public = ECC.import_key(agreement, curve_name="P-256")
        peer = ECC.generate(curve="P-256")
        point = peer.public_key().export_key(format="SEC1")
        shared = key_agreement(static_priv=peer, static_pub=public, kdf=bytes)
        plain = hashlib.sha256(shared).digest()
        derived = hashlib.sha256(hashlib.sha1(shared).digest()).digest()
        self.assertEqual(self.send(0x30, point, mode=0), plain)
        self.assertEqual(self.send(0x30, point, mode=1), derived)
        self.send(0x30, point[:-1], status=0x6700)
        self.send(0x30, point, mode=2, status=0x6A86)
        mode = claripy.BVS("mode", 8)
        run = self.session_.transmit(0x30, cla=0x80, p1=mode, data=point)
        assertBytePaths(
            self,
            run,
            mode,
            {
                frozenset({0}): (0x9000, plain),
                frozenset({1}): (0x9000, derived),
                frozenset(range(2, 256)): (0x6A86, b""),
            },
        )

    def test_signature_and_digest_interoperability(self):
        self.send(0x10)
        signing = ECC.import_key(self.send(0x11), curve_name="P-256")
        verifier = DSS.new(signing, "fips-186-3", encoding="der")
        self.send(0x14, mode=6, status=0x6A86)
        self.send(0x21, TEST_MESSAGE, status=0x6985)
        digest = SHA256.new(TEST_MESSAGE)
        verifier.verify(digest, self.send(0x20, TEST_MESSAGE))
        self.send(0x21, TEST_MESSAGE)
        self.send(0x21, TEST_MESSAGE + b"!", status=0x6984)
        self.send(0x22, digest.digest()[:-1], status=0x6700)
        verifier.verify(digest, self.send(0x22, digest.digest()))
        self.send(0x21, TEST_MESSAGE)
        self.send(0x7F, status=0x6D00)

    def test_partial_commands_do_not_overwrite_cached_signature(self):
        self.send(0x10)
        self.send(0x20, TEST_MESSAGE)
        for instruction, data in ((0x20, b"other"), (0x22, bytes(32)), (0x30, bytes(65))):
            run = self.session_.transmit(instruction, cla=0x80, data=data, receive_length=1)
            self.assertFalse(run.active or run.errored)
            self.assertEqual(len(run.completed), 1)
            state = run.completed[0]
            self.assertEqual(integer(state, state.javacard.status_, "status", signed=False), 0x6700)
            self.send(0x21, TEST_MESSAGE)

    def test_reset_and_deselection_keep_keys_but_clear_signature(self):
        self.send(0x10)
        points = self.send(0x11), self.send(0x12)
        for event in ("deselect", "reset"):
            self.send(0x20, TEST_MESSAGE)
            getattr(self.session_.state_.javacard, event)()
            self.assertEqual((self.send(0x11), self.send(0x12)), points)
            self.send(0x21, TEST_MESSAGE, status=0x6985)
            self.send(0x20, TEST_MESSAGE)
            self.send(0x21, TEST_MESSAGE)

    def test_clear_and_regeneration_keep_other_branches_intact(self):
        self.send(0x10)
        signing, agreement = self.send(0x11), self.send(0x12)
        self.send(0x20, TEST_MESSAGE)
        before = self.session_.state_
        self.send(0x10)
        self.assertNotEqual(self.send(0x11), signing)
        self.assertNotEqual(self.send(0x12), agreement)
        self.send(0x21, TEST_MESSAGE, status=0x6985)
        self.send(0x13)
        for instruction in (0x11, 0x12, 0x14, 0x20, 0x21, 0x22, 0x30):
            self.send(instruction, status=0x6985)
        self.session_.choose(before)
        self.assertEqual((self.send(0x11), self.send(0x12)), (signing, agreement))
        self.send(0x21, TEST_MESSAGE)

    def test_ambiguous_point_stops_only_current_command(self):
        self.send(0x10)
        point = ECC.generate(curve="P-256").public_key().export_key(format="SEC1")
        before = self.session_.state_
        run = self.session_.transmit(0x30, cla=0x80, data=(claripy.BVS("prefix", 8), *point[1:]))
        self.assertFalse(run.completed or run.active)
        self.assertEqual(run.summary()["errors"][0]["code"], "symbolic_api_argument")
        self.assertIs(self.session_.state_, before)
        self.assertEqual(len(self.send(0x30, point)), 32)

    def test_rsa_profile_does_not_expose_ec(self):
        session = JavaCardSession(loadProfile("rsa_test"))
        session.install()
        state = session.prepareCommand(0x10, cla=0x80)
        self.assertEqual(len(createProfile("rsa_test").models_), 206)
        self.assertNotIn(ECKey.class_name_, state.cap_heap.schema_.classes_)
        with self.assertRaisesRegex(CryptoException, "NO_SUCH_ALGORITHM"):
            KeyBuilder.buildKey(state, 11, 256, 0)
        for factory, algorithm in ((Signature, 33), (KeyAgreement, 3)):
            with self.assertRaisesRegex(CryptoException, "NO_SUCH_ALGORITHM"):
                factory.getInstance(state, algorithm, 0)

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL is not installed")
    def test_openssl_verifies_message_and_digest_signatures(self):
        self.send(0x10)
        public = ECC.import_key(self.send(0x11), curve_name="P-256")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "public.pem").write_text(public.export_key(format="PEM"))
            for message in (b"", TEST_MESSAGE, bytes(range(255))):
                for instruction, data in (
                    (0x20, message),
                    (0x22, hashlib.sha256(message).digest()),
                ):
                    with self.subTest(instruction=instruction, length=len(message)):
                        (root / "signature.der").write_bytes(self.send(instruction, data))
                        result = subprocess.run(
                            [
                                "openssl",
                                "dgst",
                                "-sha256",
                                "-verify",
                                "public.pem",
                                "-signature",
                                "signature.der",
                            ],
                            cwd=root,
                            input=message,
                            capture_output=True,
                            check=False,
                            timeout=15,
                        )
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.send(0x21, message)
