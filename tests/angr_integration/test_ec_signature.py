from angr import claripy
from Crypto.Hash import SHA1, SHA224, SHA256, SHA384, SHA512
from Crypto.PublicKey import ECC
from Crypto.Signature import DSS

from src.angr_integration import HeapError
from src.angr_integration.javacard_api.security import (
    CryptoException,
    ECKey,
    ECPrivateKey,
    ECPublicKey,
    Key,
    KeyBuilder,
    Signature,
)
from tests.angr_integration.ec_fixture import ECFixture
from tests.angr_integration.signature_fixture import SHA256_PREFIX, SHA256_STATE


class ECSignatureTests(ECFixture):
    def test_hash_codes_and_external_verification(self):
        public, private = self.generatedKeys()
        secret = self.component(private, ECPrivateKey.getS)
        independent = ECC.construct(curve="P-256", d=int.from_bytes(secret, "big"))
        backend = DSS.new(independent, "deterministic-rfc6979", encoding="der")
        for code, digest_code, module in (
            (17, 1, SHA1),
            (33, 4, SHA256),
            (34, 5, SHA384),
            (37, 7, SHA224),
            (38, 6, SHA512),
        ):
            with self.subTest(algorithm=code):
                signer = Signature.getInstanceWithParameters(self.state_, digest_code, 5, 0, 0)
                self.assertEqual(Signature.getAlgorithm(self.state_, signer), code)
                Signature.init(self.state_, signer, private, 1)
                Signature.update(self.state_, signer, self.array(b"first"), 0, 5)
                hashed = module.new(b"first part")
                backend.verify(hashed, self.sign(signer, b" part"))
                backend.verify(hashed, self.sign(signer, hashed.digest(), precomputed=True))
                verifier = self.initSignature(code, public, 2)
                self.assertTrue(self.verify(verifier, b"first part", backend.sign(hashed)))

    def test_signature_lengths_and_all_curve_sizes(self):
        for bits, maximum in ((192, 56), (224, 64), (256, 72), (384, 104), (521, 139)):
            with self.subTest(bits=bits):
                public, private = self.generatedKeys(bits)
                signer = self.initSignature(33, private, 1)
                self.assertEqual(Signature.getLength(self.state_, signer), maximum)
                signature = self.sign(signer, b"")
                self.assertLessEqual(len(signature), maximum)
                point = self.component(public, ECPublicKey.getW)
                verifier = ECC.import_key(point, curve_name=f"P-{bits}")
                DSS.new(verifier, "fips-186-3", encoding="der").verify(SHA256.new(), signature)

    def test_malformed_der_or_changed_message_does_not_pass(self):
        public, private = self.generatedKeys()
        tag = self.sign(self.initSignature(33, private, 1), b"message")
        verifier = self.initSignature(33, public, 2)
        for supplied in (b"", tag[:7], tag[:-1], tag + b"x", bytes(64), b"\x31" + tag[1:]):
            self.assertFalse(self.verify(verifier, b"message", supplied))
        self.assertFalse(self.verify(verifier, b"changed", tag))
        self.assertTrue(self.verify(verifier, b"message", tag))

    def test_precomputed_hash_validates_length_and_discards_previous_updates(self):
        public, private = self.generatedKeys()
        signer = self.initSignature(33, private, 1)
        for size in (0, 31, 33):
            with self.assertRaisesRegex(CryptoException, "ILLEGAL_USE"):
                self.sign(signer, bytes(size), precomputed=True)
        self.assertLessEqual(len(self.sign(signer, bytes(32), precomputed=True)), 72)
        Signature.update(self.state_, signer, self.array(b"skip"), 0, 4)
        digest = SHA256.new(b"message").digest()
        tag = self.sign(signer, digest, precomputed=True)
        verifier = self.initSignature(33, public, 2)
        self.assertTrue(self.verify(verifier, b"message", tag))
        self.assertTrue(self.verify(verifier, b"", self.sign(signer, b"")))

    def test_continue_sha256_for_signing_and_verification(self):
        public, private = self.generatedKeys()
        signer = self.initSignature(33, private, 1)
        verifier = self.initSignature(33, public, 2)
        for operation in (signer, verifier):
            Signature.setInitialDigest(
                self.state_, operation, self.array(SHA256_STATE), 0, 32, self.array(b"@"), 0, 1
            )
        suffix = b"suffix"
        tag = self.sign(signer, suffix)
        self.assertTrue(self.verify(verifier, suffix, tag))
        self.assertTrue(self.verify(verifier, SHA256_PREFIX + suffix, tag))

    def test_unsupported_factory_and_wrong_key(self):
        public, private = self.generatedKeys()
        empty = KeyBuilder.buildKey(self.state_, 12, 256, 0)
        with self.assertRaisesRegex(CryptoException, "UNINITIALIZED_KEY"):
            self.initSignature(33, empty, 1)
        for key, mode in ((public, 1), (private, 2), (private, 3)):
            with self.assertRaisesRegex(CryptoException, "ILLEGAL_VALUE"):
                self.initSignature(33, key, mode)
        with self.assertRaisesRegex(CryptoException, "ILLEGAL_VALUE"):
            self.initSignature(33, private, 1, b"iv")
        for digest, padding, external in ((2, 0, 0), (4, 1, 0), (4, 0, 1)):
            with self.assertRaisesRegex(CryptoException, "NO_SUCH_ALGORITHM"):
                Signature.getInstanceWithParameters(self.state_, digest, 5, padding, external)

    def test_changed_and_cleared_key_requires_reinitialization(self):
        _, private = self.generatedKeys()
        signer = self.initSignature(33, private, 1)
        ECKey.setK(self.state_, private, 1)
        with self.assertRaisesRegex(HeapError, "api_unspecified"):
            self.sign(signer, b"data")
        Signature.init(self.state_, signer, private, 1)
        Key.clearKey(self.state_, private)
        with self.assertRaisesRegex(CryptoException, "UNINITIALIZED_KEY"):
            self.sign(signer, b"data")

    def test_failures_preserve_digest_and_destination(self):
        public, private = self.generatedKeys()
        signer = self.initSignature(33, private, 1)
        Signature.update(self.state_, signer, self.array(b"A"), 0, 1)
        output = self.array(bytes(6))
        with self.assertRaisesRegex(HeapError, "array_bounds"):
            Signature.sign(self.state_, signer, self.array(b"B"), 0, 1, output, 0)
        self.assertEqual(self.read(output, 6), bytes(6))
        with self.assertRaisesRegex(HeapError, "symbolic_api_argument"):
            Signature.update(
                self.state_, signer, self.array([claripy.BVS("message_byte", 8)]), 0, 1
            )
        verifier = self.initSignature(33, public, 2)
        self.assertTrue(self.verify(verifier, b"AC", self.sign(signer, b"C")))

    def test_overlapping_buffers_and_state_copies(self):
        public, private = self.generatedKeys()
        signer = self.initSignature(33, private, 1)
        verifier = self.initSignature(33, public, 2)
        Signature.update(self.state_, signer, self.array(b"A"), 0, 1)
        branch = self.state_.copy()
        buffer = self.array(b"B" + bytes(71))
        length = Signature.sign(self.state_, signer, buffer, 0, 1, buffer, 0)
        self.assertTrue(self.verify(verifier, b"AB", self.read(buffer, length)))
        self.assertTrue(self.verify(verifier, b"AC", self.sign(signer, b"C", state=branch)))
