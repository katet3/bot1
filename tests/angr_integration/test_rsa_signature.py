import hashlib
from importlib import import_module

from angr import claripy
from Crypto.Hash import SHA256
from Crypto.Signature import pkcs1_15, pss

from src.angr_integration import HeapError
from src.angr_integration.javacard_api.security import (
    CryptoException,
    Key,
    KeyBuilder,
    RSAPrivateCrtKey,
    Signature,
)
from tests.angr_integration.rsa_fixture import RSAFixture, referenceKey
from tests.angr_integration.signature_fixture import SHA256_STATE


class RSASignatureTests(RSAFixture):
    def test_hash_and_padding_codes_against_reference(self):
        public = self.importKey()
        private = self.importKey(6)
        message = b"Java Card 3.0.4"
        for digest_code, hash_name, pkcs_code, pss_code in (
            (1, "SHA1", 10, 21),
            (2, "MD5", 11, 22),
            (3, "RIPEMD160", 13, 23),
            (4, "SHA256", 40, 44),
            (5, "SHA384", 41, 45),
            (6, "SHA512", 42, 46),
            (7, "SHA224", 39, 43),
        ):
            digest = import_module("Crypto.Hash." + hash_name).new(message)
            for padding, code, scheme in ((7, pkcs_code, pkcs1_15), (8, pss_code, pss)):
                with self.subTest(hash=hash_name, padding=padding):
                    signer = Signature.getInstanceWithParameters(
                        self.state_, digest_code, 3, padding, 0
                    )
                    self.assertEqual(Signature.getAlgorithm(self.state_, signer), code)
                    Signature.init(self.state_, signer, private, 1)
                    self.assertEqual(Signature.getLength(self.state_, signer), 256)
                    Signature.update(self.state_, signer, self.array(message), 0, 4)
                    output = self.sign(signer, message[4:])
                    scheme.new(referenceKey().public_key()).verify(digest, output)
                    verifier = self.initSignature(code, public, 2)
                    reference = scheme.new(referenceKey()).sign(digest)
                    self.assertTrue(self.verify(verifier, message, reference))
                    self.assertFalse(self.verify(verifier, message + b"x", reference))
                    self.assertFalse(self.verify(verifier, message, reference[:-1]))

    def test_conventional_and_crt_imports_match(self):
        message = b"ordinary and CRT"
        expected = pkcs1_15.new(referenceKey()).sign(SHA256.new(message))
        for kind in (5, 6, 22, 23, 24, 25):
            with self.subTest(kind=kind):
                signer = self.initSignature(40, self.importKey(kind), 1)
                self.assertEqual(self.sign(signer, message), expected)
                self.assertEqual(
                    self.sign(signer, hashlib.sha256(message).digest(), precomputed=True), expected
                )

    def test_explicit_pss_salt_and_reinitialization(self):
        private = self.importKey(5)
        public = self.importKey()
        for length in (0, 16, 32, 222):
            with self.subTest(length=length):
                salt = length.to_bytes(2, "big")
                signer = self.initSignature(44, private, 1, salt)
                verifier = self.initSignature(44, public, 2, salt)
                output = self.sign(signer, b"")
                pss.new(referenceKey().public_key(), salt_bytes=length).verify(SHA256.new(), output)
                self.assertTrue(self.verify(verifier, b"", output))
                self.assertTrue(self.verify(verifier, b"abc", self.sign(signer, b"abc")))
        for code, parameters in ((40, bytes(2)), (44, b"\x00"), (44, b"\x00\xdf")):
            with self.assertRaisesRegex(CryptoException, "ILLEGAL_VALUE"):
                self.initSignature(code, private, 1, parameters)

    def test_precomputed_hash_validates_length_and_discards_updates(self):
        signer = self.initSignature(40, self.importKey(5), 1)
        Signature.update(self.state_, signer, self.array(b"prefix"), 0, 6)
        for size in (0, 31, 33):
            with self.assertRaisesRegex(CryptoException, "ILLEGAL_USE"):
                self.sign(signer, bytes(size), precomputed=True)
        buffer = self.array(hashlib.sha256(b"abc").digest() + bytes(224))
        Signature.signPreComputedHash(self.state_, signer, buffer, 0, 32, buffer, 0)
        self.assertEqual(self.read(buffer, 256), self.sign(signer, b"abc"))

    def test_resumed_signing_and_verification(self):
        initial = self.array(SHA256_STATE)
        count = self.array([64])
        signer = self.initSignature(40, self.importKey(6), 1)
        verifier = self.initSignature(40, self.importKey(), 2)
        for operation in (signer, verifier):
            Signature.setInitialDigest(self.state_, operation, initial, 0, 32, count, 0, 1)
            Signature.update(self.state_, operation, self.array(b"b"), 0, 1)
        result = self.sign(signer, b"c")
        self.assertTrue(self.verify(verifier, b"c", result))
        self.assertEqual(self.sign(signer, b"a" * 64 + b"bc"), result)
        with self.assertRaisesRegex(CryptoException, "ILLEGAL_VALUE"):
            Signature.setInitialDigest(self.state_, signer, initial, 0, 31, count, 0, 1)

    def test_mode_key_and_factory_validation(self):
        public = self.importKey()
        private = self.importKey(5)
        for key, mode in ((public, 1), (private, 2), (public, 3), (self.createKey(bytes(16)), 1)):
            with self.assertRaisesRegex(CryptoException, "ILLEGAL_VALUE"):
                self.initSignature(40, key, mode)
        for digest, padding in ((0, 7), (4, 1), (4, 10)):
            with self.assertRaisesRegex(CryptoException, "NO_SUCH_ALGORITHM"):
                Signature.getInstanceWithParameters(self.state_, digest, 3, padding, 0)
        with self.assertRaisesRegex(CryptoException, "UNINITIALIZED_KEY"):
            self.initSignature(40, KeyBuilder.buildKey(self.state_, 5, 2048, 0), 1)
        signer = self.initSignature(40, private, 1)
        with self.assertRaisesRegex(CryptoException, "INVALID_INIT"):
            self.verify(signer, b"", bytes(256))
        Key.clearKey(self.state_, private)
        with self.assertRaisesRegex(CryptoException, "UNINITIALIZED_KEY"):
            self.sign(signer, b"abc")

    def test_immutable_branches_and_buffer_errors(self):
        signer = self.initSignature(40, self.importKey(5), 1)
        data = self.array(b"abc")
        self.card_.begin()
        Signature.update(self.state_, signer, data, 0, 1)
        self.card_.abort()
        fork = self.state_.copy()
        Signature.update(self.state_, signer, data, 1, 1)
        with self.assertRaisesRegex(HeapError, "array_bounds"):
            Signature.sign(self.state_, signer, data, 2, 1, self.array(bytes(255)), 0)
        with self.assertRaisesRegex(HeapError, "symbolic_api_argument"):
            self.sign(signer, [claripy.BVS("message", 8)])
        reference = pkcs1_15.new(referenceKey())
        self.assertEqual(self.sign(signer, b"c"), reference.sign(SHA256.new(b"abc")))
        self.assertEqual(self.sign(signer, b"x", state=fork), reference.sign(SHA256.new(b"ax")))
        Signature.update(self.state_, signer, data, 0, 1)
        self.card_.reset()
        self.assertEqual(self.sign(signer, b"c"), reference.sign(SHA256.new(b"c")))

    def test_inconsistent_crt_coefficient_is_rejected(self):
        private = self.importKey(6)
        RSAPrivateCrtKey.setPQ(self.state_, private, self.array([0]), 0, 1)
        signer = self.initSignature(40, private, 1)
        with self.assertRaisesRegex(CryptoException, "ILLEGAL_VALUE"):
            self.sign(signer, b"test")
