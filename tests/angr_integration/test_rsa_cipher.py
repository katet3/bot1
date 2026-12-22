from angr import claripy
from Crypto.Cipher import PKCS1_v1_5, oaep
from Crypto.Hash import SHA1

from src.angr_integration import HeapError
from src.angr_integration.javacard_api.crypto import Cipher
from src.angr_integration.javacard_api.security import (
    CryptoException,
    Key,
    KeyBuilder,
    RSAPublicKey,
)
from tests.angr_integration.rsa_fixture import RSAFixture, encode, referenceKey


class RSACipherTests(RSAFixture):
    def test_padded_encryption_in_both_backends(self):
        public = self.importKey()
        for code, limit in ((10, 245), (15, 214)):
            encrypt = self.initCipher(code, public, 2)
            backend = (
                PKCS1_v1_5.new(referenceKey())
                if code == 10
                else oaep.new(referenceKey(), hashmod=SHA1)
            )
            for kind in (5, 6):
                decrypt = self.initCipher(code, self.importKey(kind), 1)
                for size in (0, 1, 33, limit):
                    with self.subTest(algorithm=code, key=kind, length=size):
                        data = bytes(range(size))
                        output = self.transform(encrypt, data, size // 2)
                        self.assertEqual(len(output), 256)
                        result = (
                            backend.decrypt(output, None) if code == 10 else backend.decrypt(output)
                        )
                        self.assertEqual(result, data)
                        self.assertEqual(self.transform(decrypt, backend.encrypt(data), 129), data)

    def test_private_pkcs1_and_public_recovery(self):
        signer = self.initCipher(10, self.importKey(6), 2)
        verifier = self.initCipher(10, self.importKey(), 1)
        for size in (0, 12, 245):
            data = bytes(range(size))
            output = self.transform(signer, data)
            encoded = pow(
                int.from_bytes(output, "big"), referenceKey().e, referenceKey().n
            ).to_bytes(256, "big")
            self.assertEqual(encoded, b"\x00\x01" + b"\xff" * (253 - size) + b"\x00" + data)
            self.assertEqual(self.transform(verifier, output), data)
        with self.assertRaisesRegex(CryptoException, "ILLEGAL_USE"):
            self.transform(verifier, bytes(256))

    def test_nopad_full_width_and_split_boundaries(self):
        encrypt = self.initCipher(12, self.importKey(), 2)
        block = b"\x00" + bytes(range(255))
        expected = pow(int.from_bytes(block, "big"), referenceKey().e, referenceKey().n).to_bytes(
            256, "big"
        )
        for kind in (5, 6):
            decrypt = self.initCipher(12, self.importKey(kind), 1)
            for split in (0, 1, 127, 255, 256):
                with self.subTest(kind=kind, split=split):
                    self.assertEqual(self.transform(encrypt, block, split), expected)
                    self.assertEqual(self.transform(decrypt, expected, split), block)
        self.assertEqual(self.transform(encrypt, bytes(256)), bytes(256))
        for bad in (b"", bytes(255), bytes(257), encode(referenceKey().n)):
            with self.assertRaisesRegex(CryptoException, "ILLEGAL_USE"):
                self.transform(encrypt, bad)

    def test_invalid_length_padding_and_parameter_types(self):
        public = self.importKey()
        private = self.importKey(5)
        for code, limit in ((10, 245), (15, 214)):
            encrypt = self.initCipher(code, public, 2)
            decrypt = self.initCipher(code, private, 1)
            with self.assertRaisesRegex(CryptoException, "ILLEGAL_USE"):
                self.transform(encrypt, bytes(limit + 1))
            for bad in (b"", bytes(255), bytes(256), bytes(257), b"\xff" * 256):
                with (
                    self.subTest(code=code, length=len(bad)),
                    self.assertRaisesRegex(CryptoException, "ILLEGAL_USE"),
                ):
                    self.transform(decrypt, bad)
            with self.assertRaisesRegex(CryptoException, "ILLEGAL_VALUE"):
                Cipher.init(self.state_, encrypt, public, 2, self.array(bytes(16)), 0, 16)
        for key, mode in ((private, 2), (public, 1), (public, 9), (self.createKey(bytes(16)), 2)):
            with self.assertRaisesRegex(CryptoException, "ILLEGAL_VALUE"):
                self.initCipher(15, key, mode)
        with self.assertRaisesRegex(CryptoException, "UNINITIALIZED_KEY"):
            self.initCipher(10, KeyBuilder.buildKey(self.state_, 4, 2048, 0), 2)

    def test_overload_and_unsupported_options(self):
        for padding, code in ((1, 12), (7, 10), (9, 15)):
            cipher = Cipher.getInstanceWithPadding(self.state_, 7, padding, 0)
            self.assertEqual(Cipher.getAlgorithm(self.state_, cipher), code)
        for padding in (0, 2, 8, 10):
            with self.assertRaisesRegex(CryptoException, "NO_SUCH_ALGORITHM"):
                Cipher.getInstanceWithPadding(self.state_, 7, padding, 0)
        with self.assertRaisesRegex(CryptoException, "NO_SUCH_ALGORITHM"):
            Cipher.getInstance(self.state_, 12, 1)

    def test_failed_output_rolls_back_stream_and_preserves_input(self):
        cipher = self.initCipher(12, self.importKey(), 2)
        source = self.array(bytes(range(256)))
        target = self.array(bytes(256))
        self.assertEqual(Cipher.update(self.state_, cipher, source, 0, 100, target, 0), 0)
        with self.assertRaisesRegex(HeapError, "array_bounds"):
            Cipher.doFinal(self.state_, cipher, source, 100, 156, target, 1)
        self.assertEqual(self.read(target, 256), bytes(256))
        self.assertEqual(Cipher.doFinal(self.state_, cipher, source, 100, 156, target, 0), 256)
        Cipher.doFinal(self.state_, cipher, source, 0, 256, source, 0)
        self.assertEqual(self.read(source, 256), self.read(target, 256))

    def test_key_change_reset_and_missing_material(self):
        key = self.importKey()
        cipher = self.initCipher(12, key, 2)
        block = self.array(bytes(256))
        Cipher.update(self.state_, cipher, block, 0, 127, block, 0)
        self.card_.reset()
        with self.assertRaisesRegex(CryptoException, "ILLEGAL_USE"):
            Cipher.doFinal(self.state_, cipher, block, 127, 129, block, 0)
        RSAPublicKey.setExponent(self.state_, key, self.array([1, 0, 1]), 0, 3)
        with self.assertRaisesRegex(HeapError, "api_unspecified"):
            self.transform(cipher, bytes(256))
        Key.clearKey(self.state_, key)
        with self.assertRaisesRegex(CryptoException, "UNINITIALIZED_KEY"):
            self.transform(cipher, bytes(256))

    def test_constrained_input_and_full_update(self):
        key = self.importKey()
        cipher = self.initCipher(12, key, 2)
        symbol = claripy.BVS("rsa_input", 8)
        block = self.array((*bytes(255), symbol))
        result = self.array(bytes(256))
        with self.assertRaisesRegex(HeapError, "symbolic_api_argument"):
            Cipher.update(self.state_, cipher, block, 0, 256, result, 0)
        self.state_.add_constraints(symbol == 1)
        self.assertEqual(Cipher.update(self.state_, cipher, block, 0, 256, result, 0), 256)
        self.assertEqual(self.read(result, 256), bytes(255) + b"\x01")
        with self.assertRaisesRegex(CryptoException, "ILLEGAL_USE"):
            Cipher.doFinal(self.state_, cipher, block, 0, 1, result, 0)
        self.assertEqual(Cipher.doFinal(self.state_, cipher, block, 0, 0, result, 0), 0)
