import hmac

from angr import claripy
from Crypto.Cipher import AES, DES, DES3
from Crypto.Hash import HMAC, RIPEMD160
from Crypto.Util.Padding import pad

from src.angr_integration import HeapError
from src.angr_integration.javacard_api.security import (
    CryptoException,
    HMACKey,
    Key,
    KeyBuilder,
    Signature,
)
from tests.angr_integration.signature_fixture import (
    TEST_KEY,
    TEST_MESSAGE,
    TEST_TAG,
    SignatureFixture,
)


class HmacKeyTests(SignatureFixture):
    def test_sizes_and_byte_return_limit(self):
        for size in (1, 16, 20, 32, 63, 64, 127, 128, 131, 255):
            with self.subTest(size=size):
                material = bytes(range(size))
                key = KeyBuilder.buildKey(self.state_, 21, size * 8, 0)
                data = self.array(b"*" + material)
                HMACKey.setKey(self.state_, key, data, 1, size)
                self.heap_.writeArray(data, 1, 77)
                target = self.array(b"*" * (size + 2))
                self.assertEqual(
                    HMACKey.getKey(self.state_, key, target, 1), size if size <= 127 else -1
                )
                self.assertEqual(self.read(target, size + 2), b"*" + material + b"*")
                self.assertEqual(Key.getSize(self.state_, key), size * 8)

    def test_uninitialized_and_invalid_sizes(self):
        for size in (0, -8, 7, 9, 32768):
            with (
                self.subTest(size=size),
                self.assertRaisesRegex(CryptoException, "NO_SUCH_ALGORITHM"),
            ):
                KeyBuilder.buildKey(self.state_, 21, size, 0)
        key = KeyBuilder.buildKey(self.state_, 20, 160, 0)
        output = self.array(bytes(20))
        with self.assertRaisesRegex(CryptoException, "UNINITIALIZED_KEY"):
            HMACKey.getKey(self.state_, key, output, 0)
        for size in (0, 19, 21):
            with self.subTest(size=size), self.assertRaisesRegex(CryptoException, "ILLEGAL_VALUE"):
                HMACKey.setKey(self.state_, key, output, 0, size)
        self.assertFalse(Key.isInitialized(self.state_, key))

    def test_bad_ranges_preserve_key_and_output(self):
        key = self.createHmacKey()
        output = self.array(b"*" * 20)
        with self.assertRaisesRegex(HeapError, "array_bounds"):
            HMACKey.setKey(self.state_, key, output, 1, 20)
        with self.assertRaisesRegex(HeapError, "array_bounds"):
            HMACKey.getKey(self.state_, key, output, 1)
        self.assertEqual(self.read(output, 20), b"*" * 20)
        HMACKey.getKey(self.state_, key, output, 0)
        self.assertEqual(self.read(output, 20), TEST_KEY)

    def test_builder_memory_and_key_lifetime(self):
        source = self.array(TEST_KEY)
        keys = []
        for memory, kind in enumerate((21, 19, 20)):
            key = KeyBuilder.buildKeyWithMemory(self.state_, 9, memory, 160, 0)
            HMACKey.setKey(self.state_, key, source, 0, 20)
            self.assertEqual(Key.getType(self.state_, key), kind)
            keys.append(key)
        self.card_.deselect()
        self.assertEqual([Key.isInitialized(self.state_, k) for k in keys], [1, 1, 0])
        self.card_.reset()
        self.assertEqual([Key.isInitialized(self.state_, k) for k in keys], [1, 0, 0])

    def test_transaction_only_restores_persistent_key(self):
        keys = [self.createHmacKey(key_type=kind) for kind in (19, 20, 21)]
        self.card_.begin()
        for key in keys:
            Key.clearKey(self.state_, key)
        self.card_.abort()
        self.assertEqual([Key.isInitialized(self.state_, k) for k in keys], [0, 0, 1])


class SignatureTests(SignatureFixture):
    def test_hmac_algorithms_and_parameter_overload(self):
        for code, digest, name in (
            (24, 1, "sha1"),
            (25, 4, "sha256"),
            (26, 5, "sha384"),
            (27, 6, "sha512"),
            (28, 2, "md5"),
            (29, 3, "ripemd160"),
        ):
            material = bytes(range(131))
            key = self.createHmacKey(material)
            signature = Signature.getInstanceWithParameters(self.state_, digest, 7, 0, 0)
            self.assertEqual(Signature.getAlgorithm(self.state_, signature), code)
            Signature.init(self.state_, signature, key, 1)
            verifier = self.initSignature(code, key, 2)
            for message in (b"", TEST_MESSAGE, bytes(range(163))):
                with self.subTest(code=code, length=len(message)):
                    expected = (
                        HMAC.new(material, message, digestmod=RIPEMD160).digest()
                        if code == 29
                        else hmac.digest(material, message, name)
                    )
                    self.assertEqual(Signature.getLength(self.state_, signature), len(expected))
                    self.assertEqual(self.sign(signature, message), expected)
                    self.assertTrue(self.verify(verifier, message, expected))
                    self.assertFalse(self.verify(verifier, message, expected[:-1]))

    def test_hmac_rfc4231_and_reset_after_invalid_tag(self):
        key = self.createHmacKey()
        signer = self.initSignature(25, key)
        verifier = self.initSignature(25, key, 2)
        for receiver in (signer, verifier):
            Signature.update(self.state_, receiver, self.array(TEST_MESSAGE), 0, 3)
        self.assertEqual(self.sign(signer, TEST_MESSAGE[3:]), TEST_TAG)
        self.assertFalse(self.verify(verifier, TEST_MESSAGE[3:], bytes(32)))
        self.assertTrue(self.verify(verifier, TEST_MESSAGE, TEST_TAG))
        self.assertEqual(self.sign(signer, TEST_MESSAGE), TEST_TAG)

    def test_aes_cbc_mac_nonzero_vector_and_reset(self):
        message = bytes(range(48))
        vector = bytes(reversed(range(16)))
        for length in (16, 24, 32):
            material = bytes(range(length))
            key = self.createKey(material)
            signature = self.initSignature(18, key, 1, vector)
            verifier = self.initSignature(18, key, 2, vector)
            expected = AES.new(material, AES.MODE_CBC, iv=vector).encrypt(message)[-16:]
            Signature.update(self.state_, signature, self.array(message), 0, 17)
            self.assertEqual(self.sign(signature, message[17:]), expected)
            self.assertTrue(self.verify(verifier, message, expected))
            zero_tag = AES.new(material, AES.MODE_CBC, iv=bytes(16)).encrypt(message)[-16:]
            self.assertEqual(self.sign(signature, message), zero_tag)
            self.assertTrue(self.verify(verifier, message, zero_tag))

    def test_des_mac_and_truncation(self):
        for key_size in (8, 16, 24):
            material = bytes(range(key_size))
            backend = DES if key_size == 8 else DES3
            key = self.createKey(material, 3)
            for code in range(1, 9):
                size = 4 if code % 2 else 8
                for length in (16, 19):
                    if code <= 2 and length % 8:
                        continue
                    with self.subTest(key_size=len(material), algorithm=code, length=length):
                        message = bytes(range(length))
                        if code <= 4:
                            padded = message + bytes(-len(message) % 8)
                        else:
                            padded = pad(message, 8, style="iso7816" if code <= 6 else "pkcs7")
                        expected = backend.new(material, backend.MODE_CBC, iv=bytes(8)).encrypt(
                            padded
                        )[-8:][:size]
                        signature = self.initSignature(code, key)
                        Signature.update(self.state_, signature, self.array(message), 0, 11)
                        self.assertEqual(self.sign(signature, message[11:]), expected)
                        self.assertTrue(
                            self.verify(self.initSignature(code, key, 2), message, expected)
                        )

    def test_retail_mac_both_paddings_and_key_constraints(self):
        material = bytes.fromhex("0123456789abcdeffedcba9876543210")
        message = b"Now is the time for all "
        key = self.createKey(material, 3)
        for code in (19, 20, 47, 48):
            padded = pad(message, 8, style="iso7816") if code < 47 else message
            chain = DES.new(material[:8], DES.MODE_CBC, iv=bytes(8)).encrypt(padded)[-8:]
            intermediate = DES.new(material[8:], DES.MODE_ECB).decrypt(chain)
            expected = DES.new(material[:8], DES.MODE_ECB).encrypt(intermediate)
            if code >= 47:
                self.assertEqual(expected.hex(), "a1c72e74ea3fa9b6")
            cipher = 1 if code % 2 else 2
            signature = Signature.getInstanceWithParameters(
                self.state_, 0, cipher, 5 if code < 47 else 4, 0
            )
            self.assertEqual(Signature.getAlgorithm(self.state_, signature), code)
            Signature.init(self.state_, signature, key, 1)
            Signature.update(self.state_, signature, self.array(message), 0, len(message))
            self.assertEqual(self.sign(signature, b""), expected[: 4 * cipher])
        for length in (8, 24):
            with self.assertRaisesRegex(CryptoException, "ILLEGAL_VALUE"):
                self.initSignature(20, self.createKey(bytes(length), 3))

    def test_bad_factory_options_and_unavailable_algorithms(self):
        for args in ((25, 1), (10, 0), (0, 0), (255, 0)):
            with self.assertRaisesRegex(CryptoException, "NO_SUCH_ALGORITHM"):
                Signature.getInstance(self.state_, *args)
        for args in ((1, 7, 1), (0, 6, 2), (4, 1, 1), (0, 0, 0)):
            with self.assertRaisesRegex(CryptoException, "NO_SUCH_ALGORITHM"):
                Signature.getInstanceWithParameters(self.state_, *args, 0)
        self.assertEqual(
            Signature.getAlgorithm(
                self.state_, Signature.getInstanceWithParameters(self.state_, 0, 6, 1, 0)
            ),
            18,
        )

    def test_key_constraints_modes_and_precomputed_hash(self):
        key = self.createHmacKey()
        with self.assertRaisesRegex(CryptoException, "ILLEGAL_VALUE"):
            self.initSignature(25, key, 1, bytes(16))
        with self.assertRaisesRegex(CryptoException, "ILLEGAL_VALUE"):
            self.initSignature(18, key)
        with self.assertRaisesRegex(CryptoException, "ILLEGAL_VALUE"):
            self.initSignature(25, key, 3)
        with self.assertRaisesRegex(CryptoException, "ILLEGAL_VALUE"):
            self.initSignature(18, self.createKey(bytes(16)), 1, bytes(8))
        uninitialized = Signature.getInstance(self.state_, 25, 0)
        with self.assertRaisesRegex(CryptoException, "INVALID_INIT"):
            Signature.getLength(self.state_, uninitialized)
        signer = self.initSignature(25, key)
        verifier = self.initSignature(25, key, 2)
        with self.assertRaisesRegex(CryptoException, "INVALID_INIT"):
            self.sign(verifier, TEST_MESSAGE)
        with self.assertRaisesRegex(CryptoException, "INVALID_INIT"):
            self.verify(signer, TEST_MESSAGE, TEST_TAG)
        source = self.array(TEST_TAG)
        with self.assertRaisesRegex(CryptoException, "ILLEGAL_USE"):
            Signature.setInitialDigest(self.state_, signer, source, 0, 32, source, 0, 1)
        with self.assertRaisesRegex(CryptoException, "ILLEGAL_USE"):
            Signature.signPreComputedHash(self.state_, signer, source, 0, 32, source, 0)

    def test_unavailable_key_after_clear_replacement_and_rollback(self):
        key = self.createHmacKey()
        signer = self.initSignature(25, key)
        new_data = self.array(b"x" * 20)
        self.card_.begin()
        HMACKey.setKey(self.state_, key, new_data, 0, 20)
        with self.assertRaisesRegex(HeapError, "api_unspecified"):
            Signature.getLength(self.state_, signer)
        self.card_.abort()
        self.assertEqual(self.sign(signer, TEST_MESSAGE), TEST_TAG)
        Key.clearKey(self.state_, key)
        with self.assertRaisesRegex(CryptoException, "UNINITIALIZED_KEY"):
            self.sign(signer, TEST_MESSAGE)
        with self.assertRaisesRegex(CryptoException, "UNINITIALIZED_KEY"):
            Signature.init(self.state_, signer, key, 1)

    def test_failed_calls_preserve_context_and_allow_overlap(self):
        signature = self.initSignature(25, self.createHmacKey())
        buffer = self.array(TEST_MESSAGE + bytes(24))
        Signature.update(self.state_, signature, buffer, 0, 2)
        with self.assertRaisesRegex(HeapError, "array_bounds"):
            Signature.sign(self.state_, signature, buffer, 2, 6, buffer, 1)
        self.assertEqual(self.read(buffer, 8), TEST_MESSAGE)
        self.assertEqual(Signature.sign(self.state_, signature, buffer, 2, 6, buffer, 0), 32)
        self.assertEqual(self.read(buffer, 32), TEST_TAG)
        aes = self.initSignature(18, self.createKey(bytes(16)))
        for data in (b"", b"short"):
            with self.assertRaisesRegex(CryptoException, "ILLEGAL_USE"):
                self.sign(aes, data)

    def test_symbolic_input_requires_a_unique_value(self):
        value = claripy.BVS("message_byte", 8)
        signer = self.initSignature(25, self.createHmacKey())
        with self.assertRaisesRegex(HeapError, "symbolic_api_argument"):
            self.sign(signer, (value,))
        self.state_.add_constraints(value == ord("a"))
        self.assertEqual(self.sign(signer, (value,)), hmac.digest(TEST_KEY, b"a", "sha256"))

    def test_fork_reset_and_transaction(self):
        signature = self.initSignature(25, self.createHmacKey())
        data = self.array(TEST_MESSAGE)
        self.card_.begin()
        Signature.update(self.state_, signature, data, 0, 2)
        self.card_.abort()
        sibling = self.state_.copy()
        Signature.update(self.state_, signature, data, 2, 2)
        self.assertEqual(self.sign(signature, TEST_MESSAGE[4:]), TEST_TAG)
        self.assertEqual(
            self.sign(signature, b"!", state=sibling), hmac.digest(TEST_KEY, b"Hi!", "sha256")
        )
        Signature.update(self.state_, signature, data, 0, 2)
        self.card_.reset()
        self.assertEqual(self.sign(signature, TEST_MESSAGE), TEST_TAG)
