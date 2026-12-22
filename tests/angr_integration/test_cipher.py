from angr import claripy
from Crypto.Cipher import AES, DES
from Crypto.Util.Padding import pad

from src.angr_integration import HeapError
from src.angr_integration.javacard_api.crypto import Cipher
from src.angr_integration.javacard_api.security import (
    AESKey,
    CryptoException,
    Key,
    KeyBuilder,
)
from tests.angr_integration.crypto_fixture import (
    CIPHERTEXT,
    INITIAL_VECTOR,
    PLAINTEXT,
    TEST_KEY,
    CryptoFixture,
)

AES_VECTORS = (
    (TEST_KEY, CIPHERTEXT[:16], "3ad77bb40d7a3660a89ecaf32466ef97"),
    (
        bytes.fromhex("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b"),
        bytes.fromhex("4f021db243bc633d7178183a9fa071e8"),
        "bd334f1d6e45f25ff712a214571fa5cc",
    ),
    (
        bytes.fromhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"),
        bytes.fromhex("f58c4c04d6e5f1ba779eabfb5f7bfbd6"),
        "f3eed1bdb5d2a03c064b5a7e3db181f8",
    ),
)


class CipherTests(CryptoFixture):
    def initCipher(self, algorithm, key, mode, iv=None):
        cipher = Cipher.getInstance(self.state_, algorithm, 0)
        params = () if iv is None else (self.array(iv), 0, len(iv))
        Cipher.init(self.state_, cipher, key, mode, *params)
        return cipher

    def transform(self, cipher, data, split=0):
        source = self.array(data)
        target = self.array(bytes(len(data) + 32))
        size = Cipher.update(self.state_, cipher, source, 0, split, target, 0)
        size += Cipher.doFinal(self.state_, cipher, source, split, len(data) - split, target, size)
        return self.read(target, size)

    def test_aes_ecb_cbc_all_key_sizes_nist(self):
        for material, cbc, ecb in AES_VECTORS:
            key = self.createKey(material)
            for algorithm, vector, expected in (
                (13, INITIAL_VECTOR, cbc),
                (14, None, bytes.fromhex(ecb)),
            ):
                with self.subTest(bits=len(material) * 8, algorithm=algorithm):
                    encrypt = self.initCipher(algorithm, key, 2, vector)
                    decrypt = self.initCipher(algorithm, key, 1, vector)
                    self.assertEqual(self.transform(encrypt, PLAINTEXT[:16]), expected)
                    self.assertEqual(self.transform(decrypt, expected), PLAINTEXT[:16])

    def test_partial_blocks_in_both_directions(self):
        key = self.createKey(TEST_KEY)
        for offset in (0, 1, 15, 16, 17, 19, 31, 32):
            with self.subTest(offset=offset):
                encrypt = self.initCipher(13, key, 2, INITIAL_VECTOR)
                decrypt = self.initCipher(13, key, 1, INITIAL_VECTOR)
                self.assertEqual(self.transform(encrypt, PLAINTEXT, offset), CIPHERTEXT)
                self.assertEqual(self.transform(decrypt, CIPHERTEXT, offset), PLAINTEXT)

    def test_padding_modes_match_reference_ciphertexts(self):
        for family, backend, material, key_type, algorithms in (
            ("AES", AES, TEST_KEY, 15, ((22, 23, 24), (25, 26, 27))),
            ("DES", DES, TEST_KEY[:8], 3, ((2, 3, 4), (6, 7, 8))),
        ):
            key = self.createKey(material, key_type)
            size = backend.block_size
            for chaining, codes in zip((True, False), algorithms, strict=True):
                for code, style in zip(codes, (None, "iso7816", "pkcs7"), strict=True):
                    for length in (size - 1, size, size + 1):
                        with self.subTest(family=family, algorithm=code, length=length):
                            data = PLAINTEXT[:length]
                            padded = (
                                data + bytes(-length % size)
                                if style is None
                                else pad(data, size, style)
                            )
                            reference = (
                                backend.new(material, backend.MODE_CBC, iv=bytes(size))
                                if chaining
                                else backend.new(material, backend.MODE_ECB)
                            )
                            expected = reference.encrypt(padded)
                            encrypted = self.transform(self.initCipher(code, key, 2), data, 3)
                            self.assertEqual(encrypted, expected)
                            decrypted = self.transform(
                                self.initCipher(code, key, 1), encrypted, size
                            )
                            self.assertEqual(decrypted, data if style else padded)

    def test_padding_empty_input_and_invalid_last_block(self):
        key = self.createKey(TEST_KEY)
        for algorithm in (26, 27):
            with self.subTest(algorithm=algorithm):
                encrypted = self.transform(self.initCipher(algorithm, key, 2), b"")
                self.assertEqual(len(encrypted), 16)
                self.assertEqual(self.transform(self.initCipher(algorithm, key, 1), encrypted), b"")
                invalid = AES.new(TEST_KEY, AES.MODE_ECB).encrypt(bytes(16))
                with self.assertRaisesRegex(CryptoException, "ILLEGAL_USE"):
                    self.transform(self.initCipher(algorithm, key, 1), invalid, 16)

    def test_combined_cipher_padding_selection(self):
        for algorithm, codes in (
            (1, (13, 22, 23, 24)),
            (2, (14, 25, 26, 27)),
            (3, (1, 2, 3, 4)),
            (4, (5, 6, 7, 8)),
        ):
            for padding, code in zip((1, 2, 3, 6), codes, strict=True):
                cipher = Cipher.getInstanceWithPadding(self.state_, algorithm, padding, 0)
                self.assertEqual(Cipher.getAlgorithm(self.state_, cipher), code)
        with self.assertRaisesRegex(CryptoException, "NO_SUCH_ALGORITHM"):
            Cipher.getInstanceWithPadding(self.state_, 1, 0, 0)

    def test_in_place_and_initial_vector_reset(self):
        key = self.createKey(TEST_KEY)
        cipher = self.initCipher(13, key, 2, INITIAL_VECTOR)
        data = self.array(PLAINTEXT)
        written = Cipher.doFinal(self.state_, cipher, data, 0, 32, data, 0)
        self.assertEqual(self.read(data, written), CIPHERTEXT)
        self.assertEqual(
            self.transform(cipher, PLAINTEXT),
            AES.new(TEST_KEY, AES.MODE_CBC, iv=bytes(16)).encrypt(PLAINTEXT),
        )

    def test_incomplete_block_and_buffer_failures_are_retryable(self):
        key = self.createKey(TEST_KEY)
        cipher = self.initCipher(13, key, 2, INITIAL_VECTOR)
        source = self.array(PLAINTEXT)
        output = self.array(bytes(32))
        self.assertEqual(Cipher.update(self.state_, cipher, source, 0, 7, output, 0), 0)
        with self.assertRaisesRegex(CryptoException, "ILLEGAL_USE"):
            Cipher.doFinal(self.state_, cipher, source, 7, 8, output, 0)
        with self.assertRaisesRegex(HeapError, "array_bounds"):
            Cipher.update(self.state_, cipher, source, 7, 9, output, 17)
        with self.assertRaisesRegex(HeapError, "array_bounds"):
            Cipher.doFinal(self.state_, cipher, source, 7, 25, output, 1)
        self.assertEqual(self.read(output, 32), bytes(32))
        self.assertEqual(Cipher.doFinal(self.state_, cipher, source, 7, 25, output, 0), 32)
        self.assertEqual(self.read(output, 32), CIPHERTEXT)

    def test_key_and_iv_errors(self):
        state = self.state_
        cipher = Cipher.getInstance(state, 13, 0)
        key = KeyBuilder.buildKey(state, 15, 128, 0)
        with self.assertRaisesRegex(CryptoException, "INVALID_INIT"):
            self.transform(cipher, PLAINTEXT)
        with self.assertRaisesRegex(CryptoException, "UNINITIALIZED_KEY"):
            Cipher.init(state, cipher, key, 2)
        with self.assertRaisesRegex(CryptoException, "ILLEGAL_VALUE"):
            Cipher.init(state, cipher, self.createKey(TEST_KEY, 3), 2)
        AESKey.setKey(state, key, self.array(TEST_KEY), 0)
        with self.assertRaisesRegex(CryptoException, "ILLEGAL_VALUE"):
            Cipher.init(state, cipher, key, 0)
        for algorithm, vector in ((13, bytes(8)), (14, bytes(16)), (13, bytes(17))):
            with self.assertRaisesRegex(CryptoException, "ILLEGAL_VALUE"):
                self.initCipher(algorithm, key, 2, vector)
        Cipher.init(state, cipher, key, 1)
        with self.assertRaisesRegex(CryptoException, "ILLEGAL_USE"):
            self.transform(cipher, b"")
        Key.clearKey(state, key)
        with self.assertRaisesRegex(CryptoException, "UNINITIALIZED_KEY"):
            self.transform(cipher, CIPHERTEXT)
        AESKey.setKey(state, key, self.array(TEST_KEY), 0)
        with self.assertRaisesRegex(HeapError, "api_unspecified"):
            self.transform(cipher, CIPHERTEXT)

    def test_reset_discards_partial_data_and_invalidates_transient_key(self):
        persistent = self.createKey(TEST_KEY)
        transient = self.createKey(TEST_KEY, 13)
        first = self.initCipher(14, persistent, 2)
        second = self.initCipher(14, transient, 2)
        source = self.array(PLAINTEXT)
        Cipher.update(self.state_, first, source, 0, 9, source, 0)
        self.card_.reset()
        self.assertEqual(
            self.transform(first, PLAINTEXT), AES.new(TEST_KEY, AES.MODE_ECB).encrypt(PLAINTEXT)
        )
        with self.assertRaisesRegex(CryptoException, "UNINITIALIZED_KEY"):
            self.transform(second, PLAINTEXT)

    def test_fork_and_abort_preserve_stream_progress(self):
        state = self.state_
        key = self.createKey(TEST_KEY)
        cipher = self.initCipher(13, key, 2, INITIAL_VECTOR)
        source = self.array(PLAINTEXT)
        output = self.array(bytes(32))
        self.card_.begin()
        Cipher.update(state, cipher, source, 0, 7, output, 0)
        fork = state.copy()
        self.card_.abort()
        Cipher.doFinal(state, cipher, source, 7, 25, output, 0)
        self.assertEqual(self.read(output, 32), CIPHERTEXT)
        Cipher.doFinal(fork, cipher, source, 7, 9, output, 0)
        self.assertEqual(self.read(output, 16, state=fork), CIPHERTEXT[:16])
        self.assertEqual(self.read(output, 16, 16, state=fork), bytes(16))

    def test_symbolic_input_requires_unique_constraint(self):
        state = self.state_
        cipher = self.initCipher(13, self.createKey(TEST_KEY), 2, INITIAL_VECTOR)
        value = claripy.BVS("cipher_byte", 8)
        source = self.array((value, *PLAINTEXT[1:]))
        destination = self.array(bytes(32))
        with self.assertRaisesRegex(HeapError, "symbolic_api_argument"):
            Cipher.doFinal(state, cipher, source, 0, 32, destination, 0)
        state.solver.add(value == PLAINTEXT[0])
        Cipher.doFinal(state, cipher, source, 0, 32, destination, 0)
        self.assertEqual(self.read(destination, 32), CIPHERTEXT)

    def test_unsafe_overlap_is_reported_before_write(self):
        data = self.array(PLAINTEXT)
        cipher = self.initCipher(14, self.createKey(TEST_KEY), 2)
        with self.assertRaisesRegex(HeapError, "api_unspecified"):
            Cipher.doFinal(self.state_, cipher, data, 0, 16, data, 1)
        self.assertEqual(self.read(data, 32), PLAINTEXT)

    def test_unavailable_cipher_and_shared_instances(self):
        for algorithm, shared in ((99, 0), (13, 1), (18, 0)):
            with (
                self.subTest(algorithm=algorithm),
                self.assertRaisesRegex(CryptoException, "NO_SUCH_ALGORITHM"),
            ):
                Cipher.getInstance(self.state_, algorithm, shared)

    def test_rollback_cannot_reuse_a_key_version_after_replacement(self):
        key = self.createKey(TEST_KEY)
        temporary = self.array(bytes(16))
        cipher = Cipher.getInstance(self.state_, 14, 0)
        self.card_.begin()
        AESKey.setKey(self.state_, key, temporary, 0)
        Cipher.init(self.state_, cipher, key, 2)
        self.card_.abort()
        AESKey.setKey(self.state_, key, self.array(TEST_KEY), 0)
        with self.assertRaisesRegex(HeapError, "api_unspecified"):
            self.transform(cipher, PLAINTEXT)
