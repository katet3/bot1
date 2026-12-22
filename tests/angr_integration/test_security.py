import hashlib
from unittest.mock import patch

from angr import claripy
from Crypto.Hash import RIPEMD160

from src.angr_integration import HeapError
from src.angr_integration.javacard_api.framework import JCSystem
from src.angr_integration.javacard_api.security import (
    AESKey,
    CryptoException,
    DESKey,
    Key,
    KeyBuilder,
    MessageDigest,
    RandomData,
)
from tests.angr_integration.crypto_fixture import CryptoFixture


class KeyTests(CryptoFixture):
    def test_key_types_lengths_and_roundtrip(self):
        state = self.state_
        for kind in (1, 2, 3, 13, 14, 15):
            implementation = DESKey if kind < 10 else AESKey
            for bits in implementation.sizes_:
                with self.subTest(kind=kind, bits=bits):
                    key = KeyBuilder.buildKey(state, kind, bits, 0)
                    self.assertEqual(Key.getSize(state, key), bits)
                    self.assertEqual(Key.getType(state, key), kind)
                    self.assertEqual(Key.isInitialized(state, key), 0)
                    material = bytes(range(bits // 8))
                    source = self.array(b"x" + material)
                    target = self.array(b"*" * (len(material) + 2))
                    with self.assertRaisesRegex(CryptoException, "UNINITIALIZED_KEY"):
                        implementation.getKey(state, key, target, 1)
                    implementation.setKey(state, key, source, 1)
                    self.heap_.writeArray(source, 1, 9)
                    self.assertEqual(implementation.isInitialized(state, key), 1)
                    self.assertEqual(implementation.getKey(state, key, target, 1), len(material))
                    self.assertEqual(self.read(target, len(material) + 2), b"*" + material + b"*")
                    Key.clearKey(state, key)
                    self.assertEqual(Key.isInitialized(state, key), 0)
                    self.assertEqual(Key.getSize(state, key), bits)

    def test_builder_with_explicit_memory_type(self):
        for family, kinds in ((1, (3, 1, 2)), (2, (15, 13, 14))):
            for memory, kind in enumerate(kinds):
                key = KeyBuilder.buildKeyWithMemory(self.state_, family, memory, 128, 0)
                self.assertEqual(Key.getType(self.state_, key), kind)

    def test_reject_unsupported_key_configuration_before_allocation(self):
        before = len(self.card_.keys_)
        for args in ((15, 64, 0), (2, 256, 0), (13, 128, 1), (4, 128, 0)):
            with (
                self.subTest(args=args),
                self.assertRaisesRegex(CryptoException, "NO_SUCH_ALGORITHM"),
            ):
                KeyBuilder.buildKey(self.state_, *args)
        with self.assertRaisesRegex(CryptoException, "NO_SUCH_ALGORITHM"):
            KeyBuilder.buildKeyWithMemory(self.state_, 2, 3, 128, 0)
        self.assertEqual(len(self.card_.keys_), before)

    def test_key_bounds_and_type_check_keep_previous_value(self):
        key = self.createKey(bytes(range(16)))
        short = self.array(b"0123456789abcdef")
        with self.assertRaisesRegex(HeapError, "array_bounds"):
            AESKey.setKey(self.state_, key, short, 1)
        with self.assertRaisesRegex(HeapError, "array_bounds"):
            AESKey.getKey(self.state_, key, short, 1)
        with self.assertRaisesRegex(HeapError, "reference_type"):
            DESKey.setKey(self.state_, key, short, 0)
        self.assertEqual(self.read(short, 16), b"0123456789abcdef")
        AESKey.getKey(self.state_, key, short, 0)
        self.assertEqual(self.read(short, 16), bytes(range(16)))

    def test_key_lifetime_and_sibling_paths(self):
        state = self.state_
        keys = [self.createKey(bytes(16), kind) for kind in (1, 2, 3, 13, 14, 15)]
        sibling = state.copy()
        self.card_.deselect()
        self.assertEqual([Key.isInitialized(state, key) for key in keys], [1, 0, 1, 1, 0, 1])
        self.card_.reset()
        self.assertEqual([Key.isInitialized(state, key) for key in keys], [0, 0, 1, 0, 0, 1])
        self.assertTrue(all(Key.isInitialized(sibling, key) for key in keys))

    def test_transaction_restores_only_persistent_data(self):
        state = self.state_
        keys = [self.createKey(bytes(16), kind) for kind in (13, 14, 15)]
        target = self.array(bytes(16))
        source = self.array(bytes(range(16)))
        JCSystem.beginTransaction(state)
        for key in keys:
            AESKey.setKey(state, key, source, 0)
        sibling = state.copy()
        JCSystem.commitTransaction(sibling)
        JCSystem.abortTransaction(state)
        for index, key in enumerate(keys):
            AESKey.getKey(state, key, target, 0)
            self.assertEqual(self.read(target, 16), bytes(16) if index == 2 else bytes(range(16)))
            AESKey.getKey(sibling, key, target, 0)
            self.assertEqual(self.read(target, 16, state=sibling), bytes(range(16)))
        JCSystem.beginTransaction(state)
        Key.clearKey(state, keys[-1])
        JCSystem.abortTransaction(state)
        self.assertTrue(Key.isInitialized(state, keys[-1]))

    def test_symbolic_material_roundtrip_without_concretization(self):
        symbolic = claripy.BVS("test_material", 8)
        key = self.createKey((symbolic,) + tuple(range(15)))
        output = self.array(bytes(16))
        AESKey.getKey(self.state_, key, output, 0)
        recovered = self.heap_.readArray(output, 0)[7:0]
        self.assertFalse(self.state_.solver.satisfiable(extra_constraints=[symbolic != recovered]))


class MessageDigestTests(CryptoFixture):
    def test_all_algorithms_and_post_final_reset(self):
        state = self.state_
        source = self.array(b"*abc")
        for code, algorithm in enumerate(
            ("sha1", "md5", "ripemd160", "sha256", "sha384", "sha512", "sha224"), 1
        ):
            with self.subTest(algorithm=algorithm):
                digest = MessageDigest.getInstance(state, code, 0)
                self.assertEqual(MessageDigest.getAlgorithm(state, digest), code)
                for data in (b"abc", b""):
                    expected = (
                        RIPEMD160.new(data).digest()
                        if code == 3
                        else hashlib.new(algorithm, data, usedforsecurity=False).digest()
                    )
                    self.assertEqual(MessageDigest.getLength(state, digest), len(expected))
                    output = self.array(b"!" * (len(expected) + 2))
                    written = MessageDigest.doFinal(state, digest, source, 1, len(data), output, 1)
                    self.assertEqual(written, len(expected))
                    self.assertEqual(self.read(output, written + 2), b"!" + expected + b"!")

    def test_update_isolated_on_fork_and_overlapping_output(self):
        state = self.state_
        digest = MessageDigest.getInstance(state, 4, 0)
        data = self.array(b"abc" + bytes(29))
        MessageDigest.update(state, digest, data, 0, 1)
        fork = state.copy()
        MessageDigest.update(state, digest, data, 1, 1)
        MessageDigest.doFinal(state, digest, data, 2, 1, data, 0)
        MessageDigest.doFinal(fork, digest, data, 2, 1, data, 0)
        self.assertEqual(self.read(data, 32), hashlib.sha256(b"abc").digest())
        self.assertEqual(self.read(data, 32, state=fork), hashlib.sha256(b"ac").digest())

    def test_reset_and_abort_have_different_effects(self):
        state = self.state_
        digest = MessageDigest.getInstance(state, 4, 0)
        data = self.array(b"abc")
        output = self.array(bytes(32))
        self.card_.begin()
        MessageDigest.update(state, digest, data, 0, 2)
        self.card_.abort()
        MessageDigest.doFinal(state, digest, data, 2, 1, output, 0)
        self.assertEqual(self.read(output, 32), hashlib.sha256(b"abc").digest())
        for reset in (lambda: MessageDigest.reset(state, digest), self.card_.reset):
            MessageDigest.update(state, digest, data, 0, 3)
            reset()
            MessageDigest.doFinal(state, digest, data, 0, 0, output, 0)
            self.assertEqual(self.read(output, 32), hashlib.sha256().digest())

    def test_failed_calls_preserve_digest_and_output(self):
        state = self.state_
        digest = MessageDigest.getInstance(state, 4, 0)
        data = self.array(b"abc")
        output = self.array(bytes(32))
        MessageDigest.update(state, digest, data, 0, 1)
        with self.assertRaisesRegex(HeapError, "array_bounds"):
            MessageDigest.doFinal(state, digest, data, 1, 2, output, 1)
        self.assertEqual(self.read(output, 32), bytes(32))
        symbolic = claripy.BVS("digest_byte", 8)
        self.heap_.writeArray(data, 1, symbolic)
        with self.assertRaisesRegex(HeapError, "symbolic_api_argument"):
            MessageDigest.update(state, digest, data, 1, 1)
        state.solver.add(symbolic == ord("b"))
        MessageDigest.doFinal(state, digest, data, 1, 2, output, 0)
        self.assertEqual(self.read(output, 32), hashlib.sha256(b"abc").digest())

    def test_unsupported_algorithm_and_sharing(self):
        with self.assertRaisesRegex(CryptoException, "NO_SUCH_ALGORITHM"):
            MessageDigest.getInstance(self.state_, 0, 0)
        with self.assertRaisesRegex(CryptoException, "NO_SUCH_ALGORITHM"):
            MessageDigest.getInstance(self.state_, 4, 1)


class RandomDataTests(CryptoFixture):
    def test_secure_random_uses_host_entropy_and_respects_slice(self):
        state = self.state_
        generator = RandomData.getInstance(state, 2)
        output = self.array(b"abcdef")
        RandomData.setSeed(state, generator, output, 0, 4)
        with patch(
            "src.angr_integration.javacard_api.security.random_data.secrets.token_bytes",
            return_value=b"XYZ",
        ) as source:
            RandomData.generateData(state, generator, output, 2, 3)
            source.assert_called_once_with(3)
        self.assertEqual(self.read(output, 6), b"abXYZf")

    def test_pseudo_random_reseed_and_fork_are_reproducible(self):
        state = self.state_
        generator = RandomData.getInstance(state, 1)
        output = self.array(bytes(16))
        seed = self.array(b"test seed")
        RandomData.setSeed(state, generator, seed, 0, 9)
        sibling = state.copy()
        self.card_.begin()
        RandomData.generateData(state, generator, output, 0, 16)
        first = self.read(output, 16)
        self.card_.abort()
        self.assertEqual(self.read(output, 16), bytes(16))
        RandomData.generateData(state, generator, output, 0, 16)
        second = self.read(output, 16)
        self.assertNotEqual(first, second)
        RandomData.generateData(sibling, generator, output, 0, 16)
        self.assertEqual(self.read(output, 16, state=sibling), first)
        RandomData.setSeed(state, generator, seed, 0, 9)
        RandomData.generateData(state, generator, output, 0, 16)
        self.assertEqual(self.read(output, 16), first)

    def test_bad_arguments_do_not_consume_random_data(self):
        state = self.state_
        output = self.array(bytes(4))
        with self.assertRaisesRegex(CryptoException, "NO_SUCH_ALGORITHM"):
            RandomData.getInstance(state, 3)
        generator = RandomData.getInstance(state, 1)
        before = self.card_.random_generators_.copy()
        with self.assertRaisesRegex(CryptoException, "ILLEGAL_VALUE"):
            RandomData.generateData(state, generator, output, 0, 0)
        with self.assertRaisesRegex(HeapError, "array_bounds"):
            RandomData.generateData(state, generator, output, 1, 4)
        with self.assertRaisesRegex(HeapError, "array_bounds"):
            RandomData.setSeed(state, generator, output, -1, 1)
        self.assertEqual(before, self.card_.random_generators_)

    def test_symbolic_generation_uses_fresh_independent_bytes(self):
        state = self.state_
        self.card_.symbolic_random_ = True
        generator = RandomData.getInstance(state, 2)
        output = self.array(bytes(2))
        RandomData.generateData(state, generator, output, 0, 2)
        first, second = self.heap_.readSlice(output, 0, 2)
        RandomData.generateData(state, generator, output, 0, 2)
        third, fourth = self.heap_.readSlice(output, 0, 2)
        self.assertTrue(
            state.solver.satisfiable(
                extra_constraints=[first == second, second == third, third == fourth]
            )
        )
        self.assertTrue(
            state.solver.satisfiable(
                extra_constraints=[first == 1, second == 2, third == 3, fourth == 4]
            )
        )
