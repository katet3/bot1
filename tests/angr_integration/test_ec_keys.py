from angr import claripy
from Crypto.PublicKey import ECC

from src.angr_integration import HeapError
from src.angr_integration.javacard_api.framework import JCSystem
from src.angr_integration.javacard_api.security import (
    CryptoException,
    ECKey,
    ECPrivateKey,
    ECPublicKey,
    Key,
    KeyBuilder,
    KeyPair,
)
from src.angr_integration.javacard_api.security.ec_curves import NIST_CURVES
from tests.angr_integration.ec_fixture import ECFixture


class ECKeyTests(ECFixture):
    def test_all_curve_sizes_and_exported_pair(self):
        for bits in (192, 224, 256, 384, 521):
            with self.subTest(bits=bits):
                public, private = self.generatedKeys(bits)
                self.assertEqual(Key.getSize(self.state_, public), bits)
                self.assertEqual(Key.getType(self.state_, private), 12)
                self.assertEqual(ECKey.getK(self.state_, public), 1)
                point = self.component(public, ECPublicKey.getW)
                secret = self.component(private, ECPrivateKey.getS)
                self.assertEqual(len(secret), (bits + 7) // 8)
                expected = ECC.construct(curve=f"P-{bits}", d=int.from_bytes(secret, "big"))
                self.assertEqual(point, expected.public_key().export_key(format="SEC1"))
                self.assertEqual(self.component(public, ECKey.getField), NIST_CURVES[bits].field)
                self.assertEqual(self.component(private, ECKey.getR), NIST_CURVES[bits].order)

    def test_public_and_private_import_in_any_order(self):
        other = ECC.generate(curve="P-256")
        point = other.public_key().export_key(format="SEC1")
        secret = int(other.d).to_bytes(32, "big")
        public = KeyBuilder.buildKey(self.state_, 11, 256, 0)
        private = KeyBuilder.buildKey(self.state_, 12, 256, 0)
        array = self.array(b"X" + point)
        ECPublicKey.setW(self.state_, public, array, 1, 65)
        self.heap_.writeArray(array, 1, 0)
        self.assertFalse(Key.isInitialized(self.state_, public))
        self.assertEqual(self.component(public, ECPublicKey.getW), point)
        self.loadDomain(public, include_cofactor=False)
        self.loadDomain(private, include_cofactor=False)
        self.assertFalse(Key.isInitialized(self.state_, private))
        ECPrivateKey.setS(self.state_, private, self.array(secret), 0, 32)
        for key in (public, private):
            self.assertTrue(Key.isInitialized(self.state_, key))
            with self.assertRaisesRegex(CryptoException, "UNINITIALIZED_KEY"):
                ECKey.getK(self.state_, key)
        signer = self.initSignature(33, private, 1)
        verifier = self.initSignature(33, public, 2)
        self.assertTrue(self.verify(verifier, b"test", self.sign(signer, b"test")))

    def test_missing_component_and_clear(self):
        public, private = self.generatedKeys()
        for key, getter in ((public, ECPublicKey.getW), (private, ECPrivateKey.getS)):
            Key.clearKey(self.state_, key)
            self.assertFalse(Key.isInitialized(self.state_, key))
            for method in (getter, ECKey.getField, ECKey.getG):
                with self.assertRaisesRegex(CryptoException, "UNINITIALIZED_KEY"):
                    self.component(key, method)
            with self.assertRaisesRegex(CryptoException, "UNINITIALIZED_KEY"):
                ECKey.getK(self.state_, key)

    def test_rejected_domains_leave_key_unchanged(self):
        public, _ = self.generatedKeys()
        previous = Key._record(self.state_, public)
        for setter in (ECKey.setA, ECKey.setB, ECKey.setR, ECKey.setFieldFP, ECKey.setG):
            with self.assertRaisesRegex(CryptoException, "ILLEGAL_VALUE"):
                setter(self.state_, public, self.array(bytes(32)), 0, 32)
        for arguments in ((1,), (1, 2, 3)):
            with self.assertRaisesRegex(CryptoException, "ILLEGAL_VALUE"):
                ECKey.setFieldF2M(self.state_, public, *arguments)
        with self.assertRaisesRegex(CryptoException, "ILLEGAL_VALUE"):
            ECKey.setK(self.state_, public, 2)
        self.assertIs(Key._record(self.state_, public), previous)

    def test_invalid_key_encodings_are_rejected_before_mutation(self):
        public, private = self.generatedKeys()
        for key, setter, values in (
            (public, ECPublicKey.setW, (b"", bytes(65), b"\x04" + bytes(64), b"\x02" + bytes(32))),
            (private, ECPrivateKey.setS, (b"", bytes(32), NIST_CURVES[256].order, bytes(33))),
        ):
            previous = Key._record(self.state_, key)
            for data in values:
                with self.assertRaisesRegex(CryptoException, "ILLEGAL_VALUE"):
                    setter(self.state_, key, self.array(data), 0, len(data))
            self.assertIs(Key._record(self.state_, key), previous)

    def test_range_errors_preserve_buffers_and_keys(self):
        public, _ = self.generatedKeys()
        point = self.component(public, ECPublicKey.getW)
        small = self.array(bytes(64))
        with self.assertRaisesRegex(HeapError, "array_bounds"):
            ECPublicKey.getW(self.state_, public, small, 0)
        self.assertEqual(self.read(small, 64), bytes(64))
        with self.assertRaisesRegex(HeapError, "array_bounds"):
            ECPublicKey.setW(self.state_, public, small, 0, 65)
        self.assertEqual(self.component(public, ECPublicKey.getW), point)

    def test_key_builder_memory_modes(self):
        for algorithm, memory, expected in (
            (7, JCSystem.NOT_A_TRANSIENT_OBJECT, 11),
            (8, JCSystem.NOT_A_TRANSIENT_OBJECT, 12),
            (8, JCSystem.CLEAR_ON_RESET, 30),
            (8, JCSystem.CLEAR_ON_DESELECT, 31),
        ):
            key = KeyBuilder.buildKeyWithMemory(self.state_, algorithm, memory, 256, 0)
            self.assertEqual(Key.getType(self.state_, key), expected)
        with self.assertRaisesRegex(CryptoException, "NO_SUCH_ALGORITHM"):
            KeyBuilder.buildKeyWithMemory(self.state_, 7, JCSystem.CLEAR_ON_RESET, 256, 0)

    def test_unsupported_sizes_encryption_and_binary_fields(self):
        for kind, bits, encrypted in ((11, 128, 0), (12, 255, 0), (11, 256, 1), (10, 163, 0)):
            with self.assertRaisesRegex(CryptoException, "NO_SUCH_ALGORITHM"):
                KeyBuilder.buildKey(self.state_, kind, bits, encrypted)
        with self.assertRaisesRegex(CryptoException, "NO_SUCH_ALGORITHM"):
            self.newPair(512)

    def test_mismatched_pairs(self):
        public = KeyBuilder.buildKey(self.state_, 11, 256, 0)
        for kind, bits in ((12, 384), (11, 256), (5, 1024)):
            private = KeyBuilder.buildKey(self.state_, kind, bits, 0)
            pair = self.heap_.newObject(KeyPair.class_name_)
            with self.assertRaisesRegex(CryptoException, "ILLEGAL_VALUE"):
                KeyPair.initializeWithKeys(self.state_, pair, public, private)

    def test_transient_private_keys_and_reference_identity(self):
        for kind in (12, 30, 31):
            public = KeyBuilder.buildKey(self.state_, 11, 256, 0)
            private = KeyBuilder.buildKey(self.state_, kind, 256, 0)
            pair = self.heap_.newObject(KeyPair.class_name_)
            KeyPair.initializeWithKeys(self.state_, pair, public, private)
            KeyPair.genKeyPair(self.state_, pair)
            self.assertEqual(KeyPair.getPrivate(self.state_, pair), private)
            self.assertEqual(KeyPair.getPublic(self.state_, pair), public)
            self.card_.deselect()
            self.assertEqual(Key.isInitialized(self.state_, private), kind != 31)
            self.card_.reset()
            self.assertEqual(Key.isInitialized(self.state_, private), kind == 12)
            self.assertTrue(Key.isInitialized(self.state_, public))

    def test_generation_rollback_and_independent_branches(self):
        pair = self.newPair()
        public = KeyPair.getPublic(self.state_, pair)
        self.assertFalse(Key.isInitialized(self.state_, public))
        KeyPair.genKeyPair(self.state_, pair)
        point = self.component(public, ECPublicKey.getW)
        branch = self.state_.copy()
        buffer = self.array(bytes(65))
        self.card_.begin()
        KeyPair.genKeyPair(self.state_, pair)
        ECPublicKey.getW(self.state_, public, buffer, 0)
        self.assertNotEqual(self.read(buffer, 65), point)
        self.card_.abort()
        self.assertEqual(self.component(public, ECPublicKey.getW), point)
        self.card_.begin()
        Key.clearKey(self.state_, public)
        self.card_.commit()
        self.assertFalse(Key.isInitialized(self.state_, public))
        self.assertTrue(Key.isInitialized(branch, public))

    def test_ambiguous_value_is_not_silently_concretized(self):
        private = KeyBuilder.buildKey(self.state_, 12, 256, 0)
        value = claripy.BVS("component_byte", 8)
        source = self.array([value])
        with self.assertRaisesRegex(HeapError, "symbolic_api_argument"):
            ECPrivateKey.setS(self.state_, private, source, 0, 1)
        self.assertIsNone(Key._record(self.state_, private).data)
        self.state_.solver.add(value == 7)
        ECPrivateKey.setS(self.state_, private, source, 0, 1)
        self.assertEqual(self.component(private, ECPrivateKey.getS), b"\x07")
