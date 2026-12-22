from angr import claripy
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15

from src.angr_integration import HeapError
from src.angr_integration.javacard_api.security import (
    CryptoException,
    Key,
    KeyBuilder,
    KeyPair,
    PrivateKey,
    PublicKey,
    RSAPrivateCrtKey,
    RSAPrivateKey,
    RSAPublicKey,
    Signature,
)
from tests.angr_integration.rsa_fixture import RSAFixture, encode, referenceKey


class RSAKeyTests(RSAFixture):
    def component(self, key, getter):
        target = self.array(bytes(514))
        count = getter(self.state_, key, target, 1)
        return self.read(target, count, 1)

    def test_partial_key_component_copy_and_clear(self):
        for kind, cls in ((4, RSAPublicKey), (5, RSAPrivateKey)):
            key = KeyBuilder.buildKey(self.state_, kind, 1024, 0)
            exponent = self.array(b"x\x01\x00\x01")
            cls.setExponent(self.state_, key, exponent, 1, 3)
            self.heap_.writeArray(exponent, 1, 99)
            self.assertFalse(Key.isInitialized(self.state_, key))
            self.assertEqual(self.component(key, cls.getExponent), bytes.fromhex("010001"))
            with self.assertRaisesRegex(CryptoException, "UNINITIALIZED_KEY"):
                self.component(key, cls.getModulus)
            cls.setModulus(self.state_, key, self.array(bytes(range(128))), 0, 128)
            self.assertTrue(cls.isInitialized(self.state_, key))
            Key.clearKey(self.state_, key)
            self.assertFalse(cls.isInitialized(self.state_, key))
            with self.assertRaisesRegex(CryptoException, "UNINITIALIZED_KEY"):
                self.component(key, cls.getExponent)

    def test_all_crt_components_required_and_readable(self):
        key = KeyBuilder.buildKey(self.state_, 6, 2048, 0)
        cls = RSAPrivateCrtKey
        original = referenceKey()
        for setter, getter, value in (
            (cls.setQ, cls.getQ, original.q),
            (cls.setP, cls.getP, original.p),
            (cls.setDP1, cls.getDP1, original.d % (original.p - 1)),
            (cls.setDQ1, cls.getDQ1, original.d % (original.q - 1)),
            (cls.setPQ, cls.getPQ, pow(original.q, -1, original.p)),
        ):
            self.assertFalse(PrivateKey.isInitialized(self.state_, key))
            data = encode(value)
            setter(self.state_, key, self.array(data), 0, len(data))
            self.assertEqual(self.component(key, getter), data)
        self.assertTrue(Key.isInitialized(self.state_, key))
        Key.clearKey(self.state_, key)
        with self.assertRaisesRegex(CryptoException, "UNINITIALIZED_KEY"):
            self.component(key, cls.getP)

    def test_invalid_component_lengths_types_and_ranges(self):
        key = self.importKey()
        for method, length in (
            (RSAPublicKey.setModulus, 255),
            (RSAPublicKey.setExponent, 257),
            (RSAPublicKey.setExponent, 0),
        ):
            with self.assertRaisesRegex(CryptoException, "ILLEGAL_VALUE"):
                method(self.state_, key, self.array(bytes(259)), 0, length)
        with self.assertRaisesRegex(HeapError, "array_bounds"):
            RSAPublicKey.setModulus(self.state_, key, self.array(bytes(256)), 1, 256)
        with self.assertRaisesRegex(HeapError, "array_bounds"):
            RSAPublicKey.getModulus(self.state_, key, self.array(bytes(255)), 0)
        self.assertEqual(self.component(key, RSAPublicKey.getModulus), encode(referenceKey().n))
        with self.assertRaisesRegex(HeapError, "reference_type"):
            self.component(key, RSAPrivateKey.getExponent)
        with self.assertRaisesRegex(HeapError, "reference_type"):
            PrivateKey.isInitialized(self.state_, key)

    def test_builder_types_and_transient_events(self):
        for family, kinds in ((11, (4,)), (12, (5, 22, 23)), (13, (6, 24, 25))):
            for memory, kind in enumerate(kinds):
                key = KeyBuilder.buildKeyWithMemory(self.state_, family, memory, 2048, 0)
                self.assertEqual(Key.getType(self.state_, key), kind)
                self.assertEqual(Key.getSize(self.state_, key), 2048)
        for args in ((11, 1, 2048, 0), (12, 0, 160, 0), (13, 0, 1024, 1)):
            with self.assertRaisesRegex(CryptoException, "NO_SUCH_ALGORITHM"):
                KeyBuilder.buildKeyWithMemory(self.state_, *args)
        keys = [self.importKey(kind) for kind in (4, 5, 6, 22, 23, 24, 25)]
        self.card_.deselect()
        self.assertEqual([Key.isInitialized(self.state_, k) for k in keys], [1, 1, 1, 1, 0, 1, 0])
        self.card_.reset()
        self.assertEqual([Key.isInitialized(self.state_, k) for k in keys], [1, 1, 1, 0, 0, 0, 0])

    def test_generation_both_private_formats_and_reference_stability(self):
        for algorithm in (1, 2):
            pair = self.newPair(algorithm)
            public = KeyPair.getPublic(self.state_, pair)
            private = KeyPair.getPrivate(self.state_, pair)
            self.assertFalse(PublicKey.isInitialized(self.state_, public))
            self.assertFalse(PrivateKey.isInitialized(self.state_, private))
            KeyPair.genKeyPair(self.state_, pair)
            self.assertEqual(Key.getType(self.state_, private), 4 + algorithm)
            self.assertEqual(KeyPair.getPublic(self.state_, pair), public)
            self.assertEqual(KeyPair.getPrivate(self.state_, pair), private)
            modulus = int.from_bytes(self.component(public, RSAPublicKey.getModulus), "big")
            self.assertEqual(
                self.component(public, RSAPublicKey.getExponent), bytes.fromhex("010001")
            )
            self.assertEqual(modulus.bit_length(), 1024)
            if algorithm == 1:
                self.assertEqual(self.component(private, RSAPrivateKey.getModulus), encode(modulus))
            else:
                p = int.from_bytes(self.component(private, RSAPrivateCrtKey.getP), "big")
                q = int.from_bytes(self.component(private, RSAPrivateCrtKey.getQ), "big")
                coefficient = int.from_bytes(self.component(private, RSAPrivateCrtKey.getPQ), "big")
                self.assertEqual(p * q, modulus)
                self.assertEqual(q * coefficient % p, 1)
            signature = self.sign(self.initSignature(40, private, 1), b"abc")
            pkcs1_15.new(RSA.construct((modulus, 65537))).verify(SHA256.new(b"abc"), signature)

    def test_pair_from_existing_keys_keeps_public_exponent(self):
        public = KeyBuilder.buildKey(self.state_, 4, 1024, 0)
        private = KeyBuilder.buildKey(self.state_, 25, 1024, 0)
        RSAPublicKey.setExponent(self.state_, public, self.array([17]), 0, 1)
        pair = self.heap_.newObject(KeyPair.class_name_)
        KeyPair.initializeWithKeys(self.state_, pair, public, private)
        self.assertEqual(KeyPair.getPublic(self.state_, pair), public)
        self.assertEqual(KeyPair.getPrivate(self.state_, pair), private)
        KeyPair.genKeyPair(self.state_, pair)
        self.assertEqual(self.component(public, RSAPublicKey.getExponent), bytes([17]))
        self.card_.deselect()
        self.assertTrue(PublicKey.isInitialized(self.state_, public))
        self.assertFalse(PrivateKey.isInitialized(self.state_, private))

    def test_pair_validation_without_partial_allocation(self):
        pair = self.heap_.newObject(KeyPair.class_name_)
        before = len(self.card_.keys_)
        for alg, size in ((0, 1024), (3, 1024), (1, 512), (2, 1025)):
            with self.assertRaisesRegex(CryptoException, "NO_SUCH_ALGORITHM"):
                KeyPair.initialize(self.state_, pair, alg, size)
            self.assertEqual(len(self.card_.keys_), before)
        public = KeyBuilder.buildKey(self.state_, 4, 1024, 0)
        for other in (public, self.createKey(bytes(16)), self.importKey(5)):
            with self.assertRaisesRegex(CryptoException, "ILLEGAL_VALUE"):
                KeyPair.initializeWithKeys(self.state_, pair, public, other)
        with self.assertRaisesRegex(HeapError, "api_object"):
            KeyPair.getPrivate(self.state_, pair)
        KeyPair.initialize(self.state_, pair, 1, 1024)
        with self.assertRaisesRegex(HeapError, "api_object"):
            KeyPair.initialize(self.state_, pair, 2, 1024)

    def test_invalid_exponent_preserves_private_key(self):
        pair = self.newPair()
        public = KeyPair.getPublic(self.state_, pair)
        private = KeyPair.getPrivate(self.state_, pair)
        KeyPair.genKeyPair(self.state_, pair)
        original = self.component(private, RSAPrivateCrtKey.getP)
        for value in (0, 1, 4):
            RSAPublicKey.setExponent(self.state_, public, self.array([value]), 0, 1)
            with self.assertRaisesRegex(CryptoException, "ILLEGAL_VALUE"):
                KeyPair.genKeyPair(self.state_, pair)
            self.assertEqual(self.component(private, RSAPrivateCrtKey.getP), original)

    def test_generation_rollback_and_sibling_path(self):
        pair = self.newPair()
        public = KeyPair.getPublic(self.state_, pair)
        private = KeyPair.getPrivate(self.state_, pair)
        KeyPair.genKeyPair(self.state_, pair)
        original = self.component(public, RSAPublicKey.getModulus)
        signer = self.initSignature(40, private, 1)
        sibling = self.state_.copy()
        self.card_.begin()
        KeyPair.genKeyPair(self.state_, pair)
        self.assertNotEqual(self.card_.keys_[public.allocation_id].data.modulus, original)
        with self.assertRaisesRegex(HeapError, "api_unspecified"):
            Signature.getLength(self.state_, signer)
        self.card_.abort()
        self.assertEqual(self.component(public, RSAPublicKey.getModulus), original)
        self.assertEqual(
            self.sign(signer, b"message"), self.sign(signer, b"message", state=sibling)
        )
        Key.clearKey(self.state_, private)
        self.assertTrue(PrivateKey.isInitialized(sibling, private))

    def test_symbolic_components_preserved_until_operation(self):
        key = self.importKey()
        symbol = claripy.BVS("exponent_byte", 8)
        RSAPublicKey.setExponent(self.state_, key, self.array((1, 0, symbol)), 0, 3)
        output = self.array(bytes(3))
        RSAPublicKey.getExponent(self.state_, key, output, 0)
        self.assertTrue(self.heap_.readSlice(output, 2, 1)[0].symbolic)
        verifier = self.initSignature(40, key, 2)
        with self.assertRaisesRegex(HeapError, "symbolic_api_argument"):
            self.verify(verifier, b"abc", bytes(256))
        self.state_.add_constraints(symbol == 1)
        self.assertFalse(self.verify(verifier, b"abc", bytes(256)))
