import hashlib

from angr import claripy
from Crypto.Protocol.DH import key_agreement
from Crypto.PublicKey import ECC

from src.angr_integration import HeapError
from src.angr_integration.javacard_api.security import (
    CryptoException,
    ECKey,
    ECPrivateKey,
    ECPublicKey,
    Key,
    KeyAgreement,
    KeyBuilder,
    KeyPair,
)
from tests.angr_integration.ec_fixture import ECFixture


class KeyAgreementTests(ECFixture):
    def operation(self, private, code=3):
        operation = KeyAgreement.getInstance(self.state_, code, 0)
        KeyAgreement.init(self.state_, operation, private)
        return operation

    def exchange(self, operation, point):
        source = self.array(b"X" + point)
        output = self.array(b"Y" * 70)
        count = KeyAgreement.generateSecret(
            self.state_, operation, source, 1, len(point), output, 2
        )
        self.assertEqual(self.read(output, 2), b"YY")
        self.assertEqual(self.read(output, 68 - count, 2 + count), b"Y" * (68 - count))
        return self.read(output, count, 2)

    def test_all_modes_against_independent_peer(self):
        for bits in (192, 224, 256, 384, 521):
            public, private = self.generatedKeys(bits)
            point = self.component(public, ECPublicKey.getW)
            peer = ECC.generate(curve=f"P-{bits}")
            imported = ECC.import_key(point, curve_name=f"P-{bits}")
            secret = key_agreement(static_priv=peer, static_pub=imported, kdf=bytes)
            self.assertEqual(len(secret), (bits + 7) // 8)
            peer_point = peer.public_key().export_key(format="SEC1")
            for code in (1, 2, 3, 4):
                with self.subTest(bits=bits, code=code):
                    operation = self.operation(private, code)
                    self.assertEqual(KeyAgreement.getAlgorithm(self.state_, operation), code)
                    expected = hashlib.sha1(secret).digest() if code in (1, 2) else secret
                    self.assertEqual(self.exchange(operation, peer_point), expected)
                    self.assertEqual(self.exchange(operation, peer_point), expected)

    def test_explicit_cofactor_is_required_only_for_dhc(self):
        private = KeyBuilder.buildKey(self.state_, 12, 256, 0)
        self.loadDomain(private, include_cofactor=False)
        ECPrivateKey.setS(self.state_, private, self.array(b"\x07"), 0, 1)
        point = ECC.generate(curve="P-256").public_key().export_key(format="SEC1")
        for code in (2, 4):
            with self.assertRaisesRegex(CryptoException, "UNINITIALIZED_KEY"):
                self.operation(private, code)
        expected = [self.exchange(self.operation(private, code), point) for code in (1, 3)]
        ECKey.setK(self.state_, private, 1)
        actual = [self.exchange(self.operation(private, code), point) for code in (2, 4)]
        self.assertEqual(actual, expected)

    def test_invalid_factory_and_init_arguments(self):
        for code, external in ((0, 0), (5, 0), (1, 1)):
            with self.assertRaisesRegex(CryptoException, "NO_SUCH_ALGORITHM"):
                KeyAgreement.getInstance(self.state_, code, external)
        public, _ = self.generatedKeys()
        empty = KeyBuilder.buildKey(self.state_, 12, 256, 0)
        with self.assertRaisesRegex(CryptoException, "UNINITIALIZED_KEY"):
            self.operation(empty)
        for key in (public, KeyBuilder.buildKey(self.state_, 5, 1024, 0)):
            with self.assertRaisesRegex(CryptoException, "ILLEGAL_VALUE"):
                self.operation(key)
        operation = KeyAgreement.getInstance(self.state_, 1, 0)
        with self.assertRaisesRegex(CryptoException, "INVALID_INIT"):
            self.exchange(operation, self.component(public, ECPublicKey.getW))

    def test_rejected_peers_and_ranges_preserve_destination(self):
        public, private = self.generatedKeys()
        operation = self.operation(private)
        point = self.component(public, ECPublicKey.getW)
        buffer = self.array(b"X" * 32)
        for value in (b"", b"\x04" + bytes(64), b"\x02" + point[1:], point[:-1]):
            with self.assertRaisesRegex(CryptoException, "ILLEGAL_VALUE"):
                KeyAgreement.generateSecret(
                    self.state_, operation, self.array(value), 0, len(value), buffer, 0
                )
        for start, target in ((1, 0), (0, -1), (0, 1)):
            with self.assertRaisesRegex(HeapError, "array_bounds"):
                KeyAgreement.generateSecret(
                    self.state_, operation, self.array(point), start, 65, buffer, target
                )
        self.assertEqual(self.read(buffer, 32), b"X" * 32)

    def test_symbolic_point_must_be_unique(self):
        public, private = self.generatedKeys()
        operation = self.operation(private)
        point = self.component(public, ECPublicKey.getW)
        first = claripy.BVS("point_prefix", 8)
        source = self.array([first, *point[1:]])
        with self.assertRaisesRegex(HeapError, "symbolic_api_argument"):
            KeyAgreement.generateSecret(self.state_, operation, source, 0, 65, source, 2)
        self.state_.solver.add(first == 4)
        self.assertEqual(self.read(source, 65), point)
        expected = self.exchange(operation, point)
        size = KeyAgreement.generateSecret(self.state_, operation, source, 0, 65, source, 2)
        self.assertEqual(self.read(source, size, 2), expected)

    def test_replacement_and_rollback(self):
        pair = self.newPair()
        KeyPair.genKeyPair(self.state_, pair)
        private = KeyPair.getPrivate(self.state_, pair)
        operation = self.operation(private)
        point = ECC.generate(curve="P-256").public_key().export_key(format="SEC1")
        source = self.array(point)
        output = self.array(bytes(32))
        expected = self.exchange(operation, point)
        self.card_.begin()
        KeyPair.genKeyPair(self.state_, pair)
        with self.assertRaisesRegex(HeapError, "api_unspecified"):
            KeyAgreement.generateSecret(self.state_, operation, source, 0, 65, output, 0)
        self.card_.abort()
        self.assertEqual(self.exchange(operation, point), expected)
        Key.clearKey(self.state_, private)
        with self.assertRaisesRegex(CryptoException, "UNINITIALIZED_KEY"):
            self.exchange(operation, point)

    def test_reinitializing_a_copy_keeps_original_binding(self):
        public, first = self.generatedKeys()
        _, second = self.generatedKeys()
        point = self.component(public, ECPublicKey.getW)
        source = self.array(point)
        output = self.array(bytes(32))
        operation = self.operation(first)
        branch = self.state_.copy()
        KeyAgreement.init(branch, operation, second)
        count = KeyAgreement.generateSecret(branch, operation, source, 0, 65, output, 0)
        self.assertEqual(self.read(output, 32), bytes(32))
        self.assertEqual(
            self.read(output, count, state=branch), self.exchange(self.operation(second), point)
        )
        self.assertEqual(
            self.exchange(operation, point), self.exchange(self.operation(first), point)
        )

    def test_clear_event_applies_to_bound_key(self):
        for kind, event in ((30, "reset"), (31, "deselect")):
            key = KeyBuilder.buildKey(self.state_, kind, 256, 0)
            self.loadDomain(key)
            ECPrivateKey.setS(self.state_, key, self.array(b"\x06"), 0, 1)
            operation = self.operation(key)
            point = self.component(key, ECKey.getG)
            self.assertEqual(len(self.exchange(operation, point)), 32)
            getattr(self.card_, event)()
            with self.assertRaisesRegex(CryptoException, "UNINITIALIZED_KEY"):
                self.exchange(operation, point)
