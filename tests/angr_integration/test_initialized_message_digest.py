import hashlib

from angr import claripy
from Crypto.Hash import RIPEMD160

from src.angr_integration import HeapError
from src.angr_integration.javacard_api.security import (
    CryptoException,
    InitializedMessageDigest,
    MessageDigest,
)
from tests.angr_integration.signature_fixture import SignatureFixture

PREFIX_STATES = {
    1: ("sha1", 64, bytes.fromhex("da4968eb2e377c1f884e8f5283524bebe74ebdbd")),
    2: ("md5", 64, bytes.fromhex("56ffd48962d95c1233deca6925e33300")),
    3: ("ripemd160", 64, bytes.fromhex("f03923d46f9f5bce75a07428f1aa67df1cbec1c6")),
    4: (
        "sha256",
        64,
        bytes.fromhex("df5bb81ce81e0626fb45a8944fd40f31b25e6816d6d499c1ab90492900635e66"),
    ),
    5: (
        "sha384",
        128,
        bytes.fromhex(
            "91041f93c7c2e25c37d9fabfbb83072317339410cb8bbb2fa170bb5bb5276a67d6357de121728231be53cdefe6337828ab890c97626558c450efa72bdd496605"
        ),
    ),
    6: (
        "sha512",
        128,
        bytes.fromhex(
            "03bf7c6e55c11b040d48757f45285fdced46689bfc9026c0281701a1424c80f5ca31738befe6afee30f5fe8d4e41e2489379d57c74895af44b1e84ebc1bab8b0"
        ),
    ),
    7: (
        "sha224",
        64,
        bytes.fromhex("b0b6de392f2c885564836d86de6b170be2ead06274261737ef2c10e457358d12"),
    ),
}


def referenceDigest(algorithm, data):
    if algorithm == "ripemd160":
        return RIPEMD160.new(data).digest()
    return hashlib.new(algorithm, data, usedforsecurity=False).digest()


class InitializedDigestTests(SignatureFixture):
    def createDigest(self, algorithm=4):
        return MessageDigest.getInitializedMessageDigestInstance(self.state_, algorithm, 0)

    def resume(self, digest, raw, count):
        encoded = count.to_bytes(max(1, (count.bit_length() + 7) // 8), "big")
        InitializedMessageDigest.setInitialDigest(
            self.state_,
            digest,
            self.array(b"X" + raw),
            1,
            len(raw),
            self.array(b"x" + encoded),
            1,
            len(encoded),
        )

    def finish(self, digest, data, *, state=None):
        state = self.state_ if state is None else state
        buffer = state.cap_heap.newArray("byte", max(len(data), 64))
        state.cap_heap.writeSlice(buffer, 0, data)
        size = MessageDigest.doFinal(state, digest, buffer, 0, len(data), buffer, 0)
        return self.read(buffer, size, state=state)

    def test_imported_states_all_algorithms_and_boundaries(self):
        self.assertEqual(len(PREFIX_STATES), 7)
        for code, (name, block_size, raw) in PREFIX_STATES.items():
            digest = self.createDigest(code)
            self.assertEqual(InitializedMessageDigest.getAlgorithm(self.state_, digest), code)
            self.assertEqual(
                InitializedMessageDigest.getLength(self.state_, digest),
                len(referenceDigest(name, b"")),
            )
            start = block_size - block_size // 8
            for length in (
                0,
                1,
                start - 1,
                start,
                block_size - 1,
                block_size,
                block_size + 1,
                2 * block_size,
            ):
                with self.subTest(algorithm=name, suffix=length):
                    data = bytes(range(length))
                    self.resume(digest, raw, block_size)
                    split = length // 2
                    InitializedMessageDigest.update(self.state_, digest, self.array(data), 0, split)
                    self.assertEqual(
                        self.finish(digest, data[split:]),
                        referenceDigest(name, b"a" * block_size + data),
                    )
                    self.assertEqual(self.finish(digest, b"abc"), referenceDigest(name, b"abc"))

    def test_import_replaces_pending_data_and_reset_drops_import(self):
        _, count, raw = PREFIX_STATES[4]
        digest = self.createDigest()
        MessageDigest.update(self.state_, digest, self.array(b"ignored"), 0, 7)
        self.resume(digest, raw, count)
        self.assertEqual(self.finish(digest, b"z"), hashlib.sha256(b"a" * count + b"z").digest())
        self.resume(digest, raw, count)
        MessageDigest.reset(self.state_, digest)
        self.assertEqual(self.finish(digest, b"z"), hashlib.sha256(b"z").digest())
        self.resume(digest, raw, count)
        self.card_.reset()
        self.assertEqual(self.finish(digest, b"z"), hashlib.sha256(b"z").digest())

    def test_invalid_count_and_state_size_preserve_previous_digest(self):
        for code in (4, 5, 6, 7):
            name, count, raw = PREFIX_STATES[code]
            digest = self.createDigest(code)
            self.resume(digest, raw, count)
            for size, invalid_count in (
                (len(raw) - 1, count),
                (len(raw) + 1, count),
                (len(raw), 0),
                (len(raw), count - 1),
                (len(raw), 1 << (count - 3)),
            ):
                material = (raw + b"x")[:size]
                with (
                    self.subTest(code=code, size=size, length=invalid_count),
                    self.assertRaisesRegex(CryptoException, "ILLEGAL_VALUE"),
                ):
                    self.resume(digest, material, invalid_count)
            self.assertEqual(self.finish(digest, b""), referenceDigest(name, b"a" * count))

    def test_overflow_is_rejected_before_updating(self):
        for code in (4, 6):
            _, block_size, raw = PREFIX_STATES[code]
            digest = self.createDigest(code)
            self.resume(digest, raw, (1 << (block_size - 3)) - block_size)
            with self.assertRaisesRegex(CryptoException, "ILLEGAL_USE"):
                self.finish(digest, bytes(block_size))
            self.assertEqual(len(self.finish(digest, b"")), len(raw))

    def test_import_isolated_on_fork_and_preserved_on_abort(self):
        digest = self.createDigest()
        name, count, raw = PREFIX_STATES[4]
        self.resume(digest, raw, count)
        data = self.array(b"abc")
        self.card_.begin()
        MessageDigest.update(self.state_, digest, data, 0, 1)
        self.card_.abort()
        branch = self.state_.copy()
        MessageDigest.update(self.state_, digest, data, 1, 1)
        self.assertEqual(self.finish(digest, b"c"), referenceDigest(name, b"a" * count + b"abc"))
        self.assertEqual(
            self.finish(digest, b"?", state=branch), referenceDigest(name, b"a" * count + b"a?")
        )

    def test_import_requires_correct_receiver_and_supported_algorithm(self):
        with self.assertRaisesRegex(HeapError, "reference_type"):
            self.resume(MessageDigest.getInstance(self.state_, 4, 0), PREFIX_STATES[4][2], 64)
        for code, shared in ((0, 0), (8, 0), (4, 1)):
            with self.assertRaisesRegex(CryptoException, "NO_SUCH_ALGORITHM"):
                MessageDigest.getInitializedMessageDigestInstance(self.state_, code, shared)

    def test_bounds_and_symbolic_length(self):
        digest = self.createDigest()
        state_bytes = self.array(PREFIX_STATES[4][2])
        symbol = claripy.BVS("block_length", 8)
        count = self.array([symbol])
        for offset, length, error in ((1, 1, "array_bounds"), (0, 1, "symbolic_api_argument")):
            with self.assertRaisesRegex(HeapError, error):
                InitializedMessageDigest.setInitialDigest(
                    self.state_, digest, state_bytes, 0, 32, count, offset, length
                )
        with self.assertRaisesRegex(CryptoException, "ILLEGAL_VALUE"):
            InitializedMessageDigest.setInitialDigest(
                self.state_, digest, state_bytes, 0, 32, count, 0, 0
            )
        self.state_.add_constraints(symbol == 64)
        InitializedMessageDigest.setInitialDigest(
            self.state_, digest, state_bytes, 0, 32, count, 0, 1
        )
        self.assertEqual(self.finish(digest, b""), hashlib.sha256(b"a" * 64).digest())
