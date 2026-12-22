import binascii

from angr import claripy

from src.angr_integration import HeapError
from src.angr_integration.javacard_api.security import Checksum, CryptoException
from tests.angr_integration.signature_fixture import CRC_MESSAGE, SignatureFixture


def referenceChecksum(data, initial):
    register = int.from_bytes(initial, "big")
    width = len(initial) * 8
    mask = (1 << width) - 1
    polynomial = 0x1021 if width == 16 else 0x04C11DB7
    for byte in data:
        if width == 32:
            byte = int(f"{byte:08b}"[::-1], 2)
        register ^= byte << (width - 8)
        for _ in range(8):
            carry = register >> (width - 1)
            register = (register << 1) & mask
            if carry:
                register ^= polynomial
    if width == 32:
        register = int(f"{register:032b}"[::-1], 2)
    return (register ^ mask).to_bytes(len(initial), "big")


class ChecksumTests(SignatureFixture):
    def checksum(self, algorithm, seed):
        checksum = Checksum.getInstance(self.state_, algorithm, 0)
        Checksum.init(self.state_, checksum, self.array(b"x" + seed), 1, len(seed))
        return checksum

    def test_java_card_complement_and_default_seed(self):
        for algorithm, size, expected in ((1, 2, "d64e"), (2, 4, "cbf43926")):
            checksum = self.checksum(algorithm, b"\xff" * size)
            self.assertEqual(Checksum.getAlgorithm(self.state_, checksum), algorithm)
            buffer = self.array(CRC_MESSAGE)
            Checksum.update(self.state_, checksum, buffer, 0, 4)
            self.assertEqual(Checksum.doFinal(self.state_, checksum, buffer, 4, 5, buffer, 4), size)
            self.assertEqual(self.read(buffer, size, 4), bytes.fromhex(expected))
            Checksum.doFinal(self.state_, checksum, buffer, 0, 0, buffer, 0)
            self.assertEqual(self.read(buffer, size), b"\xff" * size)

    def test_nonuniform_seeds_all_splits(self):
        for code, initial in ((1, b"\x05\xb3"), (2, b"\x01\x23\x45\x67")):
            for split in range(10):
                with self.subTest(code=code, split=split):
                    checksum = self.checksum(code, initial)
                    buffer = self.array(CRC_MESSAGE)
                    Checksum.update(self.state_, checksum, buffer, 0, split)
                    Checksum.doFinal(self.state_, checksum, buffer, split, 9 - split, buffer, 0)
                    self.assertEqual(
                        self.read(buffer, len(initial)), referenceChecksum(CRC_MESSAGE, initial)
                    )

    def test_symbolic_data_and_initial_value(self):
        symbol = claripy.BVS("input", 8)
        for code, size in ((1, 2), (2, 4)):
            checksum = Checksum.getInstance(self.state_, code, 0)
            initial = self.array((symbol, *range(1, size)))
            Checksum.init(self.state_, checksum, initial, 0, size)
            data = self.array((1, symbol, 3, 7))
            Checksum.update(self.state_, checksum, data, 0, 2)
            Checksum.doFinal(self.state_, checksum, data, 2, 2, data, 0)
            values = self.heap_.readSlice(data, 0, size)
            self.assertTrue(all(value.symbolic for value in values))
            for byte in (0, 1, 55, 128, 255):
                branch = self.state_.copy()
                branch.add_constraints(symbol == byte)
                expected = referenceChecksum(bytes([1, byte, 3, 7]), bytes([byte, *range(1, size)]))
                self.assertEqual(self.read(data, size, state=branch), expected)

    def test_symbolic_prefix_and_full_short_apdu(self):
        symbol = claripy.BVS("first_byte", 8)
        data = self.array((symbol, *range(254)))
        output = self.array(bytes(4))
        for algorithm, size in ((1, 2), (2, 4)):
            checksum = self.checksum(algorithm, b"\xff" * size)
            Checksum.doFinal(self.state_, checksum, data, 0, 255, output, 0)
            for value in self.heap_.readSlice(output, 0, size):
                self.assertLess(value.depth, 32)
            for byte in (0, 127, 255):
                branch = self.state_.copy()
                branch.add_constraints(symbol == byte)
                expected = referenceChecksum(bytes([byte]) + bytes(range(254)), b"\xff" * size)
                self.assertEqual(self.read(output, size, state=branch), expected)

    def test_invalid_length_and_output_preserve_stream(self):
        for args in ((1, 1), (3, 0)):
            with self.assertRaisesRegex(CryptoException, "NO_SUCH_ALGORITHM"):
                Checksum.getInstance(self.state_, *args)
        checksum = self.checksum(2, b"\xff" * 4)
        data = self.array(CRC_MESSAGE)
        Checksum.update(self.state_, checksum, data, 0, 3)
        with self.assertRaisesRegex(CryptoException, "ILLEGAL_VALUE"):
            Checksum.init(self.state_, checksum, data, 0, 3)
        with self.assertRaisesRegex(HeapError, "array_bounds"):
            Checksum.doFinal(self.state_, checksum, data, 3, 6, data, 6)
        self.assertEqual(self.read(data, 9), CRC_MESSAGE)
        Checksum.doFinal(self.state_, checksum, data, 3, 6, data, 0)
        self.assertEqual(self.read(data, 4), binascii.crc32(CRC_MESSAGE).to_bytes(4, "big"))

    def test_reset_and_branch_independence(self):
        checksum = Checksum.getInstance(self.state_, 1, 0)
        data = self.array(CRC_MESSAGE)
        self.card_.begin()
        Checksum.update(self.state_, checksum, data, 0, 3)
        self.card_.abort()
        branch = self.state_.copy()
        self.card_.reset()
        for state, message in ((self.state_, CRC_MESSAGE[3:]), (branch, CRC_MESSAGE)):
            Checksum.doFinal(state, checksum, data, 3, 6, data, 0)
            self.assertEqual(self.read(data, 2, state=state), referenceChecksum(message, bytes(2)))
