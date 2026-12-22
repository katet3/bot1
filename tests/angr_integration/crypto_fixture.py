import unittest

from src.angr_integration.javacard_api import JavaCardSession, byteValues
from src.angr_integration.javacard_api.security import AESKey, DESKey, KeyBuilder
from tests.angr_integration.applet_fixture import loadProfile

TEST_KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
INITIAL_VECTOR = bytes(range(16))
PLAINTEXT = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a ae2d8a571e03ac9c9eb76fac45af8e51")
CIPHERTEXT = bytes.fromhex("7649abac8119b246cee98e9b12e9197d 5086cb9b507219ee95db113a917678b2")


class CryptoFixture(unittest.TestCase):
    profile_ = "crypto_test"

    @classmethod
    def setUpClass(cls):
        cls.loaded_ = loadProfile(cls.profile_)
        session = JavaCardSession(cls.loaded_)
        session.install()
        cls.base_ = session.prepareCommand(0x13, cla=0x80)

    def setUp(self):
        self.state_ = self.base_.copy()
        self.heap_ = self.state_.cap_heap
        self.card_ = self.state_.javacard

    def array(self, values):
        reference = self.heap_.newArray("byte", len(values))
        self.heap_.writeSlice(reference, 0, values)
        return reference

    def read(self, reference, length, offset=0, *, state=None):
        state = self.state_ if state is None else state
        return byteValues(state, state.cap_heap.readSlice(reference, offset, length), "test bytes")

    def createKey(self, material, key_type=15):
        reference = KeyBuilder.buildKey(self.state_, key_type, len(material) * 8, 0)
        implementation = DESKey if key_type in (1, 2, 3) else AESKey
        implementation.setKey(self.state_, reference, self.array(material), 0)
        return reference
