from src.angr_integration.javacard_api.security import HMACKey, KeyBuilder, Signature
from tests.angr_integration.crypto_fixture import CryptoFixture

TEST_KEY = b"\x0b" * 20
TEST_MESSAGE = b"Hi There"
TEST_TAG = bytes.fromhex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
SHA256_PREFIX = b"a" * 64
SHA256_STATE = bytes.fromhex("df5bb81ce81e0626fb45a8944fd40f31b25e6816d6d499c1ab90492900635e66")
CRC_MESSAGE = b"123456789"


class SignatureFixture(CryptoFixture):
    profile_ = "signature_test"

    def createHmacKey(self, material=TEST_KEY, key_type=21):
        key = KeyBuilder.buildKey(self.state_, key_type, len(material) * 8, 0)
        HMACKey.setKey(self.state_, key, self.array(material), 0, len(material))
        return key

    def initSignature(self, algorithm, key, mode=1, parameters=None):
        signature = Signature.getInstance(self.state_, algorithm, 0)
        params = () if parameters is None else (self.array(parameters), 0, len(parameters))
        Signature.init(self.state_, signature, key, mode, *params)
        return signature

    def sign(self, signature, data, *, precomputed=False, state=None):
        active = self.state_ if state is None else state
        source = active.cap_heap.newArray("byte", len(data))
        active.cap_heap.writeSlice(source, 0, data)
        target = active.cap_heap.newArray("byte", Signature.getLength(active, signature) + 2)
        method = Signature.signPreComputedHash if precomputed else Signature.sign
        count = method(active, signature, source, 0, len(data), target, 1)
        return self.read(target, count, 1, state=active)

    def verify(self, signature, data, tag):
        return Signature.verify(
            self.state_, signature, self.array(data), 0, len(data), self.array(tag), 0, len(tag)
        )
