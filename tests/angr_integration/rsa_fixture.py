from functools import cache

from Crypto.PublicKey import RSA

from src.angr_integration.javacard_api.crypto import Cipher
from src.angr_integration.javacard_api.security import (
    KeyBuilder,
    KeyPair,
    RSAPrivateCrtKey,
    RSAPrivateKey,
    RSAPublicKey,
)
from tests.angr_integration.signature_fixture import SignatureFixture


@cache
def referenceKey():
    return RSA.generate(2048)


def encode(value):
    return value.to_bytes((value.bit_length() + 7) // 8, "big")


class RSAFixture(SignatureFixture):
    profile_ = "rsa_test"

    def newPair(self, algorithm=2, bits=1024):
        pair = self.heap_.newObject(KeyPair.class_name_)
        KeyPair.initialize(self.state_, pair, algorithm, bits)
        return pair

    def importKey(self, kind=4):
        original = referenceKey()
        key = KeyBuilder.buildKey(self.state_, kind, original.size_in_bits(), 0)
        if kind in (6, 24, 25):
            cls = RSAPrivateCrtKey
            components = (
                (cls.setP, original.p),
                (cls.setQ, original.q),
                (cls.setPQ, pow(original.q, -1, original.p)),
                (cls.setDP1, original.d % (original.p - 1)),
                (cls.setDQ1, original.d % (original.q - 1)),
            )
        else:
            cls = RSAPublicKey if kind == 4 else RSAPrivateKey
            components = (
                (cls.setModulus, original.n),
                (cls.setExponent, original.e if kind == 4 else original.d),
            )
        for setter, component in components:
            data = encode(component)
            setter(self.state_, key, self.array(b"X" + data), 1, len(data))
        return key

    def initCipher(self, code, key, mode):
        cipher = Cipher.getInstance(self.state_, code, 0)
        Cipher.init(self.state_, cipher, key, mode)
        return cipher

    def transform(self, cipher, data, split=0):
        source = self.array(data)
        target = self.array(bytes(512))
        written = Cipher.update(self.state_, cipher, source, 0, split, target, 0)
        written += Cipher.doFinal(
            self.state_, cipher, source, split, len(data) - split, target, written
        )
        return self.read(target, written)
