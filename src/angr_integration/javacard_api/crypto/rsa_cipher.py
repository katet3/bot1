from dataclasses import dataclass, replace

from ..security.crypto_exception import CryptoException
from ..security.rsa_backend import resolveRSA
from ..security.rsa_components import PUBLIC_KEY_TYPE, RSA_KEY_TYPES, RSAComponents
from .block_cipher import MODE_DECRYPT, MODE_ENCRYPT, PAD_NOPAD

RSA_PKCS1 = 10
RSA_NOPAD = 12
RSA_OAEP = 15
RSA_PADDING = {PAD_NOPAD: RSA_NOPAD, 7: RSA_PKCS1, 9: RSA_OAEP}


def _rawBlock(backend, data, private):
    value = int.from_bytes(data, "big")
    if value >= backend.n:
        raise CryptoException(CryptoException.ILLEGAL_USE)
    if private:
        return backend._decrypt_to_bytes(value)
    return pow(value, backend.e, backend.n).to_bytes(backend.size_in_bytes(), "big")


def _pkcsBlock(backend, data, private, encrypt):
    from Crypto.Cipher import PKCS1_v1_5

    size = backend.size_in_bytes()
    if encrypt:
        if not private:
            return PKCS1_v1_5.new(backend).encrypt(data)
        encoded = b"\x00\x01" + b"\xff" * (size - len(data) - 3) + b"\x00" + data
        return _rawBlock(backend, encoded, True)
    if private:
        invalid = bytes(size)
        output = PKCS1_v1_5.new(backend).decrypt(data, invalid)
        if output == invalid:
            raise CryptoException(CryptoException.ILLEGAL_USE)
        return output
    decoded = _rawBlock(backend, data, False)
    separator = decoded.find(b"\x00", 2)
    if separator < 10 or decoded[:separator] != b"\x00\x01" + b"\xff" * (separator - 2):
        raise CryptoException(CryptoException.ILLEGAL_USE)
    return decoded[separator + 1 :]


@dataclass(frozen=True)
class RSACipherState:
    algorithm: int
    key: object | None = None
    key_version: int = -1
    mode: int = 0
    pending: bytes = b""
    emitted: bool = False

    def reset(self):
        return replace(self, pending=b"", emitted=False)

    def initialized(self, reference, key, mode, params):
        if params or mode not in (MODE_ENCRYPT, MODE_DECRYPT):
            raise CryptoException(CryptoException.ILLEGAL_VALUE)
        if key.key_type not in RSA_KEY_TYPES:
            raise CryptoException(CryptoException.ILLEGAL_VALUE)
        if self.algorithm == RSA_OAEP and (key.key_type == PUBLIC_KEY_TYPE) != (
            mode == MODE_ENCRYPT
        ):
            raise CryptoException(CryptoException.ILLEGAL_VALUE)
        if not key.initialized or not isinstance(key.data, RSAComponents):
            raise CryptoException(CryptoException.UNINITIALIZED_KEY)
        return RSACipherState(self.algorithm, reference, key.version, mode)

    def process(self, state, key, data, final):
        size = key.bits // 8
        message = self.pending + data
        if self.emitted:
            if message:
                raise CryptoException(CryptoException.ILLEGAL_USE)
            return b"", self.reset() if final else self
        encrypt = self.mode == MODE_ENCRYPT
        overhead = {RSA_PKCS1: 11, RSA_OAEP: 42, RSA_NOPAD: 0}[self.algorithm] if encrypt else 0
        if len(message) > size - overhead:
            raise CryptoException(CryptoException.ILLEGAL_USE)
        if not final and len(message) < size:
            return b"", replace(self, pending=message)
        if not overhead and len(message) != size:
            raise CryptoException(CryptoException.ILLEGAL_USE)
        backend = resolveRSA(state, key)
        try:
            result = self._transform(backend, message, key.key_type != PUBLIC_KEY_TYPE, encrypt)
        except (ValueError, TypeError) as error:
            raise CryptoException(CryptoException.ILLEGAL_USE) from error
        return result, self.reset() if final else replace(self, pending=b"", emitted=True)

    def _transform(self, backend, message, private, encrypt):
        if self.algorithm == RSA_NOPAD:
            return _rawBlock(backend, message, private)
        if self.algorithm == RSA_PKCS1:
            return _pkcsBlock(backend, message, private, encrypt)
        from Crypto.Cipher import oaep
        from Crypto.Hash import SHA1

        cipher = oaep.new(backend, hashmod=SHA1)
        return cipher.encrypt(message) if encrypt else cipher.decrypt(message)
