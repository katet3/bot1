import secrets
from dataclasses import dataclass
from importlib import import_module

from .crypto_exception import CryptoException
from .initialized_message_digest import FORMATS
from .key import Key
from .rsa_backend import ImportedPrivateKey, resolveRSA
from .rsa_components import PRIVATE_KEY_TYPES, PUBLIC_KEY_TYPE
from .signature_digest import DigestSignatureState

PKCS1_DIGESTS = {10: 1, 11: 2, 13: 3, 39: 7, 40: 4, 41: 5, 42: 6}
PSS_DIGESTS = {21: 1, 22: 2, 23: 3, 43: 7, 44: 4, 45: 5, 46: 6}
RSA_DIGESTS = PKCS1_DIGESTS | PSS_DIGESTS


HASH_MODULES = {
    1: "SHA1",
    2: "MD5",
    3: "RIPEMD160",
    4: "SHA256",
    5: "SHA384",
    6: "SHA512",
    7: "SHA224",
}


@dataclass(frozen=True)
class ComputedHash:
    """Результат обычного, возобновлённого или заранее выполненного хеширования."""

    module: object
    value: bytes

    @property
    def digest_size(self):
        return self.module.digest_size

    @property
    def oid(self):
        return self.module.new().oid

    def digest(self):
        return self.value

    def new(self, data=b""):
        return self.module.new(data)


def rsaSignatureCode(digest, padding):
    algorithms = {7: PKCS1_DIGESTS, 8: PSS_DIGESTS}.get(padding, {})
    for code, hash_code in algorithms.items():
        if digest == hash_code:
            return code
    raise CryptoException(CryptoException.NO_SUCH_ALGORITHM)


def _signImported(backend, digest, salt_length):
    """Формирует блок подписи для импортированного закрытого ключа без открытой экспоненты."""
    from Crypto.Signature import pkcs1_15, pss

    if salt_length is None:
        encoded = pkcs1_15._EMSA_PKCS1_V1_5_ENCODE(digest, backend.size_in_bytes())
    else:

        def mask(seed, length):
            return pss.MGF1(seed, length, digest)

        encoded = pss._EMSA_PSS_ENCODE(
            digest, backend.n.bit_length() - 1, secrets.token_bytes, mask, salt_length
        )
    return backend._decrypt_to_bytes(int.from_bytes(encoded, "big"))


@dataclass(frozen=True)
class RSASignatureState(DigestSignatureState):
    salt_length: int | None = None

    @property
    def digest_algorithm(self):
        return RSA_DIGESTS[self.algorithm]

    def initialized(self, reference, key, mode, salt):
        if mode == 1:
            valid = key.key_type in PRIVATE_KEY_TYPES
        else:
            valid = mode == 2 and key.key_type == PUBLIC_KEY_TYPE
        if not valid:
            raise CryptoException(CryptoException.ILLEGAL_VALUE)
        if not key.initialized:
            raise CryptoException(CryptoException.UNINITIALIZED_KEY)
        length = key.bits // 8
        salt_length = None
        if self.algorithm in PSS_DIGESTS:
            hash_size = FORMATS[self.digest_algorithm].result_size
            salt_length = hash_size if salt is None else int.from_bytes(salt, "big")
            if salt_length + hash_size + 2 > length:
                raise CryptoException(CryptoException.ILLEGAL_VALUE)
        elif salt is not None:
            raise CryptoException(CryptoException.ILLEGAL_VALUE)
        return RSASignatureState(
            self.algorithm, reference, key.version, mode, length, salt_length=salt_length
        )

    def _hash(self, data, precomputed=False):
        module = import_module("Crypto.Hash." + HASH_MODULES[self.digest_algorithm])
        return ComputedHash(module, self.digestBytes(data, precomputed))

    def _scheme(self, backend):
        from Crypto.Signature import pkcs1_15, pss

        if self.salt_length is None:
            return pkcs1_15.new(backend)
        return pss.new(backend, salt_bytes=self.salt_length)

    def sign(self, state, data, precomputed=False):
        digest = self._hash(data, precomputed)
        backend = resolveRSA(state, Key._record(state, self.key))
        try:
            if isinstance(backend, ImportedPrivateKey):
                return _signImported(backend, digest, self.salt_length)
            return self._scheme(backend).sign(digest)
        except (ValueError, TypeError) as error:
            raise CryptoException(CryptoException.ILLEGAL_USE) from error

    def verify(self, state, data, supplied):
        digest = self._hash(data)
        backend = resolveRSA(state, Key._record(state, self.key))
        if len(supplied) != self.length:
            return False
        try:
            self._scheme(backend).verify(digest, supplied)
            return True
        except ValueError:
            return False
