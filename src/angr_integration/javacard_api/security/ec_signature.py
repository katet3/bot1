from dataclasses import dataclass

from .crypto_exception import CryptoException
from .ec_backend import resolveEC
from .ec_components import EC_PRIVATE_TYPES, EC_PUBLIC_TYPE
from .key import Key
from .signature_digest import DigestSignatureState

ECDSA_DIGESTS = {17: 1, 33: 4, 34: 5, 37: 7, 38: 6}
MAX_DER_LENGTHS = {192: 56, 224: 64, 256: 72, 384: 104, 521: 139}


def ecSignatureCode(digest, padding):
    for code, hash_code in ECDSA_DIGESTS.items():
        if digest == hash_code and padding == 0:
            return code
    raise CryptoException(CryptoException.NO_SUCH_ALGORITHM)


@dataclass(frozen=True)
class ECSignatureState(DigestSignatureState):
    """Подпись ECDSA с кодированием ASN.1 DER и длиной по фактическому результату."""

    @property
    def digest_algorithm(self):
        return ECDSA_DIGESTS[self.algorithm]

    def initialized(self, reference, key, mode):
        signing = mode == 1 and key.key_type in EC_PRIVATE_TYPES
        verifying = mode == 2 and key.key_type == EC_PUBLIC_TYPE
        if not (signing or verifying):
            raise CryptoException(CryptoException.ILLEGAL_VALUE)
        if not key.initialized:
            raise CryptoException(CryptoException.UNINITIALIZED_KEY)
        return ECSignatureState(
            self.algorithm, reference, key.version, mode, MAX_DER_LENGTHS[key.bits]
        )

    def _scheme(self):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, utils

        algorithms = {
            1: hashes.SHA1,
            4: hashes.SHA256,
            5: hashes.SHA384,
            6: hashes.SHA512,
            7: hashes.SHA224,
        }
        return ec.ECDSA(utils.Prehashed(algorithms[self.digest_algorithm]()))

    def sign(self, state, data, precomputed=False):
        digest = self.digestBytes(data, precomputed)
        private_key = resolveEC(Key._record(state, self.key))
        return private_key.sign(digest, self._scheme())

    def verify(self, state, data, supplied):
        from cryptography.exceptions import InvalidSignature

        if not 8 <= len(supplied) <= self.length:
            return False
        public_key = resolveEC(Key._record(state, self.key))
        try:
            public_key.verify(supplied, self.digestBytes(data), self._scheme())
            return True
        except InvalidSignature:
            return False
