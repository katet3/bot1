import hmac
from dataclasses import dataclass, replace

from ..crypto.block_cipher import (
    MODE_ENCRYPT,
    PAD_ISO9797_M1,
    PAD_ISO9797_M2,
    PAD_NOPAD,
    PAD_PKCS5,
    BlockAlgorithm,
)
from ..crypto.des import desCrypt
from .aes_key import AESKey
from .crypto_exception import CryptoException
from .des_key import DESKey
from .hmac_key import HMACKey
from .message_digest import DIGEST_ALGORITHMS

HMAC_DIGESTS = {24: 1, 25: 4, 26: 5, 27: 6, 28: 2, 29: 3}
DES_PADDING = {PAD_NOPAD: 1, PAD_ISO9797_M1: 3, PAD_ISO9797_M2: 5, PAD_PKCS5: 7, 4: 47, 5: 19}


@dataclass(frozen=True)
class MacAlgorithm:
    key_class: type
    length: int
    digest: int = 0
    padding: int = PAD_NOPAD
    retail: bool = False

    @property
    def vector_size(self):
        if self.key_class is HMACKey:
            return 0
        return 16 if self.key_class is AESKey else 8

    def start(self, material, vector):
        if self.key_class is HMACKey:
            if self.digest == 3:
                from Crypto.Hash import HMAC, RIPEMD160

                return HMAC.new(material, digestmod=RIPEMD160)
            return hmac.new(material, digestmod=DIGEST_ALGORITHMS[self.digest])
        return BlockMac(self, vector)


def _algorithms():
    lengths = {1: 20, 2: 16, 3: 20, 4: 32, 5: 48, 6: 64}
    algorithms = {18: MacAlgorithm(AESKey, 16)}
    for code, digest in HMAC_DIGESTS.items():
        algorithms[code] = MacAlgorithm(HMACKey, lengths[digest], digest=digest)
    for padding, first in DES_PADDING.items():
        block_padding = {4: PAD_ISO9797_M1, 5: PAD_ISO9797_M2}.get(padding, padding)
        for offset, length in enumerate((4, 8)):
            algorithms[first + offset] = MacAlgorithm(
                DESKey, length, padding=block_padding, retail=padding in (4, 5)
            )
    return algorithms


ALGORITHMS = _algorithms()


def algorithmCode(digest, cipher, padding):
    if cipher == 7 and padding == 0:
        for code, requested in HMAC_DIGESTS.items():
            if digest == requested:
                return code
    if digest == 0:
        if cipher == 6 and padding == PAD_NOPAD:
            return 18
        if cipher in (1, 2) and padding in DES_PADDING:
            return DES_PADDING[padding] + cipher - 1
    raise CryptoException(CryptoException.NO_SUCH_ALGORITHM)


@dataclass(frozen=True)
class BlockMac:
    algorithm: MacAlgorithm
    chain: bytes
    pending: bytes = b""
    started: bool = False

    def process(self, material, data, final):
        block = BlockAlgorithm(self.algorithm.key_class, True, self.algorithm.padding)
        message = self.pending + data
        if final and not self.started and not message and block.padding == PAD_ISO9797_M1:
            message = bytes(block.block_size)
        blocks, pending = block.split(message, MODE_ENCRYPT, final, self.started)
        chain = self.chain
        if blocks:
            key = material[:8] if self.algorithm.retail else material
            encrypted = block.transform(blocks, key, MODE_ENCRYPT, chain)
            chain = encrypted[-block.block_size :]
        if final and self.algorithm.retail:
            intermediate = desCrypt(chain, material[8:], 1, 5, bytes(8))
            chain = desCrypt(intermediate, material[:8], 2, 5, bytes(8))
        return replace(self, chain=chain, pending=pending, started=self.started or bool(data))

    def digest(self):
        return self.chain[: self.algorithm.length]
