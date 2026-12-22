from dataclasses import dataclass

from ..security.aes_key import AESKey
from ..security.crypto_exception import CryptoException
from ..security.des_key import DESKey
from .des import desCrypt

MODE_DECRYPT = 1
MODE_ENCRYPT = 2
PAD_NOPAD = 1
PAD_ISO9797_M1 = 2
PAD_ISO9797_M2 = 3
PAD_PKCS5 = 6


@dataclass(frozen=True)
class BlockAlgorithm:
    key_class: type
    chaining: bool
    padding: int

    @property
    def block_size(self):
        return 16 if self.key_class is AESKey else 8

    def split(self, data, mode, final, started):
        """Отделяет полные блоки от остатка, включая блок с проверяемым дополнением."""
        if not final:
            end = len(data) - len(data) % self.block_size
            if (
                mode == MODE_DECRYPT
                and self.padding in (PAD_ISO9797_M2, PAD_PKCS5)
                and end == len(data)
                and end
            ):
                end -= self.block_size
            return data[:end], data[end:]
        if mode == MODE_ENCRYPT:
            data = self._pad(data)
        if len(data) % self.block_size or (not data and not started):
            raise CryptoException(CryptoException.ILLEGAL_USE)
        return data, b""

    def _pad(self, data):
        if self.padding == PAD_NOPAD:
            return data
        if self.padding == PAD_ISO9797_M1:
            return data + bytes(-len(data) % self.block_size)
        from Crypto.Util.Padding import pad

        style = "iso7816" if self.padding == PAD_ISO9797_M2 else "pkcs7"
        return pad(data, self.block_size, style=style)

    def unpad(self, data):
        if self.padding in (PAD_NOPAD, PAD_ISO9797_M1):
            return data
        from Crypto.Util.Padding import unpad

        style = "iso7816" if self.padding == PAD_ISO9797_M2 else "pkcs7"
        try:
            return unpad(data, self.block_size, style=style)
        except ValueError as error:
            raise CryptoException(CryptoException.ILLEGAL_USE) from error

    def transform(self, data, key, mode, iv):
        if self.key_class is DESKey:
            return desCrypt(data, key, mode, 1 if self.chaining else 5, iv)
        from Crypto.Cipher import AES

        cipher = AES.new(key, AES.MODE_CBC, iv=iv) if self.chaining else AES.new(key, AES.MODE_ECB)
        return cipher.encrypt(data) if mode == MODE_ENCRYPT else cipher.decrypt(data)


ALGORITHMS = {
    1: BlockAlgorithm(DESKey, True, PAD_NOPAD),
    2: BlockAlgorithm(DESKey, True, PAD_ISO9797_M1),
    3: BlockAlgorithm(DESKey, True, PAD_ISO9797_M2),
    4: BlockAlgorithm(DESKey, True, PAD_PKCS5),
    5: BlockAlgorithm(DESKey, False, PAD_NOPAD),
    6: BlockAlgorithm(DESKey, False, PAD_ISO9797_M1),
    7: BlockAlgorithm(DESKey, False, PAD_ISO9797_M2),
    8: BlockAlgorithm(DESKey, False, PAD_PKCS5),
    13: BlockAlgorithm(AESKey, True, PAD_NOPAD),
    14: BlockAlgorithm(AESKey, False, PAD_NOPAD),
    22: BlockAlgorithm(AESKey, True, PAD_ISO9797_M1),
    23: BlockAlgorithm(AESKey, True, PAD_ISO9797_M2),
    24: BlockAlgorithm(AESKey, True, PAD_PKCS5),
    25: BlockAlgorithm(AESKey, False, PAD_ISO9797_M1),
    26: BlockAlgorithm(AESKey, False, PAD_ISO9797_M2),
    27: BlockAlgorithm(AESKey, False, PAD_PKCS5),
}

CIPHER_MODES = {1: (AESKey, True), 2: (AESKey, False), 3: (DESKey, True), 4: (DESKey, False)}


def algorithmCode(cipher_mode, padding):
    if cipher_mode in CIPHER_MODES:
        key_class, chaining = CIPHER_MODES[cipher_mode]
        requested = BlockAlgorithm(key_class, chaining, padding)
        for code, algorithm in ALGORITHMS.items():
            if algorithm == requested:
                return code
    raise CryptoException(CryptoException.NO_SUCH_ALGORITHM)
