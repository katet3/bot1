from ..values import integer
from .crypto_exception import CryptoException
from .secret_key import SecretKey


class HMACKey(SecretKey):
    class_name_ = "javacard.security.HMACKey"
    implementation_name_ = "cap2soot.api.HMACKey"
    sizes_ = range(8, 32768, 8)

    @classmethod
    def setKey(cls, state, receiver, array, offset, length):
        key = cls._record(state, receiver)
        if integer(state, length, "HMAC key length") * 8 != key.bits:
            raise CryptoException(CryptoException.ILLEGAL_VALUE)
        super().setKey(state, receiver, array, offset)

    @classmethod
    def getKey(cls, state, receiver, array, offset):
        length = super().getKey(state, receiver, array, offset)
        return length if length <= 127 else -1
