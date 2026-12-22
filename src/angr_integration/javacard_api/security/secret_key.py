from ..values import integer, readByteSlice
from .crypto_exception import CryptoException
from .key import Key


class SecretKey(Key):
    class_name_ = "javacard.security.SecretKey"

    @classmethod
    def setKey(cls, state, receiver, array, offset):
        key = cls._record(state, receiver)
        start = integer(state, offset, "key offset")
        data = readByteSlice(state, array, start, key.bits // 8)
        state.javacard.storeKey(receiver.allocation_id, key, data)

    @classmethod
    def getKey(cls, state, receiver, array, offset):
        key = cls._record(state, receiver)
        if key.data is None:
            raise CryptoException(CryptoException.UNINITIALIZED_KEY)
        start = integer(state, offset, "key offset")
        state.cap_heap.validateReference(array, "byte[]", nullable=False)
        state.cap_heap.writeSlice(array, start, key.data)
        return len(key.data)
