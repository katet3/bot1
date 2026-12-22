from .ec_key import ECKey
from .private_key import PrivateKey


class ECPrivateKey(ECKey, PrivateKey):
    class_name_ = "javacard.security.ECPrivateKey"
    implementation_name_ = "cap2soot.api.ECPrivateKey"

    @classmethod
    def setS(cls, state, receiver, array, offset, length):
        cls._setComponent(state, receiver, "private_value", array, offset, length)

    @classmethod
    def getS(cls, state, receiver, array, offset):
        return cls._getComponent(state, receiver, "private_value", array, offset)
