from .ec_key import ECKey
from .public_key import PublicKey


class ECPublicKey(ECKey, PublicKey):
    class_name_ = "javacard.security.ECPublicKey"
    implementation_name_ = "cap2soot.api.ECPublicKey"

    @classmethod
    def setW(cls, state, receiver, array, offset, length):
        cls._setComponent(state, receiver, "public_point", array, offset, length)

    @classmethod
    def getW(cls, state, receiver, array, offset):
        return cls._getComponent(state, receiver, "public_point", array, offset)
