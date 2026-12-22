from .private_key import PrivateKey
from .rsa_key import RSAKey


class RSAPrivateCrtKey(RSAKey, PrivateKey):
    class_name_ = "javacard.security.RSAPrivateCrtKey"
    implementation_name_ = "cap2soot.api.RSAPrivateCrtKey"

    @classmethod
    def getDP1(cls, state, receiver, array, offset):
        return cls._getComponent(state, receiver, "dp1", array, offset)

    @classmethod
    def getDQ1(cls, state, receiver, array, offset):
        return cls._getComponent(state, receiver, "dq1", array, offset)

    @classmethod
    def getP(cls, state, receiver, array, offset):
        return cls._getComponent(state, receiver, "p", array, offset)

    @classmethod
    def getPQ(cls, state, receiver, array, offset):
        return cls._getComponent(state, receiver, "pq", array, offset)

    @classmethod
    def getQ(cls, state, receiver, array, offset):
        return cls._getComponent(state, receiver, "q", array, offset)

    @classmethod
    def setDP1(cls, state, receiver, array, offset, length):
        cls._setComponent(state, receiver, "dp1", array, offset, length)

    @classmethod
    def setDQ1(cls, state, receiver, array, offset, length):
        cls._setComponent(state, receiver, "dq1", array, offset, length)

    @classmethod
    def setP(cls, state, receiver, array, offset, length):
        cls._setComponent(state, receiver, "p", array, offset, length)

    @classmethod
    def setPQ(cls, state, receiver, array, offset, length):
        cls._setComponent(state, receiver, "pq", array, offset, length)

    @classmethod
    def setQ(cls, state, receiver, array, offset, length):
        cls._setComponent(state, receiver, "q", array, offset, length)
