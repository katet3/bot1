import hashlib
from dataclasses import dataclass

from ...errors import HeapError
from ..values import byteValues, integer, readByteSlice
from .crypto_exception import CryptoException
from .ec_backend import importPoint, resolveEC
from .ec_components import EC_PRIVATE_TYPES
from .key import Key


@dataclass(frozen=True)
class KeyAgreementState:
    algorithm: int
    key: object | None = None
    key_version: int = -1


class KeyAgreement:
    """Согласование ECDH для кривых NIST с кофактором 1."""

    class_name_ = "javacard.security.KeyAgreement"
    implementation_name_ = "cap2soot.api.KeyAgreement"
    ALG_EC_SVDP_DH = 1
    ALG_EC_SVDP_DHC = 2
    ALG_EC_SVDP_DH_KDF = ALG_EC_SVDP_DH
    ALG_EC_SVDP_DHC_KDF = ALG_EC_SVDP_DHC
    ALG_EC_SVDP_DH_PLAIN = 3
    ALG_EC_SVDP_DHC_PLAIN = 4
    cofactor_modes_ = (ALG_EC_SVDP_DHC, ALG_EC_SVDP_DHC_PLAIN)
    hashed_modes_ = (ALG_EC_SVDP_DH_KDF, ALG_EC_SVDP_DHC_KDF)
    supported_modes_ = (*hashed_modes_, ALG_EC_SVDP_DH_PLAIN, ALG_EC_SVDP_DHC_PLAIN)

    @staticmethod
    def getInstance(state, algorithm, external):
        code = integer(state, algorithm, "key agreement algorithm")
        if (
            code not in KeyAgreement.supported_modes_
            or integer(state, external, "externalAccess")
            or KeyAgreement.implementation_name_ not in state.cap_heap.schema_.classes_
        ):
            raise CryptoException(CryptoException.NO_SUCH_ALGORITHM)
        reference = state.cap_heap.newObject(KeyAgreement.implementation_name_)
        state.javacard.key_agreements_[reference.allocation_id] = KeyAgreementState(code)
        return reference

    @staticmethod
    def _record(state, receiver):
        state.cap_heap.validateReference(receiver, KeyAgreement.class_name_, nullable=False)
        try:
            return state.javacard.key_agreements_[receiver.allocation_id]
        except KeyError as error:
            raise HeapError("api_object", "KeyAgreement.getInstance was not called") from error

    @staticmethod
    def getAlgorithm(state, receiver):
        return KeyAgreement._record(state, receiver).algorithm

    @staticmethod
    def init(state, receiver, private_key):
        operation = KeyAgreement._record(state, receiver)
        key = Key._record(state, private_key)
        if key.key_type not in EC_PRIVATE_TYPES:
            raise CryptoException(CryptoException.ILLEGAL_VALUE)
        if not key.initialized or (
            operation.algorithm in KeyAgreement.cofactor_modes_ and key.data.cofactor is None
        ):
            raise CryptoException(CryptoException.UNINITIALIZED_KEY)
        state.javacard.key_agreements_[receiver.allocation_id] = KeyAgreementState(
            operation.algorithm, private_key, key.version
        )

    @staticmethod
    def generateSecret(state, receiver, source, offset, length, destination, destination_offset):
        from cryptography.hazmat.primitives.asymmetric import ec

        operation = KeyAgreement._record(state, receiver)
        if operation.key is None:
            raise CryptoException(CryptoException.INVALID_INIT)
        key = Key._record(state, operation.key)
        if not key.initialized:
            raise CryptoException(CryptoException.UNINITIALIZED_KEY)
        if operation.key_version != key.version:
            raise HeapError("api_unspecified", "Key changed after KeyAgreement.init")
        start = integer(state, offset, "public point offset")
        count = integer(state, length, "public point length")
        if count != 1 + 2 * ((key.bits + 7) // 8):
            raise CryptoException(CryptoException.ILLEGAL_VALUE)
        point = byteValues(state, readByteSlice(state, source, start, count), "public point")
        peer = importPoint(key.bits, point)
        target = integer(state, destination_offset, "secret offset")
        state.cap_heap.validateReference(destination, "byte[]", nullable=False)

        secret = resolveEC(key).exchange(ec.ECDH(), peer)
        if operation.algorithm in KeyAgreement.hashed_modes_:
            secret = hashlib.sha1(secret).digest()
        state.cap_heap.writeSlice(destination, target, secret)
        return len(secret)
