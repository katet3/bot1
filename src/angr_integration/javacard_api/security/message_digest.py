import hashlib
from dataclasses import dataclass, replace

from ...errors import HeapError
from ..values import byteValues, integer, readByteSlice
from .crypto_exception import CryptoException

DIGEST_ALGORITHMS = {
    1: "sha1",
    2: "md5",
    3: "ripemd160",
    4: "sha256",
    5: "sha384",
    6: "sha512",
    7: "sha224",
}


def _createDigest(algorithm):
    if algorithm not in DIGEST_ALGORITHMS:
        raise CryptoException(CryptoException.NO_SUCH_ALGORITHM)
    if algorithm == 3:
        from Crypto.Hash import RIPEMD160

        return RIPEMD160.new()
    return hashlib.new(DIGEST_ALGORITHMS[algorithm], usedforsecurity=False)


@dataclass(frozen=True)
class DigestState:
    algorithm: int
    context: object

    def updated(self, data):
        context = self.context.copy()
        context.update(data)
        return replace(self, context=context)

    def reset(self):
        return replace(self, context=_createDigest(self.algorithm))


class MessageDigest:
    class_name_ = "javacard.security.MessageDigest"
    implementation_name_ = "cap2soot.api.MessageDigest"

    @staticmethod
    def getInstance(state, algorithm, external):
        return MessageDigest._create(state, algorithm, external, MessageDigest.implementation_name_)

    @staticmethod
    def getInitializedMessageDigestInstance(state, algorithm, external):
        from .initialized_message_digest import InitializedMessageDigest

        return MessageDigest._create(
            state, algorithm, external, InitializedMessageDigest.implementation_name_
        )

    @staticmethod
    def _create(state, algorithm, external, implementation):
        code = integer(state, algorithm, "digest algorithm")
        if integer(state, external, "externalAccess"):
            raise CryptoException(CryptoException.NO_SUCH_ALGORITHM)
        digest = DigestState(code, _createDigest(code))
        reference = state.cap_heap.newObject(implementation)
        state.javacard.digests_[reference.allocation_id] = digest
        return reference

    @staticmethod
    def _record(state, receiver):
        state.cap_heap.validateReference(receiver, MessageDigest.class_name_, nullable=False)
        try:
            return state.javacard.digests_[receiver.allocation_id]
        except KeyError as error:
            raise HeapError(
                "api_object", "Digest was not created by MessageDigest.getInstance"
            ) from error

    @staticmethod
    def getAlgorithm(state, receiver):
        return MessageDigest._record(state, receiver).algorithm

    @staticmethod
    def getLength(state, receiver):
        return MessageDigest._record(state, receiver).context.digest_size

    @staticmethod
    def reset(state, receiver):
        digest = MessageDigest._record(state, receiver)
        state.javacard.digests_[receiver.allocation_id] = digest.reset()

    @staticmethod
    def _input(state, array, offset, length):
        start = integer(state, offset, "digest input offset")
        count = integer(state, length, "digest input length")
        return byteValues(state, readByteSlice(state, array, start, count), "digest input")

    @staticmethod
    def update(state, receiver, array, offset, length):
        digest = MessageDigest._record(state, receiver)
        data = MessageDigest._input(state, array, offset, length)
        if data:
            state.javacard.digests_[receiver.allocation_id] = digest.updated(data)

    @staticmethod
    def doFinal(state, receiver, source, source_offset, length, destination, destination_offset):
        digest = MessageDigest._record(state, receiver)
        data = MessageDigest._input(state, source, source_offset, length)
        start = integer(state, destination_offset, "digest output offset")
        readByteSlice(state, destination, start, digest.context.digest_size)
        output = digest.updated(data).context.digest()
        state.cap_heap.writeSlice(destination, start, output)
        state.javacard.digests_[receiver.allocation_id] = digest.reset()
        return len(output)
