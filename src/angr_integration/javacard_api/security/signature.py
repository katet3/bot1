import hmac
from dataclasses import dataclass, replace

from ...errors import HeapError
from ..values import byteValues, integer, readByteSlice
from .crypto_exception import CryptoException
from .ec_public_key import ECPublicKey
from .ec_signature import ECDSA_DIGESTS, ECSignatureState, ecSignatureCode
from .initialized_message_digest import resumeDigest
from .key import Key
from .mac import ALGORITHMS, BlockMac, algorithmCode
from .rsa_backend import rsaAvailable
from .rsa_signature import RSA_DIGESTS, RSASignatureState, rsaSignatureCode
from .signature_digest import DigestSignatureState


@dataclass(frozen=True)
class SignatureState:
    algorithm: int
    key: object | None = None
    key_version: int = -1
    mode: int = 0
    vector: bytes = b""
    context: object | None = None

    @property
    def length(self):
        return ALGORITHMS[self.algorithm].length

    def reset(self):
        return replace(self, vector=bytes(ALGORITHMS[self.algorithm].vector_size), context=None)

    def updated(self, state, data):
        return replace(self, context=self.accumulated(state, data, final=False))

    def sign(self, state, data, precomputed=False):
        if precomputed:
            raise CryptoException(CryptoException.ILLEGAL_USE)
        return self.accumulated(state, data, final=True).digest()

    def verify(self, state, data, supplied):
        return hmac.compare_digest(self.sign(state, data), supplied)

    def accumulated(self, state, data, *, final):
        key = Key._record(state, self.key)
        material = byteValues(state, key.data, "MAC key")
        context = self.context
        if context is None:
            context = ALGORITHMS[self.algorithm].start(material, self.vector)
        if isinstance(context, BlockMac):
            return context.process(material, data, final)
        if self.context is not None:
            context = context.copy()
        context.update(data)
        return context


class Signature:
    """Создание и проверка кодов аутентификации и подписей RSA и ECDSA."""

    class_name_ = "javacard.security.Signature"
    implementation_name_ = "cap2soot.api.Signature"
    MODE_SIGN = 1
    MODE_VERIFY = 2

    @staticmethod
    def getInstance(state, algorithm, external):
        code = integer(state, algorithm, "signature algorithm")
        if integer(state, external, "externalAccess"):
            raise CryptoException(CryptoException.NO_SUCH_ALGORITHM)
        if code in ALGORITHMS:
            record = SignatureState(code)
        elif code in RSA_DIGESTS and rsaAvailable(state):
            record = RSASignatureState(code)
        elif (
            code in ECDSA_DIGESTS
            and ECPublicKey.implementation_name_ in state.cap_heap.schema_.classes_
        ):
            record = ECSignatureState(code)
        else:
            raise CryptoException(CryptoException.NO_SUCH_ALGORITHM)
        reference = state.cap_heap.newObject(Signature.implementation_name_)
        state.javacard.signatures_[reference.allocation_id] = record
        return reference

    @staticmethod
    def getInstanceWithParameters(state, digest, cipher, padding, external):
        digest_code = integer(state, digest, "signature digest")
        cipher_code = integer(state, cipher, "signature cipher")
        padding_code = integer(state, padding, "signature padding")
        if cipher_code == 3:
            code = rsaSignatureCode(digest_code, padding_code)
        elif cipher_code == 5:
            code = ecSignatureCode(digest_code, padding_code)
        else:
            code = algorithmCode(digest_code, cipher_code, padding_code)
        return Signature.getInstance(state, code, external)

    @staticmethod
    def _record(state, receiver):
        state.cap_heap.validateReference(receiver, Signature.class_name_, nullable=False)
        try:
            return state.javacard.signatures_[receiver.allocation_id]
        except KeyError as error:
            raise HeapError(
                "api_object", "Signature was not created by Signature.getInstance"
            ) from error

    @staticmethod
    def _initialized(state, receiver, mode=None):
        record = Signature._record(state, receiver)
        if record.key is None or (mode is not None and record.mode != mode):
            raise CryptoException(CryptoException.INVALID_INIT)
        key = Key._record(state, record.key)
        if not key.initialized:
            raise CryptoException(CryptoException.UNINITIALIZED_KEY)
        if key.version != record.key_version:
            raise HeapError("api_unspecified", "Key changed after Signature.init")
        return record

    @staticmethod
    def getAlgorithm(state, receiver):
        return Signature._record(state, receiver).algorithm

    @staticmethod
    def getLength(state, receiver):
        record = Signature._initialized(state, receiver)
        return record.length

    @staticmethod
    def init(state, receiver, key_ref, mode, *params):
        record = Signature._record(state, receiver)
        key = Key._record(state, key_ref)
        operation = integer(state, mode, "signature mode")
        if isinstance(record, ECSignatureState):
            if params:
                raise CryptoException(CryptoException.ILLEGAL_VALUE)
            state.javacard.signatures_[receiver.allocation_id] = record.initialized(
                key_ref, key, operation
            )
            return
        if isinstance(record, RSASignatureState):
            salt = None
            if params:
                if len(params) != 3 or integer(state, params[2], "PSS parameter length") != 2:
                    raise CryptoException(CryptoException.ILLEGAL_VALUE)
                salt = Signature._input(state, *params, "PSS salt length")
            state.javacard.signatures_[receiver.allocation_id] = record.initialized(
                key_ref, key, operation, salt
            )
            return
        algorithm = ALGORITHMS[record.algorithm]
        if (
            operation not in (Signature.MODE_SIGN, Signature.MODE_VERIFY)
            or key_ref.type != algorithm.key_class.implementation_name_
            or (algorithm.retail and key.bits != 128)
        ):
            raise CryptoException(CryptoException.ILLEGAL_VALUE)
        if not key.initialized:
            raise CryptoException(CryptoException.UNINITIALIZED_KEY)
        vector = bytes(algorithm.vector_size)
        if params:
            if not algorithm.vector_size or len(params) != 3:
                raise CryptoException(CryptoException.ILLEGAL_VALUE)
            array, offset, length = params
            if integer(state, length, "MAC IV length") != algorithm.vector_size:
                raise CryptoException(CryptoException.ILLEGAL_VALUE)
            vector = Signature._input(state, array, offset, length, "MAC IV")
        state.javacard.signatures_[receiver.allocation_id] = SignatureState(
            record.algorithm, key_ref, key.version, operation, vector
        )

    @staticmethod
    def _input(state, array, offset, length, label="signature input"):
        start = integer(state, offset, label + " offset")
        count = integer(state, length, label + " length")
        return byteValues(state, readByteSlice(state, array, start, count), label)

    @staticmethod
    def update(state, receiver, array, offset, length):
        record = Signature._initialized(state, receiver)
        data = Signature._input(state, array, offset, length)
        if data:
            state.javacard.signatures_[receiver.allocation_id] = record.updated(state, data)

    @staticmethod
    def sign(state, receiver, source, source_offset, length, destination, destination_offset):
        return Signature._sign(
            state,
            receiver,
            source,
            source_offset,
            length,
            destination,
            destination_offset,
            precomputed=False,
        )

    @staticmethod
    def _sign(
        state,
        receiver,
        source,
        source_offset,
        length,
        destination,
        destination_offset,
        *,
        precomputed,
    ):
        record = Signature._initialized(state, receiver, Signature.MODE_SIGN)
        data = Signature._input(state, source, source_offset, length)
        start = integer(state, destination_offset, "signature output offset")
        required = 0 if isinstance(record, ECSignatureState) else record.length
        readByteSlice(state, destination, start, required)
        tag = record.sign(state, data, precomputed)
        state.cap_heap.writeSlice(destination, start, tag)
        state.javacard.signatures_[receiver.allocation_id] = record.reset()
        return len(tag)

    @staticmethod
    def verify(
        state,
        receiver,
        source,
        source_offset,
        length,
        signature,
        signature_offset,
        signature_length,
    ):
        record = Signature._initialized(state, receiver, Signature.MODE_VERIFY)
        data = Signature._input(state, source, source_offset, length)
        supplied = Signature._input(
            state, signature, signature_offset, signature_length, "signature"
        )
        valid = record.verify(state, data, supplied)
        state.javacard.signatures_[receiver.allocation_id] = record.reset()
        return int(valid)

    @staticmethod
    def setInitialDigest(
        state, receiver, digest, digest_offset, digest_length, count, count_offset, count_length
    ):
        record = Signature._record(state, receiver)
        if not isinstance(record, DigestSignatureState):
            raise CryptoException(CryptoException.ILLEGAL_USE)
        Signature._initialized(state, receiver)
        context = resumeDigest(
            state,
            record.digest_algorithm,
            digest,
            digest_offset,
            digest_length,
            count,
            count_offset,
            count_length,
        )
        state.javacard.signatures_[receiver.allocation_id] = replace(record, context=context)

    @staticmethod
    def signPreComputedHash(
        state, receiver, source, source_offset, length, destination, destination_offset
    ):
        return Signature._sign(
            state,
            receiver,
            source,
            source_offset,
            length,
            destination,
            destination_offset,
            precomputed=True,
        )
