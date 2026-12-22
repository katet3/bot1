from dataclasses import dataclass, replace

from ...errors import HeapError
from ..security import CryptoException, Key
from ..security.rsa_backend import rsaAvailable
from ..values import byteValues, integer, readByteSlice
from .block_cipher import ALGORITHMS, MODE_DECRYPT, MODE_ENCRYPT, algorithmCode
from .rsa_cipher import RSA_PADDING, RSACipherState


@dataclass(frozen=True)
class CipherState:
    algorithm: int
    key: object | None = None
    key_version: int = -1
    mode: int = 0
    iv: tuple = ()
    pending: bytes = b""
    started: bool = False

    def reset(self):
        return replace(
            self, iv=(0,) * ALGORITHMS[self.algorithm].block_size, pending=b"", started=False
        )

    def process(self, state, key, data, final):
        algorithm = ALGORITHMS[self.algorithm]
        blocks, pending = algorithm.split(self.pending + data, self.mode, final, self.started)
        output = b""
        iv = self.iv
        if blocks:
            material = byteValues(state, key.data, "cipher key")
            output = algorithm.transform(
                blocks, material, self.mode, byteValues(state, iv, "cipher IV")
            )
            if algorithm.chaining:
                chain = output if self.mode == MODE_ENCRYPT else blocks
                iv = tuple(chain[-algorithm.block_size :])
        if final:
            if self.mode == MODE_DECRYPT:
                output = algorithm.unpad(output)
            return output, self.reset()
        return output, replace(self, iv=iv, pending=pending, started=self.started or bool(data))


class Cipher:
    class_name_ = "javacardx.crypto.Cipher"
    implementation_name_ = "cap2soot.api.BlockCipher"

    @staticmethod
    def getInstance(state, algorithm, external):
        code = integer(state, algorithm, "cipher algorithm")
        classes = state.cap_heap.schema_.classes_
        rsa = code in RSA_PADDING.values() and rsaAvailable(state)
        if (code not in ALGORITHMS and not rsa) or integer(state, external, "externalAccess"):
            if CryptoException.class_name_ in classes:
                raise CryptoException(CryptoException.NO_SUCH_ALGORITHM)
            raise HeapError("api_unsupported", "Unsupported cipher algorithm or shared instance")
        if not rsa and ALGORITHMS[code].key_class.implementation_name_ not in classes:
            raise HeapError("api_unsupported", "Cipher key type is unavailable in this profile")
        reference = state.cap_heap.newObject(Cipher.implementation_name_)
        state.javacard.ciphers_[reference.allocation_id] = (
            RSACipherState(code) if rsa else CipherState(code).reset()
        )
        return reference

    @staticmethod
    def getInstanceWithPadding(state, algorithm, padding, external):
        mode = integer(state, algorithm, "cipher mode")
        padding_code = integer(state, padding, "padding")
        code = RSA_PADDING.get(padding_code, -1) if mode == 7 else algorithmCode(mode, padding_code)
        return Cipher.getInstance(state, code, external)

    @staticmethod
    def _record(state, receiver):
        state.cap_heap.validateReference(receiver, Cipher.class_name_, nullable=False)
        try:
            return state.javacard.ciphers_[receiver.allocation_id]
        except KeyError as error:
            raise HeapError("api_object", "Cipher was not created by Cipher.getInstance") from error

    @staticmethod
    def getAlgorithm(state, receiver):
        return Cipher._record(state, receiver).algorithm

    @staticmethod
    def init(state, receiver, key_ref, mode, *params):
        cipher = Cipher._record(state, receiver)
        key = Key._record(state, key_ref)
        operation = integer(state, mode, "cipher mode")
        if isinstance(cipher, RSACipherState):
            state.javacard.ciphers_[receiver.allocation_id] = cipher.initialized(
                key_ref, key, operation, params
            )
            return
        algorithm = ALGORITHMS[cipher.algorithm]
        if key_ref.type != algorithm.key_class.implementation_name_ or operation not in (
            MODE_DECRYPT,
            MODE_ENCRYPT,
        ):
            raise CryptoException(CryptoException.ILLEGAL_VALUE)
        if not key.initialized:
            raise CryptoException(CryptoException.UNINITIALIZED_KEY)
        iv = (0,) * algorithm.block_size
        if params:
            if len(params) != 3 or not algorithm.chaining:
                raise CryptoException(CryptoException.ILLEGAL_VALUE)
            array, offset, length = params
            if integer(state, length, "IV length") != algorithm.block_size:
                raise CryptoException(CryptoException.ILLEGAL_VALUE)
            iv = readByteSlice(
                state, array, integer(state, offset, "IV offset"), algorithm.block_size
            )
        state.javacard.ciphers_[receiver.allocation_id] = CipherState(
            cipher.algorithm, key_ref, key.version, operation, iv
        )

    @staticmethod
    def _process(
        state, receiver, source, source_offset, length, destination, destination_offset, *, final
    ):
        cipher = Cipher._record(state, receiver)
        if cipher.key is None:
            raise CryptoException(CryptoException.INVALID_INIT)
        key = Key._record(state, cipher.key)
        if not key.initialized:
            raise CryptoException(CryptoException.UNINITIALIZED_KEY)
        if key.version != cipher.key_version:
            raise HeapError("api_unspecified", "Key changed after Cipher.init")
        start = integer(state, source_offset, "cipher input offset")
        count = integer(state, length, "cipher input length")
        target = integer(state, destination_offset, "cipher output offset")
        values = readByteSlice(state, source, start, count)
        readByteSlice(state, destination, target, 0)
        data = byteValues(state, values, "cipher input")
        output, updated = cipher.process(state, key, data, final)
        overlaps = (
            source == destination
            and count
            and output
            and start < target + len(output)
            and target < start + count
        )
        block_size = (
            key.bits // 8
            if isinstance(cipher, RSACipherState)
            else ALGORITHMS[cipher.algorithm].block_size
        )
        if overlaps and (target > start or count % block_size):
            raise HeapError("api_unspecified", "Unsupported overlap of cipher input and output")
        state.cap_heap.writeSlice(destination, target, output)
        state.javacard.ciphers_[receiver.allocation_id] = updated
        return len(output)

    @staticmethod
    def update(state, receiver, source, source_offset, length, destination, destination_offset):
        return Cipher._process(
            state,
            receiver,
            source,
            source_offset,
            length,
            destination,
            destination_offset,
            final=False,
        )

    @staticmethod
    def doFinal(state, receiver, source, source_offset, length, destination, destination_offset):
        return Cipher._process(
            state,
            receiver,
            source,
            source_offset,
            length,
            destination,
            destination_offset,
            final=True,
        )
