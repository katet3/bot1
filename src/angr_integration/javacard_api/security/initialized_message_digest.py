from collections.abc import Callable
from dataclasses import dataclass, replace

from ..values import integer
from .crypto_exception import CryptoException
from .digest_blocks import compressMd5, compressRipemd160, compressSha1, compressSha2
from .message_digest import DigestState, MessageDigest


@dataclass(frozen=True)
class DigestFormat:
    block_size: int
    state_size: int
    result_size: int
    compress: Callable
    byte_order: str = "big"

    @property
    def word_size(self):
        return self.block_size // 16

    @property
    def length_size(self):
        return self.block_size // 8

    @property
    def maximum_bytes(self):
        return ((1 << (8 * self.length_size)) - 1) // 8


FORMATS = {
    1: DigestFormat(64, 20, 20, compressSha1),
    2: DigestFormat(64, 16, 16, compressMd5, "little"),
    3: DigestFormat(64, 20, 20, compressRipemd160, "little"),
    4: DigestFormat(64, 32, 32, compressSha2),
    5: DigestFormat(128, 64, 48, compressSha2),
    6: DigestFormat(128, 64, 64, compressSha2),
    7: DigestFormat(64, 32, 28, compressSha2),
}


@dataclass
class ResumedDigest:
    """Контекст импорта с тем же протоколом копирования, что и у hashlib."""

    layout: DigestFormat
    words: tuple[int, ...]
    byte_count: int
    pending: bytes = b""

    @property
    def digest_size(self):
        return self.layout.result_size

    def copy(self):
        return replace(self)

    def update(self, data):
        if self.byte_count + len(data) > self.layout.maximum_bytes:
            raise CryptoException(CryptoException.ILLEGAL_USE)
        self.byte_count += len(data)
        message = self.pending + data
        size = self.layout.block_size
        end = len(message) - len(message) % size
        for offset in range(0, end, size):
            self.words = self.layout.compress(self.words, message[offset : offset + size])
        self.pending = message[end:]

    def digest(self):
        layout = self.layout
        length = (self.byte_count * 8).to_bytes(layout.length_size, layout.byte_order)
        padding = bytes((-self.byte_count - 1 - len(length)) % layout.block_size)
        final = self.pending + b"\x80" + padding + length
        words = self.words
        for offset in range(0, len(final), layout.block_size):
            words = layout.compress(words, final[offset : offset + layout.block_size])
        result = b"".join(word.to_bytes(layout.word_size, layout.byte_order) for word in words)
        return result[: layout.result_size]


class InitializedMessageDigest(MessageDigest):
    class_name_ = "javacard.security.InitializedMessageDigest"
    implementation_name_ = "cap2soot.api.InitializedMessageDigest"

    @staticmethod
    def setInitialDigest(
        state, receiver, digest, digest_offset, digest_length, count, count_offset, count_length
    ):
        state.cap_heap.validateReference(
            receiver, InitializedMessageDigest.class_name_, nullable=False
        )
        record = MessageDigest._record(state, receiver)
        context = resumeDigest(
            state,
            record.algorithm,
            digest,
            digest_offset,
            digest_length,
            count,
            count_offset,
            count_length,
        )
        state.javacard.digests_[receiver.allocation_id] = DigestState(record.algorithm, context)


def resumeDigest(
    state, algorithm, digest, digest_offset, digest_length, count, count_offset, count_length
):
    layout = FORMATS[algorithm]
    size = integer(state, digest_length, "digest state length")
    count_size = integer(state, count_length, "message length size")
    if size != layout.state_size or count_size <= 0:
        raise CryptoException(CryptoException.ILLEGAL_VALUE)
    encoded_count = MessageDigest._input(state, count, count_offset, count_size)
    byte_count = int.from_bytes(encoded_count, "big")
    if byte_count == 0 or byte_count % layout.block_size or byte_count > layout.maximum_bytes:
        raise CryptoException(CryptoException.ILLEGAL_VALUE)
    raw = MessageDigest._input(state, digest, digest_offset, size)
    words = tuple(
        int.from_bytes(raw[start : start + layout.word_size], layout.byte_order)
        for start in range(0, size, layout.word_size)
    )
    return ResumedDigest(layout, words, byte_count)
