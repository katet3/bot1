from __future__ import annotations

import binascii
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING

from ...errors import HeapError
from ..values import integer, readByteSlice
from .crypto_exception import CryptoException


def _reverseBits(value):
    return int(f"{value:032b}"[::-1], 2)


def _advance(register, data, width):
    if width == 16:
        return binascii.crc_hqx(data, register)
    return binascii.crc32(data, register ^ 0xFFFFFFFF) ^ 0xFFFFFFFF


def _symbolicCrc(register, values, width):
    """Складывает по XOR вклад известных байтов и вклад каждого символьного бита."""
    from angr import claripy

    seed = register if isinstance(register, int) else 0
    known = bytes(0 if value.symbolic else value.concrete_value & 255 for value in values)
    result = claripy.BVV(_advance(seed, known, width), width)
    if not isinstance(register, int):
        zeros = bytes(len(values))
        for bit in range(width):
            contribution = _advance(1 << bit, zeros, width)
            result ^= register[bit:bit].sign_extend(width - 1) & contribution
    contributions = [_advance(0, bytes([1 << bit]), width) for bit in range(8)]
    for value in reversed(values):
        if value.symbolic:
            for bit, contribution in enumerate(contributions):
                result ^= value[bit:bit].sign_extend(width - 1) & contribution
        contributions = [_advance(item, b"\x00", width) for item in contributions]
    return result


if TYPE_CHECKING:
    from angr import claripy


@dataclass(frozen=True)
class ChecksumState:
    algorithm: int
    register: int | claripy.ast.BV = 0

    @property
    def size(self):
        return 2 if self.algorithm == 1 else 4

    def reset(self):
        return ChecksumState(self.algorithm)

    def initialized(self, values):
        from angr import claripy

        if any(value.symbolic for value in values):
            register = claripy.Concat(*(value[7:0] for value in values))
            if self.size == 4:
                register = claripy.Concat(*(register[index:index] for index in range(32)))
        else:
            register = int.from_bytes(bytes(value.concrete_value & 255 for value in values), "big")
            if self.size == 4:
                register = _reverseBits(register)
        return replace(self, register=register)

    def updated(self, values):
        if not values:
            return self
        if not isinstance(self.register, int) or any(value.symbolic for value in values):
            register = _symbolicCrc(self.register, values, 8 * self.size)
        else:
            data = bytes(value.concrete_value & 255 for value in values)
            register = _advance(self.register, data, 8 * self.size)
        return replace(self, register=register)

    def result(self):
        if isinstance(self.register, int):
            return (self.register ^ ((1 << (8 * self.size)) - 1)).to_bytes(self.size, "big")
        return (~self.register).chop(8)


class Checksum:
    class_name_ = "javacard.security.Checksum"
    implementation_name_ = "cap2soot.api.Checksum"
    ALG_ISO3309_CRC16 = 1
    ALG_ISO3309_CRC32 = 2

    @staticmethod
    def getInstance(state, algorithm, external):
        code = integer(state, algorithm, "checksum algorithm")
        if code not in (Checksum.ALG_ISO3309_CRC16, Checksum.ALG_ISO3309_CRC32) or integer(
            state, external, "externalAccess"
        ):
            raise CryptoException(CryptoException.NO_SUCH_ALGORITHM)
        reference = state.cap_heap.newObject(Checksum.implementation_name_)
        state.javacard.checksums_[reference.allocation_id] = ChecksumState(code)
        return reference

    @staticmethod
    def _record(state, receiver):
        state.cap_heap.validateReference(receiver, Checksum.class_name_, nullable=False)
        try:
            return state.javacard.checksums_[receiver.allocation_id]
        except KeyError as error:
            raise HeapError(
                "api_object", "Checksum was not created by Checksum.getInstance"
            ) from error

    @staticmethod
    def getAlgorithm(state, receiver):
        return Checksum._record(state, receiver).algorithm

    @staticmethod
    def init(state, receiver, array, offset, length):
        checksum = Checksum._record(state, receiver)
        if integer(state, length, "checksum initial length") != checksum.size:
            raise CryptoException(CryptoException.ILLEGAL_VALUE)
        values = readByteSlice(
            state, array, integer(state, offset, "checksum initial offset"), checksum.size
        )
        state.javacard.checksums_[receiver.allocation_id] = checksum.initialized(values)

    @staticmethod
    def _input(state, array, offset, length):
        start = integer(state, offset, "checksum input offset")
        count = integer(state, length, "checksum input length")
        return readByteSlice(state, array, start, count)

    @staticmethod
    def update(state, receiver, array, offset, length):
        checksum = Checksum._record(state, receiver)
        values = Checksum._input(state, array, offset, length)
        state.javacard.checksums_[receiver.allocation_id] = checksum.updated(values)

    @staticmethod
    def doFinal(state, receiver, source, source_offset, length, destination, destination_offset):
        checksum = Checksum._record(state, receiver)
        values = Checksum._input(state, source, source_offset, length)
        target = integer(state, destination_offset, "checksum output offset")
        readByteSlice(state, destination, target, checksum.size)
        state.cap_heap.writeSlice(destination, target, checksum.updated(values).result())
        state.javacard.checksums_[receiver.allocation_id] = checksum.reset()
        return checksum.size
