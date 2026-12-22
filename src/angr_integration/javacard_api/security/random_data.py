import secrets
from dataclasses import dataclass, replace
from random import Random

from ...errors import HeapError
from ..values import byteValues, integer, readByteSlice
from .crypto_exception import CryptoException


@dataclass(frozen=True)
class RandomState:
    algorithm: int
    generator_state: tuple | None = None


class RandomData:
    """Источники байтов для тестовых апплетов и анализа символьных ветвей."""

    class_name_ = "javacard.security.RandomData"
    implementation_name_ = "cap2soot.api.RandomData"
    ALG_PSEUDO_RANDOM = 1
    ALG_SECURE_RANDOM = 2

    @staticmethod
    def getInstance(state, algorithm):
        code = integer(state, algorithm, "random algorithm")
        if code not in (RandomData.ALG_PSEUDO_RANDOM, RandomData.ALG_SECURE_RANDOM):
            raise CryptoException(CryptoException.NO_SUCH_ALGORITHM)
        generator_state = Random().getstate() if code == RandomData.ALG_PSEUDO_RANDOM else None
        reference = state.cap_heap.newObject(RandomData.implementation_name_)
        state.javacard.random_generators_[reference.allocation_id] = RandomState(
            code, generator_state
        )
        return reference

    @staticmethod
    def _record(state, receiver):
        state.cap_heap.validateReference(receiver, RandomData.class_name_, nullable=False)
        try:
            return state.javacard.random_generators_[receiver.allocation_id]
        except KeyError as error:
            raise HeapError(
                "api_object", "Generator was not created by RandomData.getInstance"
            ) from error

    @staticmethod
    def setSeed(state, receiver, array, offset, length):
        record = RandomData._record(state, receiver)
        start = integer(state, offset, "seed offset")
        count = integer(state, length, "seed length")
        values = readByteSlice(state, array, start, count)
        if record.algorithm == RandomData.ALG_PSEUDO_RANDOM:
            seed = byteValues(state, values, "random seed")
            state.javacard.random_generators_[receiver.allocation_id] = replace(
                record, generator_state=Random(seed).getstate()
            )

    @staticmethod
    def generateData(state, receiver, array, offset, length):
        from angr import claripy

        record = RandomData._record(state, receiver)
        start = integer(state, offset, "random output offset")
        count = integer(state, length, "random output length")
        readByteSlice(state, array, start, count)
        if count == 0:
            raise CryptoException(CryptoException.ILLEGAL_VALUE)
        if record.algorithm == RandomData.ALG_PSEUDO_RANDOM:
            generator = Random(0)
            generator.setstate(record.generator_state)
            data = generator.randbytes(count)
            record = replace(record, generator_state=generator.getstate())
        elif state.javacard.symbolic_random_:
            data = tuple(claripy.BVS("card_random", 8) for _ in range(count))
        else:
            data = secrets.token_bytes(count)
        state.cap_heap.writeSlice(array, start, data)
        state.javacard.random_generators_[receiver.allocation_id] = record
