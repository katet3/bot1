from dataclasses import dataclass

from ...values import integer, readByteSlice
from ..common import requireInitialized, writeBytes
from . import encoding
from .ber_tag import BERTag
from .tlv_exception import TLVException


@dataclass(frozen=True)
class TLVState:
    tag: object
    value: tuple = ()
    children: tuple = ()


def readRange(state, array, offset, length):
    return readByteSlice(
        state, array, integer(state, offset, "TLV offset"), integer(state, length, "TLV length")
    )


def record(state, receiver):
    item = requireInitialized(state, receiver, state.javacard.tlvs_)
    if item is None:
        raise TLVException(TLVException.EMPTY_TLV)
    return item


def encoded(state, receiver, parents=frozenset()):
    if receiver in parents:
        raise TLVException(TLVException.INVALID_PARAM)
    if len(parents) >= encoding.MAX_DEPTH:
        raise TLVException(TLVException.ILLEGAL_SIZE)
    item = record(state, receiver)
    data = list(item.value)
    for child in item.children:
        data.extend(encoded(state, child, parents | {receiver}))
        if len(data) > encoding.MAX_SIZE:
            raise TLVException(TLVException.TLV_LENGTH_GREATER_THAN_32767)
    return encoding.encode(BERTag.data(state, item.tag), data)


def update(state, receiver, item):
    records = state.javacard.tlvs_
    previous = records[receiver.allocation_id]
    records[receiver.allocation_id] = item
    try:
        return len(encoded(state, receiver))
    except Exception:
        records[receiver.allocation_id] = previous
        raise


def create(state, node, receiver=None):
    constructed = bool(node.tag[0] & 32)
    class_name = "javacardx.framework.tlv." + (
        "ConstructedBERTLV" if constructed else "PrimitiveBERTLV"
    )
    if receiver is None:
        receiver = state.cap_heap.newObject(class_name)
    elif not state.cap_heap.schema_.assignable(receiver.type, class_name):
        raise TLVException(TLVException.MALFORMED_TLV)
    tag = BERTag.create(state, node.tag)
    children = tuple(create(state, child) for child in node.children)
    state.javacard.tlvs_[receiver.allocation_id] = TLVState(
        tag, () if constructed else node.value, children
    )
    return receiver


class BERTLV:
    class_name_ = "javacardx.framework.tlv.BERTLV"

    @staticmethod
    def initialize(state, receiver, capacity=0):
        if not 0 <= integer(state, capacity, "TLV capacity") <= encoding.MAX_SIZE:
            raise TLVException(TLVException.INVALID_PARAM)
        state.javacard.tlvs_[receiver.allocation_id] = None

    @staticmethod
    def init(state, receiver, array, offset, length):
        node = encoding.parseExact(state, readRange(state, array, offset, length))
        create(state, node, receiver)
        return len(encoded(state, receiver))

    @staticmethod
    def getInstance(state, array, offset, length):
        return create(state, encoding.parseExact(state, readRange(state, array, offset, length)))

    @staticmethod
    def toBytes(state, receiver, array, offset):
        return writeBytes(state, array, offset, encoded(state, receiver))

    @staticmethod
    def getTag(state, receiver):
        return record(state, receiver).tag

    @staticmethod
    def getLength(state, receiver):
        item = record(state, receiver)
        return len(item.value) + sum(len(encoded(state, child)) for child in item.children)

    @staticmethod
    def size(state, receiver):
        return len(encoded(state, receiver))

    @staticmethod
    def verifyFormat(state, array, offset, length):
        try:
            encoding.parseExact(state, readRange(state, array, offset, length))
        except TLVException:
            return 0
        return 1

    @staticmethod
    def copyTag(state, array, offset, destination, target):
        return writeBytes(state, destination, target, BERTag.read(state, array, offset))

    @staticmethod
    def encodedLength(state, array, offset):
        return encoding.header(state, encoding.readTail(state, array, offset))[2]
