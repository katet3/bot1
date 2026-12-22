from dataclasses import replace

from ...values import integer
from ..common import writeBytes
from . import encoding
from .ber_tag import BERTag
from .ber_tlv import BERTLV, TLVState, readRange, record, update
from .tlv_exception import TLVException


def primitiveTag(tag):
    if tag[0] & 32:
        raise TLVException(TLVException.MALFORMED_TLV)
    return tag


class PrimitiveBERTLV(BERTLV):
    class_name_ = "javacardx.framework.tlv.PrimitiveBERTLV"

    @staticmethod
    def initValue(state, receiver, tag, array, offset, length):
        primitiveTag(BERTag.data(state, tag))
        return update(state, receiver, TLVState(tag, readRange(state, array, offset, length)))

    @staticmethod
    def appendValue(state, receiver, array, offset, length):
        item = record(state, receiver)
        return update(
            state,
            receiver,
            replace(item, value=item.value + readRange(state, array, offset, length)),
        )

    @staticmethod
    def replaceValue(state, receiver, array, offset, length):
        item = record(state, receiver)
        return update(state, receiver, replace(item, value=readRange(state, array, offset, length)))

    @staticmethod
    def getValue(state, receiver, array, offset):
        return writeBytes(state, array, offset, record(state, receiver).value)

    @staticmethod
    def getValueOffset(state, array, offset):
        tag, start, _ = encoding.header(state, encoding.readTail(state, array, offset))
        primitiveTag(tag)
        return integer(state, offset, "TLV offset") + start

    @staticmethod
    def writeTLV(state, tags, tag_offset, values, value_offset, length, destination, target):
        tag = primitiveTag(BERTag.read(state, tags, tag_offset))
        return writeBytes(
            state,
            destination,
            target,
            encoding.encode(tag, readRange(state, values, value_offset, length)),
        )

    @staticmethod
    def appendBytes(state, array, offset, values, value_offset, length):
        node = encoding.parse(state, encoding.readTail(state, array, offset))
        tag = primitiveTag(node.tag)
        data = node.value + readRange(state, values, value_offset, length)
        return writeBytes(state, array, offset, encoding.encode(tag, data))
