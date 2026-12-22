from dataclasses import replace

from ...values import integer
from ..common import writeBytes
from . import encoding
from .ber_tag import BERTag
from .ber_tlv import BERTLV, TLVState, create, readRange, record, update
from .tlv_exception import TLVException


def _occurrence(state, children, child, number):
    state.cap_heap.validateReference(child, nullable=False)
    count = integer(state, number, "occurrence")
    for index, item in enumerate(children):
        if item == child:
            count -= 1
            if count == 0:
                return index
    raise TLVException(TLVException.INVALID_PARAM)


def _find(state, children, tag):
    from archinfo.arch_soot import SootNullConstant

    for child in children:
        if isinstance(tag, SootNullConstant) or BERTag.equals(state, record(state, child).tag, tag):
            return child
    return SootNullConstant()


def _parse(state, array, offset):
    node = encoding.parse(state, encoding.readTail(state, array, offset))
    if not node.tag[0] & 32:
        raise TLVException(TLVException.MALFORMED_TLV)
    return node


def _findOffset(state, array, offset, tags, tag_offset, after=None):
    from archinfo.arch_soot import SootNullConstant

    node = _parse(state, array, offset)
    base = integer(state, offset, "TLV offset")
    expected = None if isinstance(tags, SootNullConstant) else BERTag.read(state, tags, tag_offset)
    for child in node.children:
        if after is not None:
            if base + child.start == after:
                after = None
        elif expected is None or child.tag == expected:
            return base + child.start
    if after is not None:
        raise TLVException(TLVException.INVALID_PARAM)
    return -1


class ConstructedBERTLV(BERTLV):
    class_name_ = "javacardx.framework.tlv.ConstructedBERTLV"

    @staticmethod
    def initChild(state, receiver, tag, child):
        state.cap_heap.validateReference(child, nullable=False)
        return update(state, receiver, TLVState(tag, children=(child,)))

    @staticmethod
    def initSequence(state, receiver, tag, array, offset, length):
        values = readRange(state, array, offset, length)
        nodes = encoding.sequence(state, values, 0, len(values))
        children = tuple(create(state, node) for node in nodes)
        return update(state, receiver, TLVState(tag, children=children))

    @staticmethod
    def append(state, receiver, child):
        item = record(state, receiver)
        state.cap_heap.validateReference(child, nullable=False)
        return update(state, receiver, replace(item, children=(*item.children, child)))

    @staticmethod
    def delete(state, receiver, child, occurrence):
        item = record(state, receiver)
        index = _occurrence(state, item.children, child, occurrence)
        return update(
            state,
            receiver,
            replace(item, children=item.children[:index] + item.children[index + 1 :]),
        )

    @staticmethod
    def find(state, receiver, tag):
        return _find(state, record(state, receiver).children, tag)

    @staticmethod
    def findNext(state, receiver, tag, child, occurrence):
        children = record(state, receiver).children
        index = _occurrence(state, children, child, occurrence)
        return _find(state, children[index + 1 :], tag)

    @staticmethod
    def appendBytes(state, array, offset, other, other_offset):
        node = _parse(state, array, offset)
        data = encoding.readTail(state, other, other_offset)
        child = encoding.parse(state, data)
        return writeBytes(
            state, array, offset, encoding.encode(node.tag, node.value + tuple(data[: child.end]))
        )

    @staticmethod
    def findOffset(state, array, offset, tags, tag_offset):
        return _findOffset(state, array, offset, tags, tag_offset)

    @staticmethod
    def findNextOffset(state, array, offset, after, tags, tag_offset):
        return _findOffset(
            state, array, offset, tags, tag_offset, integer(state, after, "previous offset")
        )
