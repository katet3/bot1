from ...values import integer
from ..common import requireInitialized, writeBytes
from . import encoding
from .tlv_exception import TLVException


class BERTag:
    class_name_ = "javacardx.framework.tlv.BERTag"
    BER_TAG_CLASS_MASK_UNIVERSAL = 0
    BER_TAG_CLASS_MASK_APPLICATION = 1
    BER_TAG_CLASS_MASK_CONTEXT_SPECIFIC = 2
    BER_TAG_CLASS_MASK_PRIVATE = 3
    BER_TAG_TYPE_CONSTRUCTED = True
    BER_TAG_TYPE_PRIMITIVE = False

    @staticmethod
    def initialize(state, receiver):
        state.javacard.tags_[receiver.allocation_id] = None

    @staticmethod
    def data(state, receiver):
        tag = requireInitialized(state, receiver, state.javacard.tags_)
        if tag is None:
            raise TLVException(TLVException.EMPTY_TAG)
        return tag

    @staticmethod
    def read(state, array, offset):
        return encoding.readTag(state, encoding.readTail(state, array, offset))

    @staticmethod
    def create(state, tag):
        kind = ConstructedBERTag if tag[0] & 32 else PrimitiveBERTag
        receiver = state.cap_heap.newObject(kind.class_name_)
        state.javacard.tags_[receiver.allocation_id] = tag
        return receiver

    @staticmethod
    def init(state, receiver, array, offset):
        tag = BERTag.read(state, array, offset)
        if bool(tag[0] & 32) != (receiver.type == ConstructedBERTag.class_name_):
            raise TLVException(TLVException.MALFORMED_TAG)
        state.javacard.tags_[receiver.allocation_id] = tag

    @staticmethod
    def initNumber(state, receiver, category, number):
        tag = encoding.makeTag(
            integer(state, category, "tag class"),
            receiver.type == ConstructedBERTag.class_name_,
            integer(state, number, "tag number"),
        )
        state.javacard.tags_[receiver.allocation_id] = tag

    @staticmethod
    def getInstance(state, array, offset):
        return BERTag.create(state, BERTag.read(state, array, offset))

    @staticmethod
    def size(state, receiver):
        return len(BERTag.data(state, receiver))

    @staticmethod
    def toBytes(state, receiver, array, offset):
        return writeBytes(state, array, offset, BERTag.data(state, receiver))

    @staticmethod
    def tagNumber(state, receiver):
        return encoding.tagNumber(BERTag.data(state, receiver))

    @staticmethod
    def isConstructed(state, receiver):
        return int(bool(BERTag.data(state, receiver)[0] & 32))

    @staticmethod
    def tagClass(state, receiver):
        return BERTag.data(state, receiver)[0] >> 6

    @staticmethod
    def equals(state, receiver, other):
        from archinfo.arch_soot import SootNullConstant

        if isinstance(other, SootNullConstant):
            return 0
        return int(BERTag.data(state, receiver) == BERTag.data(state, other))

    @staticmethod
    def writeTag(state, category, constructed, number, array, offset):
        tag = encoding.makeTag(
            integer(state, category, "tag class"),
            integer(state, constructed, "constructed"),
            integer(state, number, "tag number"),
        )
        return writeBytes(state, array, offset, tag)

    @staticmethod
    def encodedSize(state, array, offset):
        return len(BERTag.read(state, array, offset))

    @staticmethod
    def encodedNumber(state, array, offset):
        return encoding.tagNumber(BERTag.read(state, array, offset))

    @staticmethod
    def encodedConstructed(state, array, offset):
        return int(bool(BERTag.read(state, array, offset)[0] & 32))

    @staticmethod
    def encodedClass(state, array, offset):
        return BERTag.read(state, array, offset)[0] >> 6

    @staticmethod
    def verifyFormat(state, array, offset):
        try:
            BERTag.read(state, array, offset)
        except TLVException:
            return 0
        return 1


class PrimitiveBERTag(BERTag):
    class_name_ = "javacardx.framework.tlv.PrimitiveBERTag"


class ConstructedBERTag(BERTag):
    class_name_ = "javacardx.framework.tlv.ConstructedBERTag"
