from ...errors import HeapError
from ..values import integer, readByteSlice
from .apdu_exception import APDUException


class APDU:
    """Обмен короткими и расширенными APDU через буфер карты."""

    class_name_ = "javacard.framework.APDU"
    PROTOCOL_T0 = 0
    PROTOCOL_T1 = 1
    PROTOCOL_MEDIA_MASK = 0xF0
    PROTOCOL_TYPE_MASK = 0x0F
    STATE_INITIAL = 0
    STATE_PARTIAL_INCOMING = 1
    STATE_FULL_INCOMING = 2
    STATE_OUTGOING = 3
    STATE_OUTGOING_LENGTH_KNOWN = 4
    STATE_PARTIAL_OUTGOING = 5
    STATE_FULL_OUTGOING = 6

    @staticmethod
    def getProtocol(state):
        return state.javacard.configuration_.protocol

    @staticmethod
    def getInBlockSize(state):
        return (
            1
            if APDU.getProtocol(state) == APDU.PROTOCOL_T0
            else state.javacard.configuration_.in_block_size
        )

    @staticmethod
    def getOutBlockSize(state):
        return (
            258
            if APDU.getProtocol(state) == APDU.PROTOCOL_T0
            else state.javacard.configuration_.out_block_size
        )

    @staticmethod
    def getNAD(state, receiver):
        APDU.getBuffer(state, receiver)
        return (
            0
            if APDU.getProtocol(state) == APDU.PROTOCOL_T0
            else state.javacard.configuration_.node_address
        )

    @staticmethod
    def waitExtension(state):
        if state.javacard.no_chaining_:
            raise APDUException(APDUException.ILLEGAL_USE)
        state.javacard.wait_extensions_ += 1

    @staticmethod
    def getCLAChannel(state):
        return state.javacard.origin_channel_

    @staticmethod
    def getCurrentAPDU(state):
        card = state.javacard
        if not card.processing_ or card.apdu_ is None:
            raise HeapError("context_access", "No current APDU outside process")
        selected = card.channels_[card.channel_]
        if card.contexts_[selected] != card.contexts_[card.owner_aid_]:
            raise HeapError("context_access", "APDU belongs to a different context")
        return card.apdu_

    @staticmethod
    def getCurrentAPDUBuffer(state):
        APDU.getCurrentAPDU(state)
        return state.javacard.buffer_

    @staticmethod
    def getBuffer(state, receiver):
        if receiver != APDU.getCurrentAPDU(state):
            raise HeapError("apdu_context", "Only the current APDU object is supported")
        return state.javacard.buffer_

    @staticmethod
    def _classByte(state, receiver):
        APDU.getBuffer(state, receiver)
        return state.javacard.command_class_[7:0]

    @staticmethod
    def _boolean(condition):
        from angr import claripy

        return claripy.If(condition, claripy.BVV(1, 32), claripy.BVV(0, 32))

    @staticmethod
    def isCommandChainingCLA(state, receiver):
        return APDU._boolean((APDU._classByte(state, receiver) & 0x10) != 0)

    @staticmethod
    def isSecureMessagingCLA(state, receiver):
        mask = 0x0C if APDU.getCLAChannel(state) < 4 else 0x20
        return APDU._boolean((APDU._classByte(state, receiver) & mask) != 0)

    @staticmethod
    def isISOInterindustryCLA(state, receiver):
        return APDU._boolean((APDU._classByte(state, receiver) & 0x80) == 0)

    @staticmethod
    def isValidCLA(state, receiver):
        cla = APDU._classByte(state, receiver)
        return APDU._boolean((cla != 0xFF) & ((cla & 0xE0) != 0x20))

    @staticmethod
    def getCurrentState(state, receiver):
        APDU.getBuffer(state, receiver)
        card = state.javacard
        if card.sent_:
            return APDU.STATE_FULL_OUTGOING
        if card.response_:
            return APDU.STATE_PARTIAL_OUTGOING
        if card.outgoing_length_ is not None:
            return APDU.STATE_OUTGOING_LENGTH_KNOWN
        if card.outgoing_:
            return APDU.STATE_OUTGOING
        if not card.received_:
            return APDU.STATE_INITIAL
        if card.received_count_ < len(card.incoming_):
            return APDU.STATE_PARTIAL_INCOMING
        return APDU.STATE_FULL_INCOMING

    @staticmethod
    def setIncomingAndReceive(state, receiver):
        if APDU.getCurrentState(state, receiver) != APDU.STATE_INITIAL:
            raise APDUException(APDUException.ILLEGAL_USE)
        card = state.javacard
        state.cap_heap.writeSlice(
            card.buffer_, card.data_offset_, card.incoming_[: card.receive_length_]
        )
        card.received_ = True
        card.received_count_ = card.receive_length_
        return card.received_count_

    @staticmethod
    def getIncomingLength(state, receiver):
        APDU.getBuffer(state, receiver)
        card = state.javacard
        if not card.received_ or card.outgoing_:
            raise APDUException(APDUException.ILLEGAL_USE)
        return len(card.incoming_)

    @staticmethod
    def getOffsetCdata(state, receiver):
        APDU.getIncomingLength(state, receiver)
        return state.javacard.data_offset_

    @staticmethod
    def receiveBytes(state, receiver, offset):
        total = APDU.getIncomingLength(state, receiver)
        card = state.javacard
        start = integer(state, offset, "incoming offset")
        capacity = integer(state, state.cap_heap.arrayLength(card.buffer_), "APDU buffer length")
        if not 0 <= start < capacity:
            raise APDUException(APDUException.BUFFER_BOUNDS)
        count = min(total - card.received_count_, capacity - start)
        end = card.received_count_ + count
        state.cap_heap.writeSlice(card.buffer_, start, card.incoming_[card.received_count_ : end])
        card.received_count_ = end
        return count

    @staticmethod
    def setOutgoing(state, receiver):
        APDU.getBuffer(state, receiver)
        card = state.javacard
        if card.outgoing_:
            raise APDUException(APDUException.ILLEGAL_USE)
        card.outgoing_ = True
        return card.expected_length_

    @staticmethod
    def setOutgoingNoChaining(state, receiver):
        expected = APDU.setOutgoing(state, receiver)
        state.javacard.no_chaining_ = True
        if APDU.getProtocol(state) == APDU.PROTOCOL_T0:
            return min(expected, 256)
        return expected

    @staticmethod
    def setOutgoingLength(state, receiver, length):
        APDU.getBuffer(state, receiver)
        card = state.javacard
        if not card.outgoing_ or card.outgoing_length_ is not None:
            raise APDUException(APDUException.ILLEGAL_USE)
        count = integer(state, length, "outgoing length")
        limit = 32767 if card.extended_ else 256
        if card.no_chaining_:
            limit = min(limit, APDU.getOutBlockSize(state) - 2)
        if not 0 <= count <= limit:
            raise APDUException(APDUException.BAD_LENGTH)
        card.outgoing_length_ = count

    @staticmethod
    def _send(state, receiver, array, offset, length):
        APDU.getBuffer(state, receiver)
        card = state.javacard
        start = integer(state, offset, "outgoing offset")
        count = integer(state, length, "outgoing length")
        if card.outgoing_length_ is None or card.sent_:
            raise APDUException(APDUException.ILLEGAL_USE)
        if count < 0 or start < 0:
            raise APDUException(APDUException.BUFFER_BOUNDS)
        if count > card.outgoing_length_ - len(card.response_):
            raise APDUException(APDUException.ILLEGAL_USE)
        try:
            values = readByteSlice(state, array, start, count)
        except HeapError as error:
            if array == card.buffer_ and error.code == "array_bounds":
                raise APDUException(APDUException.BUFFER_BOUNDS) from error
            raise
        card.response_ += values
        card.sent_ = len(card.response_) == card.outgoing_length_

    @staticmethod
    def sendBytes(state, receiver, offset, length):
        APDU._send(state, receiver, state.javacard.buffer_, offset, length)

    @staticmethod
    def sendBytesLong(state, receiver, array, offset, length):
        APDU._send(state, receiver, array, offset, length)

    @staticmethod
    def setOutgoingAndSend(state, receiver, offset, length):
        APDU.setOutgoing(state, receiver)
        APDU.setOutgoingLength(state, receiver, length)
        APDU.sendBytes(state, receiver, offset, length)
