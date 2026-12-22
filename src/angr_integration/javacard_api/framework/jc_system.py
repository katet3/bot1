from ..runtime.context import SHAREABLE, ShareableRequest, methodFor
from ..runtime.resources import availableBytes, byteWidth
from ..values import byteValues, integer, readByteSlice
from .aid import AID
from .system_exception import SystemException


class JCSystem:
    class_name_ = "javacard.framework.JCSystem"
    NOT_A_TRANSIENT_OBJECT = 0
    CLEAR_ON_RESET = 1
    CLEAR_ON_DESELECT = 2
    MEMORY_TYPE_PERSISTENT = 0
    MEMORY_TYPE_TRANSIENT_RESET = 1
    MEMORY_TYPE_TRANSIENT_DESELECT = 2
    ARRAY_TYPE_BOOLEAN = 1
    ARRAY_TYPE_BYTE = 2
    ARRAY_TYPE_SHORT = 3
    ARRAY_TYPE_INT = 4
    ARRAY_TYPE_OBJECT = 5
    ARRAY_TYPES = {
        ARRAY_TYPE_BOOLEAN: "boolean",
        ARRAY_TYPE_BYTE: "byte",
        ARRAY_TYPE_SHORT: "short",
        ARRAY_TYPE_INT: "int",
        ARRAY_TYPE_OBJECT: "java.lang.Object",
    }

    @staticmethod
    def getVersion(state):
        return state.javacard.configuration_.version

    @staticmethod
    def getMaxCommitCapacity(state):
        return min(32767, state.javacard.configuration_.commit_bytes)

    @staticmethod
    def getUnusedCommitCapacity(state):
        from angr import claripy

        remaining = state.javacard.unusedCommitBytes()
        if isinstance(remaining, int):
            return min(32767, remaining)
        return claripy.If(remaining.UGT(32767), claripy.BVV(32767, 32), remaining)

    @staticmethod
    def _available(state, memory_type):
        kind = integer(state, memory_type, "memory type")
        if kind not in (0, 1, 2):
            raise SystemException(SystemException.ILLEGAL_VALUE)
        return availableBytes(state, kind)

    @staticmethod
    def getAvailableMemory(state, memory_type):
        return min(32767, JCSystem._available(state, memory_type))

    @staticmethod
    def getAvailableMemoryInto(state, buffer, offset, memory_type):
        count = JCSystem._available(state, memory_type)
        start = integer(state, offset, "memory information offset")
        state.cap_heap.validateReference(buffer, "short[]", nullable=False)
        state.cap_heap.writeSlice(buffer, start, (count >> 16, count & 0xFFFF))

    @staticmethod
    def makeGlobalArray(state, array_type, length):
        element_type = JCSystem.ARRAY_TYPES.get(integer(state, array_type, "global array type"))
        if element_type is None:
            raise SystemException(SystemException.ILLEGAL_VALUE)
        reference = JCSystem._makeTransientArray(
            state, element_type, length, JCSystem.CLEAR_ON_RESET
        )
        state.javacard.owners_.pop(reference.allocation_id, None)
        state.javacard.global_references_ |= {reference.allocation_id}
        return reference

    @staticmethod
    def beginTransaction(state):
        state.javacard.begin()

    @staticmethod
    def commitTransaction(state):
        state.javacard.commit()

    @staticmethod
    def abortTransaction(state):
        state.javacard.abort()

    @staticmethod
    def getTransactionDepth(state):
        return int(state.javacard.transaction_ is not None)

    @staticmethod
    def requestObjectDeletion(state):
        state.javacard.deletion_requested_ = True

    @staticmethod
    def isObjectDeletionSupported(state):
        return 1

    @staticmethod
    def _makeTransientArray(state, element_type, length, event):
        mode = integer(state, event, "transient clear event")
        if mode not in {JCSystem.CLEAR_ON_RESET, JCSystem.CLEAR_ON_DESELECT}:
            raise SystemException(SystemException.ILLEGAL_VALUE)
        card = state.javacard
        selected = card.channels_.get(card.channel_)
        if (
            mode == JCSystem.CLEAR_ON_DESELECT
            and not card.installing_
            and card.contexts_.get(selected) != card.contexts_.get(card.owner_aid_)
        ):
            raise SystemException(SystemException.ILLEGAL_TRANSIENT)
        count = integer(state, length, "transient array length")
        if count * byteWidth(element_type) > availableBytes(state, mode):
            raise SystemException(SystemException.NO_TRANSIENT_SPACE)
        array = state.cap_heap.newArray(element_type, count)
        state.javacard.transient_events_[array.allocation_id] = mode
        return array

    @staticmethod
    def makeTransientByteArray(state, length, event):
        return JCSystem._makeTransientArray(state, "byte", length, event)

    @staticmethod
    def makeTransientBooleanArray(state, length, event):
        return JCSystem._makeTransientArray(state, "boolean", length, event)

    @staticmethod
    def makeTransientShortArray(state, length, event):
        return JCSystem._makeTransientArray(state, "short", length, event)

    @staticmethod
    def makeTransientObjectArray(state, length, event):
        return JCSystem._makeTransientArray(state, "java.lang.Object", length, event)

    @staticmethod
    def isTransient(state, reference):
        from archinfo.arch_soot import SootNullConstant

        state.cap_heap.validateReference(reference)
        if isinstance(reference, SootNullConstant):
            return JCSystem.NOT_A_TRANSIENT_OBJECT
        return state.javacard.transient_events_.get(
            reference.allocation_id, JCSystem.NOT_A_TRANSIENT_OBJECT
        )

    @staticmethod
    def getAssignedChannel(state):
        return state.javacard.channel_

    @staticmethod
    def getPreviousContextAID(state):
        from archinfo.arch_soot import SootNullConstant

        return state.javacard.previous_aid_ or SootNullConstant()

    @staticmethod
    def getAppletShareableInterfaceObject(state, server, parameter):
        from archinfo.arch_soot import SootNullConstant

        card = state.javacard
        aid = byteValues(state, AID._value(state, server), "server AID")
        receiver = card.registrations_.get(aid)
        if receiver is None:
            return SootNullConstant()
        key = methodFor(state.cap_heap.schema_, receiver, 5, (AID.class_name_, "byte"), SHAREABLE)
        if key is None:
            return SootNullConstant()
        return ShareableRequest(receiver, key, JCSystem.getAID(state), parameter)

    @staticmethod
    def getAID(state):
        from archinfo.arch_soot import SootNullConstant

        return state.javacard.current_aid_ or SootNullConstant()

    @staticmethod
    def lookupAID(state, array, offset, length):
        from archinfo.arch_soot import SootNullConstant

        start = integer(state, offset, "AID offset")
        count = integer(state, length, "AID length")
        value = byteValues(state, readByteSlice(state, array, start, count), "AID lookup")
        return state.javacard.registered_aids_.get(value, SootNullConstant())

    @staticmethod
    def isAppletActive(state, reference):
        state.cap_heap.validateReference(reference, AID.class_name_, nullable=False)
        if not state.javacard.active_:
            return 0
        from angr import claripy

        active = {aid for aid in state.javacard.channels_.values() if aid is not None}
        matches = [
            AID.equalsObject(state, reference, state.javacard.registered_aids_[aid])
            for aid in active
        ]
        return claripy.If(
            claripy.Or(*(match != 0 for match in matches)), claripy.BVV(1, 32), claripy.BVV(0, 32)
        )
