from ...errors import HeapError
from ..values import byteValues, integer, readByteSlice
from .aid import AID
from .iso_exception import ISOException
from .system_exception import SystemException


class Applet:
    class_name_ = "javacard.framework.Applet"

    @staticmethod
    def install(state, array, offset, length):
        ISOException.throwIt(state, 0x6A81)

    @staticmethod
    def initialize(state, receiver):
        if not state.javacard.installing_:
            raise HeapError(
                "applet_lifecycle", "Applet construction requires an installation context"
            )
        state.javacard.constructed_ |= {receiver.allocation_id}

    @staticmethod
    def registerDefault(state, receiver):
        Applet._register(state, receiver, state.javacard.install_aid_)

    @staticmethod
    def register(state, receiver, array, offset, length):
        start_index, count = (
            integer(state, offset, "AID offset"),
            integer(state, length, "AID length"),
        )
        if not 5 <= count <= 16:
            raise SystemException(SystemException.ILLEGAL_VALUE)
        aid = byteValues(state, readByteSlice(state, array, start_index, count), "registration AID")
        Applet._register(state, receiver, aid)

    @staticmethod
    def _register(state, receiver, aid):
        card = state.javacard
        if (
            not card.installing_
            or receiver.allocation_id not in card.constructed_
            or not aid
            or not 5 <= len(aid) <= 16
            or aid in card.registrations_
            or card.install_registered_ is not None
        ):
            raise SystemException(SystemException.ILLEGAL_AID)
        if AID.class_name_ in state.cap_heap.schema_.classes_:
            card.registered_aids_[aid] = AID.registered(state, aid)
        card.install_registered_ = aid
        card.setOwner(aid)
        card.registrations_[aid] = receiver

    @staticmethod
    def selectingApplet(state, receiver):
        card = state.javacard
        return int(
            card.selecting_
            and receiver == card.registrations_.get(card.channels_.get(card.channel_))
        )

    @staticmethod
    def reSelectingApplet(state):
        return int(state.javacard.reselecting_)

    @staticmethod
    def select(state, receiver):
        return 1

    @staticmethod
    def deselect(state, receiver):
        return None

    @staticmethod
    def getShareableInterfaceObject(state, receiver, client, parameter):
        from archinfo.arch_soot import SootNullConstant

        return SootNullConstant()
