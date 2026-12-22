from .card_runtime_exception import CardRuntimeException


class ISOException(CardRuntimeException):
    class_name_ = "javacard.framework.ISOException"
    code_ = "iso_exception"

    @staticmethod
    def throwIt(state, status):
        raise ISOExit(state.cap_heap.normalize(status, "short")[15:0])


class ISOExit(ISOException):
    """Сохраняет статус throwIt до перехвата или выхода из команды."""

    def __init__(self, status):
        self.status = status
        super().__init__(status)
