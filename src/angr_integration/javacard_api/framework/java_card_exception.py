from typing import ClassVar

from ...errors import HeapError
from ..values import integer


class JavaCardException(HeapError):
    """Причина исключения Java Card и состояние его экземпляра в памяти апплета."""

    class_name_: ClassVar[str]
    code_: ClassVar[str]
    reasons_: ClassVar[dict[int, tuple[str, str]]] = {}

    def __init__(self, reason):
        self.reason_ = reason
        code, name = self.code_, str(reason)
        if isinstance(reason, int):
            code, name = self.reasons_.get(reason, (code, name))
        super().__init__(code, f"{self.class_name_}.{name}")

    @staticmethod
    def initialize(state, receiver, reason):
        state.javacard.exception_reasons_[receiver.allocation_id] = state.cap_heap.normalize(
            reason, "short"
        )

    @staticmethod
    def getReason(state, receiver):
        try:
            return state.javacard.exception_reasons_[receiver.allocation_id]
        except KeyError as error:
            raise HeapError("api_object", "Uninitialized Java Card exception") from error

    @staticmethod
    def setReason(state, receiver, reason):
        JavaCardException.getReason(state, receiver)
        JavaCardException.initialize(state, receiver, reason)

    @classmethod
    def throwIt(cls, state, reason):
        value = state.cap_heap.normalize(reason, "short")
        raise cls(value if value.symbolic else integer(state, value, "exception reason"))
