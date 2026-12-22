from typing import ClassVar

from .card_runtime_exception import CardRuntimeException


class TransactionException(CardRuntimeException):
    class_name_ = "javacard.framework.TransactionException"
    code_ = "transaction_exception"
    IN_PROGRESS = 1
    NOT_IN_PROGRESS = 2
    BUFFER_FULL = 3
    INTERNAL_FAILURE = 4
    reasons_: ClassVar[dict[int, tuple[str, str]]] = {
        IN_PROGRESS: ("transaction_in_progress", "IN_PROGRESS"),
        NOT_IN_PROGRESS: ("transaction_not_in_progress", "NOT_IN_PROGRESS"),
        BUFFER_FULL: ("transaction_buffer_full", "BUFFER_FULL"),
        INTERNAL_FAILURE: ("transaction_internal_failure", "INTERNAL_FAILURE"),
    }
