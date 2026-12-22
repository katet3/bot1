from typing import ClassVar

from .card_runtime_exception import CardRuntimeException


class PINException(CardRuntimeException):
    class_name_ = "javacard.framework.PINException"
    code_ = "pin_exception"
    ILLEGAL_VALUE = 1
    reasons_: ClassVar[dict[int, tuple[str, str]]] = {
        ILLEGAL_VALUE: ("pin_illegal_value", "ILLEGAL_VALUE")
    }
