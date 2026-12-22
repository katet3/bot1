from typing import ClassVar

from .card_runtime_exception import CardRuntimeException


class SystemException(CardRuntimeException):
    class_name_ = "javacard.framework.SystemException"
    code_ = "system_exception"
    ILLEGAL_VALUE = 1
    NO_TRANSIENT_SPACE = 2
    ILLEGAL_TRANSIENT = 3
    ILLEGAL_AID = 4
    NO_RESOURCE = 5
    ILLEGAL_USE = 6
    reasons_: ClassVar[dict[int, tuple[str, str]]] = {
        ILLEGAL_VALUE: ("system_illegal_value", "ILLEGAL_VALUE"),
        NO_TRANSIENT_SPACE: ("system_no_transient_space", "NO_TRANSIENT_SPACE"),
        ILLEGAL_TRANSIENT: ("system_illegal_transient", "ILLEGAL_TRANSIENT"),
        ILLEGAL_AID: ("applet_aid", "ILLEGAL_AID"),
        NO_RESOURCE: ("system_no_resource", "NO_RESOURCE"),
        ILLEGAL_USE: ("system_illegal_use", "ILLEGAL_USE"),
    }
