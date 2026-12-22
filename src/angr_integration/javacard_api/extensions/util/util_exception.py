from ...framework import CardRuntimeException


class UtilException(CardRuntimeException):
    class_name_ = "javacardx.framework.util.UtilException"
    code_ = "util_exception"
    ILLEGAL_VALUE = 1
    TYPE_MISMATCHED = 2
    reasons_ = {
        ILLEGAL_VALUE: ("util_value", "ILLEGAL_VALUE"),
        TYPE_MISMATCHED: ("util_type", "TYPE_MISMATCHED"),
    }
