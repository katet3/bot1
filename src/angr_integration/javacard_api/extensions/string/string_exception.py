from ...framework import CardRuntimeException


class StringException(CardRuntimeException):
    class_name_ = "javacardx.framework.string.StringException"
    code_ = "string_exception"
    UNSUPPORTED_ENCODING = 1
    ILLEGAL_NUMBER_FORMAT = 2
    INVALID_BYTE_SEQUENCE = 3
    reasons_ = {
        UNSUPPORTED_ENCODING: ("string_encoding", "UNSUPPORTED_ENCODING"),
        ILLEGAL_NUMBER_FORMAT: ("string_number", "ILLEGAL_NUMBER_FORMAT"),
        INVALID_BYTE_SEQUENCE: ("string_bytes", "INVALID_BYTE_SEQUENCE"),
    }
