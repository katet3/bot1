from typing import ClassVar

from .card_runtime_exception import CardRuntimeException


class APDUException(CardRuntimeException):
    class_name_ = "javacard.framework.APDUException"
    code_ = "apdu_exception"
    ILLEGAL_USE = 1
    BUFFER_BOUNDS = 2
    BAD_LENGTH = 3
    IO_ERROR = 4
    NO_T0_GETRESPONSE = 0xAA
    T1_IFD_ABORT = 0xAB
    NO_T0_REISSUE = 0xAC
    reasons_: ClassVar[dict[int, tuple[str, str]]] = {
        ILLEGAL_USE: ("apdu_illegal_use", "ILLEGAL_USE"),
        BUFFER_BOUNDS: ("apdu_buffer_bounds", "BUFFER_BOUNDS"),
        BAD_LENGTH: ("apdu_bad_length", "BAD_LENGTH"),
        IO_ERROR: ("apdu_io_error", "IO_ERROR"),
        NO_T0_GETRESPONSE: ("apdu_no_response", "NO_T0_GETRESPONSE"),
        T1_IFD_ABORT: ("apdu_abort", "T1_IFD_ABORT"),
        NO_T0_REISSUE: ("apdu_no_reissue", "NO_T0_REISSUE"),
    }
