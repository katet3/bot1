from typing import ClassVar

from ..framework.card_runtime_exception import CardRuntimeException


class CryptoException(CardRuntimeException):
    class_name_ = "javacard.security.CryptoException"
    code_ = "crypto_exception"
    ILLEGAL_VALUE = 1
    UNINITIALIZED_KEY = 2
    NO_SUCH_ALGORITHM = 3
    INVALID_INIT = 4
    ILLEGAL_USE = 5
    reasons_: ClassVar[dict[int, tuple[str, str]]] = {
        ILLEGAL_VALUE: ("crypto_illegal_value", "ILLEGAL_VALUE"),
        UNINITIALIZED_KEY: ("crypto_uninitialized_key", "UNINITIALIZED_KEY"),
        NO_SUCH_ALGORITHM: ("crypto_no_such_algorithm", "NO_SUCH_ALGORITHM"),
        INVALID_INIT: ("crypto_invalid_init", "INVALID_INIT"),
        ILLEGAL_USE: ("crypto_illegal_use", "ILLEGAL_USE"),
    }
