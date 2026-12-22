from .java_card_exception import JavaCardException


class CardRuntimeException(JavaCardException):
    class_name_ = "javacard.framework.CardRuntimeException"
    code_ = "card_runtime_exception"
