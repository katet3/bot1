from .java_card_exception import JavaCardException


class CardException(JavaCardException):
    class_name_ = "javacard.framework.CardException"
    code_ = "card_exception"
