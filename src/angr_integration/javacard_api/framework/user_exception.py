from .card_exception import CardException


class UserException(CardException):
    class_name_ = "javacard.framework.UserException"
    code_ = "user_exception"

    @staticmethod
    def initialize(state, receiver, reason=0):
        CardException.initialize(state, receiver, reason)
