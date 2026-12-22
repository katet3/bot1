from src.pysoot_adapter import ClassMetadata

from .framework import (
    APDUException,
    CardException,
    CardRuntimeException,
    ISOException,
    PINException,
    SystemException,
    TransactionException,
    UserException,
)
from .model import ClassBindings, JavaCardAPI
from .security import CryptoException

RUNTIME_EXCEPTIONS = (
    (7, ISOException),
    (11, PINException),
    (12, APDUException),
    (13, SystemException),
    (14, TransactionException),
)
CRYPTO_EXCEPTION = ClassMetadata(
    CryptoException.class_name_, CardRuntimeException.class_name_, attrs=("PUBLIC",)
)
FRAMEWORK_EXCEPTIONS = (
    ClassMetadata(CardException.class_name_, "java.lang.Exception", attrs=("PUBLIC",)),
    ClassMetadata(
        CardRuntimeException.class_name_, "java.lang.RuntimeException", attrs=("PUBLIC",)
    ),
    ClassMetadata(UserException.class_name_, CardException.class_name_, attrs=("PUBLIC",)),
    *(
        ClassMetadata(cls.class_name_, CardRuntimeException.class_name_, attrs=("PUBLIC",))
        for _, cls in RUNTIME_EXCEPTIONS
    ),
)


class ExceptionAPI(JavaCardAPI):
    """Привязки конструкторов, throwIt и доступа к коду причины."""

    def __init__(self):
        super().__init__()
        self.exception_owners_ = set()

    def acceptsReceiver(self, model, actual, schema):
        if model.owner in self.exception_owners_:
            return schema.assignable(actual, model.owner)
        return super().acceptsReceiver(model, actual, schema)

    def bindFrameworkExceptions(self, package):
        for token, cls in (
            (4, CardException),
            (5, CardRuntimeException),
            *RUNTIME_EXCEPTIONS,
            (15, UserException),
        ):
            self._bindException(package, token, cls)

    def _bindException(self, package, token, cls):
        self.exception_owners_.add(cls.class_name_)
        methods = ClassBindings(self, package, token, cls)
        if cls is UserException:
            methods.constructor(0)
            methods.constructor(1, ("short",))
            methods.static(2, cls.throwIt, ("short",))
        else:
            methods.constructor(0, ("short",))
            if cls is not ISOException:
                methods.static(1, cls.throwIt, ("short",))
        methods.virtual(1, cls.getReason, returns="short")
        methods.virtual(2, cls.setReason, ("short",))
