from src.pysoot_adapter import ClassMetadata

from .exception_profile import CRYPTO_EXCEPTION, FRAMEWORK_EXCEPTIONS, ExceptionAPI
from .framework import (
    AID,
    APDU,
    PIN,
    Applet,
    JCSystem,
    OwnerPIN,
    Util,
)
from .framework_bindings import (
    ARRAY_RANGES,
    BYTE_RANGE,
    FRAMEWORK_CLASSES,
    bindFramework,
    bindSystem,
)
from .java_lang import JAVA_EXCEPTIONS
from .model import ClassBindings
from .security import CryptoException


class FrameworkAPI(ExceptionAPI):
    """Модели классов Framework с общей таблицей токенов для версий 1.3, 1.5 и 1.6."""

    version_: str
    classes_ = (
        *FRAMEWORK_CLASSES,
        ClassMetadata(AID.class_name_, "java.lang.Object", attrs=("PUBLIC", "FINAL")),
        *FRAMEWORK_EXCEPTIONS,
        *JAVA_EXCEPTIONS,
        CRYPTO_EXCEPTION,
        ClassMetadata(PIN.class_name_, "java.lang.Object", attrs=("PUBLIC", "INTERFACE")),
        ClassMetadata(OwnerPIN.class_name_, "java.lang.Object", (PIN.class_name_,), ("PUBLIC",)),
    )

    def __init__(self):
        super().__init__()
        self.package_ = f"a0000000620101@{self.version_}"
        self.receiver_types_[PIN.class_name_] = OwnerPIN.class_name_
        self.receiver_types_[OwnerPIN.class_name_] = OwnerPIN.class_name_
        bindFramework(self, self.version_)
        bindSystem(self, self.version_)
        self.receiver_types_[AID.class_name_] = AID.class_name_
        self.bindFrameworkExceptions(self.package_)
        if self.version_ != "1.6":
            self._bindException(f"a0000000620102@{self.version_}", 12, CryptoException)
        self._bindAID()
        self._bindApplet()
        self._bindAPDU()
        self._bindPIN()
        self._bindOwnerPIN()
        self._bindJCSystem()
        self._bindUtil()

    def _bindAID(self):
        methods = ClassBindings(self, self.package_, 6, AID)
        methods.constructor(0, BYTE_RANGE)
        methods.virtual(0, AID.equalsObject, ("java.lang.Object",), "boolean", name="equals")
        methods.virtual(1, AID.ridEquals, (AID.class_name_,), "boolean", name="RIDEquals")
        methods.virtual(2, AID.equals, BYTE_RANGE, "boolean")
        methods.virtual(3, AID.getBytes, ("byte[]", "short"), "byte")
        methods.virtual(4, AID.partialEquals, BYTE_RANGE, "boolean")
        methods.virtual(5, AID.getPartialBytes, ("short", *BYTE_RANGE), "byte")

    def _bindPIN(self):
        methods = ClassBindings(self, self.package_, 1, PIN)
        methods.interface(0, PIN.check, BYTE_RANGE, "boolean")
        methods.interface(1, PIN.getTriesRemaining, returns="byte")
        methods.interface(2, PIN.isValidated, returns="boolean")
        methods.interface(3, PIN.reset)

    def _bindOwnerPIN(self):
        methods = ClassBindings(self, self.package_, 9, OwnerPIN)
        methods.constructor(0, ("byte", "byte"))
        methods.virtual(1, OwnerPIN.check, BYTE_RANGE, "boolean")
        methods.virtual(2, OwnerPIN.getTriesRemaining, returns="byte")
        methods.virtual(3, OwnerPIN.getValidatedFlag, returns="boolean")
        methods.virtual(4, OwnerPIN.isValidated, returns="boolean")
        methods.virtual(5, OwnerPIN.reset)
        methods.virtual(6, OwnerPIN.resetAndUnblock)
        methods.virtual(7, OwnerPIN.setValidatedFlag, ("boolean",))
        methods.virtual(8, OwnerPIN.update, BYTE_RANGE)

    def _bindApplet(self):
        methods = ClassBindings(self, self.package_, 3, Applet)
        methods.virtual(1, Applet.registerDefault, name="register")

    def _bindAPDU(self):
        methods = ClassBindings(self, self.package_, 10, APDU)
        methods.static(4, APDU.getCurrentAPDU, returns=APDU.class_name_)
        methods.static(5, APDU.getCurrentAPDUBuffer, returns="byte[]")
        methods.virtual(3, APDU.receiveBytes, ("short",), "short")
        methods.virtual(4, APDU.sendBytes, ("short", "short"))
        methods.virtual(5, APDU.sendBytesLong, ("byte[]", "short", "short"))
        methods.virtual(7, APDU.setOutgoing, returns="short")
        methods.virtual(9, APDU.setOutgoingLength, ("short",))
        methods.virtual(11, APDU.getCurrentState, returns="byte")
        methods.virtual(15, APDU.getIncomingLength, returns="short")
        methods.virtual(16, APDU.getOffsetCdata, returns="short")

    def _bindUtil(self):
        methods = ClassBindings(self, self.package_, 16, Util)
        methods.static(0, Util.arrayCompare, ARRAY_RANGES, "byte")
        methods.static(2, Util.arrayCopyNonAtomic, ARRAY_RANGES, "short")
        methods.static(3, Util.arrayFillNonAtomic, ("byte[]", "short", "short", "byte"), "short")
        methods.static(4, Util.getShort, ("byte[]", "short"), "short")
        methods.static(5, Util.makeShort, ("byte", "byte"), "short")
        methods.static(6, Util.setShort, ("byte[]", "short", "short"), "short")

    def _bindJCSystem(self):
        methods = ClassBindings(self, self.package_, 8, JCSystem)
        methods.static(0, JCSystem.abortTransaction)
        methods.static(3, JCSystem.getAID, returns=AID.class_name_)
        methods.static(7, JCSystem.getTransactionDepth, returns="byte")
        methods.static(10, JCSystem.isTransient, ("java.lang.Object",), "byte")
        methods.static(11, JCSystem.lookupAID, BYTE_RANGE, AID.class_name_)
        methods.static(12, JCSystem.makeTransientBooleanArray, ("short", "byte"), "boolean[]")
        methods.static(13, JCSystem.makeTransientByteArray, ("short", "byte"), "byte[]")
        methods.static(
            14, JCSystem.makeTransientObjectArray, ("short", "byte"), "java.lang.Object[]"
        )
        methods.static(15, JCSystem.makeTransientShortArray, ("short", "byte"), "short[]")
        methods.static(17, JCSystem.isObjectDeletionSupported, returns="boolean")
        methods.static(19, JCSystem.getAssignedChannel, returns="byte")
        methods.static(20, JCSystem.isAppletActive, (AID.class_name_,), "boolean")
