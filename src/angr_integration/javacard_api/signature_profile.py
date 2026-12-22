from .crypto_profile import (
    INPUT_OUTPUT,
    INPUT_RANGE,
    SECURITY_PACKAGE,
    CryptoTestAPI,
    _interface,
    _keyImplementation,
    _service,
)
from .model import ClassBindings
from .security import (
    Checksum,
    HMACKey,
    InitializedMessageDigest,
    Key,
    MessageDigest,
    SecretKey,
    Signature,
)

TWO_RANGES = INPUT_RANGE + INPUT_RANGE


class SignatureTestAPI(CryptoTestAPI):
    """Профиль Java Card 3.0.4 для MAC, CRC и продолжения хеширования."""

    name_ = "signature-test-jc304-subset-v1"
    classes_ = (
        *CryptoTestAPI.classes_,
        _interface(HMACKey, SecretKey.class_name_),
        _keyImplementation(HMACKey),
        *_service(Signature),
        *_service(Checksum),
        *_service(InitializedMessageDigest, MessageDigest.class_name_),
    )

    def __init__(self):
        super().__init__()
        for cls in (HMACKey, Signature, Checksum, InitializedMessageDigest):
            self.receiver_types_[cls.class_name_] = cls.implementation_name_
        key = self._bindKeyInterface(23, HMACKey)
        key.interface(4, HMACKey.setKey, INPUT_RANGE)
        key.interface(5, HMACKey.getKey, ("byte[]", "short"), "byte")
        self._bindSignature()
        self._bindChecksum()
        self._bindInitializedDigest()

    def acceptsReceiver(self, model, actual, schema):
        if (
            model.owner in (Key.class_name_, SecretKey.class_name_)
            and actual == HMACKey.implementation_name_
        ):
            return True
        if (
            model.owner == MessageDigest.class_name_
            and actual == InitializedMessageDigest.implementation_name_
        ):
            return True
        return super().acceptsReceiver(model, actual, schema)

    def _bindSignature(self):
        methods = ClassBindings(self, SECURITY_PACKAGE, 15, Signature)
        methods.static(0, Signature.getInstance, ("byte", "boolean"), Signature.class_name_)
        methods.static(
            2,
            Signature.getInstanceWithParameters,
            ("byte", "byte", "byte", "boolean"),
            Signature.class_name_,
            name="getInstance",
        )
        methods.virtual(1, Signature.getAlgorithm, returns="byte")
        methods.virtual(2, Signature.getLength, returns="short")
        methods.virtual(3, Signature.init, (Key.class_name_, "byte"))
        methods.virtual(4, Signature.init, (Key.class_name_, "byte", *INPUT_RANGE))
        methods.virtual(5, Signature.sign, INPUT_OUTPUT, "short")
        methods.virtual(6, Signature.update, INPUT_RANGE)
        methods.virtual(7, Signature.verify, TWO_RANGES, "boolean")
        methods.virtual(8, Signature.setInitialDigest, TWO_RANGES)
        methods.virtual(9, Signature.signPreComputedHash, INPUT_OUTPUT, "short")

    def _bindChecksum(self):
        methods = ClassBindings(self, SECURITY_PACKAGE, 21, Checksum)
        methods.static(0, Checksum.getInstance, ("byte", "boolean"), Checksum.class_name_)
        methods.virtual(1, Checksum.init, INPUT_RANGE)
        methods.virtual(2, Checksum.getAlgorithm, returns="byte")
        methods.virtual(3, Checksum.doFinal, INPUT_OUTPUT, "short")
        methods.virtual(4, Checksum.update, INPUT_RANGE)

    def _bindInitializedDigest(self):
        factory = ClassBindings(self, SECURITY_PACKAGE, 11, MessageDigest)
        factory.static(
            2,
            MessageDigest.getInitializedMessageDigestInstance,
            ("byte", "boolean"),
            InitializedMessageDigest.class_name_,
        )
        methods = ClassBindings(self, SECURITY_PACKAGE, 26, InitializedMessageDigest)
        self._bindDigestMethods(methods)
        methods.virtual(6, InitializedMessageDigest.setInitialDigest, TWO_RANGES)
