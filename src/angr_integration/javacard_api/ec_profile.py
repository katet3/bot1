from src.pysoot_adapter import ClassMetadata

from .crypto_profile import (
    INPUT_OUTPUT,
    INPUT_RANGE,
    SECURITY_PACKAGE,
    _interface,
    _keyImplementation,
    _service,
)
from .model import ClassBindings
from .rsa_profile import RSATestAPI
from .security import (
    DSAPrivateKey,
    DSAPublicKey,
    ECKey,
    ECPrivateKey,
    ECPublicKey,
    KeyAgreement,
    KoreanSEEDKey,
    PrivateKey,
    PublicKey,
)

OUTPUT_RANGE = ("byte[]", "short")


class JavaCard15API(RSATestAPI):
    """Профиль Java Card 3.0.4 для ключей EC FP, подписей ECDSA и согласования ECDH."""

    name_ = "javacard-1.5"
    classes_ = (
        *RSATestAPI.classes_,
        ClassMetadata(ECKey.class_name_, "java.lang.Object", attrs=("PUBLIC", "INTERFACE")),
        _interface(ECPrivateKey, PrivateKey.class_name_, ECKey.class_name_),
        _interface(ECPublicKey, PublicKey.class_name_, ECKey.class_name_),
        _keyImplementation(ECPrivateKey),
        _keyImplementation(ECPublicKey),
        *_service(KeyAgreement),
    )

    def __init__(self):
        super().__init__()
        domain = ClassBindings(self, SECURITY_PACKAGE, 17, ECKey)
        self._bindDomain(domain, ECKey, 0)
        for token, cls, setter, getter in (
            (18, ECPrivateKey, ECPrivateKey.setS, ECPrivateKey.getS),
            (19, ECPublicKey, ECPublicKey.setW, ECPublicKey.getW),
        ):
            self.receiver_types_[cls.class_name_] = cls.implementation_name_
            methods = self._bindKeyInterface(token, cls)
            self._bindDomain(methods, cls, 4)
            methods.interface(18, setter, INPUT_RANGE)
            methods.interface(19, getter, OUTPUT_RANGE, "short")
        self._bindAgreement()

    @staticmethod
    def _bindDomain(methods, cls, start):
        methods.interface(start, cls.setFieldFP, INPUT_RANGE)
        methods.interface(start + 1, cls.setFieldF2M, ("short",))
        methods.interface(start + 2, cls.setFieldF2M, ("short", "short", "short"))
        for token, setter in enumerate((cls.setA, cls.setB, cls.setG, cls.setR), start + 3):
            methods.interface(token, setter, INPUT_RANGE)
        methods.interface(start + 7, cls.setK, ("short",))
        getters = (cls.getField, cls.getA, cls.getB, cls.getG, cls.getR)
        for token, getter in enumerate(getters, start + 8):
            methods.interface(token, getter, OUTPUT_RANGE, "short")
        methods.interface(start + 13, cls.getK, returns="short")

    def _bindAgreement(self):
        self.receiver_types_[KeyAgreement.class_name_] = KeyAgreement.implementation_name_
        methods = ClassBindings(self, SECURITY_PACKAGE, 22, KeyAgreement)
        methods.static(0, KeyAgreement.getInstance, ("byte", "boolean"), KeyAgreement.class_name_)
        methods.virtual(1, KeyAgreement.init, (PrivateKey.class_name_,))
        methods.virtual(2, KeyAgreement.getAlgorithm, returns="byte")
        methods.virtual(3, KeyAgreement.generateSecret, INPUT_OUTPUT, "short")

    def acceptsReceiver(self, model, actual, schema):
        if actual in (
            ECPrivateKey.implementation_name_,
            ECPublicKey.implementation_name_,
            DSAPrivateKey.implementation_name_,
            DSAPublicKey.implementation_name_,
            KoreanSEEDKey.implementation_name_,
        ):
            return schema.assignable(actual, model.owner)
        return super().acceptsReceiver(model, actual, schema)


class ECTestAPI(JavaCard15API):
    name_ = "ec-test-jc304-subset-v1"
