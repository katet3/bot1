from src.pysoot_adapter import ClassMetadata

from .crypto_profile import (
    INPUT_RANGE,
    SECURITY_PACKAGE,
    _interface,
    _keyImplementation,
)
from .model import ClassBindings
from .security import (
    Key,
    KeyPair,
    PrivateKey,
    PublicKey,
    RSAPrivateCrtKey,
    RSAPrivateKey,
    RSAPublicKey,
)
from .signature_profile import SignatureTestAPI


class RSATestAPI(SignatureTestAPI):
    """Профиль Java Card 3.0.4 для обычных и CRT-ключей RSA."""

    name_ = "rsa-test-jc304-subset-v1"
    classes_ = (
        *SignatureTestAPI.classes_,
        _interface(PrivateKey, Key.class_name_),
        _interface(PublicKey, Key.class_name_),
        _interface(RSAPublicKey, PublicKey.class_name_),
        _interface(RSAPrivateKey, PrivateKey.class_name_),
        _interface(RSAPrivateCrtKey, PrivateKey.class_name_),
        _keyImplementation(RSAPublicKey),
        _keyImplementation(RSAPrivateKey),
        _keyImplementation(RSAPrivateCrtKey),
        ClassMetadata(KeyPair.class_name_, "java.lang.Object", attrs=("PUBLIC", "FINAL")),
    )

    def __init__(self):
        super().__init__()
        self._bindKeyInterface(2, PrivateKey)
        self._bindKeyInterface(3, PublicKey)
        self.receiver_types_[PublicKey.class_name_] = RSAPublicKey.implementation_name_
        for cls in (RSAPublicKey, RSAPrivateKey, RSAPrivateCrtKey):
            self.receiver_types_[cls.class_name_] = cls.implementation_name_
        for token, cls in ((8, RSAPrivateKey), (9, RSAPublicKey)):
            methods = self._bindKeyInterface(token, cls)
            methods.interface(4, cls.getExponent, ("byte[]", "short"), "short")
            methods.interface(5, cls.getModulus, ("byte[]", "short"), "short")
            methods.interface(6, cls.setExponent, INPUT_RANGE)
            methods.interface(7, cls.setModulus, INPUT_RANGE)
        self._bindCrtKey()
        self._bindPair()

    def _bindCrtKey(self):
        methods = self._bindKeyInterface(7, RSAPrivateCrtKey)
        cls = RSAPrivateCrtKey
        for token, getter in enumerate(
            (cls.getDP1, cls.getDQ1, cls.getP, cls.getPQ, cls.getQ), start=4
        ):
            methods.interface(token, getter, ("byte[]", "short"), "short")
        for token, setter in enumerate(
            (cls.setDP1, cls.setDQ1, cls.setP, cls.setPQ, cls.setQ), start=9
        ):
            methods.interface(token, setter, INPUT_RANGE)

    def _bindPair(self):
        self.receiver_types_[KeyPair.class_name_] = KeyPair.class_name_
        methods = ClassBindings(self, SECURITY_PACKAGE, 16, KeyPair)
        methods.constructor(0, ("byte", "short"))
        methods.constructor(
            1, (PublicKey.class_name_, PrivateKey.class_name_), handler=KeyPair.initializeWithKeys
        )
        methods.virtual(1, KeyPair.genKeyPair)
        methods.virtual(2, KeyPair.getPrivate, returns=PrivateKey.class_name_)
        methods.virtual(3, KeyPair.getPublic, returns=PublicKey.class_name_)

    def acceptsReceiver(self, model, actual, schema):
        if model.owner == Key.class_name_ and actual == RSAPublicKey.implementation_name_:
            return True
        if model.owner in (Key.class_name_, PrivateKey.class_name_) and actual in (
            RSAPrivateKey.implementation_name_,
            RSAPrivateCrtKey.implementation_name_,
        ):
            return True
        return super().acceptsReceiver(model, actual, schema)
