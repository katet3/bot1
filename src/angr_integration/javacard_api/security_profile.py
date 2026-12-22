from src.pysoot_adapter import ClassMetadata

from .crypto import Cipher
from .crypto_profile import (
    CRYPTO_PACKAGE,
    INPUT_RANGE,
    SECURITY_PACKAGE,
    _interface,
    _keyImplementation,
)
from .model import ClassBindings, JavaCardAPI
from .security import (
    Checksum,
    DSAKey,
    DSAPrivateKey,
    DSAPublicKey,
    InitializedMessageDigest,
    Key,
    KeyAgreement,
    KoreanSEEDKey,
    MessageDigest,
    PrivateKey,
    PublicKey,
    RandomData,
    SecretKey,
    Signature,
)


def _initializeService(state, receiver):
    state.cap_heap.validateReference(receiver, nullable=False)


class SecurityAPI(JavaCardAPI):
    """Привязки дополнительных типов ключей и виртуальных методов в профиле auto."""

    classes_ = (
        _interface(DSAKey),
        _interface(DSAPublicKey, PublicKey.class_name_, DSAKey.class_name_),
        _interface(DSAPrivateKey, PrivateKey.class_name_, DSAKey.class_name_),
        _interface(KoreanSEEDKey, SecretKey.class_name_),
        _keyImplementation(DSAPrivateKey),
        _keyImplementation(DSAPublicKey),
        _keyImplementation(KoreanSEEDKey),
        ClassMetadata(
            "javacard.security.SignatureMessageRecovery",
            "java.lang.Object",
            attrs=("PUBLIC", "INTERFACE", "ABSTRACT"),
        ),
    )

    def __init__(self):
        super().__init__()
        self._bindDomain(ClassBindings(self, SECURITY_PACKAGE, 1, DSAKey), DSAKey, 0)
        for token, kind, getter, setter in (
            (5, DSAPrivateKey, DSAPrivateKey.getX, DSAPrivateKey.setX),
            (6, DSAPublicKey, DSAPublicKey.getY, DSAPublicKey.setY),
        ):
            methods = self._bindKey(token, kind)
            self._bindDomain(methods, kind, 4)
            methods.interface(10, getter, ("byte[]", "short"), "short")
            methods.interface(11, setter, INPUT_RANGE)
        seed = self._bindKey(24, KoreanSEEDKey)
        seed.interface(4, KoreanSEEDKey.setKey, ("byte[]", "short"))
        seed.interface(5, KoreanSEEDKey.getKey, ("byte[]", "short"), "byte")
        for token, kind in (
            (11, MessageDigest),
            (14, RandomData),
            (15, Signature),
            (21, Checksum),
            (22, KeyAgreement),
            (26, InitializedMessageDigest),
        ):
            ClassBindings(self, SECURITY_PACKAGE, token, kind).constructor(
                0 if token == 26 else 1, handler=_initializeService
            )
        ClassBindings(self, CRYPTO_PACKAGE, 1, Cipher).constructor(1, handler=_initializeService)
        self._bindRecoveryInterface()

    def acceptsReceiver(self, model, actual, schema):
        return schema.assignable(actual, model.owner)

    def _bindKey(self, token, kind):
        methods = ClassBindings(self, SECURITY_PACKAGE, token, kind)
        methods.interface(0, kind.clearKey)
        methods.interface(1, kind.getSize, returns="short")
        methods.interface(2, kind.getType, returns="byte")
        methods.interface(3, kind.isInitialized, returns="boolean")
        return methods

    @staticmethod
    def _bindDomain(methods, kind, start):
        for token, getter in enumerate((kind.getG, kind.getP, kind.getQ), start):
            methods.interface(token, getter, ("byte[]", "short"), "short")
        for token, setter in enumerate((kind.setG, kind.setP, kind.setQ), start + 3):
            methods.interface(token, setter, INPUT_RANGE)

    def _bindRecoveryInterface(self):
        for token, (name, parameters, returns) in enumerate(
            (
                ("init", (Key.class_name_, "byte"), "void"),
                ("beginVerify", INPUT_RANGE, "short"),
                ("sign", (*INPUT_RANGE, "byte[]", "short", "short[]", "short"), "short"),
                ("verify", INPUT_RANGE, "boolean"),
                ("getAlgorithm", (), "byte"),
                ("getLength", (), "short"),
                ("update", INPUT_RANGE, "void"),
            )
        ):
            self.bind(
                SECURITY_PACKAGE,
                (25, 1, token),
                "javacard.security.SignatureMessageRecovery",
                name,
                parameters,
                returns,
                None,
            )
