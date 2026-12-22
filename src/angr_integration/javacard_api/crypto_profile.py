from src.pysoot_adapter import ClassMetadata

from .crypto import Cipher
from .framework_profile import FrameworkAPI
from .model import ClassBindings
from .security import (
    AESKey,
    DESKey,
    Key,
    KeyBuilder,
    MessageDigest,
    RandomData,
    SecretKey,
)

SECURITY_PACKAGE = "a0000000620102@1.5"
CRYPTO_PACKAGE = "a0000000620201@1.5"
INPUT_RANGE = ("byte[]", "short", "short")
INPUT_OUTPUT = (*INPUT_RANGE, "byte[]", "short")


def _interface(implementation, *parents):
    return ClassMetadata(
        implementation.class_name_, "java.lang.Object", parents, ("PUBLIC", "INTERFACE")
    )


def _keyImplementation(key):
    return ClassMetadata(
        key.implementation_name_, "java.lang.Object", (key.class_name_,), ("FINAL",)
    )


def _service(implementation, parent="java.lang.Object"):
    return (
        ClassMetadata(implementation.class_name_, parent, attrs=("PUBLIC", "ABSTRACT")),
        ClassMetadata(
            implementation.implementation_name_, implementation.class_name_, attrs=("FINAL",)
        ),
    )


DES_CLASSES = (
    _interface(Key),
    _interface(SecretKey, Key.class_name_),
    _interface(DESKey, SecretKey.class_name_),
    _keyImplementation(DESKey),
    *_service(Cipher),
)


def bindBaseCrypto(profile):
    profile.receiver_types_[DESKey.class_name_] = DESKey.implementation_name_
    profile.receiver_types_[Cipher.class_name_] = Cipher.implementation_name_
    builder = ClassBindings(profile, SECURITY_PACKAGE, 13, KeyBuilder)
    builder.static(0, KeyBuilder.buildKey, ("byte", "short", "boolean"), Key.class_name_)
    des = ClassBindings(profile, SECURITY_PACKAGE, 10, DESKey)
    des.interface(5, DESKey.setKey, ("byte[]", "short"))
    cipher = ClassBindings(profile, CRYPTO_PACKAGE, 1, Cipher)
    cipher.static(0, Cipher.getInstance, ("byte", "boolean"), Cipher.class_name_)
    cipher.virtual(1, Cipher.doFinal, INPUT_OUTPUT, "short")
    cipher.virtual(3, Cipher.init, (Key.class_name_, "byte"))
    cipher.virtual(4, Cipher.init, (Key.class_name_, "byte", *INPUT_RANGE))


class CryptoTestAPI(FrameworkAPI):
    """Профиль Java Card 3.0.4 для симметричных ключей, шифров, хешей и случайных данных."""

    name_ = "crypto-test-jc304-subset-v1"
    version_ = "1.5"
    classes_ = (
        *FrameworkAPI.classes_,
        *DES_CLASSES,
        _interface(AESKey, SecretKey.class_name_),
        _keyImplementation(AESKey),
        *_service(MessageDigest),
        *_service(RandomData),
    )

    def __init__(self):
        super().__init__()
        bindBaseCrypto(self)
        for implementation in (AESKey, MessageDigest, RandomData):
            self.receiver_types_[implementation.class_name_] = implementation.implementation_name_
        self._bindKeys()
        self._bindCipher()
        self._bindDigest()
        self._bindRandom()

    def acceptsReceiver(self, model, actual, schema):
        if model.owner in (Key.class_name_, SecretKey.class_name_):
            return actual in (AESKey.implementation_name_, DESKey.implementation_name_)
        return super().acceptsReceiver(model, actual, schema)

    def _bindKeyInterface(self, token, cls):
        methods = ClassBindings(self, SECURITY_PACKAGE, token, cls)
        methods.interface(0, cls.clearKey)
        methods.interface(1, cls.getSize, returns="short")
        methods.interface(2, cls.getType, returns="byte")
        methods.interface(3, cls.isInitialized, returns="boolean")
        return methods

    def _bindKeys(self):
        for token, cls in ((0, Key), (4, SecretKey), (10, DESKey), (20, AESKey)):
            self._bindKeyInterface(token, cls)
        builder = ClassBindings(self, SECURITY_PACKAGE, 13, KeyBuilder)
        builder.static(
            1,
            KeyBuilder.buildKeyWithMemory,
            ("byte", "byte", "short", "boolean"),
            Key.class_name_,
            name="buildKey",
        )
        des = ClassBindings(self, SECURITY_PACKAGE, 10, DESKey)
        des.interface(4, DESKey.getKey, ("byte[]", "short"), "byte")
        aes = ClassBindings(self, SECURITY_PACKAGE, 20, AESKey)
        aes.interface(4, AESKey.setKey, ("byte[]", "short"))
        aes.interface(5, AESKey.getKey, ("byte[]", "short"), "byte")

    def _bindCipher(self):
        methods = ClassBindings(self, CRYPTO_PACKAGE, 1, Cipher)
        methods.static(
            2,
            Cipher.getInstanceWithPadding,
            ("byte", "byte", "boolean"),
            Cipher.class_name_,
            name="getInstance",
        )
        methods.virtual(2, Cipher.getAlgorithm, returns="byte")
        methods.virtual(5, Cipher.update, INPUT_OUTPUT, "short")

    def _bindDigest(self):
        methods = ClassBindings(self, SECURITY_PACKAGE, 11, MessageDigest)
        methods.static(0, MessageDigest.getInstance, ("byte", "boolean"), MessageDigest.class_name_)
        self._bindDigestMethods(methods)

    @staticmethod
    def _bindDigestMethods(methods):
        methods.virtual(1, MessageDigest.doFinal, INPUT_OUTPUT, "short")
        methods.virtual(2, MessageDigest.getAlgorithm, returns="byte")
        methods.virtual(3, MessageDigest.getLength, returns="byte")
        methods.virtual(4, MessageDigest.reset)
        methods.virtual(5, MessageDigest.update, INPUT_RANGE)

    def _bindRandom(self):
        methods = ClassBindings(self, SECURITY_PACKAGE, 14, RandomData)
        methods.static(0, RandomData.getInstance, ("byte",), RandomData.class_name_)
        methods.virtual(1, RandomData.generateData, INPUT_RANGE)
        methods.virtual(2, RandomData.setSeed, INPUT_RANGE)
