from importlib import import_module

from ..errors import DependencyError, LoaderError
from .crypto_profile import DES_CLASSES, CryptoTestAPI, bindBaseCrypto
from .ec_profile import ECTestAPI, JavaCard15API
from .extensions import extensionProviders
from .framework_bindings import FRAMEWORK_CLASSES, bindFramework, bindSystem
from .framework_profile import FrameworkAPI
from .java_lang import JavaLangAPI
from .model import JavaCardAPI
from .platform_profile import PlatformAPI, inheritedMethods
from .rsa_profile import RSATestAPI
from .runtime_profile import CardRuntimeAPI
from .security_profile import SecurityAPI
from .signature_profile import SignatureTestAPI
from .transaction_profile import Framework13API, TransactionTestAPI


class SymDemoAPI(JavaCardAPI):
    name_ = "symdemo-fw16-subset-v1"
    classes_ = FRAMEWORK_CLASSES

    def __init__(self):
        super().__init__()
        bindFramework(self, "1.6")


class Framework16API(FrameworkAPI):
    version_ = "1.6"


class Name1API(JavaCardAPI):
    name_ = "name1-jc304-subset-v1"
    classes_ = (*FRAMEWORK_CLASSES, *DES_CLASSES)

    def __init__(self):
        super().__init__()
        _requireCrypto("Crypto.Cipher.DES")
        bindFramework(self, "1.5")
        bindSystem(self, "1.5")
        bindBaseCrypto(self)


def _requireCrypto(*modules):
    try:
        for module in modules:
            import_module(module)
    except (ImportError, OSError) as exc:
        raise DependencyError(
            "Crypto backend unavailable; install requirements-javacard.txt in the active environment"
        ) from exc


def legacyProviders():
    return JavaLangAPI(), Framework13API(), JavaCard15API(), Framework16API(), CardRuntimeAPI()


def builtInProviders(*, exports=()):
    """Каждая версия поставляет полный набор своих обработчиков без перекрытий."""
    core = legacyProviders()
    return *core, PlatformAPI(), inheritedMethods(core), SecurityAPI(), *extensionProviders(exports)


def createProfile(name: str | None, *, packages=None, exports=()) -> JavaCardAPI | None:
    if name == "auto":
        from .registry import JavaCardRegistry

        return JavaCardRegistry(packages=packages, exports=exports)
    if name is None:
        return None
    if name == "name1":
        return Name1API()
    if name == "symdemo":
        return SymDemoAPI()
    if name == "transaction_test":
        return TransactionTestAPI()
    if name in ("crypto_test", "signature_test", "rsa_test", "ec_test"):
        _requireCrypto(
            "Crypto.Cipher.AES", "Crypto.Cipher.DES", "Crypto.Hash.RIPEMD160", "Crypto.Util.Padding"
        )
        if name == "crypto_test":
            return CryptoTestAPI()
        _requireCrypto("Crypto.Hash.HMAC")
        if name == "signature_test":
            return SignatureTestAPI()
        _requireCrypto(
            "Crypto.PublicKey.RSA",
            "Crypto.Cipher.PKCS1_v1_5",
            "Crypto.Cipher.oaep",
            "Crypto.Signature.pkcs1_15",
            "Crypto.Signature.pss",
        )
        if name == "rsa_test":
            return RSATestAPI()
        _requireCrypto("cryptography.hazmat.primitives.asymmetric.ec")
        return ECTestAPI()
    raise LoaderError(f"Unknown Java Card API profile: {name}")
