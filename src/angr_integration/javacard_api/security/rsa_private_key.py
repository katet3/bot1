from .private_key import PrivateKey
from .rsa_key import ModulusKey


class RSAPrivateKey(ModulusKey, PrivateKey):
    class_name_ = "javacard.security.RSAPrivateKey"
    implementation_name_ = "cap2soot.api.RSAPrivateKey"
