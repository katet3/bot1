from .public_key import PublicKey
from .rsa_key import ModulusKey


class RSAPublicKey(ModulusKey, PublicKey):
    class_name_ = "javacard.security.RSAPublicKey"
    implementation_name_ = "cap2soot.api.RSAPublicKey"
