from .secret_key import SecretKey


class AESKey(SecretKey):
    class_name_ = "javacard.security.AESKey"
    implementation_name_ = "cap2soot.api.AESKey"
    sizes_ = (128, 192, 256)
