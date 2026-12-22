from .secret_key import SecretKey


class KoreanSEEDKey(SecretKey):
    class_name_ = "javacard.security.KoreanSEEDKey"
    implementation_name_ = "cap2soot.api.KoreanSEEDKey"
    sizes_ = (128,)
