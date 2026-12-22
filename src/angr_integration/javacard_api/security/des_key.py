from .key import KeyState
from .secret_key import SecretKey

DESKeyState = KeyState


class DESKey(SecretKey):
    class_name_ = "javacard.security.DESKey"
    implementation_name_ = "cap2soot.api.DESKey"
    sizes_ = (64, 128, 192)
