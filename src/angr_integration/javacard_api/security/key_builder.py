from ...errors import HeapError
from ..framework import JCSystem
from ..values import integer
from .aes_key import AESKey
from .crypto_exception import CryptoException
from .des_key import DESKey
from .dsa_key import DSAPrivateKey, DSAPublicKey
from .ec_components import EC_KEY_TYPES
from .ec_private_key import ECPrivateKey
from .ec_public_key import ECPublicKey
from .hmac_key import HMACKey
from .key import KeyState
from .korean_seed_key import KoreanSEEDKey
from .rsa_components import RSA_KEY_TYPES
from .rsa_private_crt_key import RSAPrivateCrtKey
from .rsa_private_key import RSAPrivateKey
from .rsa_public_key import RSAPublicKey

KEY_TYPES = {
    1: (DESKey, JCSystem.CLEAR_ON_RESET),
    2: (DESKey, JCSystem.CLEAR_ON_DESELECT),
    3: (DESKey, JCSystem.NOT_A_TRANSIENT_OBJECT),
    4: (RSAPublicKey, JCSystem.NOT_A_TRANSIENT_OBJECT),
    5: (RSAPrivateKey, JCSystem.NOT_A_TRANSIENT_OBJECT),
    6: (RSAPrivateCrtKey, JCSystem.NOT_A_TRANSIENT_OBJECT),
    7: (DSAPublicKey, JCSystem.NOT_A_TRANSIENT_OBJECT),
    8: (DSAPrivateKey, JCSystem.NOT_A_TRANSIENT_OBJECT),
    16: (KoreanSEEDKey, JCSystem.CLEAR_ON_RESET),
    17: (KoreanSEEDKey, JCSystem.CLEAR_ON_DESELECT),
    18: (KoreanSEEDKey, JCSystem.NOT_A_TRANSIENT_OBJECT),
    26: (DSAPrivateKey, JCSystem.CLEAR_ON_RESET),
    27: (DSAPrivateKey, JCSystem.CLEAR_ON_DESELECT),
    11: (ECPublicKey, JCSystem.NOT_A_TRANSIENT_OBJECT),
    12: (ECPrivateKey, JCSystem.NOT_A_TRANSIENT_OBJECT),
    13: (AESKey, JCSystem.CLEAR_ON_RESET),
    14: (AESKey, JCSystem.CLEAR_ON_DESELECT),
    15: (AESKey, JCSystem.NOT_A_TRANSIENT_OBJECT),
    19: (HMACKey, JCSystem.CLEAR_ON_RESET),
    20: (HMACKey, JCSystem.CLEAR_ON_DESELECT),
    21: (HMACKey, JCSystem.NOT_A_TRANSIENT_OBJECT),
    22: (RSAPrivateKey, JCSystem.CLEAR_ON_RESET),
    23: (RSAPrivateKey, JCSystem.CLEAR_ON_DESELECT),
    24: (RSAPrivateCrtKey, JCSystem.CLEAR_ON_RESET),
    25: (RSAPrivateCrtKey, JCSystem.CLEAR_ON_DESELECT),
    30: (ECPrivateKey, JCSystem.CLEAR_ON_RESET),
    31: (ECPrivateKey, JCSystem.CLEAR_ON_DESELECT),
}


class KeyBuilder:
    class_name_ = "javacard.security.KeyBuilder"

    @staticmethod
    def buildKey(state, key_type, size, encryption):
        kind = integer(state, key_type, "key type")
        bits = integer(state, size, "key size")
        if integer(state, encryption, "key encryption"):
            raise CryptoException(CryptoException.NO_SUCH_ALGORITHM)
        if kind not in KEY_TYPES:
            raise CryptoException(CryptoException.NO_SUCH_ALGORITHM)
        implementation, event = KEY_TYPES[kind]
        if bits not in implementation.sizes_:
            raise CryptoException(CryptoException.NO_SUCH_ALGORITHM)
        if implementation.implementation_name_ not in state.cap_heap.schema_.classes_:
            if (
                kind in RSA_KEY_TYPES
                or kind in EC_KEY_TYPES
                or implementation in (DSAPublicKey, DSAPrivateKey, KoreanSEEDKey)
            ):
                raise CryptoException(CryptoException.NO_SUCH_ALGORITHM)
            raise HeapError("api_unsupported", f"Key type {kind} is unavailable in this profile")
        reference = state.cap_heap.newObject(implementation.implementation_name_)
        state.javacard.keys_[reference.allocation_id] = KeyState(
            bits, key_type=kind, clear_event=event
        )
        return reference

    @staticmethod
    def buildKeyWithMemory(state, algorithm, memory_type, size, encryption):
        family = integer(state, algorithm, "key algorithm")
        memory = integer(state, memory_type, "key memory type")
        implementation = {
            1: DESKey,
            2: AESKey,
            3: DSAPublicKey,
            4: DSAPrivateKey,
            10: KoreanSEEDKey,
            7: ECPublicKey,
            8: ECPrivateKey,
            9: HMACKey,
            11: RSAPublicKey,
            12: RSAPrivateKey,
            13: RSAPrivateCrtKey,
        }.get(family)
        for key_type, specification in KEY_TYPES.items():
            if specification == (implementation, memory):
                return KeyBuilder.buildKey(state, key_type, size, encryption)
        raise CryptoException(CryptoException.NO_SUCH_ALGORITHM)
