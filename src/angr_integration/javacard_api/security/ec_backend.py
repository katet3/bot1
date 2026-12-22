from dataclasses import replace

from .crypto_exception import CryptoException
from .ec_components import EC_PUBLIC_TYPE
from .ec_curves import NIST_CURVES


def namedCurve(bits):
    from cryptography.hazmat.primitives.asymmetric import ec

    curves = {
        192: ec.SECP192R1,
        224: ec.SECP224R1,
        256: ec.SECP256R1,
        384: ec.SECP384R1,
        521: ec.SECP521R1,
    }
    return curves[bits]()


def importPoint(bits, point):
    """Проверяет несжатую точку SEC1 на выбранной именованной кривой."""
    from cryptography.hazmat.primitives.asymmetric import ec

    if len(point) != 1 + 2 * ((bits + 7) // 8) or point[0] != 4:
        raise CryptoException(CryptoException.ILLEGAL_VALUE)
    try:
        return ec.EllipticCurvePublicKey.from_encoded_point(namedCurve(bits), point)
    except ValueError as error:
        raise CryptoException(CryptoException.ILLEGAL_VALUE) from error


def importPrivate(bits, value):
    from cryptography.hazmat.primitives.asymmetric import ec

    try:
        return ec.derive_private_key(int.from_bytes(value, "big"), namedCurve(bits))
    except ValueError as error:
        raise CryptoException(CryptoException.ILLEGAL_VALUE) from error


def resolveEC(key):
    if not key.initialized:
        raise CryptoException(CryptoException.UNINITIALIZED_KEY)
    if key.key_type == EC_PUBLIC_TYPE:
        return importPoint(key.bits, key.data.public_point)
    return importPrivate(key.bits, key.data.private_value)


def generatePair(bits):
    """Создаёт независимые представления открытой и закрытой частей пары."""
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    key = ec.generate_private_key(namedCurve(bits))
    domain = NIST_CURVES[bits]
    point = key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    value = key.private_numbers().private_value.to_bytes((bits + 7) // 8, "big")
    return replace(domain, public_point=point), replace(domain, private_value=value)
