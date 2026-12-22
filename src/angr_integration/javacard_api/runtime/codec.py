from dataclasses import fields

from angr import claripy
from archinfo.arch_soot import SootNullConstant

from ...errors import LoaderError
from ...memory.heap import HeapArray, HeapReference
from ..crypto.cipher import CipherState
from ..crypto.rsa_cipher import RSACipherState
from ..extensions.math import NumberState
from ..extensions.tlv import TLVState
from ..framework.pin import PINState
from ..security.checksum import ChecksumState
from ..security.dsa_components import DSAComponents
from ..security.ec_components import ECComponents
from ..security.ec_signature import ECSignatureState
from ..security.key import KeyState
from ..security.key_agreement import KeyAgreementState
from ..security.key_pair import KeyPairState
from ..security.message_digest import DigestState
from ..security.random_data import RandomState
from ..security.rsa_components import RSAComponents
from ..security.rsa_signature import RSASignatureState
from ..security.signature import SignatureState

RECORDS = {
    cls.__name__: cls
    for cls in (
        HeapArray,
        HeapReference,
        TLVState,
        NumberState,
        PINState,
        KeyState,
        KeyPairState,
        KeyAgreementState,
        DSAComponents,
        ECComponents,
        RSAComponents,
        RandomState,
        ChecksumState,
        CipherState,
        RSACipherState,
        SignatureState,
        ECSignatureState,
        RSASignatureState,
    )
}


def encode(value):
    """Переносит конкретные значения в JSON без исполняемого содержимого."""
    if value is None or type(value) in (str, int, bool):
        return value
    if isinstance(value, SootNullConstant):
        return ["null", None]
    if isinstance(value, (claripy.ast.BV, claripy.ast.Bool)):
        if value.symbolic:
            raise LoaderError("Use snapshot() for symbolic card state")
        if isinstance(value, claripy.ast.Bool):
            return ["boolean", value.concrete_value]
        return ["bits", [value.size(), value.concrete_value]]
    if isinstance(value, bytes):
        return ["bytes", value.hex()]
    if isinstance(value, dict):
        return ["map", [[encode(key), encode(item)] for key, item in value.items()]]
    if isinstance(value, (tuple, frozenset)):
        kind = "tuple" if isinstance(value, tuple) else "set"
        return [kind, [encode(item) for item in value]]
    if isinstance(value, DigestState):
        if value.context.copy().digest() == value.reset().context.digest():
            return ["empty_digest", value.algorithm]
        raise LoaderError("Use snapshot() for an active digest")
    name = type(value).__name__
    if RECORDS.get(name) is type(value):
        return [name, [encode(getattr(value, field.name)) for field in fields(value)]]
    raise LoaderError(f"Use snapshot() for opaque state: {name}")


def decode(value):
    if value is None or type(value) in (str, int, bool):
        return value
    if not isinstance(value, list) or len(value) != 2:
        raise ValueError("Invalid card record")
    kind, data = value
    if kind == "null":
        return SootNullConstant()
    if kind == "bits":
        width, number = data
        if (
            width not in (1, 8, 16, 32, 64)
            or type(number) is not int
            or not 0 <= number < 1 << width
        ):
            raise ValueError("Invalid bitvector")
        return claripy.BVV(number, width)
    if kind == "boolean" and type(data) is bool:
        return claripy.BoolV(data)
    if kind == "bytes":
        return bytes.fromhex(data)
    if kind == "map":
        result = {decode(key): decode(item) for key, item in data}
        if len(result) != len(data):
            raise ValueError("Duplicate key in card state")
        return result
    if kind == "tuple":
        return tuple(map(decode, data))
    if kind == "set":
        return frozenset(map(decode, data))
    if kind == "empty_digest" and type(data) is int:
        return DigestState(data, None).reset()
    if kind not in RECORDS:
        raise ValueError(f"Unknown card record {kind}")
    return RECORDS[kind](*(decode(item) for item in data))
