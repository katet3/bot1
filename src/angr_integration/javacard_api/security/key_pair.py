from dataclasses import dataclass

from ...errors import HeapError
from ..values import byteValues, integer
from .crypto_exception import CryptoException
from .ec_backend import generatePair as generateECPair
from .ec_components import EC_PRIVATE_TYPES, EC_PUBLIC_TYPE
from .key import Key
from .key_builder import KeyBuilder
from .rsa_components import RSAComponents
from .rsa_private_crt_key import RSAPrivateCrtKey
from .rsa_private_key import RSAPrivateKey
from .rsa_public_key import RSAPublicKey


@dataclass(frozen=True)
class KeyPairState:
    public_key: object
    private_key: object


def _encoded(value):
    return value.to_bytes((value.bit_length() + 7) // 8, "big")


def _generateRSA(bits, exponent, crt):
    from Crypto.PublicKey import RSA

    if bits < 1024:
        raise CryptoException(CryptoException.NO_SUCH_ALGORITHM)
    if exponent < 3 or exponent.bit_length() >= bits or exponent % 2 == 0:
        raise CryptoException(CryptoException.ILLEGAL_VALUE)
    generated = RSA.generate(bits, e=exponent)
    public = RSAComponents(modulus=_encoded(generated.n), exponent=_encoded(generated.e))
    if crt:
        private = RSAComponents(
            p=_encoded(generated.p),
            q=_encoded(generated.q),
            pq=_encoded(pow(generated.q, -1, generated.p)),
            dp1=_encoded(generated.d % (generated.p - 1)),
            dq1=_encoded(generated.d % (generated.q - 1)),
            generated_key=generated,
        )
    else:
        private = RSAComponents(
            modulus=public.modulus, exponent=_encoded(generated.d), generated_key=generated
        )
    return public, private


class KeyPair:
    class_name_ = "javacard.security.KeyPair"
    ALG_RSA = 1
    ALG_RSA_CRT = 2
    ALG_EC_FP = 5

    @staticmethod
    def _checkConstructor(state, receiver):
        state.cap_heap.validateReference(receiver, KeyPair.class_name_, nullable=False)
        if receiver.allocation_id in state.javacard.key_pairs_:
            raise HeapError("api_object", "KeyPair is already initialized")
        if state.javacard.transaction_ is not None:
            raise HeapError("transaction_allocation", "KeyPair initialization during a transaction")

    @staticmethod
    def initialize(state, receiver, algorithm, size):
        KeyPair._checkConstructor(state, receiver)
        code = integer(state, algorithm, "key pair algorithm")
        bits = integer(state, size, "key pair size")
        if code == KeyPair.ALG_EC_FP:
            public_type, private_type = EC_PUBLIC_TYPE, 12
        elif code in (KeyPair.ALG_RSA, KeyPair.ALG_RSA_CRT) and bits >= 1024:
            public_type, private_type = 4, 5 if code == KeyPair.ALG_RSA else 6
        else:
            raise CryptoException(CryptoException.NO_SUCH_ALGORITHM)
        public = KeyBuilder.buildKey(state, public_type, bits, 0)
        private = KeyBuilder.buildKey(state, private_type, bits, 0)
        state.javacard.key_pairs_[receiver.allocation_id] = KeyPairState(public, private)

    @staticmethod
    def initializeWithKeys(state, receiver, public, private):
        KeyPair._checkConstructor(state, receiver)
        public_key = Key._record(state, public)
        private_key = Key._record(state, private)
        rsa_pair = public.type == RSAPublicKey.implementation_name_ and private.type in (
            RSAPrivateKey.implementation_name_,
            RSAPrivateCrtKey.implementation_name_,
        )
        ec_pair = public_key.key_type == EC_PUBLIC_TYPE and private_key.key_type in EC_PRIVATE_TYPES
        if public_key.bits != private_key.bits or not (rsa_pair or ec_pair):
            raise CryptoException(CryptoException.ILLEGAL_VALUE)
        state.javacard.key_pairs_[receiver.allocation_id] = KeyPairState(public, private)

    @staticmethod
    def _record(state, receiver):
        state.cap_heap.validateReference(receiver, KeyPair.class_name_, nullable=False)
        try:
            return state.javacard.key_pairs_[receiver.allocation_id]
        except KeyError as error:
            raise HeapError("api_object", "KeyPair constructor was not called") from error

    @staticmethod
    def getPublic(state, receiver):
        return KeyPair._record(state, receiver).public_key

    @staticmethod
    def getPrivate(state, receiver):
        return KeyPair._record(state, receiver).private_key

    @staticmethod
    def genKeyPair(state, receiver):
        pair = KeyPair._record(state, receiver)
        public = Key._record(state, pair.public_key)
        private = Key._record(state, pair.private_key)
        if public.key_type == EC_PUBLIC_TYPE:
            public_data, private_data = generateECPair(public.bits)
        else:
            exponent = 65537
            if public.data is not None and public.data.exponent is not None:
                exponent = int.from_bytes(
                    byteValues(state, public.data.exponent, "RSA public exponent"), "big"
                )
            crt = pair.private_key.type == RSAPrivateCrtKey.implementation_name_
            public_data, private_data = _generateRSA(public.bits, exponent, crt)
        state.javacard.storeKey(pair.public_key.allocation_id, public, public_data)
        state.javacard.storeKey(pair.private_key.allocation_id, private, private_data)
