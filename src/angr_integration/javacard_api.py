from dataclasses import dataclass, replace

from angr import claripy
from angr.errors import SimMergeError
from angr.state_plugins import SimStatePlugin

from src.pysoot_adapter import ClassMetadata

from .errors import DependencyError, HeapError

FRAMEWORK_PACKAGE = "javacard.framework."
SECURITY_PACKAGE = "javacard.security."
CIPHER = "javacardx.crypto.Cipher"
KEY_IMPL = "cap2soot.api.TransientDESKey"
CIPHER_IMPL = "cap2soot.api.DESCipher"


class ISOExit(Exception):
    """Uncaught ISOException at the command boundary (no Java catch dispatch)."""

    def __init__(self, status):
        self.status = status


@dataclass(frozen=True)
class APIModel:
    key: str
    owner: str
    name: str
    params: tuple[str, ...]
    returns: str
    static: bool
    handler: str
    token: int | None = None


@dataclass(frozen=True)
class DESKeyState:
    bits: int
    data: tuple | None = None
    version: int = 0


@dataclass(frozen=True)
class CipherState:
    algorithm: int
    key: object | None = None
    key_version: int = -1
    mode: int = 0
    iv: tuple = (0,) * 8


class JavaCardState(SimStatePlugin):
    def __init__(self):
        super().__init__()
        self.installing_ = False
        self.constructed_ = frozenset()
        self.registrations_ = {}
        self.selecting_ = False
        self.apdu_ = self.buffer_ = None
        self.incoming_ = ()
        self.receive_length_ = 0
        self.received_ = self.sent_ = False
        self.response_ = ()
        self.status_ = None
        self.exception_ = None
        self.keys_ = {}
        self.ciphers_ = {}
        self.deletion_requested_ = False
        self.transaction_ = None
        self.transient_arrays_ = frozenset()
        self.global_references_ = frozenset()
        self.events_ = ()

    @SimStatePlugin.memo
    def copy(self, memo):
        result = JavaCardState()

        for name, value in self.__dict__.items():
            if name != "state":
                setattr(result, name, value.copy() if isinstance(value, dict) else value)
        return result

    def merge(self, others, merge_conditions, common_ancestor=None):
        raise SimMergeError("Java Card API state merging is not implemented")

    def widen(self, others):
        raise SimMergeError("Java Card API state widening is not implemented")

    def event(self, name):
        self.events_ += (name,)

    def begin(self):
        if self.transaction_ is not None:
            raise HeapError("transaction_in_progress", "TransactionException.IN_PROGRESS")
        self.transaction_ = self.state.cap_heap.transactionSnapshot(self.transient_arrays_)
        self.event("beginTransaction")

    def commit(self):
        if self.transaction_ is None:
            raise HeapError("transaction_not_in_progress", "TransactionException.NOT_IN_PROGRESS")
        self.transaction_ = None
        self.event("commitTransaction")

    def abort(self):
        if self.transaction_ is None:
            raise HeapError("transaction_not_in_progress", "TransactionException.NOT_IN_PROGRESS")
        self.state.cap_heap.restoreTransaction(self.transaction_)
        self.transaction_ = None
        self.event("abortTransaction")

    def deselect(self):
        if self.transaction_ is not None:
            self.abort()
        self.keys_ = {
            key: replace(value, data=None, version=value.version + 1)
            for key, value in self.keys_.items()
        }
        self.selecting_ = False
        self.event("clearTransientKeysOnDeselect")


def integer(state, value, label, *, signed=True):
    if type(value) is int:
        return value
    if not isinstance(value, claripy.ast.BV):
        raise HeapError("api_argument", f"{label}: expected integer bitvector")
    possible = state.solver.eval_upto(value, 2)
    if len(possible) != 1:
        raise HeapError(
            "symbolic_api_argument", f"{label} must be uniquely determined; no concretization performed"
        )
    result = possible[0]
    return result - (1 << value.size()) if signed and result & (1 << (value.size() - 1)) else result


def byteValues(state, values, label):
    return bytes(
        integer(state, value[7:0] if isinstance(value, claripy.ast.BV) else value, label, signed=False)
        & 255
        for value in values
    )


def desCrypt(data, key, mode, algorithm, iv):
    """DES and EDE 2/3-key DES; primitive composition permits degenerate keys."""
    from Crypto.Cipher import DES

    if (
        len(key) not in (8, 16, 24)
        or len(data) % 8
        or len(iv) != 8
        or mode not in (1, 2)
        or algorithm not in (1, 5)
    ):
        raise HeapError("crypto_arguments", "Invalid DES profile arguments")
    first_cipher = DES.new(key[:8], DES.MODE_ECB)
    second_cipher = DES.new(key[8:16], DES.MODE_ECB) if len(key) > 8 else None
    third_cipher = (
        DES.new(key[16:24] if len(key) == 24 else key[:8], DES.MODE_ECB) if second_cipher else None
    )

    def transform(block):
        if mode == 2:
            return (
                third_cipher.encrypt(second_cipher.decrypt(first_cipher.encrypt(block)))
                if second_cipher
                else first_cipher.encrypt(block)
            )
        return (
            first_cipher.decrypt(second_cipher.encrypt(third_cipher.decrypt(block)))
            if second_cipher
            else first_cipher.decrypt(block)
        )

    output, chain = bytearray(), iv
    for offset in range(0, len(data), 8):
        block = data[offset : offset + 8]
        if algorithm == 1 and mode == 2:
            encoded = transform(
                bytes(
                    block_byte ^ chain_byte for block_byte, chain_byte in zip(block, chain, strict=True)
                )
            )
            chain = encoded
        elif algorithm == 1:
            encoded = bytes(
                block_byte ^ chain_byte
                for block_byte, chain_byte in zip(transform(block), chain, strict=True)
            )
            chain = block
        else:
            encoded = transform(block)
        output.extend(encoded)
    return bytes(output)


class Name1API:
    name_ = "name1-jc304-subset-v1"
    classes_ = (
        ClassMetadata(FRAMEWORK_PACKAGE + "Applet", "java.lang.Object", attrs=("PUBLIC", "ABSTRACT")),
        ClassMetadata(FRAMEWORK_PACKAGE + "APDU", "java.lang.Object", attrs=("PUBLIC", "FINAL")),
        ClassMetadata(SECURITY_PACKAGE + "Key", "java.lang.Object", attrs=("PUBLIC", "INTERFACE")),
        ClassMetadata(
            SECURITY_PACKAGE + "SecretKey",
            "java.lang.Object",
            (SECURITY_PACKAGE + "Key",),
            ("PUBLIC", "INTERFACE"),
        ),
        ClassMetadata(
            SECURITY_PACKAGE + "DESKey",
            "java.lang.Object",
            (SECURITY_PACKAGE + "SecretKey",),
            ("PUBLIC", "INTERFACE"),
        ),
        ClassMetadata(CIPHER, "java.lang.Object", attrs=("PUBLIC", "ABSTRACT")),
        ClassMetadata(KEY_IMPL, "java.lang.Object", (SECURITY_PACKAGE + "DESKey",), ("FINAL",)),
        ClassMetadata(CIPHER_IMPL, CIPHER, attrs=("FINAL",)),
    )

    def __init__(self):
        try:
            from importlib import import_module

            import_module("Crypto.Cipher.DES")
        except (ImportError, OSError) as exc:
            raise DependencyError(
                "DES backend unavailable; install requirements-javacard.txt in the active environment"
            ) from exc
        self.models_ = {}

        def registerModel(
            package, class_token, tag, token, owner, name, params, return_type, static, handler
        ):
            key = f"{package}@1.5:c{class_token}:t{tag}:m{token}"
            self.models_[key] = APIModel(
                key,
                owner,
                name,
                tuple(params),
                return_type,
                static,
                handler,
                None if static or name == "<init>" else token,
            )

        framework_aid, security_aid, crypto = "a0000000620101", "a0000000620102", "a0000000620201"
        registerModel(
            framework_aid,
            3,
            6,
            0,
            FRAMEWORK_PACKAGE + "Applet",
            "<init>",
            (),
            "void",
            False,
            "appletInit",
        )
        registerModel(
            framework_aid,
            3,
            3,
            2,
            FRAMEWORK_PACKAGE + "Applet",
            "register",
            ("byte[]", "short", "byte"),
            "void",
            False,
            "register",
        )
        registerModel(
            framework_aid,
            3,
            3,
            3,
            FRAMEWORK_PACKAGE + "Applet",
            "selectingApplet",
            (),
            "boolean",
            False,
            "selecting",
        )
        registerModel(
            framework_aid,
            10,
            3,
            1,
            FRAMEWORK_PACKAGE + "APDU",
            "getBuffer",
            (),
            "byte[]",
            False,
            "getBuffer",
        )
        registerModel(
            framework_aid,
            10,
            3,
            6,
            FRAMEWORK_PACKAGE + "APDU",
            "setIncomingAndReceive",
            (),
            "short",
            False,
            "receive",
        )
        registerModel(
            framework_aid,
            10,
            3,
            8,
            FRAMEWORK_PACKAGE + "APDU",
            "setOutgoingAndSend",
            ("short", "short"),
            "void",
            False,
            "send",
        )
        registerModel(
            framework_aid,
            7,
            6,
            1,
            FRAMEWORK_PACKAGE + "ISOException",
            "throwIt",
            ("short",),
            "void",
            True,
            "throwIso",
        )
        registerModel(
            framework_aid,
            8,
            6,
            1,
            FRAMEWORK_PACKAGE + "JCSystem",
            "beginTransaction",
            (),
            "void",
            True,
            "begin",
        )
        registerModel(
            framework_aid,
            8,
            6,
            2,
            FRAMEWORK_PACKAGE + "JCSystem",
            "commitTransaction",
            (),
            "void",
            True,
            "commit",
        )
        registerModel(
            framework_aid,
            8,
            6,
            18,
            FRAMEWORK_PACKAGE + "JCSystem",
            "requestObjectDeletion",
            (),
            "void",
            True,
            "requestDeletion",
        )
        registerModel(
            framework_aid,
            16,
            6,
            1,
            FRAMEWORK_PACKAGE + "Util",
            "arrayCopy",
            ("byte[]", "short", "byte[]", "short", "short"),
            "short",
            True,
            "arrayCopy",
        )
        registerModel(
            security_aid,
            13,
            6,
            0,
            SECURITY_PACKAGE + "KeyBuilder",
            "buildKey",
            ("byte", "short", "boolean"),
            SECURITY_PACKAGE + "Key",
            True,
            "buildKey",
        )
        registerModel(
            security_aid,
            10,
            1,
            5,
            SECURITY_PACKAGE + "DESKey",
            "setKey",
            ("byte[]", "short"),
            "void",
            False,
            "setKey",
        )
        registerModel(
            crypto, 1, 6, 0, CIPHER, "getInstance", ("byte", "boolean"), CIPHER, True, "cipherInstance"
        )
        registerModel(
            crypto,
            1,
            3,
            3,
            CIPHER,
            "init",
            (SECURITY_PACKAGE + "Key", "byte"),
            "void",
            False,
            "cipherInit",
        )
        registerModel(
            crypto,
            1,
            3,
            4,
            CIPHER,
            "init",
            (SECURITY_PACKAGE + "Key", "byte", "byte[]", "short", "short"),
            "void",
            False,
            "cipherInit",
        )
        registerModel(
            crypto,
            1,
            3,
            1,
            CIPHER,
            "doFinal",
            ("byte[]", "short", "short", "byte[]", "short"),
            "short",
            False,
            "cipherFinal",
        )

    def lookup(self, reference):
        model = self.models_.get(reference.key)
        if model and (model.owner, model.name, model.params, model.returns, model.static) != (
            reference.owner,
            reference.name,
            tuple(reference.params),
            reference.returns,
            reference.is_static,
        ):
            raise HeapError(
                "api_binding", f"API name/signature disagrees with token identity: {reference.key}"
            )
        return model

    def acceptsReceiver(self, model, actual, schema):
        expected = {
            FRAMEWORK_PACKAGE + "APDU": FRAMEWORK_PACKAGE + "APDU",
            SECURITY_PACKAGE + "DESKey": KEY_IMPL,
            CIPHER: CIPHER_IMPL,
        }
        if model.owner in expected:
            return actual == expected[model.owner]
        return model.owner == FRAMEWORK_PACKAGE + "Applet" and schema.assignable(actual, model.owner)

    @staticmethod
    def _slice(state, array, offset, length):
        state.cap_heap.validateReference(array, "byte[]", nullable=False)
        return state.cap_heap.readSlice(array, offset, length)

    def invoke(self, state, model, receiver, args):
        heap, card = state.cap_heap, state.javacard
        card.event(model.owner + "." + model.name)
        if not model.static:
            heap.validateReference(receiver, model.owner, nullable=False)
        return getattr(self, "_" + model.handler)(state, receiver, *args)

    def _appletInit(self, state, receiver):
        if not state.javacard.installing_:
            raise HeapError("applet_lifecycle", "Applet construction requires an installation context")
        state.javacard.constructed_ |= {receiver.allocation_id}

    def _register(self, state, receiver, array, offset, length):
        card = state.javacard
        if not card.installing_ or receiver.allocation_id not in card.constructed_:
            raise HeapError("applet_lifecycle", "register requires a constructed applet during install")
        start_index, count = integer(state, offset, "AID offset"), integer(state, length, "AID length")
        if not 5 <= count <= 16:
            raise HeapError("applet_aid", "Registration AID must contain 5..16 bytes")
        aid = byteValues(state, self._slice(state, array, start_index, count), "registration AID")
        if card.registrations_:
            raise HeapError(
                "applet_lifecycle", "This profile supports one registration per installation"
            )
        card.registrations_[aid] = receiver

    def _selecting(self, state, receiver):
        return int(state.javacard.selecting_)

    def _getBuffer(self, state, receiver):
        if receiver != state.javacard.apdu_:
            raise HeapError("apdu_context", "Only the current APDU object is supported")
        return state.javacard.buffer_

    def _receive(self, state, receiver):
        self._getBuffer(state, receiver)
        card = state.javacard
        if card.received_ or card.sent_:
            raise HeapError("apdu_illegal_use", "APDUException.ILLEGAL_USE")
        state.cap_heap.writeSlice(card.buffer_, 5, card.incoming_[: card.receive_length_])
        card.received_ = True
        return card.receive_length_

    def _send(self, state, receiver, offset, length):
        self._getBuffer(state, receiver)
        card = state.javacard
        start_index, count = (
            integer(state, offset, "outgoing offset"),
            integer(state, length, "outgoing length"),
        )
        if card.sent_ or count < 0 or count > 256:
            raise HeapError("apdu_illegal_use", "Invalid short APDU outgoing state or length")
        card.response_ = self._slice(state, card.buffer_, start_index, count)
        card.sent_ = True

    def _throwIso(self, state, receiver, status):
        raise ISOExit(status[15:0])

    def _begin(self, state, receiver):
        state.javacard.begin()

    def _commit(self, state, receiver):
        state.javacard.commit()

    def _requestDeletion(self, state, receiver):
        state.javacard.deletion_requested_ = True

    def _arrayCopy(
        self, state, receiver, source, source_offset, destination, destination_offset, length
    ):
        source_index, destination_index, count = (
            integer(state, value, label)
            for value, label in (
                (source_offset, "copy source offset"),
                (destination_offset, "copy destination offset"),
                (length, "copy length"),
            )
        )

        values = self._slice(state, source, source_index, count)
        self._slice(state, destination, destination_index, count)
        state.cap_heap.writeSlice(destination, destination_index, values)
        return destination_index + count

    def _buildKey(self, state, receiver, key_type, size, encryption):
        kind, bits, encrypted = (
            integer(state, value, label)
            for value, label in (
                (key_type, "key type"),
                (size, "key size"),
                (encryption, "key encryption"),
            )
        )
        if kind != 2 or bits not in (64, 128, 192) or encrypted:
            raise HeapError(
                "api_unsupported",
                "Only plain TYPE_DES_TRANSIENT_DESELECT keys of 64/128/192 bits are modeled",
            )
        reference = state.cap_heap.newObject(KEY_IMPL)
        state.javacard.keys_[reference.allocation_id] = DESKeyState(bits)
        return reference

    def _setKey(self, state, receiver, array, offset):
        key = state.javacard.keys_.get(receiver.allocation_id)
        if key is None:
            raise HeapError("api_object", "DES key was not created by KeyBuilder model")
        data = self._slice(state, array, integer(state, offset, "key offset"), key.bits // 8)
        state.javacard.keys_[receiver.allocation_id] = replace(key, data=data, version=key.version + 1)

    def _cipherInstance(self, state, receiver, algorithm, external):
        algorithm_code = integer(state, algorithm, "cipher algorithm")
        if algorithm_code not in (1, 5) or integer(state, external, "externalAccess"):
            raise HeapError("api_unsupported", "Only private DES ECB/CBC NOPAD ciphers are modeled")
        reference = state.cap_heap.newObject(CIPHER_IMPL)
        state.javacard.ciphers_[reference.allocation_id] = CipherState(algorithm_code)
        return reference

    def _cipherInit(self, state, receiver, key_ref, mode, *params):
        state.cap_heap.validateReference(key_ref, SECURITY_PACKAGE + "DESKey", nullable=False)
        key = state.javacard.keys_.get(key_ref.allocation_id)
        cipher = state.javacard.ciphers_.get(receiver.allocation_id)
        if key is None or cipher is None:
            raise HeapError("api_object", "Cipher/key was not created by the API model")
        if key.data is None:
            raise HeapError("crypto_uninitialized_key", "CryptoException.UNINITIALIZED_KEY")
        mode = integer(state, mode, "cipher mode")
        if mode not in (1, 2):
            raise HeapError("crypto_illegal_value", "CryptoException.ILLEGAL_VALUE: mode")
        iv = (0,) * 8
        if params:
            array, offset, length = params
            if cipher.algorithm != 1 or integer(state, length, "IV length") != 8:
                raise HeapError("crypto_illegal_value", "DES CBC requires an 8-byte IV")
            iv = self._slice(state, array, integer(state, offset, "IV offset"), 8)
        state.javacard.ciphers_[receiver.allocation_id] = replace(
            cipher, key=key_ref, key_version=key.version, mode=mode, iv=iv
        )

    def _cipherFinal(
        self, state, receiver, source, source_offset, length, destination, destination_offset
    ):
        cipher = state.javacard.ciphers_.get(receiver.allocation_id)
        if cipher is None or cipher.key is None:
            raise HeapError("crypto_invalid_init", "CryptoException.INVALID_INIT")
        key = state.javacard.keys_[cipher.key.allocation_id]
        if key.data is None:
            raise HeapError("crypto_uninitialized_key", "CryptoException.UNINITIALIZED_KEY")
        if key.version != cipher.key_version:
            raise HeapError(
                "api_unspecified", "Key changed after Cipher.init; API behavior is unspecified"
            )
        source_index, count, destination_index = (
            integer(state, value, label)
            for value, label in (
                (source_offset, "cipher input offset"),
                (length, "cipher input length"),
                (destination_offset, "cipher output offset"),
            )
        )
        if count < 0 or count % 8:
            raise HeapError(
                "crypto_illegal_use", "CryptoException.ILLEGAL_USE: DES input is not block aligned"
            )
        data = self._slice(state, source, source_index, count)
        self._slice(state, destination, destination_index, count)
        output = desCrypt(
            byteValues(state, data, "DES input"),
            byteValues(state, key.data, "DES key"),
            cipher.mode,
            cipher.algorithm,
            byteValues(state, cipher.iv, "DES IV"),
        )
        state.cap_heap.writeSlice(destination, destination_index, output)

        state.javacard.ciphers_[receiver.allocation_id] = replace(cipher, iv=(0,) * 8)
        return len(output)
