from dataclasses import dataclass

from ...errors import HeapError
from ..framework import JCSystem
from .dsa_components import DSAComponents
from .ec_components import ECComponents
from .rsa_components import RSAComponents


@dataclass(frozen=True)
class KeyState:
    bits: int
    data: tuple | RSAComponents | ECComponents | DSAComponents | None = None
    version: int = 0
    key_type: int = 2
    clear_event: int = JCSystem.CLEAR_ON_DESELECT

    @property
    def initialized(self):
        if isinstance(self.data, (RSAComponents, ECComponents, DSAComponents)):
            return self.data.initialized
        return self.data is not None


class Key:
    class_name_ = "javacard.security.Key"

    @classmethod
    def _record(cls, state, receiver):
        state.cap_heap.validateReference(receiver, cls.class_name_, nullable=False)
        try:
            return state.javacard.keys_[receiver.allocation_id]
        except KeyError as error:
            raise HeapError("api_object", "Key was not created by KeyBuilder") from error

    @classmethod
    def clearKey(cls, state, receiver):
        key = cls._record(state, receiver)
        state.javacard.storeKey(receiver.allocation_id, key, None)

    @classmethod
    def getSize(cls, state, receiver):
        return cls._record(state, receiver).bits

    @classmethod
    def getType(cls, state, receiver):
        return cls._record(state, receiver).key_type

    @classmethod
    def isInitialized(cls, state, receiver):
        return int(cls._record(state, receiver).initialized)
