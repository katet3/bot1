from typing import TYPE_CHECKING

from .crypto import CipherState, desCrypt
from .export_api import ExportAPI
from .framework import ISOExit
from .model import APIModel, JavaCardAPI
from .profiles import (
    CryptoTestAPI,
    ECTestAPI,
    Name1API,
    RSATestAPI,
    SignatureTestAPI,
    SymDemoAPI,
    TransactionTestAPI,
    createProfile,
)
from .registry import JavaCardRegistry
from .runtime.configuration import CardConfiguration
from .security import DESKeyState, KeyState
from .values import byteValues, integer

if TYPE_CHECKING:
    from .session import CommandFault, CommandRun, JavaCardSession
    from .state import JavaCardState


def __getattr__(name):
    """Загружает движок только при обращении к сессии или состоянию карты."""
    if name == "JavaCardState":
        from .state import JavaCardState

        return JavaCardState
    if name in ("CommandFault", "CommandRun", "JavaCardSession"):
        from . import session

        return getattr(session, name)
    raise AttributeError(name)


__all__ = [
    "APIModel",
    "CardConfiguration",
    "CipherState",
    "CommandFault",
    "CommandRun",
    "CryptoTestAPI",
    "DESKeyState",
    "ECTestAPI",
    "ExportAPI",
    "ISOExit",
    "JavaCardAPI",
    "JavaCardRegistry",
    "JavaCardSession",
    "JavaCardState",
    "KeyState",
    "Name1API",
    "RSATestAPI",
    "SignatureTestAPI",
    "SymDemoAPI",
    "TransactionTestAPI",
    "byteValues",
    "createProfile",
    "desCrypt",
    "integer",
]
