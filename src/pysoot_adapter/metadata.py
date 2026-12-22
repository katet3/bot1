from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class FieldMetadata:
    key: str
    name: str
    type: str
    attrs: tuple[str, ...] = ()
    token: int | None = None
    offset: int | None = None
    initial_value: int | tuple[int, ...] | None = None


@dataclass(frozen=True)
class MethodMetadata:
    key: str
    name: str
    params: tuple[str, ...]
    returns: str
    attrs: tuple[str, ...] = ()
    token: int | None = None
    offset: int | None = None
    aliases: tuple[str, ...] = ()
    exceptions: tuple[str, ...] = ()


@dataclass(frozen=True)
class InterfaceMapping:
    interface: str
    virtual_tokens: tuple[int, ...]


@dataclass(frozen=True)
class ClassMetadata:
    name: str
    super_class: str
    interfaces: tuple[str, ...] = ()
    attrs: tuple[str, ...] = ()
    fields: tuple[FieldMetadata, ...] = ()
    methods: tuple[MethodMetadata, ...] = ()
    token: int | None = None
    offset: int | None = None
    interface_mappings: tuple[InterfaceMapping, ...] = ()


@dataclass(frozen=True)
class AppletMetadata:
    aid: str
    install_method_key: str


@dataclass(frozen=True)
class ProgramMetadata:
    classes: tuple[ClassMetadata, ...]
    applets: tuple[AppletMetadata, ...] = ()
    unresolved_symbols: tuple[str, ...] = ()
