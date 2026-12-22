from dataclasses import dataclass


class ExportError(ValueError):
    """Ошибка структуры EXP или описания экспортируемого члена."""


@dataclass(frozen=True)
class ExportPackage:
    name: str
    aid: str
    version: tuple[int, int]
    flags: int

    @property
    def key(self):
        return f"{self.aid}@{self.version[0]}.{self.version[1]}"


@dataclass(frozen=True)
class ExportField:
    token: int
    flags: int
    name: str
    type: str
    value: int | None

    @property
    def static(self):
        return bool(self.flags & 8)


@dataclass(frozen=True)
class ExportMethod:
    token: int
    flags: int
    name: str
    parameters: tuple[str, ...]
    returns: str

    @property
    def static(self):
        return bool(self.flags & 8)

    def referenceTag(self, interface):
        if self.static or self.name == "<init>":
            return 6
        return 1 if interface else 3


@dataclass(frozen=True)
class ExportClass:
    token: int
    flags: int
    name: str
    supers: tuple[str, ...]
    interfaces: tuple[str, ...]
    fields: tuple[ExportField, ...]
    methods: tuple[ExportMethod, ...]
    inheritable_method_count: int | None

    @property
    def interface(self):
        return bool(self.flags & 0x0200)


@dataclass(frozen=True)
class ExportFile:
    format_version: tuple[int, int]
    package: ExportPackage
    references: tuple[ExportPackage, ...]
    classes: tuple[ExportClass, ...]
