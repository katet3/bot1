from dataclasses import dataclass

from src.angr_integration.javacard_api.java_lang import JAVA_CLASSES, JAVA_LANG
from src.angr_integration.javacard_api.registry import JavaCardRegistry
from src.export_parser import ExportFile, loadExports

FRAMEWORK = "a0000000620101"


class ResolutionError(ValueError):
    """Несогласованные или недостаточные данные для разрешения символа CAP."""


@dataclass(frozen=True)
class MethodDeclaration:
    name: str
    parameters: tuple[str, ...]
    returns: str
    static: bool


def declare(table, key, value):
    previous = table.setdefault(key, value)
    if previous != value:
        raise ResolutionError(f"Conflicting declarations for {key}: {previous!r} and {value!r}")


class SymbolCatalog:
    """Объединяет объявления реестра и EXP по точной версии пакета и токенам."""

    def __init__(self, exports=(), *, registry=None):
        self.classes_ = {}
        self.methods_ = {}
        self.fields_ = {}
        self.exports_ = {}
        exports = loadExports(exports)
        if registry is None:
            registry = JavaCardRegistry(exports=exports)
        for key, model in registry.models_.items():
            owner = key.rsplit(":t", 1)[0]
            declare(self.classes_, owner, model.owner)
            declare(
                self.methods_,
                key,
                MethodDeclaration(model.name, model.params, model.returns, model.static),
            )
        for token, name in enumerate(JAVA_CLASSES):
            declare(self.classes_, f"{JAVA_LANG}:c{token}", "java.lang." + name)
        declare(self.classes_, "a0000000620209@1.0:c0", "javacardx.apdu.ExtendedLength")
        for version in ("1.3", "1.5", "1.6"):
            declare(self.classes_, f"{FRAMEWORK}@{version}:c0", "javacard.framework.ISO7816")
            declare(self.classes_, f"{FRAMEWORK}@{version}:c18", "javacard.framework.AppletEvent")
            declare(self.classes_, f"{FRAMEWORK}@{version}:c2", "javacard.framework.Shareable")
            declare(
                self.classes_, f"{FRAMEWORK}@{version}:c17", "javacard.framework.MultiSelectable"
            )
            key = f"{FRAMEWORK}@{version}:c3:t3:m7"
            declare(
                self.methods_,
                key,
                MethodDeclaration("process", ("javacard.framework.APDU",), "void", False),
            )
        for export in exports:
            self.addExport(export)

    def addExport(self, export: ExportFile):
        package = export.package.key
        declare(self.exports_, package, export)
        for cls in export.classes:
            owner = f"{package}:c{cls.token}"
            declare(self.classes_, owner, cls.name)
            for field in cls.fields:
                if field.token == 255:
                    continue
                tag = 5 if field.static else 2
                declare(self.fields_, f"{owner}:t{tag}:m{field.token}", (field.name, field.type))
            for method in cls.methods:
                tag = method.referenceTag(cls.interface)
                declaration = MethodDeclaration(
                    method.name, method.parameters, method.returns, method.static
                )
                declare(self.methods_, f"{owner}:t{tag}:m{method.token}", declaration)
