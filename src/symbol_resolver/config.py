import json
from dataclasses import asdict
from pathlib import Path

from src.soot_ir import SymbolTable

from .catalog import ResolutionError

MAPS = ("class_names", "method_names", "field_names", "interface_signatures", "catch_types")


def symbolConfig(symbols: SymbolTable):
    return {
        "package_aid": symbols.package_aid,
        "package_version": list(symbols.package_version),
        "imports": [{"aid": aid, "version": list(version)} for aid, version in symbols.imports],
        **{key: dict(sorted(getattr(symbols, key).items())) for key in MAPS},
    }


def saveSymbols(symbols, path):
    text = json.dumps(symbolConfig(symbols), ensure_ascii=False, indent=2)
    Path(path).write_text(text + "\n", encoding="utf-8")


def _identity(package):
    return package.aid.hex(), (package.major_version, package.minor_version)


def initialSymbols(cap, overrides):
    """Проверяет привязку файла к CAP. Для частичного JSON заголовок можно опустить."""
    imports = tuple(_identity(item) for item in cap.import_component.packages)
    symbols = SymbolTable(*_identity(cap.header.package), imports)
    if overrides is None:
        return symbols
    if isinstance(overrides, (str, Path)):
        overrides = json.loads(Path(overrides).read_text(encoding="utf-8-sig"))
    if isinstance(overrides, SymbolTable):
        overrides = symbolConfig(overrides)
    if not isinstance(overrides, dict):
        raise ResolutionError("Expected a JSON object with symbol overrides")
    config = symbolConfig(symbols)
    unknown = overrides.keys() - config.keys()
    if unknown:
        raise ResolutionError(f"Unknown symbol configuration fields: {sorted(unknown)}")
    config.update(overrides)
    try:
        table = SymbolTable.fromDict(config)
    except (KeyError, TypeError, ValueError, AttributeError) as error:
        raise ResolutionError(f"Invalid symbol configuration: {error}") from error
    if table.package != symbols.package:
        raise ResolutionError(f"Symbol package {table.package} differs from CAP {symbols.package}")
    if tuple((aid.lower(), ver) for aid, ver in table.imports) != imports:
        raise ResolutionError("Symbol imports differ from CAP (including order)")
    table.imports = imports
    for name in MAPS:
        for key, value in getattr(table, name).items():
            if name != "catch_types" and not isinstance(key, str):
                raise ResolutionError(f"Invalid key {key!r} in {name}")
            expected = dict if name == "interface_signatures" else str
            if not isinstance(value, expected) or not value:
                raise ResolutionError(f"Invalid value in {name} for {key}")
    return table


def signatureConfig(signature):
    def entry(item):
        return {key: value for key, value in asdict(item).items() if value is not None}

    return {
        "parameters": [entry(item) for item in signature.parameters],
        "returns": entry(signature.returns),
    }
