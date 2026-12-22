from dataclasses import asdict

from src.jcvm_ir import ReferenceResolver, Signature, Type, methodsFromCap
from src.soot_ir import referenceKey
from src.soot_ir.symbols import packageKey

from .catalog import ResolutionError, SymbolCatalog, declare
from .config import initialSymbols, signatureConfig
from .declarations import bindDeclarations, checkSignature

PRIMITIVES = {"void", "boolean", "byte", "short", "int"}


def _referenceTypes(symbols, packages):
    indices = {package: index for index, package in enumerate(packages)}
    types = {}
    for key, name in symbols.class_names.items():
        package, _, token = key.partition(":")
        if package in indices and token.startswith("c") and token[1:].isdigit():
            number = int(token[1:])
            if number > 255 or indices[package] >= 128:
                raise ResolutionError(f"Invalid class token {key}")
            declare(types, name, 0x8000 | indices[package] << 8 | number)
        elif package == symbols.package and token.startswith("o") and token[1:].isdigit():
            declare(types, name, int(token[1:]))
    return types


def _interfaceSignature(key, method, classes):
    def convert(name):
        base = name.removesuffix("[]")
        if base in PRIMITIVES:
            return Type(name)
        if base not in classes:
            raise ResolutionError(
                f"Missing class token for {base} in {key}. Supply the matching EXP or --symbols"
            )
        return Type("reference[]" if name.endswith("[]") else "reference", classes[base])

    return Signature(tuple(map(convert, method.parameters)), convert(method.returns))


def _bindInterfaces(methods, symbols, packages, catalog, references):
    classes = _referenceTypes(symbols, packages)
    for method in methods:
        for instruction in method.instructions:
            if instruction.mnemonic != "invokeinterface":
                continue
            count, index, token = instruction.operands
            ref = references.resolve(index, (1,))
            key = f"{referenceKey(asdict(ref))}:m{token}"
            declaration = catalog.methods_.get(key)
            if declaration:
                declare(symbols.method_names, key, declaration.name)
                signature = _interfaceSignature(key, declaration, classes)
                declare(symbols.interface_signatures, key, signatureConfig(signature))
            if key not in symbols.interface_signatures:
                raise ResolutionError(
                    f"Missing interface signature {key} at {method.name} +{instruction.offset}. "
                    "Supply the matching --export or --symbols"
                )
            references.interface_signatures_[key] = symbols.interface_signatures[key]
            references.resolveInterface(index, token, count)


def _bindExternalMembers(cap, symbols, catalog, references):
    for index, entry in enumerate(cap.constant_pool.constant_pool):
        if entry.tag == 1 or (
            entry.tag != 4
            and not getattr(entry, "is_external", getattr(entry, "is_external_class", False))
        ):
            continue
        reference = references.resolve(index, (entry.tag,))
        if not reference.external:
            continue
        key = referenceKey(asdict(reference))
        if reference.field_type:
            if key in catalog.fields_:
                name, expected = catalog.fields_[key]
                actual = symbols.typeName(asdict(reference.field_type))
                if actual != expected:
                    raise ResolutionError(
                        f"Field type mismatch for {key}: CAP {actual}, EXP {expected}"
                    )
                declare(symbols.field_names, key, name)
            continue
        declaration = catalog.methods_.get(key.replace(":t4:", ":t3:"))
        if declaration:
            checkSignature(symbols, key, reference.signature, declaration)
            declare(symbols.method_names, key, declaration.name)


def _bindHandlers(cap, symbols, references):
    for handler in cap.method_component.exception_handlers:
        index = handler.catch_type_index
        if not index:
            continue
        reference = references.resolve(index, (1,))
        key = referenceKey(asdict(reference)).removesuffix(":t1")
        if key in symbols.class_names:
            declare(symbols.catch_types, index, symbols.class_names[key])
        elif index not in symbols.catch_types:
            raise ResolutionError(f"Missing exception class {key} for catch_type_index {index}")


class SymbolResolver:
    """Разрешает символы разных CAP через один каталог без общего состояния апплетов."""

    def __init__(self, exports=(), *, registry=None):
        self.catalog_ = SymbolCatalog(exports, registry=registry)

    def resolve(self, cap, overrides=None, *, methods=None):
        symbols = initialSymbols(cap, overrides)
        packages = tuple(packageKey(aid, version) for aid, version in symbols.imports)
        for key, name in self.catalog_.classes_.items():
            if key.partition(":")[0] in packages:
                declare(symbols.class_names, key, name)
        references = ReferenceResolver(cap)
        bindDeclarations(cap, symbols, packages, self.catalog_, references.types_)
        _bindExternalMembers(cap, symbols, self.catalog_, references)
        _bindHandlers(cap, symbols, references)
        if methods is None:
            methods = methodsFromCap(cap)
        _bindInterfaces(methods, symbols, packages, self.catalog_, references)
        return symbols


def resolveSymbols(cap, overrides=None, *, exports=(), registry=None):
    return SymbolResolver(exports, registry=registry).resolve(cap, overrides)
