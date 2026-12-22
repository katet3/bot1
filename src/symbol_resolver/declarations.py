from dataclasses import asdict

from .catalog import ResolutionError, declare
from .config import signatureConfig

PUBLIC = 0x01
PRIVATE = 0x02
STATIC = 0x08
INTERFACE = 0x40
CONSTRUCTOR = 0x80


def checkSignature(symbols, key, signature, declaration):
    actual = (
        tuple(symbols.typeName(asdict(item)) for item in signature.parameters),
        symbols.typeName(asdict(signature.returns)),
    )
    expected = declaration.parameters, declaration.returns
    if actual != expected:
        raise ResolutionError(f"Signature mismatch for {key}: CAP {actual}, API/EXP {expected}")


def _appletBase(classes, symbols, packages, offset):
    """Находит класс Applet в цепочке предков по ссылкам Class.cap."""
    visited = set()
    while offset in classes:
        if offset in visited:
            raise ResolutionError(f"Cycle in class hierarchy at offset {offset}")
        visited.add(offset)
        parent = classes[offset].super_class_ref
        if parent.is_external:
            if parent.package_token >= len(packages):
                raise ResolutionError(f"Invalid superclass package index {parent.package_token}")
            key = f"{packages[parent.package_token]}:c{parent.class_token}"
            if symbols.class_names.get(key) == "javacard.framework.Applet":
                return key
            break
        offset = parent.internal_offset
    return None


def _fields(symbols, descriptor, exported):
    owner = f"{symbols.package}:o{descriptor.this_class_ref}"
    for field in descriptor.fields:
        if field.is_static:
            offset = ((field.field_ref.class_ref & 255) << 8) | field.field_ref.token
            key = f"{symbols.package}:internal:t5:o{offset}"
            name = f"field_static_{offset}"
        else:
            token = field.field_ref.token
            key = f"{owner}:t2:m{token}"
            name = f"field_t2_{token}"
        if exported and field.token != 255:
            name = next(
                (
                    item.name
                    for item in exported.fields
                    if item.static == field.is_static and item.token == field.token
                ),
                name,
            )
        symbols.field_names.setdefault(key, name)


def bindDeclarations(cap, symbols, packages, catalog, types):
    exported = catalog.exports_.get(symbols.package)
    classes = {} if exported is None else {cls.token: cls for cls in exported.classes}
    descriptors = cap.descriptor.classes
    for descriptor in descriptors:
        offset = descriptor.this_class_ref
        cls = classes.get(descriptor.token)
        default = symbols.className(symbols.package_aid, symbols.package_version, offset, False)
        symbols.class_names.setdefault(f"{symbols.package}:o{offset}", cls.name if cls else default)
        _fields(symbols, descriptor, cls)

    hierarchy = {item.offset: item for item in cap.class_component.classes}
    installs = {item.install_method_offset for item in cap.applet.applets} if cap.applet else set()
    for descriptor in descriptors:
        offset = descriptor.this_class_ref
        owner = f"{symbols.package}:o{offset}"
        base = _appletBase(hierarchy, symbols, packages, offset)
        for method in descriptor.methods:
            signature = types.signature(method.type_offset)
            flags = method.access_flags
            tag = 6 if flags & (CONSTRUCTOR | STATIC) else 3
            if descriptor.access_flags & INTERFACE and tag == 3:
                tag = 1
            exported_key = f"{symbols.package}:c{descriptor.token}:t{tag}:m{method.token}"
            declared = catalog.methods_.get(exported_key)
            if declared:
                if bool(flags & STATIC) != declared.static:
                    raise ResolutionError(f"Static method flag mismatch for {exported_key}")
                checkSignature(symbols, exported_key, signature, declared)
            if tag == 1:
                key = f"{owner}:t1:m{method.token}"
                name = declared.name if declared else f"method_t3_{method.token}"
                symbols.method_names.setdefault(key, name)
                symbols.method_names.setdefault(
                    f"{owner}:t3:m{method.token}", symbols.method_names[key]
                )
                declare(symbols.interface_signatures, key, signatureConfig(signature))
                continue

            key = f"{symbols.package}:internal:t6:o{method.method_offset}"
            if flags & CONSTRUCTOR:
                declare(symbols.method_names, key, "<init>")
            elif method.method_offset in installs:
                if (
                    not flags & STATIC
                    or tuple(t.kind for t in signature.parameters) != ("byte[]", "short", "byte")
                    or signature.returns.kind != "void"
                ):
                    raise ResolutionError(f"Invalid install signature for {key}")
                declare(symbols.method_names, key, "install")
                installs.remove(method.method_offset)
            elif base and tag == 3 and flags & PUBLIC:
                callback = catalog.methods_.get(f"{base}:t3:m{method.token}")
                if callback and callback.name in {
                    "process",
                    "select",
                    "deselect",
                    "getShareableInterfaceObject",
                }:
                    checkSignature(symbols, key, signature, callback)
                    declare(symbols.method_names, key, callback.name)
            name = declared.name if declared else f"method_{method.method_offset}"
            name = symbols.method_names.setdefault(key, name)
            if tag == 3 and not flags & PRIVATE:
                for alias in (3, 4):
                    symbols.method_names[f"{owner}:t{alias}:m{method.token}"] = name
    if installs:
        raise ResolutionError(f"Missing install method at CAP offset {sorted(installs)}")
