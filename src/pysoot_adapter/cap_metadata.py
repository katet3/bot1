from __future__ import annotations

from dataclasses import asdict, replace

from src.jcvm_ir.resolver import DescriptorTypes
from src.soot_ir import SymbolTable

from .errors import AdapterError
from .metadata import (
    AppletMetadata,
    ClassMetadata,
    FieldMetadata,
    InterfaceMapping,
    MethodMetadata,
    ProgramMetadata,
)

CLASS_FLAGS = {0x01: "PUBLIC", 0x10: "FINAL", 0x40: "INTERFACE", 0x80: "ABSTRACT"}
FIELD_FLAGS = {0x01: "PUBLIC", 0x02: "PRIVATE", 0x04: "PROTECTED", 0x08: "STATIC", 0x10: "FINAL"}
METHOD_FLAGS = {**FIELD_FLAGS, 0x40: "ABSTRACT", 0x80: "CONSTRUCTOR"}


def _accessFlags(flags, mapping):
    if flags & ~sum(mapping):
        raise AdapterError(f"Unsupported CAP access flags: {flags:#x}")
    return tuple(name for bit, name in mapping.items() if flags & bit)


def _staticValue(component, offset, data_type):
    """Декодирует начальное значение из образа StaticField по смещению Descriptor."""
    widths = {"boolean": 1, "byte": 1, "short": 2, "int": 4}
    if component is None or not 0 <= offset < component.image_size:
        raise AdapterError(f"Static field outside CAP image at {offset}")
    reference_size = component.reference_count * 2
    if data_type in widths:
        start = offset - reference_size
        end = start + widths[data_type]
        image = bytes(component.default_value_count) + component.non_default_values
        if start < 0 or end > len(image):
            raise AdapterError(f"Invalid static {data_type} at {offset}")
        return int.from_bytes(image[start:end], "big", signed=True)
    if offset % 2 or offset >= reference_size:
        raise AdapterError(f"Invalid static reference at {offset}")
    if offset // 2 >= component.array_init_count:
        return None
    array = component.array_init[offset // 2]
    element = {2: "boolean", 3: "byte", 4: "short", 5: "int"}[array.array_type]
    if data_type != element + "[]":
        raise AdapterError(f"Array initializer disagrees with {data_type} at {offset}")
    width = widths[element]
    return tuple(
        int.from_bytes(array.values[index : index + width], "big", signed=True)
        for index in range(0, len(array.values), width)
    )


def metadataFromCap(cap_file, symbols: SymbolTable) -> ProgramMetadata:
    """Join Class and Descriptor by info-relative offsets, not by list position.

    CAP descriptor flags differ from JVM flags (notably ABSTRACT/INTERFACE).
    External class hierarchies are not present in a CAP and are not fabricated.
    """
    symbols = replace(symbols)
    package = cap_file.header.package
    version = (package.major_version, package.minor_version)
    imports = tuple(
        (
            imported_package.aid.hex(),
            (imported_package.major_version, imported_package.minor_version),
        )
        for imported_package in cap_file.import_component.packages
    )
    if (package.aid.hex(), version) != (symbols.package_aid, symbols.package_version):
        raise AdapterError("Symbol configuration package/version differs from CAP")
    configured_imports = tuple(
        (aid.lower(), tuple(item_value)) for aid, item_value in symbols.imports
    )
    if configured_imports != imports:
        raise AdapterError("Symbol configuration imports differ from CAP (including order)")
    types = DescriptorTypes(cap_file.descriptor)
    declarations = {}
    for info in (*cap_file.class_component.classes, *cap_file.class_component.interfaces):
        offset = getattr(info, "offset", None)
        if offset is None:
            raise AdapterError("Class.cap offsets are missing; update class_component.py")
        if offset in declarations:
            raise AdapterError(f"Duplicate Class.cap declaration offset {offset}")
        declarations[offset] = info

    def className(target_reference):
        if type(target_reference) is not int or not 0 <= target_reference <= 0xFFFF:
            raise AdapterError(f"Invalid class reference {target_reference}")
        if not target_reference & 0x8000 and target_reference not in declarations:
            raise AdapterError(f"Missing internal class at offset {target_reference}")
        return symbols.typeName({"kind": "reference", "class_ref": target_reference})

    def classRef(target_reference):
        if target_reference.is_external:
            if (
                target_reference.package_token is None
                or not 0 <= target_reference.package_token < len(imports)
            ):
                raise AdapterError("Invalid package token in Class.cap")
            return className(
                0x8000 | (target_reference.package_token << 8) | target_reference.class_token
            )
        return (
            ""
            if target_reference.internal_offset == 0xFFFF
            else className(target_reference.internal_offset)
        )

    interface_sizes = {
        descriptor.this_class_ref: len(descriptor.methods)
        for descriptor in cap_file.descriptor.classes
        if descriptor.access_flags & 0x40
    }
    classes = []
    seen = set()
    for descriptor in cap_file.descriptor.classes:
        offset = descriptor.this_class_ref
        if offset in seen or offset not in declarations:
            raise AdapterError(f"Cannot uniquely join Descriptor class at offset {offset}")
        seen.add(offset)
        info = declarations[offset]
        attrs = _accessFlags(descriptor.access_flags, CLASS_FLAGS)
        is_interface = "INTERFACE" in attrs
        if is_interface != bool(info.flags & 0x8):
            raise AdapterError(f"Class/interface flag disagreement at offset {offset}")
        owner = className(offset)
        mappings = []
        if is_interface:
            parent = "java.lang.Object"
            interfaces = tuple(classRef(reference) for reference in info.superinterfaces)
        else:
            parent = classRef(info.super_class_ref)
            interfaces = tuple(className(reference) for reference in descriptor.interfaces)
            runtime_interfaces = tuple(classRef(item.interface) for item in info.interfaces)
            if (
                len(set(runtime_interfaces)) != len(runtime_interfaces)
                or len(set(interfaces)) != len(interfaces)
                or set(interfaces) != set(runtime_interfaces)
            ):
                raise AdapterError(f"Interface lists disagree for {owner}")
            for item, name in zip(info.interfaces, runtime_interfaces, strict=True):
                if (
                    item.count > 128
                    or item.count != len(item.index)
                    or any(not 0 <= token <= 127 for token in item.index)
                ):
                    raise AdapterError(f"Invalid interface token map for {owner}.{name}")
                if not item.interface.is_external:
                    size = interface_sizes.get(item.interface.internal_offset)
                    if size is None:
                        raise AdapterError(f"Expected an interface for {owner}.{name}")
                    if size != item.count:
                        raise AdapterError(f"Incomplete interface token map for {owner}.{name}")
                mappings.append(InterfaceMapping(name, tuple(item.index)))
            interfaces = runtime_interfaces

        fields = []
        for field in descriptor.fields:
            field_attrs = _accessFlags(field.access_flags, FIELD_FLAGS)
            if field.is_static != ("STATIC" in field_attrs):
                raise AdapterError(f"Static flag disagreement in {owner}")
            static_offset = None
            if field.is_static:
                static_offset = ((field.field_ref.class_ref & 0xFF) << 8) | field.field_ref.token
                key = f"{symbols.package}:internal:t5:o{static_offset}"
                default_name = f"field_static_{static_offset}"
            else:
                if field.field_ref.class_ref != offset:
                    raise AdapterError(f"Instance field owner disagrees with {owner}")
                key = f"{symbols.package}:o{offset}:t2:m{field.field_ref.token}"
                default_name = f"field_t2_{field.field_ref.token}"
            if field.is_primitive:
                type_name = {2: "boolean", 3: "byte", 4: "short", 5: "int"}.get(
                    field.type_value & 0x7FFF
                )
                if type_name is None:
                    raise AdapterError(f"Invalid primitive field type {field.type_value:#x}")
            else:
                field_types = types.get(field.type_value)
                if len(field_types) != 1 or field_types[0].kind == "void":
                    raise AdapterError(f"Invalid type descriptor for {key}")
                type_name = symbols.typeName(asdict(field_types[0]))
            fields.append(
                FieldMetadata(
                    key,
                    symbols.field_names.get(key, default_name),
                    type_name,
                    field_attrs,
                    field.token,
                    static_offset,
                    _staticValue(cap_file.static_field, static_offset, type_name)
                    if static_offset is not None
                    else None,
                )
            )

        methods = []
        for method in descriptor.methods:
            method_attrs = _accessFlags(method.access_flags, METHOD_FLAGS)
            if is_interface:
                key = f"{symbols.package}:o{offset}:t3:m{method.token}"
                default_name = f"method_t3_{method.token}"
            else:
                key = f"{symbols.package}:internal:t6:o{method.method_offset}"
                default_name = f"method_{method.method_offset}"
            name = symbols.method_names.get(key, default_name)
            if "CONSTRUCTOR" in method_attrs:
                name = "<init>"
            signature = types.signature(method.type_offset)
            params = tuple(
                symbols.typeName(asdict(parameter_type)) for parameter_type in signature.parameters
            )
            returns = symbols.typeName(asdict(signature.returns))
            aliases = ()
            if is_interface:
                aliases = (f"{symbols.package}:o{offset}:t1:m{method.token}",)
            elif not {"STATIC", "CONSTRUCTOR", "PRIVATE"}.intersection(method_attrs):
                aliases = tuple(
                    f"{symbols.package}:o{offset}:t{tag}:m{method.token}" for tag in (3, 4)
                )
            methods.append(
                MethodMetadata(
                    key,
                    name,
                    params,
                    returns,
                    method_attrs,
                    method.token,
                    None if is_interface else method.method_offset,
                    aliases,
                )
            )
        classes.append(
            ClassMetadata(
                owner,
                parent,
                interfaces,
                attrs,
                tuple(fields),
                tuple(methods),
                descriptor.token,
                offset,
                tuple(mappings),
            )
        )
    if seen != set(declarations):
        raise AdapterError("Class.cap declarations are missing from Descriptor.cap")
    applets = (
        tuple(
            AppletMetadata(
                applet.aid.hex(), f"{symbols.package}:internal:t6:o{applet.install_method_offset}"
            )
            for applet in cap_file.applet.applets
        )
        if cap_file.applet
        else ()
    )
    return ProgramMetadata(tuple(classes), applets, tuple(sorted(symbols.unresolved)))
