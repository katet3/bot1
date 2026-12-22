from __future__ import annotations

import re
from dataclasses import dataclass, field

from .input import LoweringError, kind
from .model import FieldRef, MethodRef


def packageKey(aid, version):
    if not isinstance(aid, str) or not re.fullmatch(r"[0-9a-fA-F]+", aid) or len(aid) % 2:
        raise LoweringError(f"Invalid package AID: {aid!r}")
    if len(version) != 2 or any(
        type(version_part) is not int or not 0 <= version_part <= 255 for version_part in version
    ):
        raise LoweringError(f"Invalid package version: {version!r}")
    return f"{aid.lower()}@{version[0]}.{version[1]}"


def referenceKey(reference):
    package = packageKey(reference["package_aid"], reference["package_version"])
    if not reference["external"] and reference.get("internal_offset") is not None:
        return f"{package}:internal:t{reference['tag']}:o{reference['internal_offset']}"
    class_id = (
        "c" + str(reference["class_token"])
        if reference["external"]
        else "o" + str(reference["class_offset"])
    )
    key = f"{package}:{class_id}:t{reference['tag']}"
    if reference.get("member_token") is not None:
        key += f":m{reference['member_token']}"
    return key


@dataclass
class SymbolTable:
    package_aid: str
    package_version: tuple[int, int]
    imports: tuple[tuple[str, tuple[int, int]], ...] = ()
    class_names: dict[str, str] = field(default_factory=dict)
    method_names: dict[str, str] = field(default_factory=dict)
    field_names: dict[str, str] = field(default_factory=dict)
    catch_types: dict[int, str] = field(default_factory=dict)
    interface_signatures: dict[str, dict] = field(default_factory=dict)

    def __post_init__(self):
        self.package = packageKey(self.package_aid, self.package_version)
        self.package_aid = self.package_aid.lower()
        self.unresolved = set()
        self.methods = {}
        self._by_offset = {}
        self._members = {}

    @classmethod
    def fromDict(cls, data):
        return cls(
            data["package_aid"],
            tuple(data["package_version"]),
            tuple(
                (imported_package["aid"], tuple(imported_package["version"]))
                for imported_package in data.get("imports", [])
            ),
            dict(data.get("class_names", {})),
            dict(data.get("method_names", {})),
            dict(data.get("field_names", {})),
            {int(catch_index): value for catch_index, value in data.get("catch_types", {}).items()},
            dict(data.get("interface_signatures", {})),
        )

    def className(self, aid, version, class_id, external):
        if type(class_id) is not int or class_id < 0:
            raise LoweringError("Class identity is missing; cannot guess an owner")
        package_name = packageKey(aid, version)
        key = f"{package_name}:{'c' if external else 'o'}{class_id}"
        if key in self.class_names:
            return self.class_names[key]
        if external:
            self.unresolved.add(key)
        return f"cap.p{aid.lower()}.v{version[0]}_{version[1]}.{'C' if external else 'Class'}{class_id}"

    def referenceClass(self, reference):
        return self.className(
            reference["package_aid"],
            reference["package_version"],
            reference["class_token"] if reference["external"] else reference["class_offset"],
            reference["external"],
        )

    def typeName(self, data_type):
        type_kind = kind(data_type)
        if type_kind in ("void", "boolean", "byte", "short", "int") or type_kind in (
            "boolean[]",
            "byte[]",
            "short[]",
            "int[]",
        ):
            return type_kind
        if type_kind not in ("reference", "reference[]"):
            raise LoweringError(f"Unsupported declared type {type_kind!r}")
        class_ref = data_type.get("class_ref") if isinstance(data_type, dict) else None
        if class_ref is None:
            base = "java.lang.Object"
        elif class_ref & 0x8000:
            package_index = (class_ref >> 8) & 0x7F
            if package_index >= len(self.imports):
                raise LoweringError(
                    f"Import #{package_index} required to resolve class_ref={class_ref}"
                )
            aid, version = self.imports[package_index]
            base = self.className(aid, version, class_ref & 0xFF, True)
        else:
            base = self.className(self.package_aid, self.package_version, class_ref, False)
        return base + ("[]" if type_kind.endswith("[]") else "")

    def register(self, method):
        match = re.fullmatch(r"([0-9a-fA-F]+)/class_(\d+)/method_(\d+)", method["name"])
        if not match or match[1].lower() != self.package_aid:
            raise LoweringError("Method name must be <package_aid>/class_<offset>/method_<offset>")
        class_offset, method_offset = int(match[2]), int(match[3])
        key = f"{self.package}:internal:t6:o{method_offset}"
        owner = self.className(self.package_aid, self.package_version, class_offset, False)
        name = self.method_names.get(key, f"method_{method_offset}")
        signature = method["signature"]
        symbol = MethodRef(
            key,
            owner,
            name,
            tuple(self.typeName(parameter_type) for parameter_type in signature["parameters"]),
            self.typeName(signature["returns"]),
            not any(argument["is_receiver"] for argument in method["arguments"]),
        )
        if key in self.methods:
            raise LoweringError(f"Duplicate method identity {key}")
        if (owner, name, symbol.params) in self._members:
            raise LoweringError(f"Duplicate Soot method signature: {symbol.signature}")
        self._members[(owner, name, symbol.params)] = key
        self.methods[key] = symbol
        self._by_offset[method_offset] = symbol
        return symbol

    def methodReference(self, reference, mode):
        key = referenceKey(reference)
        is_static = mode == "static"
        if not reference["external"] and reference.get("internal_offset") is not None:
            if key not in self.methods:
                raise LoweringError(
                    f"Internal callee {key} is missing. Use buildProgram() with all methods."
                )
            result = self.methods[key]
            if result.is_static != is_static:
                raise LoweringError(f"Call mode disagrees with {result.signature}")
            signature = reference.get("signature")
            if signature is None or (
                tuple(self.typeName(parameter_type) for parameter_type in signature["parameters"]),
                self.typeName(signature["returns"]),
            ) != (result.params, result.returns):
                raise LoweringError(f"Call signature disagrees with {result.signature}")
            return result
        signature = reference.get("signature")
        if signature is None:
            raise LoweringError(f"Missing method signature: {key}")
        owner = self.referenceClass(reference)
        name = self.method_names.get(key)
        if name is None:
            self.unresolved.add(key)
            name = f"method_t{reference['tag']}_{reference['member_token']}"
        return MethodRef(
            key,
            owner,
            name,
            tuple(self.typeName(parameter_type) for parameter_type in signature["parameters"]),
            self.typeName(signature["returns"]),
            is_static,
            key in self.method_names,
        )

    def fieldReference(self, reference, mode):
        key = referenceKey(reference)
        if reference.get("field_type") is None:
            raise LoweringError(f"Missing field type: {key}")
        if reference.get("class_offset") is None and not reference["external"]:
            raise LoweringError(
                "Internal static field needs a declaring class binding; offset alone is insufficient"
            )
        owner = self.referenceClass(reference)
        default_name = (
            f"field_static_{reference['internal_offset']}"
            if mode == "static" and not reference["external"]
            else f"field_t{reference['tag']}_{reference['member_token']}"
        )
        name = self.field_names.get(key, default_name)
        if reference["external"] and key not in self.field_names:
            self.unresolved.add(key)
        return FieldRef(
            key,
            owner,
            name,
            self.typeName(reference["field_type"]),
            mode == "static",
            not reference["external"] or key in self.field_names,
        )

    def catchType(self, index):
        if index == 0:
            return "java.lang.Throwable"
        if index not in self.catch_types:
            raise LoweringError(
                f"catch_types[{index}] must resolve the handler's constant-pool class reference"
            )
        return self.catch_types[index]
