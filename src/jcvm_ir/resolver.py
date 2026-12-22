from dataclasses import replace

from .model import IRValidationError, Reference, Signature, Type


class DescriptorTypes:
    def __init__(self, descriptor):
        raw_types = descriptor.types.raw_types
        descriptor_base = 2 + 2 * descriptor.types.constant_pool_count
        self.offsets_ = descriptor.types.constant_pool_types
        self.entries_ = {}
        position = 0
        while position < len(raw_types):
            start = position
            count = raw_types[position]
            position += 1
            size = (count + 1) // 2
            raw = raw_types[position : position + size]
            if not count or len(raw) != size:
                raise IRValidationError("Truncated or empty type descriptor")
            position += size
            nibbles = [
                nibble for packed_byte in raw for nibble in (packed_byte >> 4, packed_byte & 15)
            ]
            if count % 2 and nibbles[-1] != 0:
                raise IRValidationError("Nonzero descriptor padding")
            nibbles = nibbles[:count]
            types = []
            nibble_index = 0
            names = {
                1: "void",
                2: "boolean",
                3: "byte",
                4: "short",
                5: "int",
                6: "reference",
                10: "boolean[]",
                11: "byte[]",
                12: "short[]",
                13: "int[]",
                14: "reference[]",
            }
            while nibble_index < count:
                code = nibbles[nibble_index]
                nibble_index += 1
                if code not in names:
                    raise IRValidationError(f"Unknown descriptor nibble {code}")
                class_reference = None
                if code in (6, 14):
                    if nibble_index + 4 > count:
                        raise IRValidationError("Truncated class reference in descriptor")
                    class_reference = 0
                    for nibble in nibbles[nibble_index : nibble_index + 4]:
                        class_reference = (class_reference << 4) | nibble
                    nibble_index += 4
                types.append(Type(names[code], class_reference))
            self.entries_[descriptor_base + start] = tuple(types)

    def get(self, offset):
        if offset not in self.entries_:
            raise IRValidationError(f"Invalid type descriptor offset {offset}")
        return self.entries_[offset]

    def signature(self, offset):
        types = self.get(offset)
        if any(value_type.kind == "void" for value_type in types[:-1]):
            raise IRValidationError("Void method parameter")
        return Signature(types[:-1], types[-1])


class ReferenceResolver:
    def __init__(self, cap_file, interface_signatures=None):
        self.cap_ = cap_file
        self.interface_signatures_ = dict(interface_signatures or {})
        self.types_ = DescriptorTypes(cap_file.descriptor)
        self.static_owners_ = {}
        for descriptor in cap_file.descriptor.classes:
            for field in getattr(descriptor, "fields", ()):
                if field.is_static:
                    offset = ((field.field_ref.class_ref & 255) << 8) | field.field_ref.token
                    if offset in self.static_owners_:
                        raise IRValidationError(f"Ambiguous static field at offset {offset}")
                    self.static_owners_[offset] = descriptor.this_class_ref
        if len(self.types_.offsets_) != len(cap_file.constant_pool.constant_pool):
            raise IRValidationError("Descriptor/constant pool count mismatch")

    def _superMethod(self, reference):
        """Ссылка CONSTANT_SuperMethodref задаёт класс вызывающего метода."""
        hierarchy = {
            item.offset: item.super_class_ref for item in self.cap_.class_component.classes
        }
        descriptors = {item.this_class_ref: item for item in self.cap_.descriptor.classes}
        offset = reference.class_offset
        visited = set()
        while offset in hierarchy and offset not in visited:
            visited.add(offset)
            parent = hierarchy[offset]
            if parent.is_external:
                packages = self.cap_.import_component.packages
                if not 0 <= parent.package_token < len(packages):
                    raise IRValidationError("Invalid superclass package index")
                package = packages[parent.package_token]
                return replace(
                    reference,
                    external=True,
                    package_aid=package.aid.hex(),
                    package_version=(package.major_version, package.minor_version),
                    class_token=parent.class_token,
                    class_offset=None,
                )
            offset = parent.internal_offset
            if offset in visited or offset not in descriptors:
                break
            for method in descriptors[offset].methods:
                if method.token == reference.member_token and not method.access_flags & (
                    0x02 | 0x08 | 0x80
                ):
                    return replace(reference, class_offset=offset)
        raise IRValidationError(f"Missing super method for cp#{reference.cp_index}")

    def resolve(self, index, expected_tags):
        pool = self.cap_.constant_pool.constant_pool
        if not isinstance(index, int) or not 0 <= index < len(pool):
            raise IRValidationError(f"Invalid constant pool index {index}")
        entry = pool[index]
        if entry.tag not in expected_tags:
            raise IRValidationError(f"cp#{index}: expected tags {expected_tags}, got {entry.tag}")
        external = getattr(entry, "is_external", getattr(entry, "is_external_class", False))
        package = self.cap_.header.package
        if external:
            token = entry.package_token
            packages = self.cap_.import_component.packages
            if token is None or not 0 <= token < len(packages):
                raise IRValidationError(f"Invalid package token {token}")
            package = packages[token]
        type_offset = self.types_.offsets_[index]
        signature = None
        field_type = None
        if entry.tag in (3, 4, 6):
            signature = self.types_.signature(type_offset)
        elif entry.tag in (2, 5):
            types = self.types_.get(type_offset)
            if len(types) != 1 or types[0].kind == "void":
                raise IRValidationError("Invalid field descriptor")
            field_type = types[0]
        class_offset = getattr(entry, "class_internal_offset", None)
        if not external and entry.tag == 1:
            class_offset = entry.internal_offset
        if not external and entry.tag == 5:
            class_offset = self.static_owners_.get(entry.internal_offset)
            if class_offset is None:
                raise IRValidationError(
                    f"Missing static field declaration at offset {entry.internal_offset}"
                )
        reference = Reference(
            index,
            entry.tag,
            package.aid.hex(),
            (package.major_version, package.minor_version),
            external,
            getattr(entry, "class_token", None),
            class_offset,
            getattr(entry, "token", None),
            getattr(entry, "internal_offset", None) if entry.tag in (5, 6) else None,
            signature,
            field_type,
        )

        return self._superMethod(reference) if entry.tag == 4 and not external else reference

    def classType(self, index, *, array=False):
        class_reference = self.resolve(index, (1,))
        entry = self.cap_.constant_pool.constant_pool[index]
        encoded = (
            0x8000 | entry.package_token << 8 | class_reference.class_token
            if class_reference.external
            else class_reference.class_offset
        )
        return class_reference, Type("reference[]" if array else "reference", encoded)

    def resolveInterface(self, index, method_token, nargs):
        """Classref + method token; its signature is NOT stored in the CP.

        Bindings use the ordinary reference identity with tag 1 (Classref),
        plus the interface method token. Never guess argument types from nargs.
        """
        if type(method_token) is not int or not 0 <= method_token <= 255:
            raise IRValidationError("Invalid interface method token")
        if type(nargs) is not int or not 1 <= nargs <= 255:
            raise IRValidationError("Invalid invokeinterface nargs")
        class_reference = self.resolve(index, (1,))
        owner = (
            f"c{class_reference.class_token}"
            if class_reference.external
            else f"o{class_reference.class_offset}"
        )
        major, minor = class_reference.package_version
        key = f"{class_reference.package_aid}@{major}.{minor}:{owner}:t1:m{method_token}"
        if key not in self.interface_signatures_:
            raise IRValidationError(f"Missing explicit interface signature: {key}")
        spec = self.interface_signatures_[key]

        def readType(value, *, returns=False):
            if not isinstance(value, dict) or set(value) - {"kind", "class_ref"}:
                raise IRValidationError(f"Invalid interface type binding: {key}")
            kind = value.get("kind")
            allowed = {
                "boolean",
                "byte",
                "short",
                "int",
                "reference",
                "boolean[]",
                "byte[]",
                "short[]",
                "int[]",
                "reference[]",
            }
            if returns:
                allowed.add("void")
            class_ref = value.get("class_ref")
            if (
                not isinstance(kind, str)
                or kind not in allowed
                or (
                    class_ref is not None
                    and (
                        kind not in ("reference", "reference[]")
                        or type(class_ref) is not int
                        or not 0 <= class_ref <= 65535
                    )
                )
            ):
                raise IRValidationError(f"Invalid interface type binding: {key}")
            return Type(kind, class_ref)

        if (
            not isinstance(spec, dict)
            or set(spec) != {"parameters", "returns"}
            or not isinstance(spec["parameters"], list)
        ):
            raise IRValidationError(f"Invalid interface signature binding: {key}")
        signature = Signature(
            tuple(readType(value_type) for value_type in spec["parameters"]),
            readType(spec["returns"], returns=True),
        )
        if 1 + sum(value_type.slots for value_type in signature.parameters) != nargs:
            raise IRValidationError(f"Interface signature/nargs mismatch: {key}")
        return replace(class_reference, member_token=method_token, signature=signature)
