from ..errors import HeapError

PRIMITIVES = {"byte": 8, "short": 16, "int": 32, "boolean": 1}
_UNSUPPORTED = {"void", "char", "long", "float", "double"}


def isReferenceType(data_type):
    if not isinstance(data_type, str) or not data_type:
        return False
    if data_type.endswith("[]"):
        return isValueType(data_type[:-2])
    return data_type not in {*PRIMITIVES, *_UNSUPPORTED}


def isValueType(data_type):
    return data_type in PRIMITIVES or isReferenceType(data_type)


class HeapSchema:
    """Only declarations actually supplied by CAP/metadata are trusted."""

    def __init__(self, program, extra_classes=(), *, defaults=()):
        self.classes_ = {class_info.name: class_info for class_info in program.metadata.classes}
        for cls in extra_classes:
            if cls.name in self.classes_:
                raise HeapError(
                    "class_hierarchy", f"API declaration conflicts with CAP: {cls.name}"
                )
            self.classes_[cls.name] = cls
        for cls in defaults:
            self.classes_.setdefault(cls.name, cls)

    def lineage(self, data_type):
        result, seen = [], set()
        while data_type and data_type != "java.lang.Object":
            if data_type in seen:
                raise HeapError("class_hierarchy", f"Cycle in class hierarchy at {data_type}")
            seen.add(data_type)
            cls = self.classes_.get(data_type)
            if cls is None:
                raise HeapError("class_hierarchy", f"Missing class declaration: {data_type}")
            result.append(cls)
            data_type = cls.super_class
        return tuple(result)

    def exceptionHierarchy(self, data_type):
        """Возвращает тип исключения и его суперклассы вплоть до Throwable."""
        types = tuple(cls.name for cls in self.lineage(data_type))
        if not types or types[-1] != "java.lang.Throwable":
            raise HeapError("exception_type", f"Not a Throwable: {data_type}")
        return types

    def allocationFields(self, data_type):
        if data_type not in self.classes_:
            raise HeapError("class_hierarchy", f"Cannot allocate undeclared class {data_type}")
        if {"INTERFACE", "ABSTRACT"}.intersection(self.classes_[data_type].attrs):
            raise HeapError("allocation_type", f"Cannot instantiate {data_type}")
        result = []
        for cls in self.lineage(data_type):
            for field in cls.fields:
                if "STATIC" not in field.attrs:
                    if not isValueType(field.type):
                        raise HeapError("field_type", f"Unsupported field type {field.type}")
                    result.append((cls.name, field))
        return tuple(result)

    def field(self, owner, name, data_type):
        cls = self.classes_.get(owner)
        field = (
            next((field_info for field_info in cls.fields if field_info.name == name), None)
            if cls
            else None
        )
        if field is None or field.type != data_type or "STATIC" in field.attrs:
            raise HeapError(
                "field_declaration", f"Missing instance field: {owner}.{name}<{data_type}>"
            )
        return field

    def staticField(self, owner, name, data_type):
        cls = self.classes_.get(owner)
        if cls is not None:
            for field in cls.fields:
                if (
                    field.name == name
                    and field.type == data_type
                    and "STATIC" in field.attrs
                    and field.offset is not None
                    and isValueType(data_type)
                ):
                    return field
        raise HeapError(
            "field_declaration",
            f"SootStaticFieldRef requires a CAP declaration: {owner}.{name}<{data_type}>",
        )

    def assignable(self, actual, expected):
        if actual == expected:
            return True
        if not isReferenceType(actual) or not isReferenceType(expected):
            return False
        if expected == "java.lang.Object":
            return True
        if actual.endswith("[]"):
            if not expected.endswith("[]"):
                return False
            actual_element, expected_element = actual[:-2], expected[:-2]
            if actual_element in PRIMITIVES or expected_element in PRIMITIVES:
                return actual_element == expected_element
            return self.assignable(actual_element, expected_element)
        if expected.endswith("[]"):
            return False

        todo, seen, unknown = [actual], set(), set()
        while todo:
            current = todo.pop()
            if current == expected:
                return True
            if current in seen or current == "java.lang.Object":
                continue
            seen.add(current)
            cls = self.classes_.get(current)
            if cls is None:
                unknown.add(current)
                continue
            todo.extend(
                parent_type for parent_type in (cls.super_class, *cls.interfaces) if parent_type
            )
        if unknown:
            raise HeapError(
                "class_hierarchy", "Incomplete hierarchy: " + ", ".join(sorted(unknown))
            )
        return False
