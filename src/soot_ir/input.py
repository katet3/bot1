from __future__ import annotations

import json
from dataclasses import asdict, is_dataclass
from enum import Enum


class LoweringError(ValueError):
    pass


def plain(value):
    if isinstance(value, Enum):
        return value.value
    if is_dataclass(value):
        return plain(asdict(value))
    if isinstance(value, dict):
        return {key: plain(item_value) for key, item_value in value.items()}
    if isinstance(value, (list, tuple)):
        return [plain(item_value) for item_value in value]
    return value


def readMethod(value):
    if not isinstance(value, (dict, str)) and callable(getattr(value, "validate", None)):
        value.validate()
    if isinstance(value, str):
        value = json.loads(value)
    value = plain(value)
    if not isinstance(value, dict):
        raise LoweringError("Expected src.stackless_ir.Method, dict or JSON string")
    if value.get("schema_version", 1) != 1:
        raise LoweringError("Unsupported stackless_ir schema_version")
    required = (
        "name",
        "entry",
        "signature",
        "arguments",
        "local_slot_count",
        "blocks",
        "edges",
        "handlers",
    )
    for key in required:
        if key not in value:
            raise LoweringError(f"Missing input field: {key}")
    if not value["signature"]:
        raise LoweringError("Method signature is required")
    return value


def kind(data_type):
    return data_type["kind"] if isinstance(data_type, dict) else data_type


def stackKind(data_type):
    key = kind(data_type)
    if key in ("byte", "boolean", "short"):
        return "short"
    if key == "reference" or key.endswith("[]"):
        return "reference"
    if key in ("int", "void"):
        return key
    raise LoweringError(f"Unknown Java Card type: {key!r}")


def operationName(statement):
    """Explicit aliases only: unknown operations always fail in the builder."""
    operation = statement["op"]
    return {
        "load": "load_local",
        "store": "store_local",
        "compare_signed": "compare",
        "field_load": "load_field",
        "field_store": "store_field",
        "new": "new_object",
        "arraylength": "array_length",
    }.get(operation, operation)


def terminatorKind(terminator):
    return {"if": "branch", "jump": "goto", "fallthrough": "goto"}.get(
        terminator["kind"], terminator["kind"]
    )
