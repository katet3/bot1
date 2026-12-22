from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import asdict, dataclass, fields, is_dataclass
from pathlib import Path
from typing import Any

from src.soot_ir import FieldRef, Local, MethodRef, Trap

from .errors import AdapterError
from .metadata import ProgramMetadata


@dataclass(frozen=True)
class MethodDetails:
    source_name: str
    locals: tuple[Local, ...]
    traps: tuple[Trap, ...]
    source_map: tuple[tuple[int, tuple[int, ...]], ...]
    unit_origins: tuple[tuple[int, int | None, int | None, str | None, tuple[int, ...]], ...]
    normal_successors: tuple[tuple[int, tuple[int, ...]], ...]
    required_backend_features: tuple[str, ...]
    warnings: tuple[str, ...]


def _node(value):
    """Diagnostic JSON for acyclic expression/statement trees, not a pickle."""
    if is_dataclass(value):
        return {
            "node": type(value).__name__,
            **{
                field_info.name: _node(getattr(value, field_info.name))
                for field_info in fields(value)
            },
        }
    if isinstance(value, Mapping):
        return {str(identifier): _node(item) for identifier, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_node(item) for item in value]
    return value


@dataclass(frozen=True)
class AdaptedProgram:
    classes: Mapping[str, Any]
    methods: Mapping[str, Any]
    details: Mapping[str, MethodDetails]
    metadata: ProgramMetadata
    external_methods: tuple[MethodRef, ...]
    external_fields: tuple[FieldRef, ...]
    external_classes: tuple[str, ...]
    unresolved_symbols: tuple[str, ...]
    backend_version: str
    target_revision: str

    @property
    def required_backend_features(self):
        features = {
            feature
            for method_details in self.details.values()
            for feature in method_details.required_backend_features
        }
        if any(
            method.token is not None
            and not {"STATIC", "PRIVATE", "CONSTRUCTOR"}.intersection(method.attrs)
            for class_info in self.metadata.classes
            for method in class_info.methods
        ):
            features.add("cap_virtual_dispatch")
        if any(cls.interface_mappings for cls in self.metadata.classes):
            features.add("cap_interface_dispatch")
        if any(method.name == "<clinit>" for method in self.methods.values()):
            features.add("class_initialization")
        return tuple(sorted(features))

    def requireResolvedSymbols(self):
        if self.unresolved_symbols:
            raise AdapterError("Symbol bindings required: " + ", ".join(self.unresolved_symbols))

    def requireBackendFeatures(self, supported):
        missing = set(self.required_backend_features) - set(supported)
        if missing:
            raise AdapterError("Backend features required: " + ", ".join(sorted(missing)))

    def methodToDict(self, key):
        method, details = self.methods[key], self.details[key]
        return {
            "key": key,
            "class_name": method.class_name,
            "name": method.name,
            "ret": method.ret,
            "params": method.params,
            "attrs": method.attrs,
            "exceptions": method.exceptions,
            "blocks": [_node(block) for block in method.blocks],
            "basic_cfg": {
                str(current_block.idx): [adjacent_block.idx for adjacent_block in successors]
                for current_block, successors in method.basic_cfg.items()
            },
            "exceptional_preds": {
                str(current_block.idx): [adjacent_block.idx for adjacent_block in predecessors]
                for current_block, predecessors in method.exceptional_preds.items()
            },
            "cap": asdict(details),
        }

    def toDict(self):
        declarations = asdict(self.metadata)
        for declaration in declarations["classes"]:
            for field in declaration["fields"]:
                if "STATIC" not in field["attrs"]:
                    del field["initial_value"]
        return {
            "schema": "cap2soot.pysoot_adapter.program/1",
            "pysoot": {
                "installed_version": self.backend_version,
                "target_revision": self.target_revision,
            },
            "classes": [
                {
                    "name": class_info.name,
                    "super_class": class_info.super_class,
                    "interfaces": class_info.interfaces,
                    "attrs": class_info.attrs,
                    "fields": dict(class_info.fields),
                    "methods": [
                        identifier
                        for identifier, method in self.methods.items()
                        if method.class_name == class_info.name
                    ],
                }
                for class_info in self.classes.values()
            ],
            "methods": [self.methodToDict(identifier) for identifier in self.methods],
            "declarations": declarations,
            "external_methods": [asdict(method) for method in self.external_methods],
            "external_fields": [asdict(field_info) for field_info in self.external_fields],
            "external_classes": self.external_classes,
            "unresolved_symbols": self.unresolved_symbols,
            "required_backend_features": self.required_backend_features,
        }

    def toJson(self):
        return json.dumps(self.toDict(), ensure_ascii=False, indent=2)

    def methodToText(self, key):
        method, details = self.methods[key], self.details[key]
        lines = [
            f"{method.class_name}.{method.name}({', '.join(method.params)}) -> {method.ret}",
            f"CAP key: {key}",
            f"Attributes: {', '.join(method.attrs)}",
        ]
        for block in method.blocks:
            lines.append(f"B{block.idx} label={block.label}")
            for statement in block.statements:
                lines.append(
                    f"  {statement.label} @{statement.offset}: {type(statement).__name__}: {statement}"
                )
            lines.append(
                f"  successors: {[adjacent_block.idx for adjacent_block in method.basic_cfg.get(block, ())]}"
            )
        if details.traps:
            lines.append("Traps: " + json.dumps([asdict(trap) for trap in details.traps]))
        return "\n".join(lines) + "\n"

    def export(self, output_dir: Path):
        output_dir = Path(output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)
        (output_dir / "program.json").write_text(self.toJson(), encoding="utf-8")
        for index, key in enumerate(self.methods):
            (output_dir / f"method_{index}.json").write_text(
                json.dumps(self.methodToDict(key), ensure_ascii=False, indent=2), encoding="utf-8"
            )
            (output_dir / f"method_{index}.txt").write_text(
                self.methodToText(key), encoding="utf-8"
            )
