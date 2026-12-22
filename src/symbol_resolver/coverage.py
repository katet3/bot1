"""Проверяет внешние вызовы CAP до построения IR и загрузки angr."""

import argparse
import json
from dataclasses import asdict
from pathlib import Path
from zipfile import BadZipFile

from src.angr_integration.javacard_api import JavaCardRegistry
from src.export_parser import loadExports
from src.jcvm_ir import ReferenceResolver, methodsFromCap
from src.jcvm_ir.lowering import CALL_TAGS
from src.soot_ir import referenceKey

from .catalog import ResolutionError, SymbolCatalog
from .config import initialSymbols
from .declarations import checkSignature


def _calls(cap):
    references = ReferenceResolver(cap)
    for method in methodsFromCap(cap):
        for instruction in method.instructions:
            name = instruction.mnemonic
            if name == "invokeinterface":
                count, index, token = instruction.operands
                reference = references.resolve(index, (1,))
                key = f"{referenceKey(asdict(reference))}:m{token}"
            elif name in CALL_TAGS:
                reference = references.resolve(instruction.operands[0], CALL_TAGS[name])
                key = referenceKey(asdict(reference))
                count = None
            else:
                continue
            if reference.external:
                yield (
                    key,
                    reference.signature,
                    count,
                    {
                        "method": method.name,
                        "offset": instruction.offset,
                        "instruction": name,
                    },
                )


def _category(symbols, key, signature, count, instruction, declaration, model):
    if declaration is None:
        return "missing_symbol"
    if signature is not None:
        try:
            checkSignature(symbols, key, signature, declaration)
        except ResolutionError:
            return "signature_mismatch"
        if declaration.static != (instruction == "invokestatic"):
            return "signature_mismatch"
    elif 1 + sum(2 if kind == "int" else 1 for kind in declaration.parameters) != count:
        return "signature_mismatch"
    if model is None:
        return "missing_model"
    return "callback" if model.handler is None else "bound"


def inspectCalls(cap, catalog, registry):
    symbols = initialSymbols(cap, None)
    symbols.class_names.update(catalog.classes_)
    for key, signature, count, site in _calls(cap):
        declaration = catalog.methods_.get(key.replace(":t4:", ":t3:"))
        model = registry.models_.get(key)
        category = _category(
            symbols, key, signature, count, site["instruction"], declaration, model
        )
        yield {
            "key": key,
            "owner": catalog.classes_.get(key.rsplit(":t", 1)[0]),
            "name": declaration.name if declaration else None,
            "status": category,
            "site": site,
        }


def auditCap(cap, path, *, exports=(), registry=None):
    """Проверяет уже разобранный CAP до разрешения его внешних имён."""
    return _audit(((Path(path), cap),), exports, registry)


def auditCaps(paths, *, exports=(), registry=None):
    """Ранжирует пропуски по числу затронутых CAP, затем по числу мест вызова."""
    files = sorted(set(map(Path, paths)))
    return _audit(tuple((path, None) for path in files), exports, registry)


def _audit(files, exports, registry):
    from src.pipeline import loadCap

    exports = loadExports(exports)
    if registry is None:
        registry = JavaCardRegistry(exports=exports)
    catalog = SymbolCatalog(exports, registry=registry)
    calls, failures = {}, []
    for path, cap in files:
        try:
            if cap is None:
                cap = loadCap(path)
            records = list(inspectCalls(cap, catalog, registry))
        except (BadZipFile, ValueError, OSError, RuntimeError) as error:
            failures.append({"cap": str(path), "error": str(error)})
            continue
        for record in records:
            site = record.pop("site")
            group = calls.setdefault((record["status"], record["key"]), {**record, "sites": []})
            group["sites"].append({"cap": str(path), **site})
    missing = []
    for group in calls.values():
        group["cap_count"] = len({site["cap"] for site in group["sites"]})
        if group["status"] not in ("bound", "callback"):
            missing.append(group)
    missing.sort(key=lambda item: (-item["cap_count"], -len(item["sites"]), item["key"]))
    return {
        "cap_count": len(files),
        "failed": failures,
        "distinct_calls": len({group["key"] for group in calls.values()}),
        "call_sites": sum(len(item["sites"]) for item in calls.values()),
        "callbacks": [group for group in calls.values() if group["status"] == "callback"],
        "missing": missing,
    }


def saveCoverage(report, path):
    path = Path(path)
    path.parent.mkdir(exist_ok=True, parents=True)
    path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="+", type=Path)
    parser.add_argument("--export", action="append", default=[], type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    paths = []
    for path in args.paths:
        if path.is_dir():
            paths.extend(
                item for item in path.rglob("*") if item.is_file() and item.suffix.lower() == ".cap"
            )
        else:
            paths.append(path)
    if not paths:
        parser.error("В указанных каталогах нет CAP")
    try:
        report = auditCaps(paths, exports=args.export)
        if args.output is None:
            print(json.dumps(report, indent=2, ensure_ascii=False))
        else:
            saveCoverage(report, args.output)
    except (ValueError, OSError) as error:
        parser.error(str(error))
    return 2 if report["failed"] else int(bool(report["missing"]))


if __name__ == "__main__":
    raise SystemExit(main())
