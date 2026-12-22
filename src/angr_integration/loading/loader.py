import json
from dataclasses import asdict, dataclass
from pathlib import Path

from src.pysoot_adapter import AdaptedProgram

from ..errors import LoaderError
from ..execution.state import createCallState
from .dependencies import VERSIONS, loadDependencies
from .index import MethodIndex
from .readiness import SUPPORTED_FEATURES, ExecutionReadiness


@dataclass(frozen=True)
class LoadedProgram:
    program: AdaptedProgram
    project: object
    index: MethodIndex
    readiness: ExecutionReadiness
    entry_key: str | None
    dependencies: object

    def methodAddress(self, method_key):
        return self.index.entry(method_key)

    def addressForLabel(self, method_key, label):
        return self.index.atLabel(method_key, label)

    def addressesForOffset(self, method_key, cap_offset):
        return self.index.atOffset(method_key, cap_offset)

    def sourceLocation(self, address):
        return self.index.source(address)

    def _resolveEntryKey(self, method_key):
        key = self.entry_key if method_key is None else method_key
        if key is None:
            raise LoaderError("No unique entry point; pass a CAP method key")
        return key

    def createCallState(self, method_key=None, args=(), *, receiver=None, base_state=None):
        key = self._resolveEntryKey(method_key)
        return createCallState(self, key, args, receiver=receiver, base_state=base_state)

    def createHeapState(self, method_key=None):
        """Подготовить пустую кучу и стек вызовов без исполнения метода."""
        key = self._resolveEntryKey(method_key)
        return self.project.factory.blank_state(addr=self.methodAddress(key))

    def toDict(self):
        return {
            "schema": "cap2soot.angr_loader.report/1",
            "loaded": True,
            "versions": {
                **VERSIONS,
                "pysoot": self.program.backend_version,
                "pysoot_revision": self.program.target_revision,
            },
            "backend": type(self.project.loader.main_object).__name__,
            "architecture": self.project.arch.name,
            "simos": type(self.project.simos).__name__,
            "engine": type(self.project.factory.default_engine).__name__,
            "entry_key": self.entry_key,
            "entry_address": str(self.project.entry) if self.project.entry is not None else None,
            "execution_profile": "checked_heap_and_internal_calls",
            "api_profile": None if self.readiness.api_ is None else self.readiness.api_.name_,
            "api_models": []
            if self.readiness.api_ is None
            else sorted(self.readiness.api_.models_),
            "api_callbacks": []
            if self.readiness.api_ is None
            else sorted(
                key for key, model in self.readiness.api_.models_.items() if model.handler is None
            ),
            "modeled_external_classes": []
            if self.readiness.api_ is None
            else [class_info.name for class_info in self.readiness.api_.classes_],
            "heap_policy": {
                "max_array_length": self.project.loader.main_object.cap_max_array_length_,
                "allocation_length": "uniquely determined",
                "primitive_array_index": "symbolic with separate out-of-bounds path",
                "reference_array_index": "uniquely determined",
                "possible_fault": "split feasible Java exceptions from normal execution",
                "merge": "unsupported",
            },
            "supported_features": sorted(SUPPORTED_FEATURES),
            "classes": list(self.program.classes),
            "applets": [asdict(applet) for applet in self.program.metadata.applets],
            "methods": [
                {
                    "key": key,
                    "signature": str(self.index.descriptors_[key]),
                    "attrs": list(method.attrs),
                    "returns": method.ret,
                    "blocks": len(method.blocks),
                    "statements": sum(len(block.statements) for block in method.blocks),
                    "traps": [asdict(trap) for trap in self.index.traps_[key]],
                    "execution_ready": not self.readiness.issues(key),
                    "execution_issues": [issue.toDict() for issue in self.readiness.issues(key)],
                    "reachable_methods": self.readiness.reachable(key),
                    "reachable_static_methods": tuple(
                        reachable_key
                        for reachable_key in self.readiness.reachable(key)
                        if "STATIC" in self.program.methods[reachable_key].attrs
                    ),
                }
                for key, method in self.program.methods.items()
            ],
            "external_classes": list(self.program.external_classes),
            "external_methods": [
                asdict(external_method) for external_method in self.program.external_methods
            ],
            "external_fields": [
                asdict(external_field) for external_field in self.program.external_fields
            ],
            "unresolved_symbols": list(self.program.unresolved_symbols),
            "required_backend_features": list(self.program.required_backend_features),
            "notes": [
                "Loaded does not mean the applet has been initialized or executed.",
                "External method bodies are not fabricated; API declarations/models require an explicit profile.",
                "Objects, declared static and instance fields, arrays and references use the path-local CAP heap.",
                "API support depends on the selected profile; full JCRE/firewall and power-loss recovery are not implemented.",
                "Java exceptions follow ordered traps and unwind at the caller instruction. Model errors remain diagnostics.",
                "State preparation rejects unsupported reachable methods; errors are never skipped.",
                "Execution readiness checks operations; state-dependent heap guards still apply at runtime.",
                "A prepared instance receiver/base_state is supplied explicitly; install is not run implicitly.",
                "Optional Java Card profiles use bounded Python API models; native firmware is not executed.",
            ],
        }

    def export(self, output_dir):
        root = Path(output_dir)
        root.mkdir(parents=True, exist_ok=True)
        report = self.toDict()
        (root / "load_report.json").write_text(
            json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        locations = [location.toDict() for location in self.index.locations_.values()]
        (root / "addresses.json").write_text(
            json.dumps(locations, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        lines = [
            "angr project loaded (loader report; execution results are separate)",
            f"Backend: {report['backend']}; architecture: {report['architecture']}",
            f"Entry CAP key: {self.entry_key}",
            f"Entry address: {report['entry_address']}",
            f"Classes: {len(report['classes'])}; methods: {len(report['methods'])}",
            f"Unresolved symbols: {len(report['unresolved_symbols'])}",
            f"API profile: {report['api_profile'] or 'disabled'}",
            "",
        ]
        for method in report["methods"]:
            lines.append(f"{method['key']}: {method['signature']}")
            lines.append(f"  Execution ready in loader profile: {method['execution_ready']}")
            for issue in method["execution_issues"]:
                lines.append(
                    f"  [{issue['code']}] {issue['method_key']} label {issue['unit_label']}: {issue['message']}"
                )
        lines.extend(["", *report["notes"]])
        (root / "load_report.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


class AngrLoader:
    def load(
        self,
        program: AdaptedProgram,
        *,
        entry_key: str | None = None,
        max_array_length=4096,
        api_profile=None,
        exports=(),
    ) -> LoadedProgram:
        if not isinstance(program, AdaptedProgram):
            raise LoaderError(
                "AngrLoader.load expects AdaptedProgram, not diagnostic JSON or a CAP path"
            )
        if type(max_array_length) is not int or not 0 <= max_array_length <= 32767:
            raise LoaderError("max_array_length must be an integer in [0, 32767]")
        dependencies = loadDependencies()
        from ..execution.runtime import CAPSimOS, CheckedSootEngine
        from ..javacard_api import JavaCardAPI, createProfile
        from .backend import CAPSootBackend

        index = MethodIndex(program, dependencies.arch)
        if entry_key is None:
            installs = {applet.install_method_key for applet in program.metadata.applets}
            if len(installs) == 1:
                entry_key = next(iter(installs))
            elif not installs:
                candidates = [
                    key
                    for key, method in program.methods.items()
                    if method.blocks
                    and method.name != "<clinit>"
                    and not {"NATIVE", "ABSTRACT"}.intersection(method.attrs)
                ]
                if len(candidates) == 1:
                    entry_key = candidates[0]
        if entry_key is not None:
            index.entry(entry_key)
            if index.method(entry_key).name == "<clinit>":
                raise LoaderError("Class initializers cannot be called directly")
        if isinstance(api_profile, JavaCardAPI):
            api = api_profile
        else:
            packages = {method.key.partition(":")[0] for method in program.external_methods}
            api = createProfile(api_profile, packages=packages, exports=exports)
        readiness = ExecutionReadiness(program, index, api)
        backend = CAPSootBackend(
            program, index, readiness, entry_key, max_array_length=max_array_length
        )
        project = dependencies.angr.Project(
            backend,
            auto_load_libs=False,
            use_sim_procedures=False,
            simos=CAPSimOS,
            engine=CheckedSootEngine,
        )
        return LoadedProgram(program, project, index, readiness, entry_key, dependencies)
