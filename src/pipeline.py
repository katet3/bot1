from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from src.cap_decompile.container.cap_container import CAPContainer
from src.cap_decompile.model.cap_file import CAPFile, CAPFileBuilder
from src.cfg_generator.builder import buildCfg
from src.cfg_generator.model.cfg import CFG
from src.export_parser import loadExports
from src.jcvm_ir import IRBuilder, MethodInput, ReferenceResolver, methodsFromCap
from src.jcvm_ir import MethodIR as JCVMMethodIR
from src.pysoot_adapter import AdaptedProgram, PySootAdapter, metadataFromCap
from src.soot_ir import Program, SootIRBuilder, SymbolTable
from src.stackless_ir import Method as StacklessMethodIR
from src.stackless_ir import StacklessIRBuilder
from src.symbol_resolver import SymbolResolver
from src.verification_engine.verifier import Verifier


def loadCap(cap_path: Path) -> CAPFile:
    """Прочитать CAP-контейнер, разобрать компоненты и связать модель."""
    container = CAPContainer(cap_path)
    container.load()
    return CAPFileBuilder.build(container)


def extractMethods(cap_file: CAPFile) -> list[MethodInput]:
    """Получить инструкции методов вместе с сигнатурами и метаданными."""
    methods = methodsFromCap(cap_file)
    if not methods and not any(cls.methods for cls in cap_file.descriptor.classes):
        raise ValueError("В CAP-файле нет методов для обработки")
    return methods


def buildCfgs(methods: Sequence[MethodInput]) -> list[CFG]:
    """Построить CFG для каждого метода, сохраняя порядок методов."""
    return [buildCfg(method) for method in methods]


def verifyMethods(methods: Sequence[MethodInput], cfgs: Sequence[CFG] | None = None) -> None:
    """Проверить переданные графы или построить их по методам."""
    verifier = Verifier()
    if cfgs is None:
        cfgs = buildCfgs(methods)
    for index, (method, graph) in enumerate(zip(methods, cfgs, strict=True)):
        report = verifier.verifyGraph(graph)
        if not report.success:
            raise ValueError(
                f"Верификация METHOD {index} ({method.name}) не пройдена:\n{report.toText()}"
            )


def buildJcvmIr(
    cap_file: CAPFile,
    methods: Sequence[MethodInput],
    cfgs: Sequence[CFG],
    *,
    interface_signatures: dict | None = None,
) -> list[JCVMMethodIR]:
    """Нормализовать JCVM-инструкции и проверить их стековую семантику."""
    builder = IRBuilder(ReferenceResolver(cap_file, interface_signatures))
    return [builder.build(method, cfg=cfg) for method, cfg in zip(methods, cfgs, strict=True)]


def buildStacklessIr(methods: Sequence[JCVMMethodIR]) -> list[StacklessMethodIR]:
    """Устранить стек и получить явные значения и параметры блоков."""
    builder = StacklessIRBuilder()
    return [builder.build(method) for method in methods]


def loadSymbols(symbols_path: Path) -> SymbolTable:
    """Загрузить общую таблицу имён для Soot IR и pysoot adapter."""
    config = json.loads(symbols_path.read_text(encoding="utf-8-sig"))
    return SymbolTable.fromDict(config)


def buildSootIr(methods: Sequence[StacklessMethodIR], symbols: SymbolTable) -> Program:
    """Построить Soot IR для всех методов и разрешить внутренние вызовы."""
    return SootIRBuilder(symbols).buildProgram(methods)


def buildPysootModel(cap_file: CAPFile, program: Program, symbols: SymbolTable) -> AdaptedProgram:
    """Передать объявления классов CAP и построить объекты pysoot."""
    metadata = metadataFromCap(cap_file, symbols)
    return PySootAdapter().build(program, metadata)


@dataclass(frozen=True)
class ProgramStages:
    methods: list[MethodInput]
    graphs: list[CFG]
    stack_methods: list[JCVMMethodIR]
    stackless_methods: list[StacklessMethodIR]
    program: Program
    symbols: SymbolTable


def buildProgramStages(
    cap_file: CAPFile, symbols=None, *, exports=(), registry=None
) -> ProgramStages:
    methods = extractMethods(cap_file)
    resolver = SymbolResolver(exports, registry=registry)
    symbols = resolver.resolve(cap_file, symbols, methods=methods)
    graphs = buildCfgs(methods)
    verifyMethods(methods, graphs)
    stack_methods = buildJcvmIr(
        cap_file, methods, graphs, interface_signatures=symbols.interface_signatures
    )
    stackless_methods = buildStacklessIr(stack_methods)
    program = buildSootIr(stackless_methods, symbols) if methods else Program((), ())
    return ProgramStages(methods, graphs, stack_methods, stackless_methods, program, symbols)


def buildAdaptedProgram(
    cap_file: CAPFile, symbols=None, *, exports=(), registry=None
) -> AdaptedProgram:
    stages = buildProgramStages(cap_file, symbols, exports=exports, registry=registry)
    return buildPysootModel(cap_file, stages.program, stages.symbols)


def loadAngrProgram(
    program: AdaptedProgram, *, entry_key: str | None = None, api_profile="auto", exports=()
):
    """Создать angr.Project без выполнения методов апплета."""
    from src.angr_integration import AngrLoader

    return AngrLoader().load(program, entry_key=entry_key, api_profile=api_profile, exports=exports)


def loadApplet(cap_path: Path | str, *, symbols=None, exports=(), api_profile="auto"):
    """Готовит CAP к установке в JavaCardSession без запуска кода апплета."""
    from src.angr_integration.javacard_api import JavaCardAPI

    exports = loadExports(exports)
    registry = api_profile if isinstance(api_profile, JavaCardAPI) else None
    program = buildAdaptedProgram(
        loadCap(Path(cap_path)), symbols, exports=exports, registry=registry
    )
    program.requireResolvedSymbols()
    return loadAngrProgram(program, api_profile=api_profile, exports=exports)
