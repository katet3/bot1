from __future__ import annotations

import argparse
import shutil
import sys
from collections.abc import Iterable, Sequence
from pathlib import Path

from src.cfg_generator.model.cfg import CFG
from src.cfg_generator.visualization.ascii_exporter import ASCIIExporter
from src.jcvm_ir import MethodInput
from src.jcvm_ir import MethodIR as JCVMMethodIR
from src.paths import DEFAULT_CAP, DEFAULT_SYMBOLS, OUTPUT_DIR
from src.pipeline import (
    buildProgramStages,
    buildPysootModel,
    loadAngrProgram,
    loadCap,
)
from src.soot_ir import Method as SootMethodIR
from src.soot_ir import Program
from src.stackless_ir import Method as StacklessMethodIR
from src.symbol_resolver import saveSymbols
from src.symbol_resolver.coverage import auditCap, saveCoverage


def exportIrMethods(
    methods: Iterable[JCVMMethodIR | StacklessMethodIR | SootMethodIR],
    output_dir: Path,
    text_suffix: str = ".txt",
) -> None:
    """Сохранить JSON и читаемый текст каждого метода."""
    output_dir.mkdir(parents=True, exist_ok=True)
    for index, method in enumerate(methods):
        stem = f"method_{index}"
        (output_dir / f"{stem}.json").write_text(method.toJson(), encoding="utf-8")
        (output_dir / f"{stem}{text_suffix}").write_text(method.toText(), encoding="utf-8")


def exportSootIr(program: Program, output_dir: Path) -> None:
    """Сохранить тела методов и общую модель Soot-программы."""
    exportIrMethods(program.methods, output_dir, text_suffix=".jimple")
    (output_dir / "program.json").write_text(program.toJson(), encoding="utf-8")


def exportCfgs(cfgs: Sequence[CFG], output_dir: Path, *, render_png: bool = True) -> None:
    """Сохранить текстовые графы и, при необходимости, PNG."""
    output_dir.mkdir(parents=True, exist_ok=True)
    text_exporter = ASCIIExporter()
    for index, cfg in enumerate(cfgs):
        (output_dir / f"method_{index}.txt").write_text(text_exporter.export(cfg), encoding="utf-8")
    if not render_png:
        return

    try:
        from src.cfg_generator.visualization.dot_exporter import DotExporter
    except ModuleNotFoundError as exc:
        if exc.name != "graphviz":
            raise
        raise RuntimeError(
            "Для PNG установите Python-пакет graphviz или используйте --no-png"
        ) from exc
    if shutil.which("dot") is None:
        raise RuntimeError(
            "Для PNG установите Graphviz и добавьте dot в PATH или используйте --no-png"
        )
    image_exporter = DotExporter()
    for index, cfg in enumerate(cfgs):
        image_exporter.export(
            cfg,
            output_path=(output_dir / f"method_{index}").as_posix(),
            format="png",
        )


def printDebugOutput(methods: Sequence[MethodInput], cfgs: Sequence[CFG]) -> None:
    """Показать инструкции и CFG отдельно от этапов преобразования."""
    exporter = ASCIIExporter()
    for index, (method, cfg) in enumerate(zip(methods, cfgs, strict=True)):
        print("=" * 60)
        print(f"METHOD {index}: {method.name}")
        print("=" * 60)
        for instruction in method.instructions:
            print(instruction)
        print()
        print(exporter.export(cfg))


def parseArguments(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Запуск этапов CAP -> CFG -> JCVM IR -> Stackless IR -> Soot IR -> pysoot -> angr."
    )
    parser.add_argument(
        "--cap",
        type=Path,
        help="Входной CAP-файл (по умолчанию examples/compiled/name1/name1.cap)",
    )
    parser.add_argument(
        "--symbols",
        type=Path,
        help="Необязательная таблица имён и сигнатур для переданного CAP",
    )
    parser.add_argument(
        "--export",
        "--exports",
        action="append",
        type=Path,
        default=[],
        dest="exports",
        help="Файл EXP или каталог экспортов SDK. Можно указать несколько раз",
    )
    parser.add_argument(
        "--output-root",
        type=Path,
        default=OUTPUT_DIR,
        help="Общий каталог результатов (по умолчанию outputs рядом с main.py)",
    )
    parser.add_argument("--no-png", action="store_true", help="Сохранить CFG только текстом")
    parser.add_argument("--quiet", action="store_true", help="Не печатать инструкции и CFG")
    parser.add_argument("--no-pysoot", action="store_true", help="Завершить конвейер на Soot IR")
    parser.add_argument(
        "--no-angr", action="store_true", help="Завершить конвейер до загрузчика angr"
    )
    parser.add_argument(
        "--angr-entry", help="Устойчивый CAP-ключ метода входа (из pysoot_output/program.json)"
    )
    parser.add_argument(
        "--javacard-profile",
        choices=(
            "auto",
            "none",
            "name1",
            "symdemo",
            "transaction_test",
            "crypto_test",
            "signature_test",
            "rsa_test",
            "ec_test",
        ),
        help="По умолчанию auto использует реестр API. none отключает модели",
    )
    args = parser.parse_args(argv)
    if args.cap is None:
        args.cap = DEFAULT_CAP
        if args.symbols is None and DEFAULT_SYMBOLS.is_file():
            args.symbols = DEFAULT_SYMBOLS
    if args.angr_entry and (args.no_angr or args.no_pysoot):
        parser.error("--angr-entry нельзя использовать вместе с --no-angr или --no-pysoot")
    if args.javacard_profile and (args.no_angr or args.no_pysoot):
        parser.error("--javacard-profile требует загрузки angr")
    if args.javacard_profile is None and not (args.no_angr or args.no_pysoot):
        args.javacard_profile = "auto"
    if args.javacard_profile == "none":
        args.javacard_profile = None
    return args


def exportResults(args, stages, pysoot_program, loaded_program):
    symbols, program = stages.symbols, stages.program
    exportIrMethods(stages.stack_methods, args.output_root / "ir_output")
    output_symbols = args.output_root / "symbols.json"
    if args.symbols is None or args.symbols.resolve() != output_symbols.resolve():
        saveSymbols(symbols, output_symbols)
    exportIrMethods(stages.stackless_methods, args.output_root / "stackless_ir_output")
    exportSootIr(program, args.output_root / "soot_output")
    if pysoot_program is not None:
        pysoot_program.export(args.output_root / "pysoot_output")
    if loaded_program is not None:
        loaded_program.export(args.output_root / "angr_output")
    exportCfgs(stages.graphs, args.output_root / "cfg_output", render_png=not args.no_png)


def printSummary(args, stages, pysoot_program, loaded_program):
    program = stages.program
    if not args.quiet:
        printDebugOutput(stages.methods, stages.graphs)
    print(f"Обработано методов: {len(program.methods)}")
    print(f"Результаты: {args.output_root.resolve()}")
    if pysoot_program is not None:
        print(
            f"pysoot: классов {len(pysoot_program.classes)}, методов {len(pysoot_program.methods)}"
        )
    if loaded_program is not None:
        print(f"angr: проект загружен; вход: {loaded_program.entry_key}")
        print(
            "Исполнение апплета не запускалось; ограничения указаны в angr_output/load_report.txt"
        )
    unresolved = (
        pysoot_program.unresolved_symbols
        if pysoot_program is not None
        else program.unresolved_symbols
    )
    if unresolved:
        print(f"Внешних символов без привязки: {len(unresolved)}")
        for key in unresolved:
            print(f"  {key}")
        print("Укажите соответствующий файл --export или дополните --symbols")


def main(argv: Sequence[str] | None = None) -> int:
    args = parseArguments(argv)
    try:
        cap_file = loadCap(args.cap)
        if args.javacard_profile == "auto" or args.no_pysoot or args.no_angr:
            coverage = auditCap(cap_file, args.cap, exports=args.exports)
            report = args.output_root / "api_coverage.json"
            saveCoverage(coverage, report)
            if coverage["missing"] or coverage["failed"]:
                print(f"Пробелы в поддержке API перечислены в {report}", file=sys.stderr)
        stages = buildProgramStages(cap_file, args.symbols, exports=args.exports)
        pysoot_program = loaded_program = None
        if not args.no_pysoot:
            pysoot_program = buildPysootModel(cap_file, stages.program, stages.symbols)
            if not args.no_angr:
                loaded_program = loadAngrProgram(
                    pysoot_program,
                    entry_key=args.angr_entry,
                    api_profile=args.javacard_profile,
                    exports=args.exports,
                )
        exportResults(args, stages, pysoot_program, loaded_program)
        printSummary(args, stages, pysoot_program, loaded_program)
        return 0
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Ошибка конвейера: {exc}", file=sys.stderr)
        return 1
