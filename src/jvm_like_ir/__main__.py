import argparse
from pathlib import Path

from src.jcvm_ir import IRBuilder, ReferenceResolver, methodsFromCap

from .builder import JVMLikeIRBuilder


def main():
    from src.cap_decompile.container.cap_container import CAPContainer
    from src.cap_decompile.model.cap_file import CAPFileBuilder

    parser = argparse.ArgumentParser(
        description="python -m src.jvm_like_ir examples/compiled/symdemo/symdemo.cap --output jvm_ir_output"
    )
    parser.add_argument("cap", type=Path)
    parser.add_argument("--output", type=Path, default=Path("jvm_ir_output"))
    args = parser.parse_args()
    container = CAPContainer(args.cap)
    container.load()
    cap = CAPFileBuilder.build(container)
    jcvm_builder = IRBuilder(ReferenceResolver(cap))
    builder = JVMLikeIRBuilder()
    results = [builder.build(jcvm_builder.build(method)) for method in methodsFromCap(cap)]
    args.output.mkdir(parents=True, exist_ok=True)
    for index, ir in enumerate(results):
        (args.output / f"method_{index}.json").write_text(ir.toJson(), encoding="utf-8")
        (args.output / f"method_{index}.txt").write_text(ir.toText(), encoding="utf-8")
        count = sum(len(block.statements) for block in ir.blocks)
        print(f"METHOD {index}: {len(ir.blocks)} blocks, {len(ir.edges)} edges, {count} statements")


if __name__ == "__main__":
    main()
