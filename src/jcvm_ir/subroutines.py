from dataclasses import replace

from src.cfg_generator.analysis.subroutines import handlerContext

from .model import Block, Op, Operation


def expandSubroutines(blocks, handlers, plan, bytecode_size):
    """Специализирует finally для каждого места вызова, сохраняя исходные смещения."""
    bases = {context: position * bytecode_size for position, context in enumerate(plan.contexts)}
    expanded, regions = [], []
    by_start = {block.start: block for block in blocks}
    for context, offsets in plan.contexts.items():
        base = bases[context]
        for start in sorted(offsets.intersection(by_start.keys())):
            block = by_start[start]
            operations = []
            for item in block.operations:
                offset = base + item.offset
                if item.offset in plan.entries:
                    operation = Operation(offset, item.mnemonic, Op.NOP)
                elif item.mnemonic == "jsr":
                    target = bases[context + (item.offset,)] + item.targets[0]
                    operation = replace(item, offset=offset, targets=(target,))
                elif item.mnemonic == "ret":
                    target = bases[context[:-1]] + plan.continuations[context[-1]]
                    operation = replace(item, offset=offset, targets=(target,))
                else:
                    operation = replace(
                        item,
                        offset=offset,
                        targets=tuple(base + target for target in item.targets),
                        cases=tuple((value, base + target) for value, target in item.cases),
                    )
                operations.append(operation)
            expanded.append(Block(len(expanded), base + block.start, operations))
        for handler in handlers:
            if any(handler.start <= offset < handler.end for offset in offsets):
                target_base = bases[handlerContext(context, handler)]
                regions.append(
                    replace(
                        handler,
                        start=base + handler.start,
                        end=base + handler.end,
                        target=target_base + handler.target,
                    )
                )
    return expanded, tuple(regions)
