from src.cfg_generator.model.edge import CFGEdge, EdgeType
from src.cfg_generator.utils.instruction_utils import (
    isConditionalBranch,
    isReturn,
    isSwitch,
    isThrow,
    isUnconditionalBranch,
    switchTargets,
)


def buildEdges(blocks, subroutines=None) -> list[CFGEdge]:
    edges = []
    by_offset = {block.start_offset: block for block in blocks}

    def connect(source, target, edge_type):
        edges.append(CFGEdge(source=source.id, target=target.id, edge_type=edge_type))
        source.successors.append(target.id)
        target.predecessors.append(source.id)

    for index, block in enumerate(blocks):
        last = block.instructions[-1]
        mnemonic = last.mnemonic
        following = blocks[index + 1] if index + 1 < len(blocks) else None
        if isConditionalBranch(mnemonic):
            connect(block, by_offset[last.operands[0]], EdgeType.CONDITIONAL_TRUE)
            if following is not None:
                connect(block, following, EdgeType.CONDITIONAL_FALSE)
        elif mnemonic == "ret":
            if subroutines is None:
                raise ValueError(f"ret at {last.offset}: missing subroutine analysis")
            for target in subroutines.returns[last.offset]:
                connect(block, by_offset[target], EdgeType.GOTO)
        elif isUnconditionalBranch(mnemonic):
            connect(block, by_offset[last.operands[0]], EdgeType.GOTO)
        elif isSwitch(mnemonic):
            for target_offset in switchTargets(last.operands):
                connect(block, by_offset[target_offset], EdgeType.SWITCH)
        elif following is not None and not isReturn(mnemonic) and not isThrow(mnemonic):
            connect(block, following, EdgeType.FALLTHROUGH)
    return edges
