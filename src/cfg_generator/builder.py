from src.cfg_generator.analysis.block_splitter import splitBasicBlocks
from src.cfg_generator.analysis.edge_builder import buildEdges
from src.cfg_generator.analysis.exception_edges import buildExceptionEdges
from src.cfg_generator.analysis.leaders import findLeaders
from src.cfg_generator.analysis.subroutines import analyzeSubroutines
from src.cfg_generator.model.cfg import CFG


def buildCfg(method) -> CFG:
    """Построить обычные и исключительные переходы одного метода."""
    blocks = splitBasicBlocks(method.instructions, findLeaders(method))
    edges = buildEdges(blocks, analyzeSubroutines(method))
    edges.extend(buildExceptionEdges(blocks, method))

    if blocks:
        blocks[0].is_entry = True

    for block in blocks:
        block.is_exit = not block.successors

    offset_to_block = {block.start_offset: block.id for block in blocks}

    return CFG(
        method_name=method.token,
        entry_block=0,
        blocks=blocks,
        edges=edges,
        offset_to_block=offset_to_block,
    )
