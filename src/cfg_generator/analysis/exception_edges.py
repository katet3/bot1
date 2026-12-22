from src.cfg_generator.analysis.handlers import validatedExceptionRegions
from src.cfg_generator.model.edge import CFGEdge, EdgeType


def buildExceptionEdges(blocks, method):
    regions = validatedExceptionRegions(method)
    if not regions:
        return []

    offset_to_block = {block.start_offset: block.id for block in blocks}
    block_by_id = {block.id: block for block in blocks}

    for index, region in enumerate(regions):
        for field in ("start", "end", "target"):
            offset = getattr(region, field)
            if field == "end" and offset == len(method.bytecodes):
                continue
            if offset not in offset_to_block:
                raise ValueError(
                    f"Exception handler {index}: {field} {offset} is not a block start; "
                    "split blocks at exception-region boundaries first"
                )

    edges = []
    for region in regions:
        handler_block_id = offset_to_block[region.target]

        block_by_id[handler_block_id].is_exception_handler = True

        for block in blocks:
            if region.start <= block.start_offset < region.end:
                edge = CFGEdge(
                    source=block.id, target=handler_block_id, edge_type=EdgeType.EXCEPTION
                )
                edges.append(edge)
                block.successors.append(handler_block_id)
                block_by_id[handler_block_id].predecessors.append(block.id)

    return edges
