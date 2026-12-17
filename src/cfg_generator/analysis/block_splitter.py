from src.cfg_generator.model.basic_block import BasicBlock
from src.cfg_generator.utils.instruction_utils import isTerminator


def splitBasicBlocks(instructions, leaders) -> list[BasicBlock]:
    leader_offsets = set(leaders)
    blocks = []
    current = []
    for instruction in instructions:
        if current and (instruction.offset in leader_offsets or isTerminator(current[-1].mnemonic)):
            blocks.append(_buildBlock(len(blocks), current))
            current = []
        current.append(instruction)
    if current:
        blocks.append(_buildBlock(len(blocks), current))
    return blocks


def _buildBlock(block_id, instructions) -> BasicBlock:
    return BasicBlock(
        id=block_id,
        start_offset=instructions[0].offset,
        end_offset=instructions[-1].offset,
        instructions=instructions,
        successors=[],
        predecessors=[],
    )
