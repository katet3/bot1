from src.cfg_generator.analysis.handlers import validatedExceptionRegions
from src.cfg_generator.utils.instruction_utils import (
    isConditionalBranch,
    isSwitch,
    isTerminator,
    isUnconditionalBranch,
    rejectUnsupportedControlFlow,
    switchTargets,
)


def findLeaders(method) -> list[int]:
    """Find ordinary branch leaders and validated exception-region boundaries."""

    instructions = method.instructions
    rejectUnsupportedControlFlow(instructions)
    regions = validatedExceptionRegions(method)

    if not instructions:
        return []

    leaders = {instructions[0].offset}

    for region in regions:
        leaders.update((region.start, region.target))
        if region.end < len(method.bytecodes):
            leaders.add(region.end)

    for index, instruction in enumerate(instructions):
        mnemonic = instruction.mnemonic

        if isConditionalBranch(mnemonic) or isUnconditionalBranch(mnemonic):
            leaders.add(instruction.operands[0])
        elif isSwitch(mnemonic):
            leaders.update(switchTargets(instruction.operands))

        if isTerminator(mnemonic) and index + 1 < len(instructions):
            leaders.add(instructions[index + 1].offset)

    return sorted(leaders)
