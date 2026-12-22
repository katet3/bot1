from collections import defaultdict, deque
from dataclasses import dataclass
from itertools import pairwise

from src.cfg_generator.analysis.handlers import validatedExceptionRegions
from src.cfg_generator.utils.instruction_utils import (
    isConditionalBranch,
    isReturn,
    isSwitch,
    isThrow,
    isUnconditionalBranch,
    switchTargets,
)

MAX_SUBROUTINE_DEPTH = 128
MAX_EXPANDED_INSTRUCTIONS = 100_000


@dataclass(frozen=True)
class SubroutinePlan:
    contexts: dict[tuple[int, ...], set[int]]
    returns: dict[int, tuple[int, ...]]
    entries: set[int]
    continuations: dict[int, int]


def handlerContext(context, region):
    """Исключение из вложенной подпрограммы может выйти во внешний обработчик."""
    for depth, call in enumerate(context):
        if region.start <= call < region.end:
            return context[:depth]
    return context


def localIndex(instruction):
    name = instruction.mnemonic
    return int(name[-1]) if name[-1].isdigit() else instruction.operands[0]


def checkLocals(instruction, addresses, active):
    """Не допускает чтения адреса как данных и перезаписи активного адреса."""
    name = instruction.mnemonic
    if name.endswith("_this") and 0 in addresses:
        raise ValueError(f"{name} at {instruction.offset}: invalid use of a return address")
    store = name.startswith(("astore", "istore", "sstore"))
    if not store and not name.startswith(("aload", "iload", "sload", "sinc", "iinc")):
        return addresses
    index = localIndex(instruction)
    slots = {index, index + 1} if name.startswith("i") else {index}
    if slots & (active if store else addresses):
        raise ValueError(f"{name} at {instruction.offset}: invalid use of a return address")
    return addresses - slots if store else addresses


def analyzeSubroutines(method):
    """Находит продолжения ret с учётом места вызова, вложенности и обработчиков."""
    if not any(item.mnemonic in ("jsr", "ret") for item in method.instructions):
        return None
    instructions = {item.offset: item for item in method.instructions}
    following = {left.offset: right.offset for left, right in pairwise(method.instructions)}
    regions = validatedExceptionRegions(method)
    slots, entries = {}, set()
    for item in method.instructions:
        if item.mnemonic != "jsr":
            continue
        target = instructions.get(item.operands[0])
        if (
            target is None
            or not target.mnemonic.startswith("astore")
            or item.offset not in following
        ):
            raise ValueError(f"jsr at {item.offset}: expected an astore entry and a continuation")
        slot = localIndex(target)
        if not 0 <= slot < method.nargs + method.max_locals:
            raise ValueError(f"jsr at {item.offset}: return address local {slot} out of bounds")
        slots[item.offset] = slot
        entries.add(target.offset)

    contexts, returns = defaultdict(set), defaultdict(set)
    incoming, work = {}, deque()

    def visit(offset, context, addresses, *, call=False):
        if offset not in instructions:
            raise ValueError(f"Invalid subroutine branch target {offset}")
        if offset in entries and not call:
            raise ValueError(f"Subroutine entry {offset} reached without jsr")
        key = offset, context
        old = incoming.get(key)
        if old is not None and addresses <= old:
            return
        if len(context) > MAX_SUBROUTINE_DEPTH or (
            old is None and len(incoming) >= MAX_EXPANDED_INSTRUCTIONS
        ):
            raise ValueError("Subroutine expansion exceeds method budget")
        incoming[key] = addresses if old is None else old | addresses
        work.append(key)

    visit(0, (), frozenset())
    while work:
        offset, context = work.popleft()
        contexts[context].add(offset)
        item = instructions[offset]
        name = item.mnemonic
        addresses = incoming[offset, context]
        for region in regions:
            if region.start <= offset < region.end:
                visit(region.target, handlerContext(context, region), addresses)
        active = {slots[call] for call in context}
        if name == "jsr":
            if slots[offset] in active:
                raise ValueError(f"jsr at {offset}: recursive or overlapping return address")
            visit(item.operands[0], context + (offset,), addresses, call=True)
        elif name == "ret":
            if not context or item.operands[0] != slots[context[-1]]:
                raise ValueError(f"ret at {offset}: no matching return address")
            target = following[context[-1]]
            returns[offset].add(target)
            visit(target, context[:-1], addresses)
        else:
            if offset in entries:
                addresses = addresses | {slots[context[-1]]}
            else:
                addresses = checkLocals(item, addresses, active)
            if isSwitch(name):
                for target in switchTargets(item.operands):
                    visit(target, context, addresses)
            elif isUnconditionalBranch(name):
                visit(item.operands[0], context, addresses)
            elif not isReturn(name) and not isThrow(name):
                if isConditionalBranch(name):
                    visit(item.operands[0], context, addresses)
                visit(following.get(offset), context, addresses)

    reached = set().union(*contexts.values())
    for item in method.instructions:
        if item.offset not in reached and item.mnemonic in ("jsr", "ret"):
            raise ValueError(
                f"{item.mnemonic} at {item.offset}: unreachable subroutine instruction"
            )
    return SubroutinePlan(
        dict(contexts),
        {key: tuple(sorted(value)) for key, value in returns.items()},
        entries,
        {call: following[call] for call in slots},
    )
