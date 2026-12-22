from itertools import pairwise

from .input import LoweringError
from .model import NUMERIC, Block, Expr

ARITHMETIC_FEATURES = {
    "div": "signed_division",
    "rem": "java_remainder",
    "shl": "left_shift",
    "shr": "arithmetic_right_shift",
    "ushr": "logical_right_shift",
}


def expressionFeatures(expression):
    if expression.kind in ("binary", "unary"):
        yield "int32_wraparound"
        if expression.operator in ARITHMETIC_FEATURES:
            yield ARITHMETIC_FEATURES[expression.operator]
    elif expression.kind == "condition" and expression.operator not in ("eq", "ne"):
        yield "signed_int_comparisons"
    elif expression.kind == "instanceof":
        yield "reference_type_tests"
    elif expression.kind == "cast":
        yield "primitive_casts" if expression.type in NUMERIC else "reference_casts"
    elif expression.kind in ("array", "new_array", "length"):
        yield "java_array_semantics"
    elif expression.kind == "invoke":
        yield "java_calls_and_api_models"


def backendFeatures(units, traps):
    features = {"unit_label_targets"}
    if traps or any(unit.kind == "throw" for unit in units):
        features.add("ordered_exception_dispatch")
    for unit in units:
        for expression in (unit.left, unit.right):
            if isinstance(expression, Expr):
                features.update(expressionFeatures(expression))
    return tuple(sorted(features))


def successors(unit, unit_count):
    """Перечисляет обычные переходы в порядке целей инструкции."""
    if unit.kind in ("goto", "if"):
        yield unit.target
    if unit.kind == "switch":
        for _, target in unit.cases:
            yield target
        yield unit.default_target
    if unit.kind not in ("goto", "switch", "return", "return_void", "throw"):
        if unit.label + 1 >= unit_count:
            raise LoweringError("Method falls off its last unit")
        yield unit.label + 1


def makeBlocks(units, traps):
    leaders = {0}
    terminal = {"goto", "if", "switch", "return", "return_void", "throw"}
    for unit in units:
        if unit.target is not None:
            leaders.add(unit.target)
        if unit.default_target is not None:
            leaders.add(unit.default_target)
        leaders.update(target for _, target in unit.cases)
        if unit.kind in terminal and unit.label + 1 < len(units):
            leaders.add(unit.label + 1)
    leaders.update(trap.handler for trap in traps)
    leaders = sorted(leaders)
    ranges = [tuple(range(start, end)) for start, end in pairwise([*leaders, len(units)])]
    owner = {label: index for index, labels in enumerate(ranges) for label in labels}
    result = []
    ordered_traps = sorted(traps, key=lambda trap: trap.priority)
    for index, labels in enumerate(ranges):
        last = units[labels[-1]]
        normal = [owner[target] for target in successors(last, len(units))]
        exceptional = [
            owner[trap.handler]
            for trap in ordered_traps
            if trap.begin <= labels[-1] and trap.end > labels[0]
        ]
        result.append(
            Block(
                index,
                labels[0],
                labels,
                tuple(dict.fromkeys(normal)),
                tuple(dict.fromkeys(exceptional)),
            )
        )
    return tuple(result)
