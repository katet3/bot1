from src.jcvm_ir.model import BINARY_OPERATORS

from ..memory.schema import PRIMITIVES, isReferenceType, isValueType


def checkArithmetic(node, add, label):
    if type(node).__name__ == "SootUnopExpr":
        if node.op != "neg" or node.type != "int" or node.value.type != "int":
            add("arithmetic", "Expected 32-bit integer negation", label)
        return
    if node.op not in BINARY_OPERATORS or any(
        value.type != "int" for value in (node, node.value1, node.value2)
    ):
        add("arithmetic", f"Unchecked arithmetic semantics: {node.op}<{node.type}>", label)


def checkTypeTest(node, add, label):
    if (
        node.type != "boolean"
        or not isReferenceType(node.value.type)
        or not isReferenceType(node.check_type)
        or node.check_type == "null"
    ):
        add("instanceof_type", "Expected a reference type test", label)


def checkComparison(node, add, label):
    primitive = all(operand.type in PRIMITIVES for operand in (node.value1, node.value2))
    reference = all(isReferenceType(operand.type) for operand in (node.value1, node.value2))
    if not (
        (primitive and node.op in {"eq", "ne", "lt", "le", "gt", "ge"})
        or (reference and node.op in {"eq", "ne"})
    ):
        add(
            "comparison",
            "Expected primitive comparison or reference eq/ne",
            label,
        )


def checkCast(node, add, label):
    if isReferenceType(node.cast_type) and isReferenceType(node.value.type):
        return
    if node.cast_type not in PRIMITIVES or node.value.type not in PRIMITIVES:
        add("cast_type", "Cannot mix primitive and reference casts", label)
    elif node.cast_type == "boolean":
        add(
            "boolean_cast",
            "Numeric-to-boolean conversion is not defined by this profile",
            label,
        )
    elif type(node.value).__name__ != "SootLocal":
        add(
            "cast_operand",
            "angr primitive cast requires a local operand",
            label,
        )


def checkArray(node, add, label):
    name = type(node).__name__
    if name == "SootNewArrayExpr":
        if not isValueType(node.base_type) or node.size.type not in {
            "int",
            "short",
        }:
            add("array_type", "Unsupported array element type/length", label)
    elif name == "SootArrayRef":
        if node.base.type != node.type + "[]" or node.index.type not in {
            "int",
            "short",
        }:
            add("array_type", "Invalid array element or index type", label)
    elif name == "SootLengthExpr" and not node.value.type.endswith("[]"):
        add("array_type", "Array length requires an array reference", label)


EXPRESSION_CHECKS = {
    "SootBinopExpr": checkArithmetic,
    "SootUnopExpr": checkArithmetic,
    "SootInstanceOfExpr": checkTypeTest,
    "SootConditionExpr": checkComparison,
    "SootCastExpr": checkCast,
    "SootNewArrayExpr": checkArray,
    "SootArrayRef": checkArray,
    "SootLengthExpr": checkArray,
}
