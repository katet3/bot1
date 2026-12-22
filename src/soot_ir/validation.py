import re
from collections import deque

from .analysis import makeBlocks, successors
from .input import LoweringError
from .model import NUMERIC, Expr, InstanceOfExpr, Value


def compatible(source, target):
    if source == target:
        return True
    if source == "null":
        return target not in NUMERIC and target != "void"
    return source not in NUMERIC and target == "java.lang.Object"


def localUses(value):
    if isinstance(value, Value) and value.kind == "local":
        return {value.name}
    if isinstance(value, Expr):
        return {operand.name for operand in value.operands if operand.kind == "local"}
    return set()


def validate(method):
    MethodValidator(method).validate()


class MethodValidator:
    """Проверяет типы Soot, граф переходов и определённость локальных переменных."""

    def __init__(self, method):
        self.method_ = method
        self.units_ = method.units
        self.local_types_ = {local.name: local.type for local in method.locals}

    def fail(self, message):
        raise LoweringError(f"{self.method_.source_name}: invalid soot_ir: {message}")

    def validate(self):
        if not self.units_ or any(unit.label != index for index, unit in enumerate(self.units_)):
            self.fail("Unit labels must be contiguous from 0")
        if len(self.local_types_) != len(self.method_.locals):
            self.fail("Duplicate local")
        for name in self.local_types_:
            if not re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", name):
                self.fail("Invalid local identifier")
        for unit in self.units_:
            self.checkUnit(unit)
        self.checkBlocks()
        self.checkDefinitions()

    def checkValue(self, value):
        if isinstance(value, Value):
            if value.kind == "local":
                if self.local_types_.get(value.name) != value.type:
                    self.fail(f"Undeclared or mistyped local {value.name}")
            elif value.kind not in ("constant", "this", "parameter", "caught_exception"):
                self.fail(f"Unknown value kind {value.kind}")
            return
        if not isinstance(value, Expr):
            self.fail("Malformed expression/value")
        for operand in value.operands:
            if not isinstance(operand, Value) or operand.kind not in ("local", "constant"):
                self.fail("Expression operands must be immediates")
            self.checkValue(operand)
        self.checkExpression(value)

    def checkExpression(self, value):
        if value.kind in ("binary", "condition"):
            self.checkBinary(value)
        elif value.kind == "instanceof":
            self.checkInstanceOf(value)
        elif value.kind == "invoke":
            self.checkInvocation(value)
        elif value.kind == "field":
            if value.field is None or len(value.operands) != int(not value.field.is_static):
                self.fail("Field reference arity")
        elif value.kind not in ("cast", "unary", "length", "array", "new", "new_array"):
            self.fail(f"Unknown expression kind {value.kind}")

    def checkInstanceOf(self, value):
        if (
            not isinstance(value, InstanceOfExpr)
            or len(value.operands) != 1
            or value.type != "boolean"
            or value.operands[0].type in NUMERIC | {"void"}
            or not isinstance(value.check_type, str)
            or not value.check_type
            or value.check_type in NUMERIC | {"void", "null"}
        ):
            self.fail("Invalid instanceof expression")

    def checkBinary(self, value):
        if len(value.operands) != 2:
            self.fail("Binary expression arity")
        types = tuple(operand.type for operand in value.operands)
        if value.kind == "binary":
            if value.type != "int" or types != ("int", "int"):
                self.fail("Arithmetic must operate on explicit 32-bit int values")
        elif any(kind in NUMERIC for kind in types):
            if types != ("int", "int"):
                self.fail("Condition numeric operands must be int")
        elif value.operator not in ("eq", "ne"):
            self.fail("Reference comparisons support only eq/ne")

    def checkInvocation(self, value):
        method = value.method
        if (
            method is None
            or value.type != method.returns
            or value.mode not in ("static", "special", "virtual", "interface")
        ):
            self.fail("Incomplete invocation descriptor")
        receiver_count = int(not method.is_static)
        if len(value.operands) != receiver_count + len(method.params):
            self.fail("Invocation arity")
        if receiver_count and value.operands[0].type != method.owner:
            self.fail("Receiver type must be explicit")
        arguments = value.operands[receiver_count:]
        if any(
            not compatible(argument.type, parameter)
            for argument, parameter in zip(arguments, method.params, strict=True)
        ):
            self.fail("Invocation argument type mismatch")

    def checkTarget(self, label):
        if type(label) is not int or not 0 <= label < len(self.units_):
            self.fail(f"Dangling Unit target {label}")

    def checkAssignment(self, unit):
        left, right = unit.left, unit.right
        if left is None or right is None or not compatible(right.type, left.type):
            self.fail(f"Assignment type mismatch at Unit {unit.label}")
        if isinstance(left, Value) and left.kind != "local":
            self.fail("Assignment target must be a local, field or array element")
        if isinstance(left, Expr) and left.kind not in ("field", "array"):
            self.fail("Invalid lvalue")
        if unit.kind == "identity" and (
            not isinstance(right, Value)
            or right.kind not in ("this", "parameter", "caught_exception")
        ):
            self.fail("Invalid identity RHS")

    def checkBranch(self, unit):
        if unit.kind == "switch":
            if not isinstance(unit.right, Value) or unit.right.type != "int":
                self.fail("Switch needs an int immediate")
            self.checkTarget(unit.default_target)
            for _, target in unit.cases:
                self.checkTarget(target)
            return
        if unit.kind == "if" and (
            not isinstance(unit.right, Expr) or unit.right.kind != "condition"
        ):
            self.fail("If requires condition")
        self.checkTarget(unit.target)

    def checkExit(self, unit):
        value = unit.right
        if unit.kind == "return":
            if value is None or not compatible(value.type, self.method_.symbol.returns):
                self.fail("Return type mismatch")
        elif unit.kind == "return_void":
            if self.method_.symbol.returns != "void":
                self.fail("Void return in a value-returning method")
        elif not isinstance(value, Value) or value.type != "java.lang.Throwable":
            self.fail("Throw needs explicit Throwable reference")

    def checkUnit(self, unit):
        for value in (unit.left, unit.right):
            if value is not None:
                self.checkValue(value)
        match unit.kind:
            case "assign" | "identity":
                self.checkAssignment(unit)
            case "if" | "goto" | "switch":
                self.checkBranch(unit)
            case "return" | "return_void" | "throw":
                self.checkExit(unit)
            case "invoke":
                value = unit.right
                if not isinstance(value, Expr) or value.kind != "invoke" or value.type != "void":
                    self.fail("InvokeStmt requires void call")
            case _:
                self.fail(f"Unknown statement kind {unit.kind}")

    def checkBlocks(self):
        for trap in self.method_.traps:
            if not 0 <= trap.begin < trap.end <= len(self.units_):
                self.fail("Invalid trap interval")
            self.checkTarget(trap.handler)
            handler = self.units_[trap.handler]
            if handler.kind != "identity" or handler.right.kind != "caught_exception":
                self.fail("Trap target must start with @caughtexception identity")
        covered = [label for block in self.method_.blocks for label in block.unit_labels]
        if covered != list(range(len(self.units_))):
            self.fail("Blocks must partition the Unit sequence")
        if makeBlocks(self.units_, self.method_.traps) != self.method_.blocks:
            self.fail("Block successor tables do not match units/traps")

    def checkDefinitions(self):
        states, queue = {0: frozenset()}, deque([0])

        def propagate(label, defined):
            if label in states:
                defined = states[label] & defined
            if states.get(label) != defined:
                states[label] = defined
                queue.append(label)

        while queue:
            label = queue.popleft()
            unit, before = self.units_[label], states[label]
            required = localUses(unit.right)
            if isinstance(unit.left, Expr):
                required.update(localUses(unit.left))
            if not required <= before:
                self.fail(f"Use before definition at Unit {label}: {sorted(required - before)}")
            for trap in self.method_.traps:
                if trap.begin <= label < trap.end:
                    propagate(trap.handler, before)
            after = before
            if unit.kind in ("assign", "identity") and isinstance(unit.left, Value):
                after = before | {unit.left.name}
            for target in successors(unit, len(self.units_)):
                propagate(target, after)
