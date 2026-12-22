from types import SimpleNamespace

from angr import claripy
from angr.engines.soot import expressions, statements
from angr.engines.soot.expressions.invoke import InvokeBase
from angr.engines.soot.values import translate_value
from archinfo.arch_soot import SootArgument

from ..errors import HeapError
from ..javacard_api.runtime.context import checkInvocation
from ..memory.schema import isReferenceType
from .calls import invocationMode
from .exceptions import caughtException


class CAPInvoke(InvokeBase):
    def _execute(self):
        backend = self.state.project.loader.main_object
        self.receiver_ = None
        if invocationMode(self.expr) != "static":
            self.receiver_ = evaluate(self.expr.base, self.state).expr
            self.state.cap_heap.validateReference(
                self.receiver_, self.expr.class_name, nullable=False
            )
            interface = self.expr.class_name if invocationMode(self.expr) == "interface" else None
            checkInvocation(self.state, self.receiver_, interface)
        self.target_ = backend.cap_readiness_.call_resolver_.resolve(
            self.expr, None if self.receiver_ is None else self.receiver_.type
        )
        if self.target_.key is not None:
            backend.cap_readiness_.require(self.target_.key)
            self.method = backend.cap_index_.descriptors_[self.target_.key]
        self.args = (
            []
            if self.target_.static
            else [SootArgument(self.receiver_, self.target_.owner, is_this_ref=True)]
        )
        self.values_ = [
            self.state.cap_heap.normalize(evaluate(argument, self.state).expr, parameter_type)
            for argument, parameter_type in zip(self.expr.args, self.target_.params, strict=True)
        ]
        self.args.extend(
            SootArgument(argument_value, parameter_type)
            for argument_value, parameter_type in zip(
                self.values_, self.target_.params, strict=True
            )
        )


def evaluate(node, state):
    name, heap = type(node).__name__, state.cap_heap

    def value(child):
        return evaluate(child, state).expr

    if name == "SootCaughtExceptionRef":
        return SimpleNamespace(expr=caughtException(state, node.type))
    if name == "SootInstanceOfExpr":
        matches = heap.isInstance(value(node.value), node.check_type)
        return SimpleNamespace(expr=claripy.BVV(int(matches), 32))
    if name == "SootUnopExpr" and node.op == "neg":
        return SimpleNamespace(expr=-value(node.value))
    if name == "SootBinopExpr" and node.op in {"shl", "shr", "ushr"}:
        left, distance = value(node.value1), value(node.value2) & 31
        if node.op == "shl":
            return SimpleNamespace(expr=left << distance)
        if node.op == "ushr":
            return SimpleNamespace(expr=claripy.LShR(left, distance))
        return SimpleNamespace(expr=left >> distance)
    if name == "SootBinopExpr" and node.op in {"rem", "div"}:
        left, right = value(node.value1), value(node.value2)
        operation = claripy.SDiv if node.op == "div" else claripy.SMod
        heap._require(
            right != 0, "arithmetic_zero", f"Possible ArithmeticException: {node.op} by zero"
        )
        return SimpleNamespace(expr=operation(left, right))
    if name == "SootNewExpr":
        return SimpleNamespace(expr=heap.newObject(node.type))
    if name == "SootNewArrayExpr":
        return SimpleNamespace(expr=heap.newArray(node.base_type, value(node.size)))
    if name == "SootStaticFieldRef":
        field, owner = node.field
        return SimpleNamespace(expr=heap.readStaticField(owner, field, node.type))
    if name == "SootInstanceFieldRef":
        field, owner = node.field
        return SimpleNamespace(expr=heap.readField(value(node.base), owner, field, node.type))
    if name == "SootArrayRef":
        reference = value(node.base)
        heap.validateReference(reference, node.base.type, nullable=False)
        return SimpleNamespace(expr=heap.readArray(reference, value(node.index)))
    if name == "SootLengthExpr":
        return SimpleNamespace(expr=heap.arrayLength(value(node.value)))
    if name == "SootCastExpr" and isReferenceType(node.cast_type):
        return SimpleNamespace(expr=heap.castReference(value(node.value), node.cast_type))
    if name == "SootConditionExpr" and isReferenceType(node.value1.type):
        if node.op not in {"eq", "ne"}:
            raise HeapError(
                "reference_comparison", "Only reference equality/inequality is supported"
            )
        left, right = value(node.value1), value(node.value2)
        heap.validateReference(left)
        heap.validateReference(right)
        same = left == right
        result = same if node.op == "eq" else not same
        return SimpleNamespace(expr=claripy.true() if result else claripy.false())

    kind = name.removeprefix("Soot").removesuffix("Expr")
    translator = (
        CAPInvoke if invocationMode(node) else getattr(expressions, "SimSootExpr_" + kind, None)
    )
    allowed = {
        "SootLocal",
        "SootIntConstant",
        "SootNullConstant",
        "SootParamRef",
        "SootThisRef",
        "SootConditionExpr",
        "SootBinopExpr",
        "SootCastExpr",
        "SootStaticInvokeExpr",
        "SootSpecialInvokeExpr",
        "SootVirtualInvokeExpr",
        "SootInterfaceInvokeExpr",
    }
    if name not in allowed or translator is None:
        raise HeapError("expression", f"Execution model not enabled for {name}")
    translated = translator(node, state)
    translated._translate_expr = lambda child: evaluate(child, state)
    translated.process()
    if translated.expr is None:
        raise HeapError("undefined_value", f"Uninitialized local/parameter: {node}")
    return translated


class CAPAssign(statements.SimSootStmt_Assign):
    def _execute(self):
        target = self.stmt.left_op
        source = evaluate(self.stmt.right_op, self.state)
        name = type(target).__name__
        if isinstance(source, InvokeBase):
            if name != "SootLocal":
                raise HeapError("call_target", "Invocation result must be assigned to a local")
            self._add_invoke_target(source, translate_value(target, self.state))
            return
        value, heap = source.expr, self.state.cap_heap
        if name == "SootLocal":
            if isReferenceType(target.type):
                heap.validateReference(value, target.type)
            self.state.memory.store(translate_value(target, self.state), value)
        elif name == "SootStaticFieldRef":
            field, owner = target.field
            heap.writeStaticField(owner, field, target.type, value)
        elif name == "SootInstanceFieldRef":
            field, owner = target.field
            heap.writeField(
                evaluate(target.base, self.state).expr, owner, field, target.type, value
            )
        elif name == "SootArrayRef":
            reference = evaluate(target.base, self.state).expr
            heap.validateReference(reference, target.base.type, nullable=False)
            heap.writeArray(reference, evaluate(target.index, self.state).expr, value)
        else:
            raise HeapError("assignment", f"Unsupported assignment target: {name}")


def translateStatement(statement, state):
    name = type(statement).__name__.removesuffix("Stmt")
    cls = CAPAssign if name == "Assign" else getattr(statements, "SimSootStmt_" + name, None)
    if cls is None:
        return None
    translated = cls(statement, state)
    translated._translate_expr = lambda node: evaluate(node, state)
    translated.process()
    if isinstance(translated, statements.SimSootStmt_Return):
        ret_type = state.project.loader.main_object.get_soot_method(state.addr.method).ret
        translated.return_value = state.cap_heap.normalize(translated.return_value, ret_type)
    return translated
