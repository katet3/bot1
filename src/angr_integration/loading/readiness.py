from dataclasses import asdict, dataclass, fields, is_dataclass

from ..errors import ExecutionNotReady, HeapError
from ..execution.calls import CallResolver, invocationMode
from ..javacard_api.exception_profile import CRYPTO_EXCEPTION, FRAMEWORK_EXCEPTIONS
from ..javacard_api.java_lang import JAVA_EXCEPTIONS
from ..memory.schema import HeapSchema, isValueType
from .expressions import EXPRESSION_CHECKS
from .initialization import InitializationPlan

SUPPORTED_FEATURES = frozenset(
    {
        "unit_label_targets",
        "ordered_exception_dispatch",
        "int32_wraparound",
        "signed_int_comparisons",
        "primitive_casts",
        "java_array_semantics",
        "reference_casts",
        "reference_type_tests",
        "cap_heap_objects",
        "cap_heap_instance_fields",
        "reference_arguments",
        "reference_equality",
        "java_remainder",
        "signed_division",
        "cap_heap_static_fields",
        "left_shift",
        "arithmetic_right_shift",
        "logical_right_shift",
        "cap_virtual_dispatch",
        "cap_interface_dispatch",
        "class_initialization",
    }
)

CHECKED_FEATURES = SUPPORTED_FEATURES | {"java_calls_and_api_models"}
STATEMENTS = frozenset(
    {
        "IdentityStmt",
        "AssignStmt",
        "IfStmt",
        "GotoStmt",
        "LookupSwitchStmt",
        "ReturnStmt",
        "ReturnVoidStmt",
        "InvokeStmt",
        "ThrowStmt",
    }
)
VALUES = frozenset(
    {
        "SootLocal",
        "SootIntConstant",
        "SootParamRef",
        "SootThisRef",
        "SootNullConstant",
        "SootCaughtExceptionRef",
    }
)


@dataclass(frozen=True, order=True)
class ExecutionIssue:
    method_key: str
    code: str
    message: str
    unit_label: int = -1

    def toDict(self):
        return asdict(self)


def walk(value):
    if is_dataclass(value):
        yield value
        for field in fields(value):
            yield from walk(getattr(value, field.name))
    elif isinstance(value, (tuple, list)):
        for item in value:
            yield from walk(item)


class ExecutionReadiness:
    def __init__(self, program, index, api=None):
        self.program_, self.index_ = program, index
        self.api_ = api
        exceptions = (*JAVA_EXCEPTIONS, *FRAMEWORK_EXCEPTIONS)
        if CRYPTO_EXCEPTION.name in program.external_classes:
            exceptions += (CRYPTO_EXCEPTION,)
        self.heap_schema_ = HeapSchema(
            program, () if api is None else api.classes_, defaults=exceptions
        )
        self.call_resolver_ = CallResolver(program, index, self.heap_schema_, api)
        self.initialization_ = InitializationPlan(program, self.heap_schema_)
        self.local_issues_ = {}
        self.calls_ = {}
        for key, method in program.methods.items():
            self.local_issues_[key], self.calls_[key] = self._inspectMethod(key, method)

    def _inspectHandlers(self, key, method, add):
        handler_labels = set()
        for trap in self.index_.traps_[key]:
            handler_labels.add(trap.handler)
            try:
                self.heap_schema_.exceptionHierarchy(trap.exception_type)
                target = method.block_by_label[trap.handler].statements[0]
                if not (
                    type(target).__name__ == "IdentityStmt"
                    and type(target.right_op).__name__ == "SootCaughtExceptionRef"
                    and type(target.left_op).__name__ == "SootLocal"
                    and self.heap_schema_.assignable(trap.exception_type, target.right_op.type)
                    and self.heap_schema_.assignable(trap.exception_type, target.left_op.type)
                ):
                    add("exception_handler", "Invalid caught exception identity", trap.handler)
            except HeapError as exc:
                add(exc.code, str(exc), trap.handler)
            except KeyError:
                add("exception_handler", "Unknown handler label", trap.handler)
        return handler_labels

    def _inspectMethod(self, key, method):
        program = self.program_
        issues, calls = set(), set()

        def add(code, message, label=-1):
            issues.add(ExecutionIssue(key, code, message, label))

        if not method.blocks or {"ABSTRACT", "NATIVE"}.intersection(method.attrs):
            add("missing_body", "Abstract/native method has no supported executable body")

        def initialize(owner, label):
            try:
                calls.update(self.initialization_.record(key, label, owner))
            except HeapError as error:
                add(error.code, str(error), label)

        if method.name != "<clinit>" and method.blocks:
            initialize(method.class_name, method.blocks[0].label)
        if any(not isValueType(value_type) for value_type in method.params) or (
            method.ret != "void" and not isValueType(method.ret)
        ):
            add("signature_type", "Unsupported parameter/return type")
        handler_labels = self._inspectHandlers(key, method, add)
        for feature in set(program.details[key].required_backend_features) - CHECKED_FEATURES:
            add("backend_feature", f"Execution feature not enabled: {feature}")
        for block in method.blocks:
            for statement in block.statements:
                self._inspectStatement(statement, handler_labels, add, initialize, calls)
        return tuple(sorted(issues)), tuple(sorted(calls))

    def _inspectStatement(self, statement, handler_labels, add, initialize, calls):
        label = statement.label
        if type(statement).__name__ not in STATEMENTS:
            add("statement", f"Unsupported statement: {type(statement).__name__}", label)
        if (
            type(statement).__name__ == "LookupSwitchStmt"
            and type(statement.key).__name__ != "SootLocal"
        ):
            add("switch_operand", "angr switch requires a local key operand", label)
        if (
            type(statement).__name__ == "AssignStmt"
            and type(statement.right_op).__name__.endswith("InvokeExpr")
            and type(statement.left_op).__name__ != "SootLocal"
        ):
            add("call_target", "Invocation result must be assigned to a local", label)
        for node in walk(statement):
            name = type(node).__name__
            if name == "SootCaughtExceptionRef" and label not in handler_labels:
                add("exception_handler", "Caught exception outside a handler entry", label)
            if node is statement or name in VALUES:
                continue
            check = EXPRESSION_CHECKS.get(name)
            if check is not None:
                check(node, add, label)
                continue
            try:
                self._inspectReference(node, label, initialize, calls, add)
            except HeapError as error:
                add(error.code, str(error), label)

    def _inspectReference(self, node, label, initialize, calls, add):
        name = type(node).__name__
        if name == "SootNewExpr":
            initialize(node.type, label)
            self.heap_schema_.allocationFields(node.type)
        elif name == "SootStaticFieldRef":
            field, owner = node.field
            initialize(owner, label)
            self.heap_schema_.staticField(owner, field, node.type)
        elif name == "SootInstanceFieldRef":
            field, owner = node.field
            self.heap_schema_.field(owner, field, node.type)
        elif mode := invocationMode(node):
            if mode == "static":
                initialize(node.class_name, label)
            targets = self.call_resolver_.potentialTargets(node)
            calls.update(target.key for target in targets if target.key is not None)
        elif name.endswith("InvokeExpr"):
            add("instance_call", f"Unsupported invocation: {name}", label)
        else:
            add("expression", f"Execution model not enabled for {name}", label)

    def reachable(self, key):
        self.index_.method(key)
        visited, todo = set(), [key]
        while todo:
            current = todo.pop()
            if current in visited:
                continue
            visited.add(current)
            todo.extend(self.calls_[current])
        return tuple(sorted(visited))

    def issues(self, key):
        return tuple(
            sorted(
                {
                    issue
                    for reachable_key in self.reachable(key)
                    for issue in self.local_issues_[reachable_key]
                }
            )
        )

    def require(self, key):
        issues = self.issues(key)
        if issues:
            detail = "\n".join(
                f"  {issue.method_key} label {issue.unit_label}: {issue.message}"
                for issue in issues
            )
            raise ExecutionNotReady(
                f"Method {key} was loaded, but is not ready for execution:\n{detail}"
            )
