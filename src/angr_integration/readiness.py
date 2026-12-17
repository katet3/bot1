from dataclasses import asdict, dataclass, fields, is_dataclass

from .calls import CallResolver, invocationMode
from .errors import ExecutionNotReady, HeapError
from .heap_types import PRIMITIVES, HeapSchema, isReferenceType, isValueType

SUPPORTED_FEATURES = frozenset(
    {
        "unit_label_targets",
        "int32_wraparound",
        "signed_int_comparisons",
        "primitive_casts",
        "java_array_semantics",
        "reference_casts",
        "cap_heap_objects",
        "cap_heap_instance_fields",
        "reference_arguments",
        "reference_equality",
        "java_remainder",
        "cap_virtual_dispatch",
    }
)

CHECKED_FEATURES = SUPPORTED_FEATURES | {"java_calls_and_api_models"}
SAFE_BINOPS = frozenset({"add", "sub", "mul", "and", "or", "xor", "rem"})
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
    }
)
VALUES = frozenset({"SootLocal", "SootIntConstant", "SootParamRef", "SootThisRef", "SootNullConstant"})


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
        self.heap_schema_ = HeapSchema(program, () if api is None else api.classes_)
        self.call_resolver_ = CallResolver(program, index, self.heap_schema_, api)
        self.local_issues_ = {}
        self.calls_ = {}
        for key, method in program.methods.items():
            self.local_issues_[key], self.calls_[key] = self._inspectMethod(key, method)

    def _inspectMethod(self, key, method):
        program = self.program_
        issues, calls = set(), set()

        def add(code, message, label=-1):
            issues.add(ExecutionIssue(key, code, message, label))

        if not method.blocks or {"ABSTRACT", "NATIVE"}.intersection(method.attrs):
            add("missing_body", "Abstract/native method has no supported executable body")
        if method.name == "<clinit>":
            add("class_initialization", "Class initialization needs a separate CAP state model")
        if any(not isValueType(value_type) for value_type in method.params) or (
            method.ret != "void" and not isValueType(method.ret)
        ):
            add("signature_type", "Unsupported parameter/return type")
        if program.details[key].traps:
            add("exception_dispatch", "Ordered CAP exception handler dispatch is not implemented")
        for feature in set(program.details[key].required_backend_features) - CHECKED_FEATURES:
            add("backend_feature", f"Execution feature not enabled: {feature}")
        for block in method.blocks:
            for statement in block.statements:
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
                    if node is statement or name in VALUES:
                        continue
                    if name == "SootBinopExpr":
                        if node.op not in SAFE_BINOPS or node.type != "int":
                            add(
                                "arithmetic",
                                f"Unchecked arithmetic semantics: {node.op}<{node.type}>",
                                label,
                            )
                    elif name == "SootConditionExpr":
                        primitive = all(
                            operand.type in PRIMITIVES for operand in (node.value1, node.value2)
                        )
                        reference = all(
                            isReferenceType(operand.type) for operand in (node.value1, node.value2)
                        )
                        if not (
                            (primitive and node.op in {"eq", "ne", "lt", "le", "gt", "ge"})
                            or (reference and node.op in {"eq", "ne"})
                        ):
                            add(
                                "comparison",
                                "Expected primitive comparison or reference eq/ne",
                                label,
                            )
                    elif name == "SootCastExpr":
                        if isReferenceType(node.cast_type) and isReferenceType(node.value.type):
                            pass
                        elif node.cast_type not in PRIMITIVES or node.value.type not in PRIMITIVES:
                            add("cast_type", "Cannot mix primitive and reference casts", label)
                        elif node.cast_type == "boolean":
                            add(
                                "boolean_cast",
                                "Numeric-to-boolean conversion is not defined by this profile",
                                label,
                            )
                        elif type(node.value).__name__ != "SootLocal":
                            add("cast_operand", "angr primitive cast requires a local operand", label)
                    elif name == "SootNewExpr":
                        try:
                            self.heap_schema_.allocationFields(node.type)
                        except HeapError as exc:
                            add(exc.code, str(exc), label)
                    elif name == "SootNewArrayExpr":
                        if not isValueType(node.base_type) or node.size.type not in {"int", "short"}:
                            add("array_type", "Unsupported array element type/length", label)
                    elif name == "SootArrayRef":
                        if node.base.type != node.type + "[]" or node.index.type not in {
                            "int",
                            "short",
                        }:
                            add("array_type", "Invalid array element or index type", label)
                    elif name == "SootLengthExpr":
                        if not node.value.type.endswith("[]"):
                            add("array_type", "Array length requires an array reference", label)
                    elif name == "SootInstanceFieldRef":
                        field, owner = node.field
                        try:
                            self.heap_schema_.field(owner, field, node.type)
                        except HeapError as exc:
                            add(exc.code, str(exc), label)
                    elif invocationMode(node):
                        try:
                            targets = self.call_resolver_.potentialTargets(node)
                            calls.update(target.key for target in targets if target.key is not None)
                        except HeapError as exc:
                            add(exc.code, str(exc), label)
                    elif name.endswith("InvokeExpr"):
                        add(
                            "instance_call",
                            "Instance dispatch and Java Card API models are a later stage",
                            label,
                        )
                    else:
                        add("expression", f"Execution model not enabled for {name}", label)

        cls = program.classes[method.class_name]
        if any(current_method.name == "<clinit>" for current_method in cls.methods):
            add("class_initialization", f"Initializer of {cls.name} is not modeled")
        return tuple(sorted(issues)), tuple(sorted(calls))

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
                f"  {issue.method_key} label {issue.unit_label}: {issue.message}" for issue in issues
            )
            raise ExecutionNotReady(
                f"Method {key} was loaded, but is not ready for execution:\n{detail}"
            )
