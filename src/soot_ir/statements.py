from src.jcvm_ir.model import BINARY_OPERATORS

from .input import kind, operationName
from .model import NUMERIC, Expr, InstanceOfExpr


def lowerStatement(builder, statement):
    operation_name = operationName(statement)
    args = tuple(builder.operand(operand) for operand in statement.get("operands", []))
    match operation_name:
        case "load_local":
            loadLocal(builder, statement, args)
        case "store_local":
            storeLocal(builder, statement, args)
        case "copy" | "const":
            copyValue(builder, statement, args)
        case _ if operation_name in BINARY_OPERATORS or operation_name == "binary":
            binary(builder, statement, args, operation_name)
        case "unary" | "neg":
            negate(builder, statement, args, operation_name)
        case "checkcast" | "instanceof":
            referenceTest(builder, statement, args, operation_name)
        case "convert" | "cast":
            convert(builder, statement, args)
        case "compare" | "cmp":
            compare(builder, statement, args)
        case "load_field" | "store_field":
            field(builder, statement, args, operation_name)
        case "array_load" | "array_store":
            array(builder, statement, args, operation_name)
        case "array_length":
            arrayLength(builder, statement, args)
        case "new_object":
            newObject(builder, statement, args)
        case "new_array":
            newArray(builder, statement, args)
        case "call":
            call(builder, statement, args)
        case _:
            builder.error(f"Unsupported operation: {operation_name!r}")


def loadLocal(builder, statement, args):
    builder.checkArity(statement, args, 0, True)
    builder.result(
        statement,
        builder.assign(builder.slot(statement["local_index"], statement["result"]["type"])),
    )


def storeLocal(builder, statement, args):
    semantic = statement.get("semantic_type")
    builder.checkArity(statement, args, 1, False)
    if semantic is None:
        builder.error("store_local needs semantic_type")
    target = builder.slot(statement["local_index"], semantic)
    builder.assign(args[0], target)


def copyValue(builder, statement, args):
    builder.checkArity(statement, args, 1, True)
    builder.result(statement, args[0])


def binary(builder, statement, args, operation_name):
    mode = statement.get("mode")
    builder.checkArity(statement, args, 2, True)
    operation = mode if operation_name == "binary" else operation_name
    if operation not in BINARY_OPERATORS:
        builder.error(f"Unsupported binary operation {operation}")
    left, right = map(builder.intValue, args)
    if operation in ("shl", "shr", "ushr"):
        right = builder.assign(Expr("binary", "int", (right, builder.constant(31)), "and"))
    raw = builder.assign(Expr("binary", "int", (left, right), operation))
    builder.finishNumeric(statement, raw)


def negate(builder, statement, args, operation_name):
    mode = statement.get("mode")
    builder.checkArity(statement, args, 1, True)
    if operation_name == "unary" and mode != "neg":
        builder.error(f"Unsupported unary operation {mode}")
    builder.finishNumeric(
        statement, builder.assign(Expr("unary", "int", (builder.intValue(args[0]),), "neg"))
    )


def referenceTest(builder, statement, args, operation_name):
    semantic = statement.get("semantic_type")
    builder.checkArity(statement, args, 1, True)
    target = builder.symbols_.typeName(semantic)
    if args[0].type in NUMERIC or target in NUMERIC or target == "void":
        builder.error(f"{operation_name} requires a reference and a reference target")
    if operation_name == "instanceof":
        test = InstanceOfExpr("instanceof", "boolean", args, check_type=target)
        builder.result(statement, builder.intValue(builder.assign(test)))
    else:
        builder.result(statement, builder.cast(args[0], target))


def convert(builder, statement, args):
    semantic = statement.get("semantic_type")
    mode = statement.get("mode")
    builder.checkArity(statement, args, 1, True)
    target = (
        kind(semantic)
        if semantic
        else {"s2b": "byte", "i2b": "byte", "i2s": "short", "s2i": "int"}.get(mode)
    )
    if target not in ("byte", "short", "int"):
        builder.error(f"Unsupported numeric conversion {mode}/{target}")
    value = builder.intValue(args[0])
    builder.result(statement, builder.narrow(value, target) if target != "int" else value)


def compare(builder, statement, args):
    mode = statement.get("mode")
    builder.checkArity(statement, args, 2, True)
    if mode not in (None, "signed"):
        builder.error("Only signed integer compare is supported")
    left, right = map(builder.intValue, args)
    result = builder.fresh()
    less, greater, done = builder.freshMark(), builder.freshMark(), builder.freshMark()
    builder.emit("if", right=Expr("condition", "boolean", (left, right), "lt"), target=less)
    builder.emit("if", right=Expr("condition", "boolean", (left, right), "gt"), target=greater)
    builder.assign(builder.constant(0), result)
    builder.emit("goto", target=done)
    builder.mark(less)
    builder.assign(builder.constant(-1), result)
    builder.emit("goto", target=done)
    builder.mark(greater)
    builder.assign(builder.constant(1), result)
    builder.mark(done)
    builder.result(statement, result)


def storeResult(builder, statement, expression):
    value = builder.assign(expression)
    builder.result(statement, builder.intValue(value) if expression.type in NUMERIC else value)


def field(builder, statement, args, operation_name):
    mode = statement.get("mode")
    reference = builder.symbols_.fieldReference(statement["reference"], mode)
    receivers = 0 if reference.is_static else 1
    builder.checkArity(
        statement,
        args,
        receivers + (operation_name == "store_field"),
        operation_name == "load_field",
    )
    base = () if reference.is_static else (builder.cast(args[0], reference.owner),)
    field = Expr("field", reference.type, base, field=reference)
    if operation_name == "load_field":
        storeResult(builder, statement, field)
    else:
        builder.assign(builder.declared(args[-1], reference.type), field)


def array(builder, statement, args, operation_name):
    semantic = statement.get("semantic_type")
    builder.checkArity(
        statement,
        args,
        2 if operation_name == "array_load" else 3,
        operation_name == "array_load",
    )
    if semantic is None:
        builder.error("Array operation needs semantic_type")
    element = builder.symbols_.typeName(semantic)
    if element == "byte" and args[0].type == "boolean[]":
        element = "boolean"
    if element == "void" or element.endswith("[]"):
        builder.error("Expected array element type")
    base = builder.cast(args[0], element + "[]")
    index = builder.intValue(args[1])
    array = Expr("array", element, (base, index))
    if operation_name == "array_load":
        storeResult(builder, statement, array)
    else:
        builder.assign(builder.declared(args[2], element), array)


def arrayLength(builder, statement, args):
    builder.checkArity(statement, args, 1, True)

    if not args[0].type.endswith("[]"):
        builder.error(
            "array_length needs a precise array type; mixed Object/array slots are not supported yet"
        )
    builder.finishNumeric(statement, builder.assign(Expr("length", "int", args)))


def newObject(builder, statement, args):
    builder.checkArity(statement, args, 0, True)
    data_type = builder.symbols_.referenceClass(statement["reference"])
    builder.result(statement, builder.assign(Expr("new", data_type)))


def newArray(builder, statement, args):
    semantic = statement.get("semantic_type")
    builder.checkArity(statement, args, 1, True)
    data_type = builder.symbols_.typeName(semantic) if semantic else None
    if not data_type or not data_type.endswith("[]"):
        builder.error("new_array needs array semantic_type")
    builder.result(
        statement, builder.assign(Expr("new_array", data_type, (builder.intValue(args[0]),)))
    )


def call(builder, statement, args):
    mode = statement.get("mode")
    mode = {
        "invokevirtual": "virtual",
        "invokespecial": "special",
        "invokestatic": "static",
        "invokeinterface": "interface",
    }.get(mode, mode)
    if mode not in ("virtual", "special", "static", "interface"):
        builder.error(f"Unknown invocation mode {mode}")
    reference = builder.symbols_.methodReference(statement["reference"], mode)
    receiver_count = 0 if reference.is_static else 1
    builder.checkArity(
        statement, args, len(reference.params) + receiver_count, reference.returns != "void"
    )
    call_args = (() if reference.is_static else (builder.cast(args[0], reference.owner),)) + tuple(
        builder.declared(operand_value, declared_type)
        for operand_value, declared_type in zip(
            args[receiver_count:], reference.params, strict=True
        )
    )
    invoke = Expr("invoke", reference.returns, call_args, method=reference, mode=mode)
    if reference.returns == "void":
        builder.emit("invoke", right=invoke)
    else:
        storeResult(builder, statement, invoke)
