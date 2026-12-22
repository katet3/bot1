from src.pysoot_adapter import (
    ClassMetadata,
    MethodMetadata,
    ProgramMetadata,
    PySootAdapter,
)
from src.soot_ir import Expr, Local, Method, MethodRef, Program, Unit, Value
from src.soot_ir.analysis import makeBlocks


def buildExample():
    """Equivalent to static int sign(short x) { return x < 0 ? -7 : 7; }."""
    owner, key = "demo.LoaderCheck", "demo:sign"
    input_value = Value("local", "short", name="x")
    wide = Value("local", "int", name="wide")
    zero = Value("constant", "int", value=0)
    units = (
        Unit(
            0, "identity", None, None, left=input_value, right=Value("parameter", "short", index=0)
        ),
        Unit(1, "assign", 0, 0, left=wide, right=Expr("cast", "int", (input_value,))),
        Unit(2, "if", 0, 0, right=Expr("condition", "boolean", (wide, zero), "lt"), target=4),
        Unit(3, "return", 2, 1, right=Value("constant", "int", value=7)),
        Unit(4, "return", 4, 2, right=Value("constant", "int", value=-7)),
    )
    method = Method(
        "sign",
        MethodRef(key, owner, "sign", ("short",), "int", True),
        (Local("x", "short"), Local("wide", "int")),
        units,
        makeBlocks(units, ()),
        (),
        ((0, (1, 2)), (2, (3,)), (4, (4,))),
    )
    metadata = ProgramMetadata(
        (
            ClassMetadata(
                owner,
                "java.lang.Object",
                attrs=("PUBLIC",),
                methods=(MethodMetadata(key, "sign", ("short",), "int", ("PUBLIC", "STATIC")),),
            ),
        )
    )
    return PySootAdapter().build(Program((method,), ()), metadata)
