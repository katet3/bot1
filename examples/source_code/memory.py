from src.pysoot_adapter import (
    ClassMetadata,
    FieldMetadata,
    MethodMetadata,
    ProgramMetadata,
    PySootAdapter,
)
from src.soot_ir import Expr, FieldRef, Local, Method, MethodRef, Program, Unit, Value
from src.soot_ir.analysis import makeBlocks

OWNER, KEY = "demo.HeapCell", "demo:heap"


def buildExample():
    def local(name, data_type):
        return Value("local", data_type, name=name)

    def constant(value, data_type="int"):
        return Value("constant", data_type, value=value)

    def unit(label, kind, **kwargs):
        return Unit(label, kind, label * 2, 0, **kwargs)

    this, input_value, wide = local("self", OWNER), local("x", "short"), local("wide", "int")
    data, byte, result = local("data", "byte[]"), local("b", "byte"), local("result", "short")
    buffer_ref = FieldRef("buffer", OWNER, "buffer", "byte[]", False)
    value_ref = FieldRef("value", OWNER, "value", "short", False)
    first = Expr("array", "byte", (data, constant(0)))
    units = (
        unit(0, "identity", left=this, right=Value("this", OWNER)),
        unit(1, "identity", left=input_value, right=Value("parameter", "short", index=0)),
        unit(2, "assign", left=wide, right=Expr("cast", "int", (input_value,))),
        unit(3, "assign", left=data, right=Expr("new_array", "byte[]", (constant(2),))),
        unit(4, "assign", left=Expr("field", "byte[]", (this,), field=buffer_ref), right=data),
        unit(5, "if", right=Expr("condition", "boolean", (wide, constant(0)), "lt"), target=8),
        unit(6, "assign", left=first, right=constant(7, "byte")),
        unit(7, "goto", target=9),
        unit(8, "assign", left=first, right=constant(-7, "byte")),
        unit(9, "assign", left=byte, right=first),
        unit(10, "assign", left=result, right=Expr("cast", "short", (byte,))),
        unit(11, "assign", left=Expr("field", "short", (this,), field=value_ref), right=result),
        unit(12, "return", right=result),
    )
    method = Method(
        "update",
        MethodRef(KEY, OWNER, "update", ("short",), "short", False),
        tuple(
            Local(value.name, value.type) for value in (this, input_value, wide, data, byte, result)
        ),
        units,
        makeBlocks(units, ()),
        (),
        tuple((u.offset, (u.label,)) for u in units),
    )
    metadata = ProgramMetadata(
        (
            ClassMetadata(
                OWNER,
                "java.lang.Object",
                fields=(
                    FieldMetadata("value", "value", "short"),
                    FieldMetadata("buffer", "buffer", "byte[]"),
                ),
                methods=(MethodMetadata(KEY, "update", ("short",), "short", ("PUBLIC",)),),
            ),
        )
    )
    return PySootAdapter().build(Program((method,), ()), metadata)
