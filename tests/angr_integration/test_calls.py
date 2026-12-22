import unittest

from angr import claripy

from src.angr_integration import AngrLoader, SymbolicArgument
from src.pysoot_adapter import (
    ClassMetadata,
    FieldMetadata,
    MethodMetadata,
    ProgramMetadata,
    PySootAdapter,
)
from src.soot_ir import Expr, FieldRef, Local, Method, MethodRef, Program, Value
from src.soot_ir.builder import makeBlocks
from tests.angr_integration.test_heap import const, load, local, method, unit


def makeMethod(key, owner, name, params, return_type, static, units, local_variables):
    return Method(
        name,
        MethodRef(key, owner, name, params, return_type, static),
        tuple(Local(value.name, value.type) for value in local_variables),
        tuple(units),
        makeBlocks(units, ()),
        (),
        tuple((unit_value.offset, (unit_value.label,)) for unit_value in units),
    )


def callProgram(mode="virtual", null=False):
    base, child, caller = "calls.Base", "calls.Child", "calls.Caller"
    base_value, class_info, instance, output = (
        local("b", base),
        local("c", child),
        local("obj", child),
        local("out"),
    )
    declared = local("declared", base)
    field = FieldRef("field:value", base, "value", "int", False)
    constructor = makeMethod(
        "ctor",
        child,
        "<init>",
        (),
        "void",
        False,
        [
            unit(0, "identity", left=class_info, right=Value("this", child)),
            unit(
                1, "assign", left=Expr("field", "int", (class_info,), field=field), right=const(17)
            ),
            unit(2, "return_void"),
        ],
        [class_info],
    )
    original = makeMethod(
        "base",
        base,
        "baseBody",
        (),
        "int",
        False,
        [
            unit(0, "identity", left=base_value, right=Value("this", base)),
            unit(1, "assign", left=output, right=Expr("field", "int", (base_value,), field=field)),
            unit(2, "return", right=output),
        ],
        [base_value, output],
    )
    override = makeMethod(
        "child",
        child,
        "differentSyntheticName",
        (),
        "int",
        False,
        [unit(0, "return", right=const(29))],
        [],
    )
    units = [
        unit(
            0,
            "assign",
            left=instance,
            right=Value("constant", child, value=None) if null else Expr("new", child),
        )
    ]
    if not null:
        units.append(
            unit(
                1,
                "invoke",
                right=Expr(
                    "invoke", "void", (instance,), method=constructor.symbol, mode="special"
                ),
            )
        )
    units.append(unit(len(units), "assign", left=declared, right=Expr("cast", base, (instance,))))
    units.append(
        unit(
            len(units),
            "assign",
            left=output,
            right=Expr("invoke", "int", (declared,), method=original.symbol, mode=mode),
        )
    )
    units.append(unit(len(units), "return", right=output))
    entry = makeMethod(
        "entry", caller, "entry", (), "int", True, units, [instance, declared, output]
    )

    def meta(method_info, attrs, token=None):
        return MethodMetadata(
            method_info.symbol.key,
            method_info.symbol.name,
            method_info.symbol.params,
            method_info.symbol.returns,
            attrs,
            token=token,
        )

    metadata = ProgramMetadata(
        (
            ClassMetadata(
                base,
                "java.lang.Object",
                fields=(FieldMetadata("field:value", "value", "int"),),
                methods=(meta(original, ("PUBLIC",), 7),),
            ),
            ClassMetadata(
                child,
                base,
                methods=(
                    meta(constructor, ("PUBLIC", "CONSTRUCTOR")),
                    meta(override, ("PUBLIC",), 7),
                ),
            ),
            ClassMetadata(caller, "java.lang.Object", methods=(meta(entry, ("PUBLIC", "STATIC")),)),
        )
    )
    adapted = PySootAdapter().build(Program((constructor, original, override, entry), ()), metadata)
    return AngrLoader().load(adapted, entry_key="entry")


class CallTests(unittest.TestCase):
    def test_virtual_uses_cap_token_despite_different_synthetic_names(self):
        loaded = callProgram()
        manager = loaded.project.factory.simgr(loaded.createCallState()).run(n=50)
        self.assertFalse(manager.errored)
        self.assertFalse(manager.active)
        self.assertEqual(len(manager.deadended), 1)
        self.assertEqual(
            manager.deadended[0].solver.eval(manager.deadended[0].regs.invoke_return_value), 29
        )
        self.assertIn("child", loaded.readiness.reachable("entry"))

    def test_special_retains_declared_super_target_and_constructor_field(self):
        loaded = callProgram("special")
        manager = loaded.project.factory.simgr(loaded.createCallState()).run(n=50)
        self.assertFalse(manager.errored)
        self.assertEqual(len(manager.deadended), 1)
        self.assertEqual(
            manager.deadended[0].solver.eval(manager.deadended[0].regs.invoke_return_value), 17
        )
        self.assertNotIn("child", loaded.readiness.reachable("entry"))

    def test_null_instance_receiver_fault_is_not_an_unconstrained_return(self):
        loaded = callProgram(null=True)
        manager = loaded.project.factory.simgr(loaded.createCallState()).run(n=20)
        self.assertFalse(manager.deadended)
        self.assertEqual(len(manager.errored), 1)
        self.assertEqual(manager.errored[0].error.code, "null_reference")


class RemainderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        left_value, right_value, output = local("x"), local("y"), local("out")
        body = method(
            [
                unit(0, "identity", left=left_value, right=Value("parameter", "int", index=0)),
                unit(1, "identity", left=right_value, right=Value("parameter", "int", index=1)),
                unit(
                    2,
                    "assign",
                    left=output,
                    right=Expr("binary", "int", (left_value, right_value), "rem"),
                ),
                unit(3, "return", right=output),
            ],
            (left_value, right_value, output),
            params=("int", "int"),
        )
        cls.loaded_ = load(body)

    def test_signed_java_remainder_and_minimum_overflow_case(self):
        for left_value, right_value, expected in (
            (-7, 3, -1),
            (7, -3, 1),
            (-7, -3, -1),
            (-2147483648, -1, 0),
        ):
            with self.subTest(x=left_value, y=right_value):
                method_info = self.loaded_.project.factory.simgr(
                    self.loaded_.createCallState(args=[left_value, right_value])
                ).run(n=10)
                self.assertFalse(method_info.errored)
                self.assertEqual(len(method_info.deadended), 1)
                self.assertEqual(
                    method_info.deadended[0].solver.eval(
                        method_info.deadended[0].regs.invoke_return_value
                    ),
                    expected & 0xFFFFFFFF,
                )

    def test_symbolic_divisor_never_silently_drops_possible_zero(self):
        state = self.loaded_.createCallState(args=[7, SymbolicArgument("divisor")])
        manager = self.loaded_.project.factory.simgr(state).run(n=10)
        self.assertEqual(len(manager.errored), 1)
        self.assertFalse(manager.active)
        (normal,) = manager.deadended
        failure = manager.errored[0]
        error = failure.error
        self.assertEqual(error.code, "arithmetic_zero")
        self.assertEqual(error.exception_class_, "java.lang.ArithmeticException")
        self.assertFalse(normal.solver.satisfiable(extra_constraints=[error.condition]))
        self.assertFalse(failure.state.solver.satisfiable(extra_constraints=[~error.condition]))
        divisor = state.globals["cap2soot.inputs"][1]
        self.assertEqual(
            normal.solver.eval(normal.regs.invoke_return_value, extra_constraints=[divisor == 2]), 1
        )
        self.assertTrue(state.solver.satisfiable(extra_constraints=[error.condition]))
        self.assertTrue(state.solver.satisfiable(extra_constraints=[~error.condition]))

    def test_symbolic_dividend_preserved_for_all_signed_inputs(self):
        state = self.loaded_.createCallState(args=[SymbolicArgument("dividend"), 8])
        manager = self.loaded_.project.factory.simgr(state).run(n=10)
        self.assertFalse(manager.errored)
        end = manager.deadended[0]
        dividend = end.globals["cap2soot.inputs"][0]
        self.assertFalse(
            end.solver.satisfiable(
                extra_constraints=[
                    end.regs.invoke_return_value != claripy.SMod(dividend, claripy.BVV(8, 32))
                ]
            )
        )


if __name__ == "__main__":
    unittest.main()
