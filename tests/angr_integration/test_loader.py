import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src.angr_integration import (
    AngrLoader,
    ExecutionNotReady,
    LoaderError,
    SymbolicArgument,
)
from src.pysoot_adapter import (
    ClassMetadata,
    MethodMetadata,
    ProgramMetadata,
    PySootAdapter,
)
from src.soot_ir import Expr, Local, Method, MethodRef, Program, Trap, Unit, Value
from src.soot_ir.builder import makeBlocks

OWNER = "loader.Test"


def local(name, value_type="int"):
    return Value("local", value_type, name=name)


def const(value):
    return Value("constant", "int", value=value)


def body(
    units, local_variables=(), *, key="entry", params=(), return_type="int", static=True, traps=()
):
    return Method(
        key,
        MethodRef(key, OWNER, key, params, return_type, static),
        tuple(Local(value.name, value.type) for value in local_variables),
        tuple(units),
        makeBlocks(units, traps),
        tuple(traps),
        tuple(
            (unit_value.offset, (unit_value.label,))
            for unit_value in units
            if unit_value.offset is not None
        ),
    )


def adapt(*methods):
    metadata = ProgramMetadata(
        (
            ClassMetadata(
                OWNER,
                "java.lang.Object",
                attrs=("PUBLIC",),
                methods=tuple(
                    MethodMetadata(
                        method_info.symbol.key,
                        method_info.symbol.name,
                        method_info.symbol.params,
                        method_info.symbol.returns,
                        ("PUBLIC", "STATIC") if method_info.symbol.is_static else ("PUBLIC",),
                    )
                    for method_info in methods
                ),
            ),
        )
    )
    return PySootAdapter().build(Program(tuple(methods), ()), metadata)


def branchMethod():
    left_value = local("x")
    return body(
        [
            Unit(
                0, "identity", None, None, left=left_value, right=Value("parameter", "int", index=0)
            ),
            Unit(
                1,
                "if",
                0,
                0,
                right=Expr("condition", "boolean", (left_value, const(0)), "lt"),
                target=4,
            ),
            Unit(2, "assign", 2, 1, left=left_value, right=const(7)),
            Unit(3, "goto", 3, 1, target=5),
            Unit(4, "assign", 4, 2, left=left_value, right=const(-7)),
            Unit(5, "return", 5, 3, right=left_value),
        ],
        (left_value,),
        params=("int",),
    )


def signed32(number):
    return number - (1 << 32) if number & (1 << 31) else number


class LoaderTests(unittest.TestCase):
    def execute(self, loaded, state, steps=30):
        manager = loaded.project.factory.simgr(state).run(n=steps)
        if manager.errored:
            manager.errored[0].reraise()
        self.assertFalse(manager.active, "Test execution exceeded its step budget")
        return manager.deadended

    def returns(self, states):
        return sorted(
            signed32(statement.solver.eval(statement.regs.invoke_return_value))
            for statement in states
        )

    def test_real_loader_no_lifter_jvm_or_implicit_library_bodies(self):
        import jpype
        from cle.backends.java.soot import Soot

        with (
            patch("pysoot.lifter.Lifter", side_effect=AssertionError("No Java lifting")),
            patch("jpype.startJVM", side_effect=AssertionError("No JVM")),
        ):
            adapted = adapt(branchMethod())
            loaded = AngrLoader().load(adapted)
        self.assertIsInstance(loaded.project.loader.main_object, Soot)
        self.assertEqual(loaded.project.arch.name, "Soot")
        self.assertIs(loaded.project.loader.main_object.classes[OWNER], adapted.classes[OWNER])
        self.assertIs(
            loaded.project.loader.main_object.get_soot_method(loaded.project.entry.method),
            adapted.methods["entry"],
        )
        self.assertIsNone(
            loaded.project.loader.main_object.get_soot_class(
                "java.lang.Object", none_if_missing=True
            )
        )
        self.assertFalse(jpype.isJVMStarted())

    def test_source_address_roundtrip_distinguishes_labels_blocks_and_offsets(self):
        loaded = AngrLoader().load(adapt(branchMethod()))
        address = loaded.addressForLabel("entry", 4)
        self.assertEqual((address.block_idx, address.stmt_idx), (2, 0))
        self.assertEqual(loaded.sourceLocation(address).cap_offset, 4)
        self.assertIsNone(loaded.sourceLocation(loaded.methodAddress("entry")).cap_offset)
        self.assertEqual(loaded.addressesForOffset("entry", 4), (address,))
        self.assertEqual(loaded.addressesForOffset("entry", 999), ())
        for location in loaded.index.locations_.values():
            self.assertEqual(loaded.sourceLocation(loaded.index.address(location)), location)
        with self.assertRaises(LoaderError):
            loaded.addressForLabel("entry", 100)
        with self.assertRaises(LoaderError):
            loaded.sourceLocation(loaded.dependencies.arch.SootAddressTerminator())

    def test_symbolic_signed_branch_forks_and_solves_real_constraints(self):
        loaded = AngrLoader().load(adapt(branchMethod()))
        state = loaded.createCallState(args=[SymbolicArgument("branch_x")])
        symbol = state.globals["cap2soot.inputs"][0]
        states = self.execute(loaded, state)
        self.assertEqual(self.returns(states), [-7, 7])
        for end in states:
            result = signed32(end.solver.eval(end.regs.invoke_return_value))
            wrong = (
                loaded.dependencies.claripy.SGE(symbol, 0)
                if result == -7
                else loaded.dependencies.claripy.SLT(symbol, 0)
            )
            self.assertFalse(end.solver.satisfiable(extra_constraints=[wrong]))
        nonnegative = state.copy()
        nonnegative.solver.add(loaded.dependencies.claripy.SGE(symbol, 0))
        self.assertEqual(self.returns(self.execute(loaded, nonnegative)), [7])

    def test_primitive_widths_and_sign_extension(self):
        for value_type, values in [
            ("byte", (-128, -1, 0, 127)),
            ("short", (-32768, 32767)),
            ("int", (-2147483648, 2147483647)),
            ("boolean", (0, 1)),
        ]:
            left_value = local("x", value_type)
            method = body(
                [
                    Unit(
                        0,
                        "identity",
                        None,
                        None,
                        left=left_value,
                        right=Value("parameter", value_type, index=0),
                    ),
                    Unit(1, "return", 0, 0, right=left_value),
                ],
                (left_value,),
                params=(value_type,),
                return_type=value_type,
            )
            loaded = AngrLoader().load(adapt(method))
            for value in values:
                with self.subTest(type=value_type, value=value):
                    self.assertEqual(
                        self.returns(self.execute(loaded, loaded.createCallState(args=[value]))),
                        [value],
                    )
            symbolic = loaded.createCallState(args=[SymbolicArgument("typed_" + value_type)])
            result = self.execute(loaded, symbolic)[0]
            widths = {"byte": 8, "short": 16, "boolean": 1, "int": 32}
            self.assertEqual(result.globals["cap2soot.inputs"][0].size(), widths[value_type])
            expected = result.globals["cap2soot.inputs"][0]
            if value_type == "boolean":
                expected = expected.zero_extend(31)
            elif value_type != "int":
                expected = expected.sign_extend(32 - widths[value_type])
            self.assertFalse(
                result.solver.satisfiable(
                    extra_constraints=[result.regs.invoke_return_value != expected]
                )
            )

    def test_short_wraparound_casts_are_executed_by_angr(self):
        left_value, right_value, narrow = local("x"), local("y"), local("n", "short")
        method = body(
            [
                Unit(
                    0,
                    "identity",
                    None,
                    None,
                    left=left_value,
                    right=Value("parameter", "int", index=0),
                ),
                Unit(
                    1,
                    "assign",
                    0,
                    0,
                    left=right_value,
                    right=Expr("binary", "int", (left_value, const(1)), "add"),
                ),
                Unit(2, "assign", 1, 0, left=narrow, right=Expr("cast", "short", (right_value,))),
                Unit(3, "assign", 2, 0, left=right_value, right=Expr("cast", "int", (narrow,))),
                Unit(4, "return", 3, 0, right=right_value),
            ],
            (left_value, right_value, narrow),
            params=("int",),
        )
        loaded = AngrLoader().load(adapt(method))
        self.assertEqual(
            self.returns(self.execute(loaded, loaded.createCallState(args=[32767]))), [-32768]
        )
        self.assertEqual(self.returns(self.execute(loaded, loaded.createCallState(args=[-1]))), [0])

    def test_internal_static_call_transfers_args_and_returns_to_caller(self):
        left_value, right_value = local("x"), local("y")
        callee = body(
            [
                Unit(
                    0,
                    "identity",
                    None,
                    None,
                    left=left_value,
                    right=Value("parameter", "int", index=0),
                ),
                Unit(
                    1,
                    "assign",
                    0,
                    0,
                    left=left_value,
                    right=Expr("binary", "int", (left_value, const(2)), "mul"),
                ),
                Unit(2, "return", 1, 0, right=left_value),
            ],
            (left_value,),
            key="double",
            params=("int",),
        )
        caller = body(
            [
                Unit(
                    0,
                    "identity",
                    None,
                    None,
                    left=left_value,
                    right=Value("parameter", "int", index=0),
                ),
                Unit(
                    1,
                    "assign",
                    0,
                    0,
                    left=right_value,
                    right=Expr("invoke", "int", (left_value,), method=callee.symbol, mode="static"),
                ),
                Unit(
                    2,
                    "assign",
                    3,
                    0,
                    left=right_value,
                    right=Expr("binary", "int", (right_value, const(1)), "add"),
                ),
                Unit(3, "return", 4, 0, right=right_value),
            ],
            (left_value, right_value),
            params=("int",),
        )
        loaded = AngrLoader().load(adapt(caller, callee), entry_key="entry")
        self.assertEqual(loaded.readiness.reachable("entry"), ("double", "entry"))
        self.assertEqual(
            self.returns(self.execute(loaded, loaded.createCallState(args=[-3]))), [-5]
        )

    def test_switch_shared_targets_negative_case_and_default(self):
        left_value = local("x")
        method = body(
            [
                Unit(
                    0,
                    "identity",
                    None,
                    None,
                    left=left_value,
                    right=Value("parameter", "int", index=0),
                ),
                Unit(
                    1, "switch", 0, 0, right=left_value, cases=((-1, 2), (7, 2)), default_target=3
                ),
                Unit(2, "return", 4, 1, right=const(10)),
                Unit(3, "return", 5, 2, right=const(20)),
            ],
            (left_value,),
            params=("int",),
        )
        loaded = AngrLoader().load(adapt(method))
        for value, expected in [(-1, 10), (7, 10), (0, 20)]:
            self.assertEqual(
                self.returns(self.execute(loaded, loaded.createCallState(args=[value]))), [expected]
            )
        symbolic = loaded.createCallState(args=[SymbolicArgument("switch_x")])
        endings = self.execute(loaded, symbolic)
        self.assertEqual(set(self.returns(endings)), {10, 20})

    def test_loop_step_budget_keeps_active_state(self):
        method = body([Unit(0, "goto", 0, 0, target=0)], return_type="void")
        loaded = AngrLoader().load(adapt(method))
        manager = loaded.project.factory.simgr(loaded.createCallState()).run(n=3)
        self.assertEqual(len(manager.active), 1)
        self.assertFalse(manager.deadended)
        self.assertFalse(manager.errored)

    def test_external_call_loaded_but_never_given_an_unconstrained_return(self):
        reference = MethodRef(
            "api", "javacard.framework.ISOException", "throwIt", ("int",), "void", True, False
        )
        method = body(
            [
                Unit(
                    0,
                    "invoke",
                    0,
                    0,
                    right=Expr("invoke", "void", (const(0x6300),), method=reference, mode="static"),
                ),
                Unit(1, "return_void", 3, 0),
            ],
            return_type="void",
        )
        loaded = AngrLoader().load(adapt(method))
        self.assertTrue(loaded.toDict()["loaded"])
        with self.assertRaisesRegex(ExecutionNotReady, "Missing method/API model"):
            loaded.createCallState()

        state = loaded.project.factory.call_state(loaded.methodAddress("entry"))
        manager = loaded.project.factory.simgr(state).run(n=3)
        self.assertEqual(len(manager.errored), 1)
        self.assertFalse(manager.deadended)

    def test_unknown_direct_address_cannot_use_stock_unconstrained_fallback(self):
        loaded = AngrLoader().load(adapt(body([Unit(0, "return", 0, 0, right=const(1))])))
        state = loaded.createCallState()
        descriptor = loaded.dependencies.arch.SootMethodDescriptor(
            "missing.API", "unknown", (), ret_type="int"
        )
        state.regs._ip = descriptor.addr
        manager = loaded.project.factory.simgr(state).run(n=2)
        self.assertEqual(len(manager.errored), 1)
        self.assertIn("not loaded", str(manager.errored[0].error))

    def test_java_signed_division_and_arithmetic_right_shift(self):
        for operator, left, right, expected in (
            ("div", -7, 3, -2),
            ("div", 7, -3, -2),
            ("div", -2147483648, -1, -2147483648),
            ("shr", -7, 1, -4),
            ("shr", 0x4321, 36, 0x432),
            ("ushr", -1, 33, 2147483647),
            ("shl", 1, -1, -2147483648),
        ):
            with self.subTest(operator=operator, left=left, right=right):
                result = local("result")
                method = body(
                    [
                        Unit(
                            0,
                            "assign",
                            0,
                            0,
                            left=result,
                            right=Expr("binary", "int", (const(left), const(right)), operator),
                        ),
                        Unit(1, "return", 1, 0, right=result),
                    ],
                    (result,),
                )
                loaded = AngrLoader().load(adapt(method))
                self.assertEqual(
                    self.returns(self.execute(loaded, loaded.createCallState())), [expected]
                )

    def test_unsupported_callee_is_rejected_transitively(self):
        left_value = local("x")
        bad = body(
            [
                Unit(0, "switch", 0, 0, right=const(1), cases=((1, 1),), default_target=2),
                Unit(1, "return", 3, 1, right=const(7)),
                Unit(2, "return", 4, 2, right=const(9)),
            ],
            key="constantSwitch",
        )
        caller = body(
            [
                Unit(
                    0,
                    "assign",
                    0,
                    0,
                    left=left_value,
                    right=Expr("invoke", "int", (), method=bad.symbol, mode="static"),
                ),
                Unit(1, "return", 3, 0, right=left_value),
            ],
            (left_value,),
        )
        loaded = AngrLoader().load(adapt(caller, bad), entry_key="entry")
        with self.assertRaisesRegex(ExecutionNotReady, "constantSwitch"):
            loaded.createCallState()

    def test_unsupported_operand_shapes_do_not_claim_execution_readiness(self):
        left_value, boolean = local("x"), local("b", "boolean")
        cast = body(
            [
                Unit(0, "assign", 0, 0, left=left_value, right=const(3)),
                Unit(1, "assign", 1, 0, left=boolean, right=Expr("cast", "boolean", (left_value,))),
                Unit(2, "return", 2, 0, right=boolean),
            ],
            (left_value, boolean),
            return_type="boolean",
        )
        constant_switch = body(
            [
                Unit(0, "switch", 0, 0, right=const(1), cases=((1, 1),), default_target=2),
                Unit(1, "return", 3, 1, right=const(7)),
                Unit(2, "return", 4, 2, right=const(9)),
            ]
        )
        for method, code in [(cast, "boolean_cast"), (constant_switch, "switch_operand")]:
            loaded = AngrLoader().load(adapt(method))
            self.assertIn(code, {issue.code for issue in loaded.readiness.issues("entry")})
            with self.assertRaises(ExecutionNotReady):
                loaded.createCallState()

    def test_exception_metadata_preserves_normal_execution(self):
        exception_value = local("exception", "java.lang.Throwable")
        units = [
            Unit(0, "return", 0, 0, right=const(1)),
            Unit(
                1,
                "identity",
                None,
                None,
                left=exception_value,
                right=Value("caught_exception", exception_value.type),
            ),
            Unit(2, "return", 5, 1, right=const(2)),
        ]
        trap = Trap(0, 1, 1, "java.lang.Throwable", 0, True)
        loaded = AngrLoader().load(adapt(body(units, (exception_value,), traps=(trap,))))
        self.assertEqual(loaded.program.details["entry"].traps, (trap,))
        self.assertIn("ordered_exception_dispatch", loaded.toDict()["supported_features"])
        manager = loaded.project.factory.simgr(loaded.createCallState()).run(n=10)
        self.assertFalse(manager.active or manager.errored)
        (end,) = manager.deadended
        self.assertEqual(end.solver.eval(end.regs.invoke_return_value), 1)

    def test_bad_arguments_and_entry_keys_are_explicit_errors(self):
        loaded = AngrLoader().load(adapt(branchMethod()))
        for args in [[], [0, 1], [1 << 31], [object()]]:
            with self.subTest(args=args), self.assertRaises(LoaderError):
                loaded.createCallState(args=args)
        with self.assertRaisesRegex(LoaderError, "32-bit"):
            loaded.createCallState(args=[loaded.dependencies.claripy.BVS("wrong_width", 16)])
        with self.assertRaisesRegex(LoaderError, "Unknown CAP"):
            AngrLoader().load(adapt(branchMethod()), entry_key="no-method")
        with self.assertRaisesRegex(LoaderError, "AdaptedProgram"):
            AngrLoader().load({"methods": []})

    def test_multiple_methods_do_not_choose_an_arbitrary_entry(self):
        first = body([Unit(0, "return", 0, 0, right=const(1))], key="one")
        second = body([Unit(0, "return", 0, 0, right=const(2))], key="two")
        loaded = AngrLoader().load(adapt(first, second))
        self.assertIsNone(loaded.project.entry)
        with self.assertRaisesRegex(LoaderError, "No unique entry"):
            loaded.createCallState()
        self.assertEqual(self.returns(self.execute(loaded, loaded.createCallState("two"))), [2])

    def test_receiver_is_explicit_and_base_state_is_copied(self):
        method = body([Unit(0, "return", 0, 0, right=const(4))], static=False)
        loaded = AngrLoader().load(adapt(method))
        with self.assertRaisesRegex(LoaderError, "receiver"):
            loaded.createCallState()
        base = loaded.createHeapState()
        receiver = base.cap_heap.newObject(OWNER)
        state = loaded.createCallState(receiver=receiver, base_state=base)
        self.assertIsNot(state, base)
        self.assertEqual(self.returns(self.execute(loaded, state)), [4])
        self.assertEqual(base.addr, loaded.methodAddress("entry"))

    def test_interpreter_errors_are_recorded_not_skipped(self):
        loaded = AngrLoader().load(adapt(body([Unit(0, "return", 0, 0, right=const(4))])))
        from angr.errors import SimEngineError

        with patch(
            "src.angr_integration.execution.runtime.translateStatement",
            side_effect=SimEngineError("sentinel failure"),
        ):
            manager = loaded.project.factory.simgr(loaded.createCallState()).run(n=2)
        self.assertEqual(len(manager.errored), 1)
        self.assertIn("sentinel failure", str(manager.errored[0].error))
        self.assertFalse(manager.deadended)

    def test_actual_cap_pipeline_loads_all_methods_and_exports_source_map(self):
        from src.paths import DEFAULT_CAP, DEFAULT_SYMBOLS
        from src.pipeline import buildAdaptedProgram, loadCap, loadSymbols

        cap = loadCap(DEFAULT_CAP)
        symbols = loadSymbols(DEFAULT_SYMBOLS)
        program = buildAdaptedProgram(cap, symbols)
        loaded = AngrLoader().load(program)
        self.assertEqual(len(loaded.project.loader.main_object.classes), 1)
        self.assertEqual(len(program.methods), 7)
        self.assertEqual(len(loaded.index.locations_), 319)
        self.assertEqual(loaded.entry_key, program.metadata.applets[0].install_method_key)
        self.assertEqual(program.unresolved_symbols, ())
        self.assertFalse(
            any(method_info["execution_ready"] for method_info in loaded.toDict()["methods"])
        )
        for key, details in program.details.items():
            for label, offset, *_ in details.unit_origins:
                self.assertEqual(
                    loaded.sourceLocation(loaded.addressForLabel(key, label)).cap_offset, offset
                )
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp) / "outputs" / "angr_output"
            loaded.export(directory)
            self.assertEqual(
                {file_path.name for file_path in directory.iterdir()},
                {"load_report.json", "load_report.txt", "addresses.json"},
            )
            report = json.loads((directory / "load_report.json").read_text())
            self.assertTrue(report["loaded"])
            self.assertEqual(len(report["methods"]), 7)
            self.assertEqual(len(json.loads((directory / "addresses.json").read_text())), 319)
            before = (directory / "load_report.json").read_bytes()
            loaded.export(directory)
            self.assertEqual(before, (directory / "load_report.json").read_bytes())


if __name__ == "__main__":
    unittest.main()
