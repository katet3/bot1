import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from src.pysoot_adapter import (
    AdapterError,
    ClassMetadata,
    FieldMetadata,
    MethodMetadata,
    ProgramMetadata,
    PySootAdapter,
    metadataFromCap,
)
from src.pysoot_adapter.backend import loadBackend
from src.soot_ir import (
    Expr,
    FieldRef,
    Local,
    Method,
    MethodRef,
    Program,
    Trap,
    Unit,
    Value,
)
from src.soot_ir.builder import makeBlocks

OWNER = "example.Applet"


def local(name, data_type="int"):
    return Value("local", data_type, name=name)


def constant(value, data_type="int"):
    return Value("constant", data_type, value=value)


def body(
    units,
    local_variables=(),
    *,
    key="method",
    name="method",
    params=(),
    returns="int",
    static=True,
    traps=(),
):
    return Method(
        name,
        MethodRef(key, OWNER, name, params, returns, static),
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


def declarations(*methods, fields=()):
    return ProgramMetadata(
        (
            ClassMetadata(
                OWNER,
                "java.lang.Object",
                attrs=("PUBLIC",),
                fields=tuple(fields),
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


def adapt(*methods, metadata=None, unresolved=()):
    return PySootAdapter().build(
        Program(tuple(methods), tuple(unresolved)), metadata or declarations(*methods)
    )


def runNumeric(method, args):
    """Independent concrete oracle for control-flow/cast tests; NOT angr."""
    memory = {}
    statements = {
        statement.label: statement for block in method.blocks for statement in block.statements
    }

    def signed(left_value, bits):
        left_value &= (1 << bits) - 1
        return left_value - (1 << bits) if left_value & (1 << (bits - 1)) else left_value

    def value(item_value):
        name = type(item_value).__name__
        if name == "SootLocal":
            return memory[item_value.name]
        if name == "SootIntConstant":
            return item_value.value
        if name == "SootParamRef":
            return args[item_value.index]
        if name == "SootCastExpr":
            return signed(
                value(item_value.value), {"byte": 8, "short": 16, "int": 32}[item_value.cast_type]
            )
        if name == "SootBinopExpr":
            left_value, right_value = value(item_value.value1), value(item_value.value2)
            if item_value.op == "add":
                return signed(left_value + right_value, 32)
            raise AssertionError(item_value.op)
        if name == "SootConditionExpr":
            left_value, right_value = value(item_value.value1), value(item_value.value2)
            return {
                "lt": left_value < right_value,
                "ge": left_value >= right_value,
                "eq": left_value == right_value,
                "ne": left_value != right_value,
            }[item_value.op]
        raise AssertionError(name)

    pc = 0
    for _ in range(100):
        current_statement = statements[pc]
        name = type(current_statement).__name__
        if name in {"IdentityStmt", "AssignStmt"}:
            memory[current_statement.left_op.name] = value(current_statement.right_op)
        elif name == "IfStmt" and value(current_statement.condition) or name == "GotoStmt":
            pc = current_statement.target
            continue
        elif name == "LookupSwitchStmt":
            pc = current_statement.lookup_values_and_targets.get(
                value(current_statement.key), current_statement.default_target
            )
            continue
        elif name == "ReturnStmt":
            return value(current_statement.value)
        pc += 1
    raise AssertionError("Numeric test did not terminate")


class AdapterTests(unittest.TestCase):
    def test_real_nodes_branch_targets_are_unit_labels_not_block_indices(self):
        left_value, right_value = local("x"), local("y")
        source = body(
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
                    "if",
                    0,
                    0,
                    right=Expr("condition", "boolean", (left_value, constant(0)), "lt"),
                    target=4,
                ),
                Unit(2, "assign", 2, 1, left=right_value, right=constant(7)),
                Unit(3, "goto", 3, 1, target=5),
                Unit(4, "assign", 4, 2, left=right_value, right=constant(-7)),
                Unit(5, "return", 5, 3, right=right_value),
            ],
            (left_value, right_value),
            params=("int",),
        )
        result = adapt(source)
        method = result.methods["method"]
        from pysoot.sootir.soot_method import SootMethod
        from pysoot.sootir.soot_statement import IfStmt

        self.assertIsInstance(method, SootMethod)
        branch = method.blocks[0].statements[-1]
        self.assertIsInstance(branch, IfStmt)
        self.assertEqual(branch.target, 4)
        self.assertNotEqual(method.block_by_label[branch.target].idx, branch.target)
        self.assertEqual([runNumeric(method, [value]) for value in (-2, 0, 2)], [-7, 7, 7])
        self.assertEqual(method.blocks[0].statements[0].offset, -1)
        self.assertIsNone(result.details["method"].unit_origins[0][1])

    def test_short_wraparound_preserved_by_cast_sequence(self):
        left_value, right_value, short = local("x"), local("y"), local("n", "short")
        source = body(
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
                    right=Expr("binary", "int", (left_value, constant(1)), "add"),
                ),
                Unit(2, "assign", 1, 0, left=short, right=Expr("cast", "short", (right_value,))),
                Unit(3, "assign", 2, 0, left=right_value, right=Expr("cast", "int", (short,))),
                Unit(4, "return", 3, 0, right=right_value),
            ],
            (left_value, right_value, short),
            params=("int",),
        )
        result = adapt(source)
        self.assertEqual(runNumeric(result.methods["method"], [32767]), -32768)
        self.assertEqual(runNumeric(result.methods["method"], [-1]), 0)
        with self.assertRaisesRegex(AdapterError, "primitive_casts"):
            result.requireBackendFeatures({"unit_label_targets"})

    def test_switch_shared_targets_and_default(self):
        left_value = local("x")
        source = body(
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
                Unit(2, "return", 3, 1, right=constant(10)),
                Unit(3, "return", 5, 2, right=constant(20)),
            ],
            (left_value,),
            params=("int",),
        )
        method = adapt(source).methods["method"]
        self.assertEqual([runNumeric(method, [value]) for value in (-1, 7, 0)], [10, 10, 20])

    def test_constructor_calls_and_definition_are_renamed_together(self):
        receiver = local("r", OWNER)
        constructor = body(
            [
                Unit(0, "identity", None, None, left=receiver, right=Value("this", OWNER)),
                Unit(1, "return_void", 0, 0),
            ],
            (receiver,),
            key="init",
            name="method_15",
            static=False,
            returns="void",
        )
        caller = body(
            [
                Unit(0, "assign", 0, 0, left=receiver, right=Expr("new", OWNER)),
                Unit(
                    1,
                    "invoke",
                    3,
                    0,
                    right=Expr(
                        "invoke", "void", (receiver,), method=constructor.symbol, mode="special"
                    ),
                ),
                Unit(2, "return_void", 6, 0),
            ],
            (receiver,),
            key="install",
            returns="void",
        )
        metadata = declarations(caller, constructor)
        cls = metadata.classes[0]
        init = replace(cls.methods[1], name="<init>", attrs=("PROTECTED", "CONSTRUCTOR"))
        metadata = replace(metadata, classes=(replace(cls, methods=(cls.methods[0], init)),))
        result = adapt(caller, constructor, metadata=metadata)
        invocation = result.methods["install"].blocks[0].statements[1].invoke_expr
        self.assertEqual(result.methods["init"].name, "<init>")
        self.assertEqual(invocation.method_name, "<init>")
        self.assertEqual(invocation.base.name, "r")
        self.assertEqual(invocation.args, ())

    def test_internal_virtual_alias_resolves_to_declared_method(self):
        receiver = local("r", OWNER)
        callee = body([Unit(0, "return_void", 0, 0)], key="offset:10", returns="void", static=False)
        reference = replace(callee.symbol, key="token:4", name="method_t3_4", resolved=False)
        caller = body(
            [
                Unit(0, "identity", None, None, left=receiver, right=Value("this", OWNER)),
                Unit(
                    1,
                    "invoke",
                    0,
                    0,
                    right=Expr("invoke", "void", (receiver,), method=reference, mode="virtual"),
                ),
                Unit(2, "return_void", 3, 0),
            ],
            (receiver,),
            key="caller",
            name="caller",
            returns="void",
            static=False,
        )
        metadata = declarations(caller, callee)
        cls = metadata.classes[0]
        metadata = replace(
            metadata,
            classes=(
                replace(
                    cls, methods=(cls.methods[0], replace(cls.methods[1], aliases=("token:4",)))
                ),
            ),
        )
        result = adapt(caller, callee, metadata=metadata, unresolved=("token:4",))
        self.assertEqual(result.unresolved_symbols, ())
        self.assertEqual(
            result.methods["caller"].blocks[0].statements[1].invoke_expr.method_name,
            callee.symbol.name,
        )

    def test_fields_use_name_then_owner_and_reuse_receiver_local(self):
        receiver, value = local("r", OWNER), local("v", "short")
        reference = FieldRef("field", OWNER, "balance", "short", False)
        source = body(
            [
                Unit(0, "identity", None, None, left=receiver, right=Value("this", OWNER)),
                Unit(
                    1,
                    "assign",
                    0,
                    0,
                    left=value,
                    right=Expr("field", "short", (receiver,), field=reference),
                ),
                Unit(
                    2,
                    "assign",
                    2,
                    0,
                    left=Expr("field", "short", (receiver,), field=reference),
                    right=value,
                ),
                Unit(3, "return", 4, 0, right=value),
            ],
            (receiver, value),
            returns="short",
            static=False,
        )
        result = adapt(
            source,
            metadata=declarations(source, fields=(FieldMetadata("field", "balance", "short"),)),
        )
        statements = result.methods["method"].blocks[0].statements
        self.assertEqual(statements[1].right_op.field, ("balance", OWNER))
        self.assertIs(statements[1].right_op.base, statements[0].left_op)
        self.assertIs(statements[2].left_op.base, statements[0].left_op)
        self.assertEqual(result.classes[OWNER].fields["balance"], ((), "short"))

    def test_exception_edges_order_and_traps_are_not_declared_throws(self):
        left_value, exception_value = local("x"), local("ex", "java.lang.Throwable")
        units = [
            Unit(
                0,
                "assign",
                10,
                0,
                left=left_value,
                right=Expr("binary", "int", (constant(1), constant(0)), "div"),
                handlers=(0, 1),
            ),
            Unit(1, "return", 11, 0, right=left_value),
            Unit(
                2,
                "identity",
                None,
                None,
                left=exception_value,
                right=Value("caught_exception", "java.lang.Throwable"),
            ),
            Unit(3, "return", 20, 1, right=constant(40)),
            Unit(
                4,
                "identity",
                None,
                None,
                left=exception_value,
                right=Value("caught_exception", "java.lang.Throwable"),
            ),
            Unit(5, "return", 30, 2, right=constant(50)),
        ]
        traps = (
            Trap(0, 1, 2, "java.lang.ArithmeticException", 0, False),
            Trap(0, 1, 4, "java.lang.Throwable", 1, True),
        )
        result = adapt(body(units, (left_value, exception_value), traps=traps))
        method = result.methods["method"]
        entry = method.blocks[0]
        self.assertEqual(tuple(block.label for block in method.basic_cfg[entry]), (2, 4))
        self.assertEqual(method.exceptional_preds[method.block_by_label[2]], (entry,))
        self.assertEqual(method.exceptions, ())
        self.assertEqual(result.details["method"].traps, traps)
        self.assertIn("ordered_exception_dispatch", result.required_backend_features)

    def test_external_calls_remain_explicit_obligations(self):
        reference = MethodRef(
            "external",
            "javacard.framework.ISOException",
            "unbound",
            ("short",),
            "void",
            True,
            False,
        )
        source = body(
            [
                Unit(
                    0,
                    "invoke",
                    0,
                    0,
                    right=Expr(
                        "invoke",
                        "void",
                        (constant(0x6A80, "short"),),
                        method=reference,
                        mode="static",
                    ),
                ),
                Unit(1, "return_void", 3, 0),
            ],
            returns="void",
        )
        result = adapt(source)
        self.assertEqual(result.external_methods, (reference,))
        self.assertNotIn(reference.owner, result.classes)
        with self.assertRaisesRegex(AdapterError, "external"):
            result.requireResolvedSymbols()

    def test_bad_parameter_and_unknown_schema_rejected(self):
        left_value = local("x")
        source = body(
            [
                Unit(
                    0,
                    "identity",
                    None,
                    None,
                    left=left_value,
                    right=Value("parameter", "int", index=1),
                ),
                Unit(1, "return", 0, 0, right=left_value),
            ],
            (left_value,),
            params=("int",),
        )
        with self.assertRaisesRegex(AdapterError, "parameter"):
            adapt(source)
        with self.assertRaisesRegex(AdapterError, "schema"):
            adapt(replace(source, schema="unknown"))

    def test_missing_class_or_method_metadata_fails(self):
        source = body([Unit(0, "return", 0, 0, right=constant(1))])
        with self.assertRaisesRegex(AdapterError, "declarations"):
            adapt(source, metadata=ProgramMetadata(()))
        with self.assertRaisesRegex(AdapterError, "declaration"):
            adapt(source, metadata=ProgramMetadata((ClassMetadata(OWNER, "java.lang.Object"),)))

    def test_static_field_null_unary_and_array_nodes(self):
        array, null, left_value, short = (
            local("arr", "byte[]"),
            local("nil", "java.lang.Object"),
            local("x"),
            local("s", "short"),
        )
        byte = local("byte", "byte")
        field = FieldRef("static", OWNER, "counter", "short", True)
        units = [
            Unit(0, "assign", 0, 0, left=array, right=Expr("new_array", "byte[]", (constant(2),))),
            Unit(
                1,
                "assign",
                1,
                0,
                left=Expr("array", "byte", (array, constant(1))),
                right=constant(-1, "byte"),
            ),
            Unit(2, "assign", 2, 0, left=byte, right=Expr("array", "byte", (array, constant(1)))),
            Unit(3, "assign", 3, 0, left=left_value, right=Expr("length", "int", (array,))),
            Unit(
                4, "assign", 4, 0, left=left_value, right=Expr("unary", "int", (left_value,), "neg")
            ),
            Unit(5, "assign", 5, 0, left=short, right=Expr("cast", "short", (left_value,))),
            Unit(6, "assign", 6, 0, left=Expr("field", "short", field=field), right=short),
            Unit(7, "assign", 7, 0, left=null, right=constant(None, "null")),
            Unit(8, "return_void", 8, 0),
        ]
        source = body(units, (array, null, left_value, short, byte), returns="void")
        result = adapt(
            source,
            metadata=declarations(
                source, fields=(FieldMetadata("static", "counter", "short", ("STATIC",)),)
            ),
        )
        statements = result.methods["method"].blocks[0].statements
        self.assertEqual(statements[0].right_op.base_type, "byte")
        self.assertEqual(statements[1].left_op.index.value, 1)
        self.assertIs(statements[1].left_op.base, statements[2].right_op.base)
        self.assertEqual(statements[4].right_op.op, "neg")
        self.assertEqual(statements[6].left_op.field, ("counter", OWNER))
        self.assertEqual(type(statements[7].right_op).__name__, "SootNullConstant")

    def test_abstract_interface_and_interface_call(self):
        interface = "example.Service"
        receiver = local("service", interface)
        declaration = MethodMetadata("interface", "accept", (), "void", ("PUBLIC", "ABSTRACT"))
        reference = MethodRef("interface", interface, "accept", (), "void", False)
        caller = body(
            [
                Unit(
                    0,
                    "identity",
                    None,
                    None,
                    left=receiver,
                    right=Value("parameter", interface, index=0),
                ),
                Unit(
                    1,
                    "invoke",
                    0,
                    0,
                    right=Expr("invoke", "void", (receiver,), method=reference, mode="interface"),
                ),
                Unit(2, "return_void", 3, 0),
            ],
            (receiver,),
            params=(interface,),
            returns="void",
        )
        metadata = declarations(caller)
        metadata = replace(
            metadata,
            classes=(
                *metadata.classes,
                ClassMetadata(
                    interface,
                    "java.lang.Object",
                    attrs=("PUBLIC", "INTERFACE", "ABSTRACT"),
                    methods=(declaration,),
                ),
            ),
        )
        result = adapt(caller, metadata=metadata)
        self.assertEqual(result.methods["interface"].blocks, ())
        invoke = result.methods["method"].blocks[0].statements[1].invoke_expr
        self.assertEqual(type(invoke).__name__, "SootInterfaceInvokeExpr")
        self.assertEqual(invoke.class_name, interface)

    def test_throw_is_preserved_with_backend_requirement(self):
        exception_value = local("ex", "java.lang.Throwable")
        source = body(
            [
                Unit(
                    0,
                    "identity",
                    None,
                    None,
                    left=exception_value,
                    right=Value("parameter", exception_value.type, index=0),
                ),
                Unit(1, "throw", 4, 0, right=exception_value),
            ],
            (exception_value,),
            params=(exception_value.type,),
            returns="void",
        )
        result = adapt(source)
        self.assertEqual(
            type(result.methods["method"].blocks[0].statements[1]).__name__, "ThrowStmt"
        )
        self.assertIn("ordered_exception_dispatch", result.required_backend_features)

    def test_backend_import_does_not_start_jvm(self):
        import jpype

        self.assertFalse(jpype.isJVMStarted())
        self.assertTrue(loadBackend().SootMethod.__module__.startswith("pysoot.sootir."))
        self.assertFalse(jpype.isJVMStarted())


class CAPIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from src import pipeline
        from src.paths import DEFAULT_CAP, DEFAULT_SYMBOLS

        cls.cap_ = pipeline.loadCap(DEFAULT_CAP)
        cls.symbols_ = pipeline.loadSymbols(DEFAULT_SYMBOLS)
        methods = pipeline.extractMethods(cls.cap_)
        cfgs = pipeline.buildCfgs(methods)
        pipeline.verifyMethods(methods, cfgs)
        jcvm = pipeline.buildJcvmIr(
            cls.cap_, methods, cfgs, interface_signatures=cls.symbols_.interface_signatures
        )
        stackless_methods = pipeline.buildStacklessIr(jcvm)
        cls.program_ = pipeline.buildSootIr(stackless_methods, cls.symbols_)
        cls.metadata_ = metadataFromCap(cls.cap_, cls.symbols_)
        cls.result_ = PySootAdapter().build(cls.program_, cls.metadata_)

    def test_all_name1_methods_preserve_instructions_edges_and_offsets(self):
        self.assertEqual(len(self.result_.classes), 1)
        self.assertEqual(len(self.result_.methods), 7)
        self.assertEqual(sum(len(method_info.units) for method_info in self.program_.methods), 319)
        for source in self.program_.methods:
            actual = self.result_.methods[source.symbol.key]
            statements = [statement for block in actual.blocks for statement in block.statements]
            self.assertEqual(
                [statement.label for statement in statements],
                [unit_value.label for unit_value in source.units],
            )
            self.assertEqual(
                [statement.offset for statement in statements],
                [
                    unit_value.offset if unit_value.offset is not None else -1
                    for unit_value in source.units
                ],
            )
            for block in source.blocks:
                self.assertEqual(
                    tuple(
                        statement.idx
                        for statement in actual.basic_cfg.get(actual.blocks[block.index], ())
                    ),
                    block.successors,
                )
            self.assertEqual(self.result_.details[source.symbol.key].source_map, source.source_map)

    def test_constructor_access_flags_and_field_declarations(self):
        cls = next(iter(self.result_.classes.values()))
        self.assertEqual(cls.attrs, ("PUBLIC",))
        self.assertEqual(cls.super_class, "javacard.framework.Applet")
        init = next(method_info for method_info in cls.methods if method_info.name == "<init>")
        self.assertEqual(init.attrs, ("PUBLIC", "CONSTRUCTOR"))
        self.assertEqual(init.params, ())
        self.assertEqual(cls.fields["desKeyLen"], (("PRIVATE",), "byte"))

    def test_metadata_requires_offsets_and_matching_imports(self):
        info = self.cap_.class_component.classes[0]
        broken_cap = replace(
            self.cap_,
            class_component=replace(
                self.cap_.class_component, classes=[replace(info, offset=None)]
            ),
        )
        with self.assertRaisesRegex(AdapterError, "offsets are missing"):
            metadataFromCap(broken_cap, self.symbols_)
        with self.assertRaisesRegex(AdapterError, "imports"):
            metadataFromCap(
                self.cap_, replace(self.symbols_, imports=tuple(reversed(self.symbols_.imports)))
            )

    def test_class_offsets_are_info_relative_and_join_is_not_positional(self):
        from src.cap_decompile.components.class_component import ClassComponent
        from src.cap_decompile.components.header import CAPVersion

        one = bytes([0, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0, 0])

        for version, prefix in ((CAPVersion.V21, b""), (CAPVersion.V22, b"\x00\x00")):
            with self.subTest(version=version):
                base = len(prefix)
                body = prefix + one + one
                data = b"\x06" + len(body).to_bytes(2, "big") + body
                component = ClassComponent.parseFromBytes(data, version)
                self.assertEqual(
                    [class_info.offset for class_info in component.classes], [base, base + 10]
                )
                first = self.cap_.descriptor.classes[0]
                argument = replace(
                    first, this_class_ref=base, fields=[], methods=[], field_count=0, method_count=0
                )
                other = replace(argument, this_class_ref=base + 10, token=1)
                cap = replace(
                    self.cap_,
                    class_component=replace(component, classes=list(reversed(component.classes))),
                    descriptor=replace(
                        self.cap_.descriptor, classes=[argument, other], class_count=2
                    ),
                )
                metadata = metadataFromCap(cap, self.symbols_)
                self.assertEqual(
                    [class_info.offset for class_info in metadata.classes], [base, base + 10]
                )
                self.assertNotEqual(metadata.classes[0].name, metadata.classes[1].name)

    def test_diagnostics_export_is_deterministic_and_has_source_mapping(self):
        original = self.program_.toJson()
        repeated = PySootAdapter().build(self.program_, self.metadata_)
        self.assertEqual(self.result_.toJson(), repeated.toJson())
        self.assertEqual(self.program_.toJson(), original)
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name) / "outputs/pysoot_output"
            self.result_.export(directory)
            self.assertEqual(len(list(directory.iterdir())), 15)
            data = json.loads((directory / "program.json").read_text())
            self.assertEqual(data["schema"], "cap2soot.pysoot_adapter.program/1")
            self.assertEqual(len(data["methods"]), 7)
            self.assertTrue(data["methods"][0]["cap"]["source_map"])
            self.assertEqual(data["unresolved_symbols"], [])


if __name__ == "__main__":
    unittest.main()
