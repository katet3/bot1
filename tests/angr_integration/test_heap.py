import unittest
from dataclasses import replace

from src.angr_integration import (
    AngrLoader,
    ExecutionNotReady,
    HeapError,
    LoaderError,
    SymbolicArgument,
)
from src.pysoot_adapter import (
    ClassMetadata,
    FieldMetadata,
    MethodMetadata,
    ProgramMetadata,
    PySootAdapter,
)
from src.soot_ir import Expr, FieldRef, Local, Method, MethodRef, Program, Unit, Value
from src.soot_ir.builder import makeBlocks

OWNER = "heap.Cell"


def local(name, value_type="int"):
    return Value("local", value_type, name=name)


def const(number, value_type="int"):
    return Value("constant", value_type, value=number)


def unit(label, kind, **kwargs):
    return Unit(label, kind, label * 2, 0, **kwargs)


def field(base, name="value", value_type="short", owner=OWNER):
    return Expr(
        "field",
        value_type,
        (base,),
        field=FieldRef(owner + "." + name, owner, name, value_type, False),
    )


def array(base, index):
    return Expr("array", base.type[:-2], (base, index))


def method(
    units,
    local_variables=(),
    *,
    key="entry",
    params=(),
    return_type="int",
    static=True,
    owner=OWNER,
):
    return Method(
        key,
        MethodRef(key, owner, key, params, return_type, static),
        tuple(Local(value.name, value.type) for value in local_variables),
        tuple(units),
        makeBlocks(units, ()),
        (),
        tuple((unit_value.offset, (unit_value.label,)) for unit_value in units),
    )


def load(*methods, fields=(), extra_classes=(), super_class="java.lang.Object", **kwargs):
    declarations = tuple(
        MethodMetadata(
            method_info.symbol.key,
            method_info.symbol.name,
            method_info.symbol.params,
            method_info.symbol.returns,
            ("PUBLIC", "STATIC") if method_info.symbol.is_static else ("PUBLIC",),
        )
        for method_info in methods
    )
    metadata = ProgramMetadata(
        (ClassMetadata(OWNER, super_class, fields=fields, methods=declarations), *extra_classes)
    )
    adapted = PySootAdapter().build(Program(tuple(methods), ()), metadata)
    return AngrLoader().load(adapted, entry_key=methods[0].symbol.key, **kwargs)


def valueField(value_type="short", name="value", owner=OWNER):
    return FieldMetadata(owner + "." + name, name, value_type)


def arrayMethod(*, write=False, value_type="byte"):
    array_value, index_value, output = (
        local("a", value_type + "[]"),
        local("i"),
        local("out", value_type),
    )
    units = [
        unit(0, "identity", left=array_value, right=Value("parameter", array_value.type, index=0)),
        unit(1, "identity", left=index_value, right=Value("parameter", "int", index=1)),
    ]
    if write:
        units.append(
            unit(2, "assign", left=array(array_value, index_value), right=const(9, value_type))
        )
    units.extend(
        [
            unit(len(units), "assign", left=output, right=array(array_value, index_value)),
            unit(len(units) + 1, "return", right=output),
        ]
    )
    return method(
        units,
        (array_value, index_value, output),
        params=(array_value.type, "int"),
        return_type=value_type,
    )


class HeapTests(unittest.TestCase):
    def runOk(self, loaded, state, count=1):
        manager = loaded.project.factory.simgr(state).run(n=40)
        if manager.errored:
            manager.errored[0].reraise()
        self.assertFalse(manager.active)
        self.assertEqual(len(manager.deadended), count)
        return manager.deadended

    def runFault(self, loaded, state, code):
        manager = loaded.project.factory.simgr(state).run(n=40)
        self.assertFalse(manager.active)
        self.assertFalse(manager.deadended)
        self.assertEqual(len(manager.errored), 1)
        error = manager.errored[0].error
        self.assertEqual(error.code, code)
        self.assertIsNotNone(error.source.cap_offset)
        return manager.errored[0]

    def test_symbolic_paths_modify_fields_and_arrays_independently(self):
        from examples.source_code.memory import OWNER as cell_type
        from examples.source_code.memory import buildExample

        program = AngrLoader().load(buildExample())
        base = program.createHeapState()
        receiver = base.cap_heap.newObject(cell_type)
        initial = program.createCallState(
            args=[SymbolicArgument("value")], receiver=receiver, base_state=base
        )
        manager = program.project.factory.simgr(initial).run(n=30)
        self.assertFalse(manager.active or manager.errored)
        self.assertEqual(len(manager.deadended), 2)
        results = set()
        for state in manager.deadended:
            heap = state.cap_heap
            array = heap.readField(receiver, cell_type, "buffer", "byte[]")
            field = heap.readField(receiver, cell_type, "value", "short")
            value = state.solver.eval(state.regs.invoke_return_value)
            self.assertEqual(state.solver.eval(field), value)
            self.assertEqual(state.solver.eval(heap.readArray(array, 0)), value)
            self.assertEqual(state.solver.eval(heap.readArray(array, 1)), 0)
            results.add(value)
        self.assertEqual(results, {(-7) & 0xFFFFFFFF, 7})
        self.assertEqual(
            base.solver.eval(base.cap_heap.readField(receiver, cell_type, "value", "short")), 0
        )
        self.assertIsInstance(
            base.cap_heap.readField(receiver, cell_type, "buffer", "byte[]"),
            program.dependencies.arch.SootNullConstant,
        )

    def test_new_object_default_fields_alias_and_narrow_storage(self):
        array_value, alias, output, before = (
            local("a", OWNER),
            local("alias", OWNER),
            local("out", "short"),
            local("before", "short"),
        )
        method_info = method(
            [
                unit(0, "assign", left=array_value, right=Expr("new", OWNER)),
                unit(1, "assign", left=before, right=field(array_value)),
                unit(2, "assign", left=alias, right=array_value),
                unit(3, "assign", left=field(alias), right=const(65535, "short")),
                unit(4, "assign", left=output, right=field(array_value)),
                unit(5, "return", right=output),
            ],
            (array_value, alias, output, before),
            return_type="short",
        )
        loaded = load(method_info, fields=(valueField(),))
        end = self.runOk(loaded, loaded.createCallState())[0]
        self.assertEqual(end.solver.eval(end.regs.invoke_return_value), 0xFFFFFFFF)
        self.assertEqual(len(end.cap_heap.references_), 1)

    def test_receiver_and_inherited_fields_are_typed_and_base_is_unchanged(self):
        parent = "heap.Parent"
        this, output = local("self", OWNER), local("out", "short")
        method_info = method(
            [
                unit(0, "identity", left=this, right=Value("this", OWNER)),
                unit(1, "assign", left=field(this, owner=parent), right=const(12, "short")),
                unit(2, "assign", left=output, right=field(this, owner=parent)),
                unit(3, "return", right=output),
            ],
            (this, output),
            static=False,
            return_type="short",
        )
        loaded = load(
            method_info,
            fields=(valueField(),),
            super_class=parent,
            extra_classes=(
                ClassMetadata(parent, "java.lang.Object", fields=(valueField(owner=parent),)),
            ),
        )
        base = loaded.createHeapState()
        reference = base.cap_heap.newObject(OWNER)
        base.cap_heap.writeField(reference, OWNER, "value", "short", 99)
        end = self.runOk(loaded, loaded.createCallState(receiver=reference, base_state=base))[0]
        self.assertEqual(
            end.solver.eval(end.cap_heap.readField(reference, parent, "value", "short")), 12
        )
        self.assertEqual(
            base.solver.eval(base.cap_heap.readField(reference, parent, "value", "short")), 0
        )
        self.assertEqual(
            end.solver.eval(end.cap_heap.readField(reference, OWNER, "value", "short")), 99
        )

    def test_all_primitive_arrays_defaults_length_and_storage_width(self):
        for value_type, value, expected in [
            ("byte", 255, 0xFFFFFFFF),
            ("short", 65535, 0xFFFFFFFF),
            ("int", -123, 0xFFFFFF85),
            ("boolean", 1, 1),
        ]:
            with self.subTest(type=value_type):
                array_value, output, length = (
                    local("a", value_type + "[]"),
                    local("out", value_type),
                    local("length"),
                )
                method_info = method(
                    [
                        unit(
                            0,
                            "assign",
                            left=array_value,
                            right=Expr("new_array", array_value.type, (const(2),)),
                        ),
                        unit(
                            1,
                            "assign",
                            left=array(array_value, const(0)),
                            right=const(value, value_type),
                        ),
                        unit(2, "assign", left=length, right=Expr("length", "int", (array_value,))),
                        unit(3, "assign", left=output, right=array(array_value, const(0))),
                        unit(4, "return", right=output),
                    ],
                    (array_value, output, length),
                    return_type=value_type,
                )
                loaded = load(method_info)
                end = self.runOk(loaded, loaded.createCallState())[0]
                self.assertEqual(end.solver.eval(end.regs.invoke_return_value), expected)
                reference = next(iter(end.cap_heap.references_.values()))
                self.assertEqual(end.solver.eval(end.cap_heap.arrayLength(reference)), 2)
                self.assertEqual(end.solver.eval(end.cap_heap.readArray(reference, 1)), 0)

    def test_symbolic_primitive_array_read_preserves_all_valid_indices(self):
        loaded = load(arrayMethod())
        base = loaded.createHeapState()
        array_value = base.cap_heap.newArray("byte", 2)
        base.cap_heap.writeArray(array_value, 0, 10)
        base.cap_heap.writeArray(array_value, 1, 20)
        state = loaded.createCallState(
            args=[array_value, SymbolicArgument("index")], base_state=base
        )
        index = state.globals["cap2soot.inputs"][1]
        state.add_constraints(index.SGE(0), index.SLT(2))
        end = self.runOk(loaded, state)[0]
        self.assertEqual(set(end.solver.eval_upto(end.regs.invoke_return_value, 3)), {10, 20})
        self.assertTrue(
            end.solver.satisfiable(
                extra_constraints=[index == 0, end.regs.invoke_return_value == 10]
            )
        )
        self.assertTrue(
            end.solver.satisfiable(
                extra_constraints=[index == 1, end.regs.invoke_return_value == 20]
            )
        )

    def test_symbolic_write_is_conditional_and_does_not_modify_base_state(self):
        loaded = load(arrayMethod(write=True))
        base = loaded.createHeapState()
        array_value = base.cap_heap.newArray("byte", 2)
        state = loaded.createCallState(
            args=[array_value, SymbolicArgument("write_index")], base_state=base
        )
        index = state.globals["cap2soot.inputs"][1]
        state.add_constraints(index.SGE(0), index.SLT(2))
        end = self.runOk(loaded, state)[0]
        zero, one = end.cap_heap.readArray(array_value, 0), end.cap_heap.readArray(array_value, 1)
        self.assertTrue(end.solver.satisfiable(extra_constraints=[index == 0, zero == 9, one == 0]))
        self.assertTrue(end.solver.satisfiable(extra_constraints=[index == 1, zero == 0, one == 9]))
        self.assertFalse(end.solver.satisfiable(extra_constraints=[zero == 9, one == 9]))
        self.assertEqual(base.solver.eval(base.cap_heap.readArray(array_value, 0)), 0)

    def test_out_of_bounds_and_possible_fault_are_not_pruned(self):
        loaded = load(arrayMethod())
        base = loaded.createHeapState()
        array_value = base.cap_heap.newArray("byte", 2)
        for index in (-1, 2):
            with self.subTest(index=index):
                state = loaded.createCallState(args=[array_value, index], base_state=base)
                fault = self.runFault(loaded, state, "array_bounds")
                self.assertEqual(fault.error.source.unit_label, 2)

        state = loaded.createCallState(
            args=[array_value, SymbolicArgument("possibly_bad")], base_state=base
        )
        manager = loaded.project.factory.simgr(state).run(n=40)
        self.assertFalse(manager.active)
        (fault,) = manager.errored
        (normal,) = manager.deadended
        raw = state.globals["cap2soot.inputs"][1]
        self.assertEqual(fault.error.code, "array_bounds")
        self.assertEqual(fault.error.source.unit_label, 2)
        self.assertTrue(fault.state.solver.satisfiable(extra_constraints=[raw == -1]))
        self.assertTrue(fault.state.solver.satisfiable(extra_constraints=[raw == 2]))
        self.assertFalse(fault.state.solver.satisfiable(extra_constraints=[~fault.error.condition]))
        self.assertEqual(set(normal.solver.eval_upto(raw, 3)), {0, 1})
        self.assertFalse(normal.solver.satisfiable(extra_constraints=[fault.error.condition]))

    def test_null_field_array_and_length_faults_have_source_locations(self):
        array_value, owner_value, input_value = local("a", "byte[]"), local("o", OWNER), local("x")
        for reference, expression in [
            (array_value, array(array_value, const(0))),
            (array_value, Expr("length", "int", (array_value,))),
            (owner_value, field(owner_value)),
        ]:
            input_value = local("x", expression.type)
            method_info = method(
                [
                    unit(
                        0,
                        "identity",
                        left=reference,
                        right=Value("parameter", reference.type, index=0),
                    ),
                    unit(1, "assign", left=input_value, right=expression),
                    unit(2, "return", right=input_value),
                ],
                (reference, input_value),
                params=(reference.type,),
                return_type=expression.type,
            )
            loaded = load(method_info, fields=(valueField(),))
            fault = self.runFault(loaded, loaded.createCallState(args=[None]), "null_reference")
            self.assertEqual(fault.error.source.cap_offset, 2)

    def test_allocation_length_is_never_clamped_or_arbitrarily_concretized(self):
        number, array_value = local("n"), local("a", "byte[]")
        method_info = method(
            [
                unit(0, "identity", left=number, right=Value("parameter", "int", index=0)),
                unit(
                    1,
                    "assign",
                    left=array_value,
                    right=Expr("new_array", array_value.type, (number,)),
                ),
                unit(2, "return", right=array_value),
            ],
            (number, array_value),
            params=("int",),
            return_type=array_value.type,
        )
        loaded = load(method_info, max_array_length=2)
        self.runFault(loaded, loaded.createCallState(args=[-1]), "negative_array_size")
        self.runFault(loaded, loaded.createCallState(args=[3]), "array_resource_limit")
        state = loaded.createCallState(args=[SymbolicArgument("length")])
        size = state.globals["cap2soot.inputs"][0]
        state.add_constraints(size.SGE(0), size.SLE(2))
        self.runFault(loaded, state, "symbolic_array_size")
        state.add_constraints(size == 2)
        end = self.runOk(loaded, state)[0]
        self.assertEqual(end.solver.eval(end.cap_heap.arrayLength(end.regs.invoke_return_value)), 2)
        empty = self.runOk(loaded, loaded.createCallState(args=[0]))[0]
        self.assertEqual(
            empty.solver.eval(empty.cap_heap.arrayLength(empty.regs.invoke_return_value)), 0
        )

    def test_references_are_returned_and_alias_through_static_calls(self):
        array_value, result, p = (
            local("a", "byte[]"),
            local("result", "byte[]"),
            local("p", "byte[]"),
        )
        callee = method(
            [
                unit(0, "identity", left=p, right=Value("parameter", p.type, index=0)),
                unit(1, "assign", left=array(p, const(0)), right=const(-8, "byte")),
                unit(2, "return", right=p),
            ],
            (p,),
            key="callee",
            params=(p.type,),
            return_type=p.type,
        )
        caller = method(
            [
                unit(
                    0,
                    "identity",
                    left=array_value,
                    right=Value("parameter", array_value.type, index=0),
                ),
                unit(
                    1,
                    "assign",
                    left=result,
                    right=Expr(
                        "invoke",
                        array_value.type,
                        (array_value,),
                        method=callee.symbol,
                        mode="static",
                    ),
                ),
                unit(2, "return", right=result),
            ],
            (array_value, result),
            params=(array_value.type,),
            return_type=array_value.type,
        )
        loaded = load(caller, callee)
        base = loaded.createHeapState()
        reference = base.cap_heap.newArray("byte", 1)
        end = self.runOk(loaded, loaded.createCallState(args=[reference], base_state=base))[0]
        self.assertEqual(end.regs.invoke_return_value, reference)
        self.assertEqual(end.solver.eval(end.cap_heap.readArray(reference, 0)), 0xFFFFFFF8)
        self.assertEqual(base.solver.eval(base.cap_heap.readArray(reference, 0)), 0)

    def test_reference_equality_distinguishes_alias_fresh_object_and_null(self):
        array_value, base_value = local("a", OWNER), local("b", OWNER)
        method_info = method(
            [
                unit(0, "identity", left=array_value, right=Value("parameter", OWNER, index=0)),
                unit(1, "identity", left=base_value, right=Value("parameter", OWNER, index=1)),
                unit(
                    2,
                    "if",
                    right=Expr("condition", "boolean", (array_value, base_value), "eq"),
                    target=4,
                ),
                unit(3, "return", right=const(0)),
                unit(4, "return", right=const(1)),
            ],
            (array_value, base_value),
            params=(OWNER, OWNER),
        )
        loaded = load(method_info)
        base = loaded.createHeapState()
        input_value, second_value = base.cap_heap.newObject(OWNER), base.cap_heap.newObject(OWNER)
        for args, result in [
            ([input_value, input_value], 1),
            ([input_value, second_value], 0),
            ([None, None], 1),
            ([input_value, None], 0),
        ]:
            end = self.runOk(loaded, loaded.createCallState(args=args, base_state=base))[0]
            self.assertEqual(end.solver.eval(end.regs.invoke_return_value), result)

    def test_reference_cast_preserves_dynamic_type_and_checks_mismatch(self):
        child, other = "heap.Child", "heap.Other"
        p, class_info = local("p", OWNER), local("c", child)
        method_info = method(
            [
                unit(0, "identity", left=p, right=Value("parameter", OWNER, index=0)),
                unit(1, "assign", left=class_info, right=Expr("cast", child, (p,))),
                unit(2, "return", right=class_info),
            ],
            (p, class_info),
            params=(OWNER,),
            return_type=child,
        )
        loaded = load(
            method_info, extra_classes=(ClassMetadata(child, OWNER), ClassMetadata(other, OWNER))
        )
        base = loaded.createHeapState()
        child_ref = base.cap_heap.newObject(child)
        end = self.runOk(loaded, loaded.createCallState(args=[child_ref], base_state=base))[0]
        self.assertEqual(end.regs.invoke_return_value, child_ref)
        bad = base.cap_heap.newObject(other)
        self.runFault(loaded, loaded.createCallState(args=[bad], base_state=base), "class_cast")
        null_end = self.runOk(loaded, loaded.createCallState(args=[None]))[0]
        self.assertIsInstance(
            null_end.regs.invoke_return_value, loaded.dependencies.arch.SootNullConstant
        )

    def test_foreign_or_forged_references_are_rejected(self):
        loaded = load(arrayMethod())
        first, second = loaded.createHeapState(), loaded.createHeapState()
        array_value = first.cap_heap.newArray("byte", 1)
        with self.assertRaisesRegex(HeapError, "foreign_reference"):
            loaded.createCallState(args=[array_value, 0], base_state=second)
        with self.assertRaisesRegex(HeapError, "foreign_reference"):
            loaded.createCallState(args=[replace(array_value, type="short[]"), 0], base_state=first)
        with self.assertRaisesRegex(LoaderError, "base_state"):
            loaded.createCallState(args=[array_value, 0])
        self.runOk(loaded, loaded.createCallState(args=[array_value, 0], base_state=first.copy()))

    def test_reference_array_defaults_covariance_and_bad_store(self):
        child, other = "heap.Child", "heap.Other"
        array_value, p, output = local("a", OWNER + "[]"), local("p", OWNER), local("out", OWNER)
        method_info = method(
            [
                unit(
                    0,
                    "identity",
                    left=array_value,
                    right=Value("parameter", array_value.type, index=0),
                ),
                unit(1, "identity", left=p, right=Value("parameter", OWNER, index=1)),
                unit(2, "assign", left=array(array_value, const(0)), right=p),
                unit(3, "assign", left=output, right=array(array_value, const(0))),
                unit(4, "return", right=output),
            ],
            (array_value, p, output),
            params=(array_value.type, OWNER),
            return_type=OWNER,
        )
        loaded = load(
            method_info, extra_classes=(ClassMetadata(child, OWNER), ClassMetadata(other, OWNER))
        )
        base = loaded.createHeapState()
        arr = base.cap_heap.newArray(child, 1)
        self.assertIsInstance(
            base.cap_heap.readArray(arr, 0), loaded.dependencies.arch.SootNullConstant
        )
        reference = base.cap_heap.newObject(child)
        end = self.runOk(loaded, loaded.createCallState(args=[arr, reference], base_state=base))[0]
        self.assertEqual(end.regs.invoke_return_value, reference)
        bad = base.cap_heap.newObject(other)
        self.runFault(
            loaded, loaded.createCallState(args=[arr, bad], base_state=base), "array_store"
        )

    def test_symbolic_reference_array_index_and_state_merge_fail_explicitly(self):
        from angr.errors import SimMergeError

        loaded = load(arrayMethod(value_type=OWNER))
        base = loaded.createHeapState()
        array = base.cap_heap.newArray(OWNER, 2)
        state = loaded.createCallState(args=[array, SymbolicArgument("ref_index")], base_state=base)
        index_value = state.globals["cap2soot.inputs"][1]
        state.add_constraints(index_value.SGE(0), index_value.SLT(2))
        self.runFault(loaded, state, "symbolic_reference_index")
        with self.assertRaisesRegex(SimMergeError, "merging"):
            base.merge(base.copy())

    def test_external_hierarchy_and_static_fields_are_not_fabricated(self):
        instance = local("o", OWNER)
        method_info = method(
            [
                unit(0, "assign", left=instance, right=Expr("new", OWNER)),
                unit(1, "return", right=instance),
            ],
            (instance,),
            return_type=OWNER,
        )
        loaded = load(method_info, super_class="external.Unknown")
        with self.assertRaisesRegex(ExecutionNotReady, "Missing class declaration"):
            loaded.createCallState()
        base = loaded.createHeapState()
        with self.assertRaisesRegex(HeapError, "class_hierarchy"):
            base.cap_heap.newObject(OWNER)
        self.assertFalse(base.cap_heap.references_)
        reference = FieldRef("static", OWNER, "s", "short", True)
        method_info = method(
            [unit(0, "return", right=Expr("field", "short", field=reference))], return_type="short"
        )
        loaded = load(method_info, fields=(FieldMetadata("static", "s", "short", ("STATIC",)),))
        with self.assertRaisesRegex(ExecutionNotReady, "SootStaticFieldRef"):
            loaded.createCallState()


if __name__ == "__main__":
    unittest.main()
