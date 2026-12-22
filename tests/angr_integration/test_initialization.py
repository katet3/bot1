import unittest
from dataclasses import replace

from src.angr_integration import AngrLoader, LoaderError, SymbolicArgument
from src.pysoot_adapter import (
    AdapterError,
    ClassMetadata,
    FieldMetadata,
    MethodMetadata,
    ProgramMetadata,
    PySootAdapter,
)
from src.soot_ir import Expr, FieldRef, Program, Trap, Value
from tests.angr_integration.test_exceptions import caught, protect
from tests.angr_integration.test_heap import const, local, method, unit

PARENT = "sample.Parent"
CHILD = "sample.Child"
ENTRY = "sample.Entry"


def field(owner):
    return Expr("field", "int", field=FieldRef(owner + ".total", owner, "total", "int", True))


def initializer(owner, units, variables=()):
    body = method(units, variables, key=owner + ".initialize", return_type="void", owner=owner)
    return replace(body, symbol=replace(body.symbol, name="<clinit>"))


def increment(owner, source):
    previous, updated = local("previous"), local("updated")
    return initializer(
        owner,
        [
            unit(0, "assign", left=previous, right=field(source)),
            unit(
                1, "assign", left=updated, right=Expr("binary", "int", (previous, const(1)), "add")
            ),
            unit(2, "assign", left=field(owner), right=updated),
            unit(3, "return_void"),
        ],
        (previous, updated),
    )


def read(owner, source, key="entry"):
    result = local("result")
    return method(
        [unit(0, "assign", left=result, right=field(source)), unit(1, "return", right=result)],
        (result,),
        owner=owner,
        key=key,
    )


def loadProgram(*bodies):
    classes = []
    for index, owner in enumerate((PARENT, CHILD, ENTRY)):
        declarations = tuple(
            MethodMetadata(
                body.symbol.key,
                body.symbol.name,
                body.symbol.params,
                body.symbol.returns,
                ("STATIC",),
            )
            for body in bodies
            if body.symbol.owner == owner
        )
        initial = 40 if owner == PARENT else 0
        total = FieldMetadata(
            owner + ".total", "total", "int", ("STATIC",), offset=index * 4, initial_value=initial
        )
        classes.append(
            ClassMetadata(
                owner,
                PARENT if owner == CHILD else "java.lang.Object",
                fields=(total,),
                methods=declarations,
            )
        )
    adapted = PySootAdapter().build(Program(bodies, ()), ProgramMetadata(tuple(classes)))
    return AngrLoader().load(adapted)


class ClassInitializationTests(unittest.TestCase):
    def execute(self, loaded, base=None, args=()):
        state = loaded.createCallState("entry", args, base_state=base)
        manager = loaded.project.factory.simgr(state).run(n=60)
        if manager.errored:
            manager.errored[0].reraise()
        self.assertFalse(manager.active)
        return manager.deadended

    def test_parent_before_child_once_per_heap_and_no_recursive_static_read(self):
        loaded = loadProgram(
            read(CHILD, CHILD), increment(CHILD, PARENT), increment(PARENT, PARENT)
        )
        self.assertEqual(loaded.entry_key, "entry")
        self.assertEqual(
            set(loaded.readiness.reachable("entry")),
            {"entry", CHILD + ".initialize", PARENT + ".initialize"},
        )
        base = loaded.createHeapState()
        (first,) = self.execute(loaded, base)
        self.assertEqual(first.solver.eval_one(first.regs.invoke_return_value), 42)
        self.assertEqual(base.cap_heap.initializers_, {})
        self.assertEqual(
            first.cap_heap.initializers_,
            {PARENT + ".initialize": "done", CHILD + ".initialize": "done"},
        )
        first.cap_heap.writeStaticField(CHILD, "total", "int", 99)
        first.cap_heap.initializeStaticFields()
        (second,) = self.execute(loaded, first)
        self.assertEqual(second.solver.eval_one(second.regs.invoke_return_value), 99)
        (fresh,) = self.execute(loaded)
        self.assertEqual(fresh.solver.eval_one(fresh.regs.invoke_return_value), 42)
        with self.assertRaisesRegex(LoaderError, "directly"):
            loaded.createCallState(CHILD + ".initialize")
        with self.assertRaisesRegex(LoaderError, "directly"):
            AngrLoader().load(loaded.program, entry_key=CHILD + ".initialize")

    def test_first_static_access_resumes_the_same_statement(self):
        result = local("result")
        entry = method(
            [
                unit(0, "assign", left=result, right=const(7)),
                unit(1, "assign", left=field(CHILD), right=result),
                unit(2, "assign", left=result, right=field(CHILD)),
                unit(3, "return", right=result),
            ],
            (result,),
            owner=ENTRY,
        )
        loaded = loadProgram(entry, increment(CHILD, PARENT))
        (end,) = self.execute(loaded)
        self.assertEqual(end.solver.eval_one(end.regs.invoke_return_value), 7)
        self.assertEqual(end.cap_heap.initializers_[CHILD + ".initialize"], "done")

    def test_new_and_static_call_trigger_initialization(self):
        for use in ("new", "static"):
            with self.subTest(use=use):
                instance = local("instance", CHILD)
                result = local("result")
                helper = read(CHILD, CHILD, "helper")
                action = (
                    unit(0, "assign", left=instance, right=Expr("new", CHILD))
                    if use == "new"
                    else unit(
                        0,
                        "assign",
                        left=result,
                        right=Expr("invoke", "int", (), method=helper.symbol, mode="static"),
                    )
                )
                entry = method(
                    [
                        action,
                        unit(1, "assign", left=result, right=field(ENTRY)),
                        unit(2, "return", right=result),
                    ],
                    (instance, result),
                    owner=ENTRY,
                )
                setup = initializer(
                    CHILD,
                    [unit(0, "assign", left=field(ENTRY), right=const(8)), unit(1, "return_void")],
                )
                (end,) = self.execute(loadProgram(entry, helper, setup))
                self.assertEqual(end.solver.eval_one(end.regs.invoke_return_value), 8)

    def test_symbolic_control_flow_initializes_only_the_used_class(self):
        choice, result = local("choice"), local("result")
        entry = method(
            [
                unit(0, "identity", left=choice, right=Value("parameter", "int", index=0)),
                unit(
                    1, "if", right=Expr("condition", "boolean", (choice, const(0)), "eq"), target=3
                ),
                unit(2, "return", right=const(0)),
                unit(3, "assign", left=result, right=field(CHILD)),
                unit(4, "return", right=result),
            ],
            (choice, result),
            owner=ENTRY,
            params=("int",),
        )
        loaded = loadProgram(entry, increment(CHILD, PARENT))
        ends = self.execute(loaded, args=(SymbolicArgument("choice"),))
        self.assertEqual(len(ends), 2)
        self.assertEqual(
            {
                end.solver.eval_one(end.regs.invoke_return_value): end.cap_heap.initializers_
                for end in ends
            },
            {0: {}, 41: {CHILD + ".initialize": "done"}},
        )

    def test_exception_reaches_the_handler_at_first_field_access(self):
        setup = initializer(CHILD, [unit(0, "throw", right=const(None, "java.lang.Throwable"))])
        result = local("result")
        error = local("error", "java.lang.RuntimeException")
        caller = method(
            [
                unit(0, "assign", left=result, right=const(8)),
                unit(1, "assign", left=result, right=field(CHILD)),
                unit(2, "return", right=const(0)),
                caught(3, error),
                unit(4, "return", right=result),
            ],
            (error, result),
            owner=ENTRY,
        )
        entry = protect(caller, Trap(1, 2, 3, error.type, 0, True))
        (end,) = self.execute(loadProgram(entry, setup))
        self.assertEqual(end.solver.eval_one(end.regs.invoke_return_value), 8)
        self.assertEqual(end.cap_heap.initializers_[CHILD + ".initialize"], "failed")

    def test_transaction_restores_static_values_and_initialization_status(self):
        loaded = loadProgram(read(ENTRY, CHILD), increment(CHILD, PARENT))
        base = loaded.createHeapState()
        snapshot = base.cap_heap.transactionSnapshot(set())
        (end,) = self.execute(loaded, base)
        self.assertEqual(end.solver.eval_one(end.regs.invoke_return_value), 41)
        end.cap_heap.restoreTransaction(snapshot)
        self.assertFalse(end.cap_heap.initializers_)
        self.assertEqual(
            end.solver.eval_one(end.cap_heap.readStaticField(CHILD, "total", "int")), 0
        )
        (restored,) = self.execute(loaded, end)
        self.assertEqual(restored.solver.eval_one(restored.regs.invoke_return_value), 41)

    def test_failed_initializer_is_not_retried(self):
        setup = initializer(CHILD, [unit(0, "throw", right=const(None, "java.lang.Throwable"))])
        loaded = loadProgram(read(ENTRY, CHILD), setup)
        first = loaded.project.factory.simgr(loaded.createCallState()).run(n=40)
        (fault,) = first.errored
        self.assertEqual(fault.error.exception_class_, "java.lang.NullPointerException")
        failed = fault.error.fault_state_
        self.assertEqual(failed.cap_heap.initializers_[CHILD + ".initialize"], "failed")
        state = loaded.createCallState(base_state=failed)
        second = loaded.project.factory.simgr(state).run(n=40)
        self.assertEqual(second.errored[0].error.code, "class_initialization")

    def test_invalid_initializer_and_explicit_invocation_are_rejected(self):
        body = read(CHILD, CHILD)
        with self.assertRaisesRegex(AdapterError, "Invalid class initializer"):
            loadProgram(replace(body, symbol=replace(body.symbol, name="<clinit>")))
        setup = increment(CHILD, PARENT)
        invoke = Expr("invoke", "void", (), method=setup.symbol, mode="static")
        caller = method(
            [unit(0, "invoke", right=invoke), unit(1, "return_void")],
            owner=ENTRY,
            return_type="void",
        )
        with self.assertRaisesRegex(AdapterError, "directly"):
            loadProgram(caller, setup)
