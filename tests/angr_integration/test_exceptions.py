import json
import unittest
from dataclasses import replace

from angr import claripy

from src.angr_integration import ExecutionNotReady, SymbolicArgument
from src.angr_integration.javacard_api import (
    CommandFault,
    CommandRun,
    JavaCardRegistry,
    JavaCardSession,
)
from src.angr_integration.javacard_api.framework import (
    ISOException,
    OwnerPIN,
    TransactionException,
)
from src.pipeline import loadApplet, loadCap
from src.pysoot_adapter import ClassMetadata
from src.soot_ir import Expr, MethodRef, Trap, Value
from src.soot_ir.builder import makeBlocks
from tests.angr_integration.applet_fixture import capPath
from tests.angr_integration.test_heap import (
    array,
    arrayMethod,
    const,
    load,
    local,
    method,
    unit,
)

THROWABLE = "java.lang.Throwable"
RUNTIME = "java.lang.RuntimeException"
NULL_POINTER = "java.lang.NullPointerException"
CARD_RUNTIME = "javacard.framework.CardRuntimeException"
ISO = ISOException.class_name_
FRAMEWORK = "a0000000620101@1.3"
REGISTRY = JavaCardRegistry()


def protect(body, *traps):
    return replace(body, traps=traps, blocks=makeBlocks(body.units, traps))


def caught(label, target):
    return unit(label, "identity", left=target, right=Value("caught_exception", target.type))


def invoke(reference, *arguments):
    mode = (
        "static" if reference.is_static else "special" if reference.name == "<init>" else "virtual"
    )
    return Expr("invoke", reference.returns, arguments, method=reference, mode=mode)


def apiCall(tokens, *arguments, package=FRAMEWORK):
    model = REGISTRY.models_[f"{package}:{tokens}"]
    reference = MethodRef(
        model.key, model.owner, model.name, model.params, model.returns, model.static
    )
    return invoke(reference, *arguments)


def throwNull(key="entry"):
    return method([unit(0, "throw", right=const(None, THROWABLE))], key=key)


class ExceptionAppletTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.loaded_ = loadApplet(capPath("exception_test"))

    def test_compiled_commands_and_all_symbolic_divisors(self):
        session = JavaCardSession(self.loaded_)
        session.install()
        divisor = claripy.BVS("divisor", 8)
        run = session.transmit(0x10, p1=divisor)
        self.assertFalse(run.errored or run.active)
        self.assertEqual(len(run.completed), 2)
        coverage = {}
        for state in run.completed:
            (status,) = state.solver.eval_upto(state.javacard.status_, 2)
            coverage[status] = set(state.solver.eval_upto(divisor, 256))
            if status == 0x9000:
                (result,) = state.javacard.response_
                quotient = claripy.SDiv(claripy.BVV(5, 32), divisor.sign_extend(24))
                self.assertFalse(
                    state.solver.satisfiable(extra_constraints=[result[7:0] != quotient[7:0]])
                )
        self.assertEqual(coverage, {0x6A86: {0}, 0x9000: set(range(1, 256))})
        for instruction, parameter, status, response in (
            (0x10, 0, "6A86", ""),
            (0x10, 2, "9000", "02"),
            (0x11, 0, "6A81", ""),
            (0x12, 0, "6A80", ""),
            (0x13, 0, "9000", "01"),
            (0x14, 0, "9000", ""),
            (0x15, 0, "9000", ""),
        ):
            with self.subTest(instruction=instruction, parameter=parameter):
                run = session.transmit(instruction, p1=parameter)
                self.assertIsNotNone(run.uniqueState())
                result = run.summary()["completed"][0]
                self.assertEqual((result["sw"], result["response_hex"]), (status, response))

    def test_applet_catches_callee_iso_by_parent_type_and_rethrows(self):
        session = JavaCardSession(self.loaded_)
        session.install()
        self.assertFalse(self.loaded_.program.unresolved_symbols)
        traps = self.loaded_.program.details[session.process_key_].traps
        self.assertEqual({trap.priority for trap in traps}, set(range(7)))
        self.assertEqual(
            [(t.exception_type, t.stop_bit) for t in traps if t.priority in (1, 2)],
            [("javacard.framework.APDUException", False), (CARD_RUNTIME, True)],
        )
        result = session.transmit(0x11)
        (end,) = result.completed
        self.assertEqual(
            end.javacard.events_[-3:],
            (ISO + ".throwIt", CARD_RUNTIME + ".getReason", ISO + ".throwIt"),
        )
        self.assertEqual(result.summary()["completed"][0]["sw"], "6A81")
        self.assertEqual(session.transmit(0x12).summary()["completed"][0]["sw"], "6A80")

    def test_athrow_for_custom_subclass_and_null(self):
        cap = loadCap(capPath("exception_test"))
        process = next(method for method in cap.toModel() if method.exception_handlers)
        self.assertEqual(sum(ins.mnemonic == "athrow" for ins in process.instructions), 3)
        session = JavaCardSession(self.loaded_)
        session.install()
        (end,) = session.transmit(0x14).completed
        self.assertIn("java.lang.RuntimeException.<init>", end.javacard.events_)
        self.assertIsNone(end.javacard.exception_)
        (end,) = session.transmit(0x15).completed
        self.assertIn(NULL_POINTER, end.cap_heap.runtime_exceptions_)
        self.assertIsNone(end.javacard.exception_)


class ExceptionTests(unittest.TestCase):
    def execute(self, loaded, args=(), base=None, count=1):
        state = loaded.createCallState(args=args, base_state=base)
        manager = loaded.project.factory.simgr(state).run(n=70)
        if manager.errored:
            manager.errored[0].reraise()
        self.assertFalse(manager.active)
        self.assertEqual(len(manager.deadended), count)
        return manager.deadended

    def test_throw_null_chooses_first_applicable_handler_in_table_order(self):
        first, second, third = (
            local("wrong", "java.lang.ArithmeticException"),
            local("base", RUNTIME),
            local("exact", NULL_POINTER),
        )
        body = method(
            [
                *throwNull().units,
                caught(1, first),
                unit(2, "return", right=const(1)),
                caught(3, second),
                unit(4, "return", right=const(2)),
                caught(5, third),
                unit(6, "return", right=const(3)),
            ],
            (first, second, third),
        )
        entry = protect(
            body,
            Trap(0, 1, 5, third.type, 2, True),
            Trap(0, 1, 1, first.type, 0, False),
            Trap(0, 1, 3, second.type, 1, False),
        )
        (end,) = self.execute(load(entry))
        self.assertEqual(end.solver.eval(end.regs.invoke_return_value), 2)
        self.assertIn(NULL_POINTER, end.cap_heap.runtime_exceptions_)

    def test_throw_and_rethrow_keep_exact_object_and_dynamic_class(self):
        parent = ClassMetadata("app.Parent", "java.lang.Exception")
        child = ClassMetadata("app.Child", parent.name)
        value, inner, outer = (
            local("value", THROWABLE),
            local("inner", parent.name),
            local("outer", child.name),
        )
        body = method(
            [
                unit(0, "identity", left=value, right=Value("parameter", THROWABLE, index=0)),
                unit(1, "throw", right=value),
                caught(2, inner),
                unit(3, "assign", left=value, right=Expr("cast", THROWABLE, (inner,))),
                unit(4, "throw", right=value),
                caught(5, outer),
                unit(6, "return", right=outer),
            ],
            (value, inner, outer),
            params=(THROWABLE,),
            return_type=child.name,
        )
        entry = protect(
            body, Trap(1, 2, 2, parent.name, 0, False), Trap(1, 5, 5, child.name, 1, True)
        )
        loaded = load(entry, extra_classes=(parent, child))
        base = loaded.createHeapState()
        thrown = base.cap_heap.newObject(child.name)
        (end,) = self.execute(loaded, [thrown], base)
        self.assertEqual(end.regs.invoke_return_value, thrown)
        self.assertFalse(end.cap_heap.runtime_exceptions_)

    def test_unwind_discards_two_frames_without_writing_return_value(self):
        leaf = throwNull("leaf")
        result = local("result")
        middle = method(
            [
                unit(0, "assign", left=result, right=invoke(leaf.symbol)),
                unit(1, "return", right=result),
            ],
            (result,),
            key="middle",
        )
        error = local("error", THROWABLE)
        entry = method(
            [
                unit(0, "assign", left=result, right=const(1234)),
                unit(1, "assign", left=result, right=invoke(middle.symbol)),
                unit(2, "return", right=const(-1)),
                caught(3, error),
                unit(4, "return", right=result),
            ],
            (result, error),
        )
        loaded = load(protect(entry, Trap(1, 2, 3, THROWABLE, 0, True)), middle, leaf)
        (end,) = self.execute(loaded)
        self.assertEqual(end.solver.eval(end.regs.invoke_return_value), 1234)
        self.assertEqual(len(end.callstack), len(loaded.createHeapState().callstack))

    def test_exclusive_end_and_uncaught_call_trace_use_invoke_not_resume_location(self):
        leaf = throwNull("leaf")
        result, error = local("result"), local("caught", THROWABLE)
        entry = method(
            [
                unit(0, "assign", left=result, right=const(9)),
                unit(1, "assign", left=result, right=invoke(leaf.symbol)),
                unit(2, "return", right=result),
                caught(3, error),
                unit(4, "return", right=const(1)),
            ],
            (result, error),
        )
        entry = protect(entry, Trap(0, 1, 3, THROWABLE, 0, True), Trap(2, 3, 3, THROWABLE, 1, True))
        loaded = load(entry, leaf)
        manager = loaded.project.factory.simgr(loaded.createCallState()).run(n=20)
        self.assertFalse(manager.deadended or manager.active)
        (failure,) = manager.errored
        self.assertEqual(failure.error.exception_class_, NULL_POINTER)
        self.assertEqual(
            [(site.method_key, site.unit_label) for site in failure.error.trace_],
            [("leaf", 0), ("entry", 1)],
        )

    def test_array_write_forks_before_mutation_and_matches_intermediate_superclass(self):
        source = arrayMethod(write=True)
        error = local("caught", "java.lang.IndexOutOfBoundsException")
        units = [*source.units, caught(5, error), unit(6, "return", right=const(-1, "byte"))]
        entry = method(
            units,
            [*(local(item.name, item.type) for item in source.locals), error],
            params=source.symbol.params,
            return_type="byte",
        )
        loaded = load(protect(entry, Trap(2, 3, 5, error.type, 0, True)))
        base = loaded.createHeapState()
        data = base.cap_heap.newArray("byte", 2)
        paths = self.execute(loaded, [data, SymbolicArgument("index")], base, count=2)
        for end in paths:
            index = end.globals["cap2soot.inputs"][1]
            if end.solver.eval(end.regs.invoke_return_value) == 9:
                self.assertEqual(set(end.solver.eval_upto(index, 3)), {0, 1})
                self.assertFalse(end.cap_heap.runtime_exceptions_)
            else:
                self.assertFalse(
                    end.solver.satisfiable(extra_constraints=[index.SGE(0), index.SLT(2)])
                )
                self.assertTrue(
                    all(end.solver.eval(item) == 0 for item in end.cap_heap.readSlice(data, 0, 2))
                )
                self.assertIn(
                    "java.lang.ArrayIndexOutOfBoundsException", end.cap_heap.runtime_exceptions_
                )

    def test_missing_or_non_throwable_catch_is_rejected_before_execution(self):
        for name in ("missing.Exception", "java.lang.Object"):
            with self.subTest(name=name):
                error = local("error", name)
                entry = method(
                    [*throwNull().units, caught(1, error), unit(2, "return", right=const(1))],
                    (error,),
                )
                loaded = load(protect(entry, Trap(0, 1, 1, name, 0, True)))
                with self.assertRaises(ExecutionNotReady):
                    loaded.createCallState()

    def test_catch_all_cannot_hide_a_model_limit(self):
        data, error = local("array", "byte[]"), local("error", THROWABLE)
        entry = method(
            [
                unit(0, "assign", left=data, right=Expr("new_array", "byte[]", (const(17),))),
                unit(1, "return", right=const(0)),
                caught(2, error),
                unit(3, "return", right=const(1)),
            ],
            (data, error),
        )
        loaded = load(protect(entry, Trap(0, 1, 2, THROWABLE, 0, True)), max_array_length=8)
        manager = loaded.project.factory.simgr(loaded.createCallState()).run(n=10)
        self.assertFalse(manager.deadended or manager.active)
        (failure,) = manager.errored
        self.assertEqual(failure.error.code, "array_resource_limit")
        self.assertIsNone(failure.error.exception_class_)

    def test_caught_api_exception_inside_transaction_preserves_state_and_reason(self):
        reason, error = local("reason", "short"), local("error", CARD_RUNTIME)
        begin = apiCall("c8:t6:m1")
        entry = method(
            [
                unit(0, "invoke", right=begin),
                unit(1, "invoke", right=begin),
                unit(2, "return", right=const(0, "short")),
                caught(3, error),
                unit(4, "assign", left=reason, right=apiCall("c5:t3:m1", error)),
                unit(5, "invoke", right=apiCall("c8:t6:m2")),
                unit(6, "return", right=reason),
            ],
            (error, reason),
            return_type="short",
        )
        loaded = load(protect(entry, Trap(1, 2, 3, CARD_RUNTIME, 0, True)), api_profile="auto")
        (end,) = self.execute(loaded)
        self.assertEqual(
            end.solver.eval(end.regs.invoke_return_value), TransactionException.IN_PROGRESS
        )
        self.assertIsNone(end.javacard.transaction_)
        self.assertIsNone(end.javacard.exception_)
        self.assertIn("commitTransaction", end.javacard.events_)
        self.assertNotIn("abortTransaction", end.javacard.events_)

    def test_caught_iso_has_no_command_status_and_get_reason_is_symbolic(self):
        reason, error = local("reason", "short"), local("error", ISO)
        package = "a0000000620101@1.6"
        entry = method(
            [
                unit(0, "identity", left=reason, right=Value("parameter", "short", index=0)),
                unit(1, "invoke", right=apiCall("c7:t6:m1", reason, package=package)),
                unit(2, "return", right=const(0, "short")),
                caught(3, error),
                unit(4, "assign", left=reason, right=apiCall("c7:t3:m1", error, package=package)),
                unit(5, "return", right=reason),
            ],
            (reason, error),
            params=("short",),
            return_type="short",
        )
        loaded = load(protect(entry, Trap(1, 2, 3, ISO, 0, True)), api_profile="auto")
        (end,) = self.execute(loaded, [SymbolicArgument("reason")])
        original = end.globals["cap2soot.inputs"][0]
        self.assertFalse(
            end.solver.satisfiable(
                extra_constraints=[end.regs.invoke_return_value[15:0] != original]
            )
        )
        self.assertIsNone(end.javacard.status_)
        self.assertIsNone(end.javacard.exception_)

    def test_rethrow_after_set_reason_uses_modified_iso_status(self):
        error, value = local("error", ISO), local("value", THROWABLE)
        entry = method(
            [
                unit(0, "invoke", right=apiCall("c7:t6:m1", const(0x6A80, "short"))),
                unit(1, "return_void"),
                caught(2, error),
                unit(3, "invoke", right=apiCall("c7:t3:m2", error, const(0x6985, "short"))),
                unit(4, "assign", left=value, right=Expr("cast", THROWABLE, (error,))),
                unit(5, "throw", right=value),
            ],
            (error, value),
            return_type="void",
        )
        loaded = load(protect(entry, Trap(0, 1, 2, ISO, 0, True)), api_profile="auto")
        (end,) = self.execute(loaded)
        self.assertEqual(end.solver.eval(end.javacard.status_), 0x6985)
        self.assertEqual(end.javacard.exception_, ISO)

    def test_checked_user_exception_skips_runtime_and_retains_symbolic_reason(self):
        reason = local("reason", "short")
        runtime, checked = (
            local("wrong", RUNTIME),
            local("checked", "javacard.framework.CardException"),
        )
        entry = method(
            [
                unit(0, "identity", left=reason, right=Value("parameter", "short", index=0)),
                unit(1, "invoke", right=apiCall("c15:t6:m2", reason)),
                unit(2, "return", right=const(-1, "short")),
                caught(3, runtime),
                unit(4, "return", right=const(-2, "short")),
                caught(5, checked),
                unit(6, "assign", left=reason, right=apiCall("c4:t3:m1", checked)),
                unit(7, "return", right=reason),
            ],
            (reason, runtime, checked),
            params=("short",),
            return_type="short",
        )
        protected = protect(
            entry, Trap(1, 2, 3, RUNTIME, 0, False), Trap(1, 2, 5, checked.type, 1, True)
        )
        (end,) = self.execute(
            load(protected, api_profile="auto"), [SymbolicArgument("user_reason")]
        )
        reason_bits = end.globals["cap2soot.inputs"][0]
        self.assertFalse(
            end.solver.satisfiable(
                extra_constraints=[reason_bits != end.regs.invoke_return_value[15:0]]
            )
        )
        uncaught = method(entry.units[:3], (reason,), params=("short",), return_type="short")
        loaded = load(uncaught, api_profile="auto")
        state = loaded.createCallState(args=[SymbolicArgument("uncaught_reason")])
        manager = loaded.project.factory.simgr(state).run(n=10)
        (failure,) = manager.errored
        diagnostic = failure.error
        self.assertEqual(diagnostic.exception_class_, "javacard.framework.UserException")
        self.assertTrue(diagnostic.reason_.symbolic)
        summary = CommandRun((), (CommandFault(diagnostic.fault_state_, diagnostic),), ()).summary()
        self.assertIn("uncaught_reason", json.dumps(summary))
        self.assertEqual(summary["errors"][0]["trace"][0]["unit_label"], 1)

    def test_api_heap_fault_preserves_pin_retry_counter_on_caught_path(self):
        pin = local("pin", OwnerPIN.class_name_)
        error = local("error", NULL_POINTER)
        count = local("tries", "byte")
        result = local("result", "boolean")
        entry = method(
            [
                unit(0, "identity", left=pin, right=Value("parameter", pin.type, index=0)),
                unit(
                    1,
                    "assign",
                    left=result,
                    right=apiCall(
                        "c9:t3:m1", pin, const(None, "byte[]"), const(0, "short"), const(1, "byte")
                    ),
                ),
                unit(2, "return", right=const(-1, "byte")),
                caught(3, error),
                unit(4, "assign", left=count, right=apiCall("c9:t3:m2", pin)),
                unit(5, "return", right=count),
            ],
            (pin, error, count, result),
            params=(pin.type,),
            return_type="byte",
        )
        loaded = load(protect(entry, Trap(1, 2, 3, NULL_POINTER, 0, True)), api_profile="auto")
        base = loaded.createHeapState()
        receiver = base.cap_heap.newObject(pin.type)
        OwnerPIN.initialize(base, receiver, 3, 8)
        (end,) = self.execute(loaded, [receiver], base)
        self.assertEqual(end.solver.eval(end.regs.invoke_return_value), 2)
        self.assertEqual(base.solver.eval(OwnerPIN.getTriesRemaining(base, receiver)), 3)

    def test_java_lang_constructor_and_throw_preserve_applet_allocated_object(self):
        original, value, error = (
            local("object", RUNTIME),
            local("throwable", THROWABLE),
            local("caught", RUNTIME),
        )
        entry = method(
            [
                unit(0, "assign", left=original, right=Expr("new", RUNTIME)),
                unit(
                    1, "invoke", right=apiCall("c3:t6:m0", original, package="a0000000620001@1.0")
                ),
                unit(2, "assign", left=value, right=Expr("cast", THROWABLE, (original,))),
                unit(3, "throw", right=value),
                caught(4, error),
                unit(
                    5, "if", right=Expr("condition", "boolean", (original, error), "eq"), target=7
                ),
                unit(6, "return", right=const(0)),
                unit(7, "return", right=const(1)),
            ],
            (original, value, error),
        )
        loaded = load(protect(entry, Trap(3, 4, 4, RUNTIME, 0, True)), api_profile="auto")
        (end,) = self.execute(loaded)
        self.assertEqual(end.solver.eval(end.regs.invoke_return_value), 1)
        self.assertFalse(end.cap_heap.runtime_exceptions_)

    def test_negative_size_and_invalid_cast_follow_runtime_exception_hierarchy(self):
        other = ClassMetadata("app.Unrelated", "java.lang.Object")
        source = local("obj", "java.lang.Object")
        data = local("buffer", "byte[]")
        converted = local("converted", other.name)
        error = local("error", RUNTIME)
        for target, operation, expected in (
            (
                data,
                Expr("new_array", "byte[]", (const(-1),)),
                "java.lang.NegativeArraySizeException",
            ),
            (converted, Expr("cast", other.name, (source,)), "java.lang.ClassCastException"),
        ):
            with self.subTest(expected):
                entry = method(
                    [
                        unit(
                            0,
                            "identity",
                            left=source,
                            right=Value("parameter", source.type, index=0),
                        ),
                        unit(1, "assign", left=target, right=operation),
                        unit(2, "return", right=const(0)),
                        caught(3, error),
                        unit(4, "return", right=const(1)),
                    ],
                    (target, source, error),
                    params=(source.type,),
                )
                loaded = load(
                    protect(entry, Trap(1, 2, 3, RUNTIME, 0, True)), extra_classes=(other,)
                )
                base = loaded.createHeapState()
                (end,) = self.execute(loaded, [base.cap_heap.newArray("byte", 1)], base)
                self.assertEqual(end.solver.eval(end.regs.invoke_return_value), 1)
                self.assertIn(expected, end.cap_heap.runtime_exceptions_)

    def test_handler_miss_unwinds_even_when_stop_bit_is_set(self):
        error = local("wrong", "java.lang.ArithmeticException")
        leaf = method(
            [*throwNull().units, caught(1, error), unit(2, "return", right=const(-1))],
            (error,),
            key="leaf",
        )
        protected_leaf = protect(leaf, Trap(0, 1, 1, error.type, 0, True))
        result, outer = local("result"), local("outer", THROWABLE)
        entry = method(
            [
                unit(0, "assign", left=result, right=invoke(leaf.symbol)),
                unit(1, "return", right=result),
                caught(2, outer),
                unit(3, "return", right=const(7)),
            ],
            (result, outer),
        )
        (end,) = self.execute(
            load(protect(entry, Trap(0, 1, 2, THROWABLE, 0, True)), protected_leaf)
        )
        self.assertEqual(end.solver.eval(end.regs.invoke_return_value), 7)

    def test_uncaught_symbolic_iso_status_keeps_both_values_in_report(self):
        status = local("status", "short")
        entry = method(
            [
                unit(0, "identity", left=status, right=Value("parameter", "short", index=0)),
                unit(1, "invoke", right=apiCall("c7:t6:m1", status)),
                unit(2, "return_void"),
            ],
            (status,),
            params=("short",),
            return_type="void",
        )
        loaded = load(entry, api_profile="auto")
        (end,) = self.execute(loaded, [SymbolicArgument("status_word")])
        original = end.globals["cap2soot.inputs"][0]
        self.assertFalse(
            end.solver.satisfiable(extra_constraints=[end.javacard.status_ != original])
        )
        self.assertIn("status_word", CommandRun((end,), (), ()).summary()["completed"][0]["sw"])
        end.add_constraints(original == 0x6A82)
        self.assertEqual(CommandRun((end,), (), ()).summary()["completed"][0]["sw"], "6A82")

    def test_catch_crypto_exception_from_api_and_read_reason(self):
        error, reason = (
            local("error", "javacard.security.CryptoException"),
            local("reason", "short"),
        )
        message_digest = local("digest", "javacard.security.MessageDigest")
        package = "a0000000620102@1.5"
        digest = apiCall("c11:t6:m0", const(127, "byte"), const(0, "boolean"), package=package)
        entry = method(
            [
                unit(0, "assign", left=message_digest, right=digest),
                unit(1, "return", right=const(0, "short")),
                caught(2, error),
                unit(3, "assign", left=reason, right=apiCall("c12:t3:m1", error, package=package)),
                unit(4, "return", right=reason),
            ],
            (message_digest, error, reason),
            return_type="short",
        )
        loaded = load(protect(entry, Trap(0, 1, 2, error.type, 0, True)), api_profile="auto")
        (end,) = self.execute(loaded)
        self.assertEqual(end.solver.eval(end.regs.invoke_return_value), 3)
        self.assertIsNone(end.javacard.status_)

    def test_incompatible_array_store_preserves_original_element(self):
        target = local("target", "java.lang.Object[]")
        value = local("value", "java.lang.Object")
        error = local("error", "java.lang.ArrayStoreException")
        entry = method(
            [
                unit(0, "identity", left=target, right=Value("parameter", target.type, index=0)),
                unit(1, "identity", left=value, right=Value("parameter", value.type, index=1)),
                unit(2, "assign", left=array(target, const(0)), right=value),
                unit(3, "return", right=const(0)),
                caught(4, error),
                unit(5, "return", right=const(1)),
            ],
            (target, value, error),
            params=(target.type, value.type),
        )
        loaded = load(protect(entry, Trap(2, 3, 4, error.type, 0, True)))
        base = loaded.createHeapState()
        data = base.cap_heap.newArray(RUNTIME, 1)
        original = base.cap_heap.newObject(RUNTIME)
        base.cap_heap.writeArray(data, 0, original)
        (end,) = self.execute(loaded, [data, base.cap_heap.newArray("byte", 0)], base)
        self.assertEqual(end.solver.eval(end.regs.invoke_return_value), 1)
        self.assertEqual(end.cap_heap.readArray(data, 0), original)

    def test_unknown_api_argument_remains_a_diagnostic_in_catch_all(self):
        reason, error = local("algorithm", "byte"), local("error", THROWABLE)
        digest = local("digest", "javacard.security.MessageDigest")
        factory = apiCall("c11:t6:m0", reason, const(0, "boolean"), package="a0000000620102@1.5")
        entry = method(
            [
                unit(0, "identity", left=reason, right=Value("parameter", "byte", index=0)),
                unit(1, "assign", left=digest, right=factory),
                unit(2, "return", right=const(0)),
                caught(3, error),
                unit(4, "return", right=const(1)),
            ],
            (reason, digest, error),
            params=("byte",),
        )
        loaded = load(protect(entry, Trap(1, 2, 3, THROWABLE, 0, True)), api_profile="auto")
        state = loaded.createCallState(args=[SymbolicArgument("algorithm")])
        manager = loaded.project.factory.simgr(state).run(n=10)
        self.assertFalse(manager.deadended or manager.active)
        (fault,) = manager.errored
        self.assertEqual(fault.error.code, "symbolic_api_argument")
        self.assertIsNone(fault.error.exception_class_)
