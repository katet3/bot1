import unittest

from angr import claripy

from src.angr_integration import HeapError, LoaderError
from src.angr_integration.javacard_api import JavaCardSession
from src.jcvm_ir import IRValidationError
from src.pipeline import (
    buildAdaptedProgram,
    extractMethods,
    loadAngrProgram,
    loadApplet,
    loadCap,
)
from src.pysoot_adapter import AdapterError
from src.pysoot_adapter.backend import loadBackend
from tests.angr_integration.applet_fixture import assertShortPaths, capPath, symbolsPath


class DispatchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.loaded = loadApplet(capPath("dispatch_test"), symbols=symbolsPath("dispatch_test"))

    def test_only_concrete_overrides_are_reachable(self):
        methods = self.loaded.program.methods
        self.assertEqual(len(methods), 12)
        declarations = {key for key, method in methods.items() if "ABSTRACT" in method.attrs}
        self.assertEqual(
            {methods[key].class_name for key in declarations},
            {"dispatch_test.Operation", "dispatch_test.Arithmetic"},
        )
        for key in declarations:
            with self.assertRaisesRegex(LoaderError, "no executable body"):
                self.loaded.methodAddress(key)
        process = next(key for key, method in methods.items() if method.name == "process")
        self.assertFalse(self.loaded.readiness.issues(process))
        reachable = set(self.loaded.readiness.reachable(process))
        self.assertTrue(declarations.isdisjoint(reachable))
        self.assertEqual(
            {methods[key].class_name for key in reachable if methods[key].name == "apply"},
            {"dispatch_test.Addition", "dispatch_test.Subtraction"},
        )
        divide = next(key for key, method in methods.items() if method.name == "divide")
        self.assertEqual(len(self.loaded.addressesForOffset(divide, 29)), 2)

    def test_interface_and_abstract_method_resolve_to_the_same_override(self):
        backend = loadBackend()
        resolver = self.loaded.readiness.call_resolver_
        for kind, owner in (
            (backend.SootInterfaceInvokeExpr, "dispatch_test.Operation"),
            (backend.SootVirtualInvokeExpr, "dispatch_test.Arithmetic"),
        ):
            call = kind(
                "short",
                owner,
                "apply",
                ("short",),
                (backend.SootIntConstant("short", 4),),
                backend.SootLocal(owner, "operation"),
            )
            for actual in ("dispatch_test.Addition", "dispatch_test.Subtraction"):
                self.assertEqual(resolver.resolve(call, actual).owner, actual)
            with self.assertRaisesRegex(HeapError, "call_receiver"):
                resolver.resolve(call, "dispatch_test.DispatchTest")
            with self.assertRaisesRegex(HeapError, "missing_body"):
                resolver.resolve(call, "dispatch_test.Arithmetic")

    def test_consecutive_commands_and_finally_on_both_exits(self):
        session = JavaCardSession(self.loaded)
        session.install()
        for instruction, value, selector, expected in (
            (0x12, 0, 0, "0064"),
            (0x10, 4, 0, "0009"),
            (0x10, 4, 1, "FFFF"),
            (0x11, 2, 0, "0006"),
            (0x12, 0, 0, "0067"),
            (0x11, 0, 0, "006A"),
            (0x12, 0, 0, "006A"),
        ):
            with self.subTest(instruction=instruction, value=value, selector=selector):
                result = session.transmit(instruction, p1=value, p2=selector).summary()
                self.assertFalse(result["errors"])
                self.assertEqual(
                    result["completed"],
                    [{"sw": "9000", "response_hex": expected, "exception": None}],
                )
        self.assertEqual(session.transmit(0x7F).summary()["completed"][0]["sw"], "6D00")

    def test_symbolic_dispatch_and_finally_without_manual_names(self):
        session = JavaCardSession(loadApplet(capPath("dispatch_test")))
        session.install()
        self.assertEqual(session.transmit(0x12).summary()["completed"][0]["response_hex"], "0064")
        value = claripy.BVS("value", 8)
        selector = claripy.BVS("selector", 8)
        dispatch = session.transmit(0x10, p1=value, p2=selector)
        operand = value.sign_extend(8)
        assertShortPaths(self, dispatch, claripy.If(selector == 0, operand + 5, operand - 5), 2)
        division = session.transmit(0x11, p1=value)
        quotient = claripy.SDiv(claripy.BVV(12, 32), value.sign_extend(24))
        assertShortPaths(
            self, division, claripy.If(value == 0, claripy.BVV(103, 16), quotient[15:0]), 2
        )
        for state in division.completed:
            self.assertNotEqual(
                state.solver.satisfiable(extra_constraints=[value == 0]),
                state.solver.satisfiable(extra_constraints=[value != 0]),
            )
            session.choose(state)
            self.assertEqual(
                session.transmit(0x12).summary()["completed"][0]["response_hex"], "0067"
            )

    def test_interface_library_has_declarations_but_no_entry(self):
        cap = loadCap(capPath("dispatch_test"))
        cap.applet = None
        cap.descriptor.classes = cap.descriptor.classes[:1]
        cap.class_component.classes = []
        cap.method_component.exception_handlers = []
        cap.method_component.handler_count = 0
        cap.method_component.methods_data = b""
        cap.link()
        loaded = loadAngrProgram(buildAdaptedProgram(cap))
        self.assertIsNone(loaded.entry_key)
        (declaration,) = loaded.program.methods.values()
        self.assertIn("ABSTRACT", declaration.attrs)
        self.assertFalse(declaration.blocks)
        with self.assertRaisesRegex(LoaderError, "No unique entry"):
            loaded.createCallState()

    def test_invalid_abstract_declarations_are_rejected(self):
        for fault in ("body", "interface", "header", "class", "static", "token", "visibility"):
            cap = loadCap(capPath("dispatch_test"))
            interface, parent = cap.descriptor.classes[:2]
            if fault == "body":
                parent.methods[2].bytecode_count = 1
            elif fault == "interface":
                interface.methods[0].method_offset = 28
            elif fault == "token":
                interface.methods[0].token = 1
            elif fault == "visibility":
                interface.methods[0].access_flags = 0x40
            elif fault == "header":
                cap.method_component.methods[2].header.flags = 0
            elif fault == "class":
                parent.access_flags = 0
            else:
                parent.methods[2].access_flags |= 8
            with self.subTest(fault=fault), self.assertRaises(IRValidationError):
                extractMethods(cap)

    def test_invalid_interface_tables_are_rejected(self):
        for fault in ("size", "range", "class", "duplicate", "absent", "missing_token", "extra"):
            cap = loadCap(capPath("dispatch_test"))
            parent = cap.class_component.classes[0]
            mapping = parent.interfaces[0]
            if fault == "size":
                mapping.count = 2
            elif fault == "range":
                mapping.index = [128]
            elif fault == "class":
                mapping.interface.internal_offset = 1
                cap.descriptor.classes[1].interfaces = [1]
            elif fault == "duplicate":
                parent.interfaces.append(mapping)
            elif fault == "extra":
                cap.descriptor.classes[1].interfaces = []
            elif fault == "absent":
                parent.interfaces = []
            else:
                mapping.count = 0
                mapping.index = []
            with self.subTest(fault=fault), self.assertRaisesRegex(AdapterError, "[Ii]nterface"):
                buildAdaptedProgram(cap)

    def test_bad_implementation_signature_blocks_execution(self):
        cap = loadCap(capPath("dispatch_test"))
        cap.class_component.classes[0].interfaces[0].index = [1]
        loaded = loadAngrProgram(buildAdaptedProgram(cap))
        issues = {
            issue.code for issue in loaded.readiness.issues("f0444953504154@1.0:internal:t6:o70")
        }
        self.assertEqual(issues, {"interface_dispatch"})
