import inspect
import unittest
from dataclasses import replace

from angr import claripy

from src.angr_integration import HeapError, LoaderError
from src.angr_integration.javacard_api import (
    JavaCardRegistry,
    JavaCardSession,
    SymDemoAPI,
    createProfile,
)
from src.paths import COMPILED_DIR, DEFAULT_CAP
from src.pipeline import buildAdaptedProgram, loadAngrProgram, loadApplet, loadCap
from src.soot_ir import MethodRef


class RegistryTests(unittest.TestCase):
    def test_exact_signatures_and_every_legacy_binding(self):
        registry = JavaCardRegistry()
        self.assertEqual(len(registry.models_), 910)
        for profile in (
            "symdemo",
            "name1",
            "transaction_test",
            "crypto_test",
            "signature_test",
            "rsa_test",
            "ec_test",
        ):
            previous = createProfile(profile)
            for key, model in previous.models_.items():
                with self.subTest(profile=profile, key=key):
                    reference = MethodRef(
                        key, model.owner, model.name, model.params, model.returns, model.static
                    )
                    registered = registry.lookup(reference)
                    self.assertEqual(registered, model)
                    count = len(model.params) + (1 if model.static else 2)
                    inspect.signature(registered.handler).bind(*[None] * count)

    def test_duplicate_provider_is_rejected(self):
        with self.assertRaisesRegex(LoaderError, "Duplicate Java Card API binding"):
            JavaCardRegistry([SymDemoAPI(), SymDemoAPI()])

    def test_exact_package_and_signature_are_required(self):
        registry = createProfile("auto", packages={"a0000000620101@1.6"})
        self.assertEqual(len(registry.models_), 162)
        self.assertEqual(registry.models_["a0000000620101@1.6:c7:t3:m1"].name, "getReason")
        ref = MethodRef(
            "a0000000620101@1.6:c10:t3:m1",
            "javacard.framework.APDU",
            "getBuffer",
            (),
            "byte[]",
            False,
        )
        self.assertIsNotNone(registry.lookup(ref))
        self.assertIsNone(registry.lookup(replace(ref, key=ref.key.replace("1.6", "1.5"))))
        for bad in (
            replace(ref, name="different"),
            replace(ref, params=("short",)),
            replace(ref, is_static=True),
            replace(ref, returns="short"),
            replace(ref, owner="other.Reader"),
        ):
            with self.assertRaisesRegex(HeapError, "api_binding"):
                registry.lookup(bad)

    def test_auto_load_install_and_symbolic_p1_on_all_samples(self):
        commands = {
            "crypto_test": (0x80, 0x13, b"", 4, {0x9000: 256}),
            "signature_test": (0x80, 0x41, b"test", 32, {0x9000: 256}),
            "ec_test": (0x80, 0x10, b"", 0, {0x9000: 256}),
            "rsa_test": (0x80, 0x10, b"", 0, {0x9000: 256}),
            "symdemo": (0x80, 0x20, b"\x00\x01", 2, {0x9000: 1, 0x6A86: 255}),
            "name1": (0, 0x20, bytes(range(24)), 0, {0x9000: 1, 0x6700: 1, 0x6A86: 254}),
            "transaction_test": (0, 3, b"", 2, {0x9000: 256}),
            "exception_test": (0, 0x13, b"", 1, {0x9000: 256}),
            "jcvm_test": (0, 0x15, b"", 2, {0x9000: 256}),
            "dispatch_test": (0, 0x11, b"", 2, {0x9000: 256}),
        }
        for name, (cla, instruction, data, length, expected) in commands.items():
            with self.subTest(applet=name):
                loaded = loadApplet(COMPILED_DIR / name / f"{name}.cap")
                self.assertIsInstance(loaded.readiness.api_, JavaCardRegistry)
                self.assertFalse(loaded.program.unresolved_symbols)
                for key, method in loaded.program.methods.items():
                    if "ABSTRACT" in method.attrs:
                        self.assertFalse(method.blocks)
                        self.assertEqual(
                            {issue.code for issue in loaded.readiness.issues(key)}, {"missing_body"}
                        )
                    else:
                        loaded.readiness.require(key)
                session = JavaCardSession(loaded)
                session.install()
                parameter = claripy.BVS("mode", 8)
                result = session.transmit(instruction, cla=cla, p1=parameter, data=data)
                self.assertFalse(result.errored or result.active)
                coverage = set()
                statuses = {}
                for end in result.completed:
                    values = set(end.solver.eval_upto(parameter, 256))
                    self.assertTrue(coverage.isdisjoint(values))
                    coverage.update(values)
                    status = end.solver.eval(end.javacard.status_)
                    statuses[status] = statuses.get(status, 0) + len(values)
                    if status == 0x9000:
                        self.assertEqual(len(end.javacard.response_), length)
                self.assertEqual(coverage, set(range(256)))
                self.assertEqual(statuses, expected)

    def test_missing_implementation_reported_separately_from_missing_name(self):
        program = buildAdaptedProgram(loadCap(DEFAULT_CAP))
        program.requireResolvedSymbols()
        restricted = JavaCardRegistry(packages={"a0000000620101@1.5"})
        loaded = loadAngrProgram(program, api_profile=restricted)
        issues = [
            issue for method in loaded.toDict()["methods"] for issue in method["execution_issues"]
        ]
        self.assertTrue(
            any(
                issue["code"] == "external_call" and "a0000000620102@1.5" in issue["message"]
                for issue in issues
            )
        )
        self.assertIsNone(loadAngrProgram(program, api_profile=None).readiness.api_)
