import struct
import subprocess
import sys
import unittest
from copy import deepcopy
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import patch

from src.cap_decompile.components.descriptor import MethodDescriptorInfo
from src.cap_decompile.components.header import CAPVersion
from src.cap_decompile.components.method_component import MethodComponent
from src.cap_decompile.model.cap_file import CAPFile
from src.jcvm_ir import (
    INT,
    SHORT,
    VOID,
    Handler,
    IRBuilder,
    IRValidationError,
    MethodInput,
    Signature,
    Type,
    methodsFromCap,
)
from src.paths import COMPILED_DIR, DEFAULT_CAP, PROJECT_DIR
from src.pipeline import (
    buildCfgs,
    buildJcvmIr,
    buildSootIr,
    buildStacklessIr,
    loadCap,
    verifyMethods,
)
from src.soot_ir import SymbolTable


def makeCap(
    *, body=b"\x7a", header=b"\x02\x00", token=9, access_flags=0x08, types=b"\x01\x10", handlers=()
):
    """A real CAPFile with binary Method.cap and minimal unrelated components."""
    info = bytes([len(handlers)]) + b"".join(handlers) + header + body
    component = MethodComponent.parseFromBytes(
        b"\x07" + len(info).to_bytes(2, "big") + info,
        CAPVersion.V22,
    )
    descriptor = SimpleNamespace(
        classes=[
            SimpleNamespace(
                this_class_ref=6,
                methods=[
                    MethodDescriptorInfo(
                        token=token,
                        access_flags=access_flags,
                        method_offset=1 + 8 * len(handlers),
                        type_offset=2,
                        bytecode_count=len(body),
                        exception_handler_count=len(handlers),
                        exception_handler_index=0,
                    )
                ],
            )
        ],
        types=SimpleNamespace(raw_types=types, constant_pool_count=0, constant_pool_types=[]),
    )
    cap = CAPFile(
        header=SimpleNamespace(
            package=SimpleNamespace(
                aid=bytes.fromhex("0102030405"),
                major_version=1,
                minor_version=2,
            )
        ),
        directory=None,
        applet=None,
        import_component=None,
        constant_pool=SimpleNamespace(constant_pool=[]),
        class_component=None,
        method_component=component,
        static_field=None,
        reference_location=None,
        descriptor=descriptor,
    )
    cap.link()
    return cap


class ModelConversionTests(unittest.TestCase):
    def test_static_method_preserves_identity_header_and_signature(self):
        cap = makeCap(header=b"\x02\x43", types=b"\x04\x54\x31")
        (method,) = cap.toModel()
        self.assertIsInstance(method, MethodInput)
        self.assertEqual(
            (method.name, method.token, method.offset), ("0102030405/class_6/method_1", 9, 1)
        )
        self.assertEqual((method.max_stack, method.nargs, method.max_locals), (2, 4, 3))
        self.assertTrue(method.is_static)
        self.assertEqual(method.signature, Signature((INT, SHORT, Type("byte")), VOID))
        self.assertEqual(method.bytecodes, b"\x7a")
        self.assertEqual(
            [(instruction.offset, instruction.mnemonic) for instruction in method.instructions],
            [(0, "return")],
        )

    def test_instance_method_preserves_receiver_slot_and_parameter_signature(self):
        cap = makeCap(header=b"\x02\x24", access_flags=0, types=b"\x02\x41")
        (method,) = cap.toModel()
        self.assertFalse(method.is_static)
        self.assertEqual(method.nargs, 2)
        self.assertEqual(method.max_locals, 4)
        self.assertEqual(method.signature, Signature((SHORT,), VOID))

    def test_zero_values_and_empty_handler_table_remain_explicit(self):
        (method,) = makeCap(header=b"\x00\x00", token=0).toModel()
        self.assertEqual(
            (method.token, method.max_stack, method.nargs, method.max_locals), (0, 0, 0, 0)
        )
        self.assertEqual(method.exception_handlers, ())
        self.assertEqual(method.signature, Signature((), VOID))

    def test_handlers_keep_priority_catch_types_and_stop_bits_in_local_coordinates(self):
        handlers = (struct.pack(">HHHH", 19, 2, 21, 7), struct.pack(">HHHH", 19, 0x8002, 21, 0))
        cap = makeCap(header=b"\x01\x00", body=b"\x01\x93\x3b\x7a", handlers=handlers)
        (method,) = cap.toModel()
        self.assertEqual(method.offset, 17)
        self.assertEqual(
            method.exception_handlers, (Handler(0, 2, 2, 7, False), Handler(0, 2, 2, 0, True))
        )

        self.assertEqual(cap.method_component.exception_handlers[0].start_offset, 19)

    def test_public_conversion_reaches_soot_with_a_binary_handler(self):
        cap = makeCap(
            header=b"\x01\x00",
            body=b"\x01\x93\x3b\x7a",
            handlers=(struct.pack(">HHHH", 11, 0x8002, 13, 0),),
        )
        methods = cap.toModel()
        cfgs = buildCfgs(methods)
        verifyMethods(methods)
        ir = buildJcvmIr(cap, methods, cfgs)
        self.assertEqual(ir[0].handlers, (Handler(0, 2, 2, 0, True),))
        self.assertEqual(ir[0].signature, Signature((), VOID))
        symbols = SymbolTable.fromDict({"package_aid": "0102030405", "package_version": [1, 2]})
        program = buildSootIr(buildStacklessIr(ir), symbols)
        self.assertEqual(len(program.methods), 1)
        self.assertEqual(
            [
                (value_type.priority, value_type.exception_type, value_type.stop_bit)
                for value_type in program.methods[0].traps
            ],
            [(0, "java.lang.Throwable", True)],
        )

    def test_preserved_signature_enables_return_type_validation(self):
        cap = makeCap(header=b"\x01\x00", body=b"\x03\x78")
        (method,) = cap.toModel()
        with self.assertRaisesRegex(IRValidationError, "Return type mismatch"):
            IRBuilder().build(method)

    def test_linked_methods_are_joined_by_offset_not_position_or_token(self):
        cap = makeCap()
        first = cap.descriptor.classes[0].methods[0]
        second = replace(first, method_offset=4)
        cap.descriptor.classes.append(SimpleNamespace(this_class_ref=12, methods=[second]))
        cap.method_component.methods_data += b"\x00\x00\x7a"
        cap.link()
        cap.method_component.methods.reverse()
        methods = cap.toModel()
        self.assertEqual([method.offset for method in methods], [1, 4])
        self.assertEqual([method.token for method in methods], [9, 9])
        self.assertEqual([method.max_stack for method in methods], [2, 0])
        self.assertEqual(
            [method.name for method in methods],
            ["0102030405/class_6/method_1", "0102030405/class_12/method_4"],
        )

    def test_real_caps_match_canonical_adapter_and_descriptor_metadata(self):
        fixtures = (
            (DEFAULT_CAP, 7),
            (COMPILED_DIR / "transaction_test" / "transaction_test.cap", 4),
        )
        for fixture, count in fixtures:
            with self.subTest(fixture=fixture):
                cap = loadCap(fixture)
                methods = cap.toModel()
                self.assertEqual(methods, methodsFromCap(cap))
                self.assertEqual(len(methods), count)
                descriptors = [
                    descriptor for cls in cap.descriptor.classes for descriptor in cls.methods
                ]
                self.assertEqual(
                    [(method.token, method.offset, method.is_static) for method in methods],
                    [
                        (
                            descriptor.token,
                            descriptor.method_offset,
                            bool(descriptor.access_flags & 0x08),
                        )
                        for descriptor in descriptors
                    ],
                )

    def test_conversion_does_not_mutate_cap_or_share_mutable_results(self):
        cap = makeCap()
        before = deepcopy(cap)
        first = cap.toModel()
        second = cap.toModel()
        first[0].instructions.clear()
        first.clear()
        self.assertEqual(cap, before)
        self.assertEqual(len(second), 1)
        self.assertEqual(len(second[0].instructions), 1)

    def test_invalid_linked_offset_sets_are_rejected(self):
        for defect, message in (
            ("missing", "not linked"),
            ("duplicate", "Duplicate method offsets"),
            ("unmatched", "Unmatched linked methods"),
        ):
            with self.subTest(defect=defect):
                cap = makeCap()
                linked = cap.method_component.methods
                if defect == "missing":
                    linked.clear()
                elif defect == "duplicate":
                    linked.append(deepcopy(linked[0]))
                else:
                    linked.append(replace(linked[0], offset=100))
                with self.assertRaisesRegex(IRValidationError, message):
                    cap.toModel()

    def test_bytecode_length_mismatch_is_rejected(self):
        cap = makeCap()
        cap.descriptor.classes[0].methods[0].bytecode_count += 1
        with self.assertRaisesRegex(IRValidationError, "bytecode length differs"):
            cap.toModel()

    def test_missing_signature_and_inconsistent_nargs_are_rejected(self):
        for defect, message in (
            ("signature", "Invalid type descriptor offset"),
            ("nargs", "signature/header nargs mismatch"),
        ):
            with self.subTest(defect=defect):
                cap = makeCap()
                if defect == "signature":
                    cap.descriptor.classes[0].methods[0].type_offset = 999
                else:
                    cap.method_component.methods[0].header.nargs = 1
                with self.assertRaisesRegex(IRValidationError, message):
                    cap.toModel()

    def test_invalid_handler_slices_are_rejected(self):
        for index, count in ((-1, 0), (1, 0), (0, -1), (0, 1)):
            with self.subTest(index=index, count=count):
                cap = makeCap()
                descriptor = cap.descriptor.classes[0].methods[0]
                descriptor.exception_handler_index, descriptor.exception_handler_count = (
                    index,
                    count,
                )
                with self.assertRaisesRegex(
                    IRValidationError, "Invalid method exception handler slice"
                ):
                    cap.toModel()

    def test_extended_header_preserves_large_frame_and_two_word_arguments(self):
        cap = makeCap(header=b"\x80\x40\x10\x80", types=b"\x09\x55\x55\x55\x55\x10")
        (method,) = cap.toModel()
        self.assertEqual((method.max_stack, method.nargs, method.max_locals), (64, 16, 128))
        self.assertEqual(method.signature, Signature((INT,) * 8, VOID))
        self.assertEqual(method.instructions[0].offset, 0)

    def test_unsupported_methods_are_rejected_before_decoding(self):
        cases = (
            (b"\xc0\x10\x00\x20", 0x08),
            (b"\x40\x00", 0x08),
            (b"\x10\x00", 0x08),
            (b"\x00\x00", 0x48),
        )
        for header, flags in cases:
            with self.subTest(header=header, flags=flags):
                cap = makeCap(header=header, access_flags=flags)
                with patch("src.cap_decompile.model.method_info.parseBytecode") as decode:
                    with self.assertRaisesRegex(
                        IRValidationError, "Unsupported method header flags|Abstract methods"
                    ):
                        cap.toModel()
                    decode.assert_not_called()

    def test_empty_linked_model_returns_an_empty_list(self):
        cap = makeCap()
        cap.descriptor.classes.clear()
        cap.method_component.methods.clear()
        self.assertEqual(cap.toModel(), [])

    def test_importing_cap_parser_does_not_load_typed_or_runtime_stages(self):
        script = (
            "import sys\n"
            "from src.cap_decompile.model.cap_file import CAPFile\n"
            "assert not any(name.removeprefix('src.').split('.')[0] in {'jcvm_ir', 'angr', 'pysoot', 'jpype'} "
            "for name in sys.modules)\n"
        )
        result = subprocess.run(
            [sys.executable, "-c", script],
            cwd=PROJECT_DIR,
            check=False,
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
