import struct
import unittest

from angr import claripy

from src.angr_integration import AngrLoader, SymbolicArgument
from src.angr_integration.javacard_api import JavaCardSession
from src.cap_decompile.components.constant_pool import ConstantClassReference
from src.cap_decompile.model.method_info import OPCODES
from src.jcvm_ir import IRValidationError
from src.pipeline import (
    buildCfgs,
    buildJcvmIr,
    buildSootIr,
    buildStacklessIr,
    loadApplet,
    verifyMethods,
)
from src.pysoot_adapter import (
    ClassMetadata,
    MethodMetadata,
    ProgramMetadata,
    PySootAdapter,
)
from src.soot_ir import SymbolTable
from tests.angr_integration.applet_fixture import assertShortPaths, capPath
from tests.angr_integration.test_loader import signed32
from tests.cap_decompile.test_model_conversion import makeCap

CODES = {name: code for code, (name, _) in OPCODES.items()}
OBJECT = "java.lang.Object"
CLASSES = (
    ClassMetadata("sample.Child", "sample.Parent"),
    ClassMetadata("sample.Parent", OBJECT, interfaces=("sample.Marker",)),
    ClassMetadata("sample.Marker", OBJECT, attrs=("INTERFACE", "ABSTRACT")),
    ClassMetadata("sample.Other", OBJECT),
)


def bytecode(*instructions):
    return bytes(CODES[item] if isinstance(item, str) else item for item in instructions)


def loadMethod(*instructions, header=b"\x08\x00", types=b"\x01\x40", handlers=()):
    """Загружает один статический метод от бинарного Method.cap до проекта angr."""
    cap = makeCap(body=bytecode(*instructions), header=header, types=types, handlers=handlers)
    cap.constant_pool.constant_pool = [
        ConstantClassReference(1, False, internal_offset=index) for index in range(len(CLASSES))
    ]
    cap.descriptor.types.constant_pool_count = len(CLASSES)
    cap.descriptor.types.constant_pool_types = [0xFFFF] * len(CLASSES)
    cap.descriptor.classes[0].methods[0].type_offset = 2 + 2 * len(CLASSES)
    methods = cap.toModel()
    graphs = buildCfgs(methods)
    verifyMethods(methods, graphs)
    stack_methods = buildJcvmIr(cap, methods, graphs)
    symbols = SymbolTable(
        "0102030405",
        (1, 2),
        class_names={f"0102030405@1.2:o{index}": cls.name for index, cls in enumerate(CLASSES)},
    )
    program = buildSootIr(buildStacklessIr(stack_methods), symbols)
    signature = program.methods[0].symbol
    method = MethodMetadata(
        signature.key, signature.name, signature.params, signature.returns, ("PUBLIC", "STATIC")
    )
    owner = ClassMetadata(signature.owner, OBJECT, methods=(method,))
    adapted = PySootAdapter().build(program, ProgramMetadata((owner, *CLASSES)))
    return AngrLoader().load(adapted)


class JcvmInstructionTests(unittest.TestCase):
    def execute(self, loaded, *args):
        state = loaded.createCallState(args=args)
        manager = loaded.project.factory.simgr(state).run(n=60)
        if manager.errored:
            manager.errored[0].reraise()
        self.assertFalse(manager.active)
        self.assertEqual(len(manager.deadended), 1)
        return manager.deadended[0]

    def result(self, loaded, *args):
        end = self.execute(loaded, *args)
        return signed32(end.solver.eval_one(end.regs.invoke_return_value))

    def test_signed_short_and_int_shifts_with_symbolic_operands(self):
        for prefix, bits, header, types, right in (
            ("s", 16, b"\x02\x20", b"\x03\x44\x40", "sload_1"),
            ("i", 32, b"\x04\x40", b"\x03\x55\x50", "iload_2"),
        ):
            for operation in ("shl", "shr", "ushr"):
                with self.subTest(bits=bits, operation=operation):
                    loaded = loadMethod(
                        prefix + "load_0",
                        right,
                        prefix + operation,
                        prefix + "return",
                        header=header,
                        types=types,
                    )
                    end = self.execute(
                        loaded, SymbolicArgument("value"), SymbolicArgument("distance")
                    )
                    value, distance = end.globals["cap2soot.inputs"]
                    word = value.sign_extend(32 - bits)
                    count = distance[4:0].zero_extend(27)
                    expected = {
                        "shl": word << count,
                        "shr": word >> count,
                        "ushr": claripy.LShR(word, count),
                    }[operation][bits - 1 : 0].sign_extend(32 - bits)
                    self.assertFalse(
                        end.solver.satisfiable(
                            extra_constraints=[end.regs.invoke_return_value != expected]
                        )
                    )
                    self.assertFalse(end.solver.constraints)

    def test_short_logical_shift_extends_before_it_shifts(self):
        loaded = loadMethod(
            "sload_0", "sload_1", "sushr", "sreturn", header=b"\x02\x20", types=b"\x03\x44\x40"
        )
        for distance, result in (
            (0, -1),
            (1, -1),
            (15, -1),
            (16, -1),
            (17, 32767),
            (31, 1),
            (32, -1),
            (-1, 1),
        ):
            with self.subTest(distance=distance):
                self.assertEqual(self.result(loaded, -1, distance), result)

    def test_negation_wraps_the_minimum_value(self):
        for prefix, minimum, header, types in (
            ("s", -32768, b"\x01\x10", b"\x02\x44"),
            ("i", -2147483648, b"\x02\x20", b"\x02\x55"),
        ):
            with self.subTest(prefix=prefix):
                loaded = loadMethod(
                    prefix + "load_0", prefix + "neg", prefix + "return", header=header, types=types
                )
                self.assertEqual(self.result(loaded, minimum), minimum)
                self.assertEqual(self.result(loaded, -13), 13)

    def test_wide_increments_use_signed_constants_and_declared_widths(self):
        short = loadMethod(
            "sinc_w", 0, 0x7F, 0xFF, "sload_0", "sreturn", header=b"\x01\x10", types=b"\x02\x44"
        )
        integer = loadMethod(
            "iinc_w", 0, 0x80, 0, "iload_0", "ireturn", header=b"\x02\x20", types=b"\x02\x55"
        )
        self.assertEqual(self.result(short, 1), -32768)
        self.assertEqual(self.result(integer, 1), -32767)
        self.assertEqual(self.result(integer, -2147483648), 2147450880)
        with self.assertRaisesRegex(IRValidationError, "Local index"):
            loadMethod("iinc_w", 1, 1, 1, "sconst_1", "sreturn", header=b"\x02\x02")

    def test_large_local_and_catch_in_extended_method(self):
        handler = struct.pack(">HHHH", 13, 0x8002, 15, 0)
        loaded = loadMethod(
            "aconst_null",
            "athrow",
            "pop",
            "sconst_1",
            "sstore",
            200,
            "sinc_w",
            200,
            1,
            0,
            "sload",
            200,
            "sreturn",
            header=b"\x80\x10\x00\xc9",
            handlers=(handler,),
        )
        self.assertEqual(self.result(loaded), 257)

    def test_swap_and_duplicate_keep_whole_values_in_order(self):
        for instructions, expected in (
            (("sconst_1", "sconst_5", "swap_x", 0x11, "ssub"), 4),
            (("sconst_2", "iconst_5", "swap_x", 0x21, "pop", "i2s"), 5),
            (("iconst_2", "sconst_5", "swap_x", 0x12, "pop2"), 5),
            (("iconst_1", "iconst_4", "swap_x", 0x22, "isub", "i2s"), 3),
            (("sconst_3", "dup_x", 0x10, "sadd"), 6),
            (("sconst_3", "dup_x", 0x11, "sadd"), 6),
            (("sconst_2", "sconst_5", "dup_x", 0x12, "pop", "ssub"), 3),
            (("sconst_2", "iconst_5", "dup_x", 0x23, "pop2", "pop", "i2s"), 5),
            (("iconst_2", "sconst_5", "dup_x", 0x30, "pop", "pop2", "pop", "i2s"), 2),
            (("iconst_1", "iconst_4", "dup_x", 0x40, "isub", "isub", "isub", "i2s"), -6),
        ):
            with self.subTest(instructions=instructions):
                self.assertEqual(self.result(loadMethod(*instructions, "sreturn")), expected)

    def test_bad_stack_shapes_are_rejected_before_execution(self):
        for instructions in (
            ("sconst_1", "swap_x", 0x11),
            ("iconst_1", "dup_x", 0x10),
            ("iconst_1", "sconst_1", "dup_x", 0x12),
            ("sconst_1", "iconst_1", "swap_x", 0x11),
            ("iconst_1", "sconst_1", "swap_x", 0x11),
            ("sconst_1", "sconst_1", "sconst_1", "dup_x", 0x30),
            ("sconst_1", "sconst_1", "sconst_1", "sconst_1", "dup_x", 0x14),
        ):
            with (
                self.subTest(instructions=instructions),
                self.assertRaisesRegex(IRValidationError, "Invalid stack manipulation"),
            ):
                loadMethod(*instructions, "sreturn")
        with self.assertRaisesRegex(IRValidationError, "max_stack exceeded"):
            loadMethod("iconst_1", "dup_x", 0x20, "pop2", "i2s", "sreturn", header=b"\x03\x00")

    def test_instanceof_uses_dynamic_type_including_reference_array_elements(self):
        for source, target, index, expected in (
            (("aconst_null",), 0, 0, 0),
            (("new", 0, 0), 0, 0, 1),
            (("new", 0, 0), 0, 1, 1),
            (("new", 0, 0), 0, 2, 1),
            (("new", 0, 0), 0, 3, 0),
            (("sconst_0", "anewarray", 0, 0), 14, 1, 1),
            (("sconst_0", "anewarray", 0, 0), 14, 2, 1),
            (("sconst_0", "anewarray", 0, 0), 14, 3, 0),
            (("sconst_0", "newarray", 11), 14, 0, 0),
            (("sconst_0", "newarray", 11), 12, 0, 0),
        ):
            with self.subTest(source=source, target=target, index=index):
                loaded = loadMethod(*source, "instanceof", target, 0, index, "sreturn")
                self.assertEqual(self.result(loaded), expected)
        for array_type in (10, 11, 12, 13):
            with self.subTest(array_type=array_type):
                loaded = loadMethod(
                    "sconst_1",
                    "newarray",
                    array_type,
                    "instanceof",
                    array_type,
                    0,
                    0,
                    "sreturn",
                    types=b"\x01\x20",
                )
                self.assertEqual(self.result(loaded), 1)

    def test_type_test_keeps_handler_and_failed_cast_reaches_it(self):
        handler = struct.pack(">HHHH", 12, 0x8004, 17, 0)
        loaded = loadMethod(
            "aconst_null",
            "instanceof",
            11,
            0,
            0,
            "sreturn",
            "pop",
            "sconst_m1",
            "sreturn",
            handlers=(handler,),
        )
        self.assertEqual(len(loaded.index.traps_[loaded.entry_key]), 1)
        self.assertEqual(self.result(loaded), 0)

        handler = struct.pack(">HHHH", 14, 0x8004, 21, 0)
        loaded = loadMethod(
            "new",
            0,
            0,
            "checkcast",
            0,
            0,
            3,
            "pop",
            "sconst_0",
            "sreturn",
            "pop",
            "sconst_m1",
            "sreturn",
            handlers=(handler,),
        )
        self.assertEqual(self.result(loaded), -1)

    def test_instanceof_rejects_bad_array_types_indices_and_stack_operands(self):
        for target, index in ((1, 0), (15, 0), (10, 1), (13, 1), (0, 4), (14, 4)):
            with (
                self.subTest(target=target, index=index),
                self.assertRaisesRegex(IRValidationError, "atype|constant pool"),
            ):
                loadMethod("aconst_null", "instanceof", target, 0, index, "sreturn")
        with self.assertRaisesRegex(IRValidationError, "Stack type"):
            loadMethod("sconst_0", "instanceof", 11, 0, 0, "sreturn")


class JcvmAppletTests(unittest.TestCase):
    def test_all_symbolic_command_inputs(self):
        session = JavaCardSession(loadApplet(capPath("jcvm_test")))
        session.install()
        first, second = claripy.BVS("p1", 8), claripy.BVS("p2", 8)
        value = first.sign_extend(24)
        distance = second[4:0].zero_extend(27)
        responses = {
            0x10: (value << distance)[15:0],
            0x11: claripy.LShR(value, distance)[15:0],
            0x12: (-value)[15:0],
            0x13: (value + 300)[15:0],
            0x14: claripy.Concat(first, first + 1),
            0x15: claripy.If(first < 2, first.zero_extend(8), claripy.BVV(2, 16)),
        }
        for instruction, expected in responses.items():
            with self.subTest(instruction=instruction):
                run = session.transmit(instruction, p1=first, p2=second)
                assertShortPaths(self, run, expected, 3 if instruction == 0x15 else 1)

    def test_real_apdu_responses(self):
        session = JavaCardSession(loadApplet(capPath("jcvm_test")))
        session.install()
        for instruction, p1, p2, expected in (
            (0x10, 0x81, 1, "FF02"),
            (0x11, 0xFF, 17, "7FFF"),
            (0x12, 128, 0, "0080"),
            (0x13, 255, 0, "012B"),
            (0x14, 255, 0, "FF00"),
            (0x15, 0, 0, "0000"),
            (0x15, 1, 0, "0001"),
            (0x15, 2, 0, "0002"),
        ):
            with self.subTest(instruction=instruction, p1=p1):
                run = session.transmit(instruction, p1=p1, p2=p2)
                self.assertFalse(run.active or run.errored)
                (response,) = run.summary()["completed"]
                self.assertEqual((response["sw"], response["response_hex"]), ("9000", expected))
        self.assertEqual(session.transmit(0xFF).summary()["completed"][0]["sw"], "6D00")
