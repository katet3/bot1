import unittest
from types import SimpleNamespace

from src.cap_decompile.components.method_component import (
    ExceptionHandlerInfo,
    MethodHeaderInfo,
    MethodInfo,
)
from src.cap_decompile.model.method_info import OPCODES, parseBytecode
from src.cfg_generator.builder import buildCfg
from src.jcvm_ir import VOID, Handler, IRBuilder, MethodInput, Signature
from src.pipeline import (
    buildCfgs,
    buildJcvmIr,
    buildSootIr,
    buildStacklessIr,
    extractMethods,
    verifyMethods,
)
from src.soot_ir import SootIRBuilder, SymbolTable
from src.stackless_ir import StacklessIRBuilder
from src.verification_engine.verifier import Verifier

CODES = {spec[0]: code for code, spec in OPCODES.items()}


def divisionMethod(handlers):
    body = bytes(
        CODES[name]
        for name in (
            "nop",
            "sconst_1",
            "sconst_0",
            "sdiv",
            "pop",
            "return",
            "pop",
            "return",
            "pop",
            "return",
        )
    )
    return MethodInput(
        "0102030405/class_0/method_0",
        0,
        0,
        body,
        parseBytecode(body),
        2,
        0,
        0,
        handlers,
        Signature((), VOID),
        True,
    )


def symbols():
    return SymbolTable.fromDict(
        {
            "package_aid": "0102030405",
            "package_version": [1, 0],
            "catch_types": {"3": "java.lang.ArithmeticException"},
        }
    )


class HandlerPipelineTests(unittest.TestCase):
    def test_nested_handlers_preserve_priority_types_stop_bit_and_caught_stack(self):
        method = divisionMethod((Handler(1, 5, 8, 3), Handler(2, 5, 6, 0, True)))
        cfg = buildCfg(method)
        report = Verifier().verify(method)
        self.assertTrue(report.success, report.toText())
        ir = IRBuilder().build(method, cfg=cfg)

        self.assertEqual(ir, IRBuilder().build(method))
        self.assertEqual(ir.handlers, method.exception_handlers)
        caught = [block for block in ir.blocks if block.start in (6, 8)]
        self.assertEqual([block.input_stack for block in caught], [("reference",)] * 2)
        stackless_method = StacklessIRBuilder().build(ir)
        soot = SootIRBuilder(symbols()).build(stackless_method)
        self.assertEqual(
            [(trap.priority, trap.exception_type, trap.stop_bit) for trap in soot.traps],
            [
                (0, "java.lang.ArithmeticException", False),
                (1, "java.lang.Throwable", True),
            ],
        )
        units = {unit.label: unit for unit in soot.units}
        for trap in soot.traps:
            self.assertEqual(units[trap.begin].offset, 3)
            self.assertEqual(units[trap.begin].handlers, (0, 1))
            self.assertEqual(units[trap.handler].kind, "identity")
            self.assertEqual(units[trap.handler].right.kind, "caught_exception")

    def test_shared_handler_target_keeps_both_ordered_traps(self):
        method = divisionMethod((Handler(1, 5, 6, 3), Handler(1, 5, 6, 0, True)))

        method.bytecodes = method.bytecodes[:8]
        method.instructions = parseBytecode(method.bytecodes)
        ir = IRBuilder().build(method, cfg=buildCfg(method))
        soot = SootIRBuilder(symbols()).build(StacklessIRBuilder().build(ir))
        self.assertEqual([trap.priority for trap in soot.traps], [0, 1])
        self.assertEqual(ir.handlers, method.exception_handlers)

    def test_cap_metadata_adapter_to_soot_uses_method_local_offsets(self):
        body = divisionMethod(()).bytecodes[:8]
        raw_handler = ExceptionHandlerInfo(12, 1, 4, 17, 0)
        linked_method = MethodInfo(0, MethodHeaderInfo(0, 2, 0, 0), body, [raw_handler])
        descriptor = SimpleNamespace(
            method_offset=9,
            token=0,
            access_flags=0x08,
            type_offset=2,
            bytecode_count=len(body),
            exception_handler_index=0,
            exception_handler_count=1,
        )
        cap = SimpleNamespace(
            header=SimpleNamespace(
                package=SimpleNamespace(
                    aid=bytes.fromhex("0102030405"),
                    major_version=1,
                    minor_version=0,
                )
            ),
            constant_pool=SimpleNamespace(constant_pool=[]),
            method_component=SimpleNamespace(
                handler_count=1,
                exception_handlers=[raw_handler],
                methods=[linked_method],
            ),
            descriptor=SimpleNamespace(
                types=SimpleNamespace(
                    raw_types=b"\x01\x10", constant_pool_count=0, constant_pool_types=[]
                ),
                classes=[SimpleNamespace(this_class_ref=0, methods=[descriptor])],
            ),
        )
        methods = extractMethods(cap)
        self.assertEqual(methods[0].exception_handlers, (Handler(1, 5, 6, 0, True),))
        cfgs = buildCfgs(methods)
        verifyMethods(methods)
        ir = buildJcvmIr(cap, methods, cfgs)
        program = buildSootIr(buildStacklessIr(ir), symbols())
        self.assertEqual(len(program.methods), 1)
        self.assertEqual(
            [
                (value_type.priority, value_type.exception_type, value_type.stop_bit)
                for value_type in program.methods[0].traps
            ],
            [(0, "java.lang.Throwable", True)],
        )
        self.assertEqual((raw_handler.start_offset, raw_handler.handler_offset), (12, 17))


if __name__ == "__main__":
    unittest.main()
