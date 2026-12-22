import struct
import unittest

from src.jcvm_ir import IRValidationError
from tests.angr_integration.test_jcvm import loadMethod


class SubroutineTests(unittest.TestCase):
    def execute(self, loaded):
        state = loaded.createCallState()
        manager = loaded.project.factory.simgr(state).run(n=60)
        if manager.errored:
            manager.errored[0].reraise()
        self.assertFalse(manager.active)
        (end,) = manager.deadended
        return end.solver.eval_one(end.regs.invoke_return_value)

    def test_shared_body_returns_to_each_caller_with_the_original_stack(self):
        loaded = loadMethod(
            "sconst_1",
            "jsr",
            0,
            7,
            "jsr",
            0,
            4,
            "sreturn",
            "astore_0",
            "sconst_1",
            "sadd",
            "ret",
            0,
            header=b"\x02\x01",
        )
        self.assertEqual(self.execute(loaded), 3)
        returns = loaded.addressesForOffset(loaded.entry_key, 11)
        self.assertEqual(len(returns), 2)
        self.assertEqual({loaded.sourceLocation(address).cap_offset for address in returns}, {11})
        self.assertFalse(loaded.addressesForOffset(loaded.entry_key, 24))

    def test_nested_subroutines_use_separate_return_addresses(self):
        loaded = loadMethod(
            "sconst_1",
            "jsr",
            0,
            4,
            "sreturn",
            "astore_0",
            "jsr",
            0,
            7,
            "sconst_1",
            "sadd",
            "ret",
            0,
            "astore_1",
            "sconst_2",
            "sadd",
            "ret",
            1,
            header=b"\x02\x02",
        )
        self.assertEqual(self.execute(loaded), 4)

    def test_backward_call_with_extended_header_and_indexed_astore(self):
        loaded = loadMethod(
            "goto",
            6,
            "astore",
            16,
            "ret",
            16,
            "jsr",
            255,
            252,
            "sconst_1",
            "sreturn",
            header=b"\x80\x02\x00\x11",
        )
        self.assertEqual(self.execute(loaded), 1)

    def test_local_handler_returns_to_the_correct_caller(self):
        handler = struct.pack(">HHHH", 20, 0x8003, 25, 0)
        loaded = loadMethod(
            "jsr",
            0,
            8,
            "pop",
            "jsr",
            0,
            4,
            "sreturn",
            "astore_0",
            "sconst_1",
            "sconst_0",
            "sdiv",
            "ret",
            0,
            "pop",
            "sconst_2",
            "ret",
            0,
            header=b"\x02\x01",
            handlers=(handler,),
        )
        self.assertEqual(self.execute(loaded), 2)
        self.assertEqual(len(loaded.addressesForOffset(loaded.entry_key, 16)), 2)

    def test_outer_handler_leaves_the_subroutine(self):
        handler = struct.pack(">HHHH", 11, 0x800C, 23, 0)
        loaded = loadMethod(
            "jsr",
            0,
            5,
            "sconst_1",
            "sreturn",
            "astore_0",
            "sconst_2",
            "sconst_0",
            "sdiv",
            "pop",
            "ret",
            0,
            "pop",
            "sconst_3",
            "sreturn",
            header=b"\x02\x01",
            handlers=(handler,),
        )
        self.assertEqual(self.execute(loaded), 3)

    def test_expansion_stops_at_the_nesting_limit(self):
        body = ["jsr", 0, 5, "sconst_1", "sreturn"]
        for index in range(129):
            body.extend(("astore", index, "jsr", 0, 5, "ret", index))
        body.extend(("astore", 129, "ret", 129))
        with self.assertRaisesRegex(ValueError, "budget"):
            loadMethod(*body, header=b"\x80\x02\x00\x82")

    def test_stack_limit_includes_transient_return_address(self):
        with self.assertRaisesRegex(IRValidationError, "max_stack"):
            loadMethod(
                "sconst_1",
                "jsr",
                0,
                4,
                "sreturn",
                "astore_0",
                "ret",
                0,
                header=b"\x01\x01",
            )

    def test_return_addresses_cannot_be_forged_read_or_overwritten(self):
        for instructions in (
            ("ret", 0),
            ("jsr", 0, 5, "sconst_1", "sreturn", "astore_0", "getfield_s_this", 0, "ret", 0),
            ("jsr", 0, 5, "sconst_1", "sreturn", "astore_0", "ret", 1),
            ("jsr", 0, 5, "sconst_1", "sreturn", "astore_2", "ret", 2),
            ("jsr", 0, 5, "sconst_1", "sreturn", "astore_0", "aload_0", "pop", "ret", 0),
            ("jsr", 0, 5, "sconst_1", "sreturn", "astore_0", "sconst_0", "sstore_0", "ret", 0),
            ("jsr", 0, 5, "sconst_1", "sreturn", "astore_1", "iconst_0", "istore_0", "ret", 1),
            ("jsr", 0, 5, "sconst_1", "sreturn", "astore_0", "jsr", 255, 255, "ret", 0),
            ("jsr", 0, 7, "aload_0", "pop", "sconst_1", "sreturn", "astore_0", "ret", 0),
            ("jsr", 0, 2, "sconst_1", "sreturn"),
        ):
            with (
                self.subTest(instructions=instructions),
                self.assertRaisesRegex(ValueError, "jsr|ret|address"),
            ):
                loadMethod(*instructions, header=b"\x03\x02")
