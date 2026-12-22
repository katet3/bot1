import struct
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from src.cap_decompile.model import method_info as decoder
from src.cfg_generator.builder import buildCfg
from src.jcvm_ir import (
    INT,
    VOID,
    IRBuilder,
    IRValidationError,
    MethodInput,
    Op,
    Signature,
    Type,
)
from src.jcvm_ir.lowering import lower
from src.soot_ir import SootIRBuilder, SymbolTable
from src.stackless_ir import StacklessIRBuilder
from src.verification_engine.verifier import Verifier

SWITCHES = {
    "stableswitch": 0x73,
    "itableswitch": 0x74,
    "slookupswitch": 0x75,
    "ilookupswitch": 0x76,
}


def switchBytes(name, *, default=0, keys=(-1, 0), targets=(0, 0)):
    """Encode independent spec fixtures, not using the decoder's width table."""
    data = bytes([SWITCHES[name]]) + struct.pack(">h", default)
    width = ">h" if name.startswith("s") else ">i"
    if "table" in name:
        data += struct.pack(width, keys[0]) + struct.pack(width, keys[-1])
        data += b"".join(struct.pack(">h", target) for target in targets)
    else:
        data += struct.pack(">H", len(keys))
        data += b"".join(
            struct.pack(width, key) + struct.pack(">h", target)
            for key, target in zip(keys, targets, strict=True)
        )
    return data


def method(body, *, returns=VOID, local_count=0):
    return MethodInput(
        "0102030405/class_0/method_0",
        0,
        0,
        body,
        decoder.parseBytecode(body),
        2,
        0,
        local_count,
        (),
        Signature((), returns),
        True,
    )


class FixedOperandTests(unittest.TestCase):
    def test_signed_int_push_is_one_operand_with_full_range(self):
        for value in (-(1 << 31), -1, 0, (1 << 31) - 1):
            with self.subTest(value=value):
                first, tail = decoder.parseBytecode(b"\x14" + struct.pack(">i", value) + b"\x00")
                self.assertEqual(
                    (first.mnemonic, first.operands, tail.offset), ("iipush", [value], 5)
                )

    def test_static_field_indices_are_unsigned_u2_operands(self):
        for opcode in range(0x7B, 0x83):
            with self.subTest(opcode=opcode):
                first, tail = decoder.parseBytecode(bytes([opcode, 0x80, 0xFF, 0]))
                self.assertEqual(first.operands, [33023])
                self.assertEqual(tail.offset, 3)
                value_type = {"a": "reference", "b": "byte", "s": "short", "i": "int"}[
                    first.mnemonic[-1]
                ]
                resolver = Mock()
                resolver.resolve.return_value = SimpleNamespace(field_type=Type(value_type))
                _, size = lower(first, resolver)
                resolver.resolve.assert_called_once_with(33023, (5,))
                self.assertEqual(size, 3)

    def test_all_local_indices_are_unsigned_bytes(self):
        for opcode in (0x15, 0x16, 0x17, 0x28, 0x29, 0x2A, 0x72):
            with self.subTest(opcode=opcode):
                first, tail = decoder.parseBytecode(bytes([opcode, 255, 0]))
                self.assertEqual((first.operands, tail.offset), ([255], 2))

    def test_short_increments_use_signed_byte_constants(self):
        for opcode in (0x59, 0x5A):
            for value in (-128, -1, 0, 127):
                with self.subTest(opcode=opcode, value=value):
                    first, tail = decoder.parseBytecode(
                        bytes([opcode, 255]) + struct.pack(">b", value) + b"\x00"
                    )
                    self.assertEqual((first.operands, tail.offset), ([255, value], 3))
                    operation, size = lower(first, None)
                    self.assertEqual(
                        (operation.op, operation.args, size), (Op.INCREMENT, (255, value), 3)
                    )

    def test_wide_increments_have_a_byte_index_and_signed_short_constant(self):
        for opcode in (0x96, 0x97):
            self.assertEqual(decoder.OPCODES[opcode][1], 3)
            for value in (-32768, -1, 0, 32767):
                with self.subTest(opcode=opcode, value=value):
                    first, tail = decoder.parseBytecode(
                        bytes([opcode, 255]) + struct.pack(">h", value) + b"\x00"
                    )
                    self.assertEqual((first.operands, tail.offset), ([255, value], 4))
                    operation, size = lower(first, None)
                    self.assertEqual(
                        (operation.op, operation.args, size), (Op.INCREMENT, (255, value), 4)
                    )

    def test_dup_x_and_swap_x_consume_the_mn_byte(self):
        for opcode in (0x3F, 0x40):
            with self.subTest(opcode=opcode):
                self.assertEqual(decoder.OPCODES[opcode][1], 1)
                first, tail = decoder.parseBytecode(bytes([opcode, 0x12, 0]))
                self.assertEqual((first.operands, tail.offset), ([0x12], 2))
                operation, size = lower(first, None)
                self.assertEqual(
                    (operation.op, operation.args, size), (Op.STACK, (first.mnemonic, 1, 2), 2)
                )

    def test_stack_manipulation_rejects_invalid_groups(self):
        for opcode, valid in (
            (0x3F, {(m, n) for m in range(1, 5) for n in (0, *range(m, m + 5))}),
            (0x40, {(m, n) for m in (1, 2) for n in (1, 2)}),
        ):
            for operand in range(256):
                with self.subTest(opcode=opcode, operand=operand):
                    (instruction,) = decoder.parseBytecode(bytes((opcode, operand)))
                    if divmod(operand, 16) in valid:
                        self.assertEqual(lower(instruction, None)[1], 2)
                    else:
                        with self.assertRaisesRegex(IRValidationError, "invalid stack operand"):
                            lower(instruction, None)

    def test_composite_reference_operands_keep_their_boundaries(self):
        for raw, expected in (
            (b"\x94\x0e\x80\xff", [14, 33023]),
            (b"\x95\x00\x80\xff", [0, 33023]),
            (b"\x8e\x03\x80\xff\xfe", [3, 33023, 254]),
        ):
            with self.subTest(raw=raw):
                first, tail = decoder.parseBytecode(raw + b"\x00")
                self.assertEqual((first.operands, tail.offset), (expected, len(raw)))

    def test_every_fixed_opcode_has_a_complete_explicit_decode(self):
        for opcode, (name, width) in decoder.OPCODES.items():
            if width < 0:
                continue
            with self.subTest(name=name):
                raw = bytes([opcode]) + b"\x01" * width
                first, tail = decoder.parseBytecode(raw + b"\x00")
                self.assertEqual(
                    (first.mnemonic, tail.mnemonic, tail.offset), (name, "nop", len(raw))
                )
                for end in range(1, len(raw)):
                    with self.subTest(length=end):
                        with self.assertRaises(ValueError) as caught:
                            decoder.parseBytecode(b"\x00" + raw[:end])
                        self.assertEqual(caught.exception.offset, 1)
                        self.assertIn(name, caught.exception.context)

    def test_an_unknown_operand_format_is_rejected_instead_of_returning_raw_bytes(self):
        with (
            patch.dict(decoder.OPCODES, {186: ("future_operand", 2)}),
            self.assertRaisesRegex(ValueError, "Unsupported operand format"),
        ):
            decoder.parseBytecode(b"\xba\x12\x34")

    def test_unknown_opcodes_report_the_instruction_offset(self):
        for opcode in sorted(set(range(256)) - decoder.OPCODES.keys()):
            with self.subTest(opcode=opcode):
                with self.assertRaises(ValueError) as caught:
                    decoder.parseBytecode(bytes([0, opcode]))
                self.assertIn("Unknown opcode", str(caught.exception))
                self.assertEqual(caught.exception.offset, 1)

    def test_numeric_helpers_reject_out_of_range_and_noninteger_offsets(self):
        for name, width in (
            ("readUnsignedByte", 1),
            ("readSignedByte", 1),
            ("readUnsignedShort", 2),
            ("readSignedShort", 2),
            ("readUnsignedInt", 4),
            ("readSignedInt", 4),
        ):
            read = getattr(decoder, name)
            for offset in (-1, 1, True, 0.0):
                with self.subTest(name=name, offset=offset), self.assertRaises(ValueError):
                    read(b"\xff" * width, offset)
            self.assertEqual(
                read(b"\xff" * width, 0),
                -1 if name.startswith("readSigned") else (1 << (width * 8)) - 1,
            )

    def test_integer_operands_pass_through_cfg_and_soot(self):
        source = method(
            b"\x14\xff\xff\xff\xf6\x2a\x00\x5a\x00\xff\x17\x00\x79", returns=INT, local_count=2
        )
        ir = IRBuilder().build(source, cfg=buildCfg(source))
        operations = [operation for block in ir.blocks for operation in block.operations]
        self.assertEqual(operations[0].args, (-10,))
        self.assertEqual(operations[2].args, (0, -1))
        symbols = SymbolTable.fromDict({"package_aid": "0102030405", "package_version": [1, 0]})
        soot = SootIRBuilder(symbols).build(StacklessIRBuilder().build(ir))
        self.assertTrue(soot.units)


class SwitchDecodingTests(unittest.TestCase):
    def test_all_switch_forms_preserve_signed_values_and_opcode_relative_targets(self):
        for name in SWITCHES:
            with self.subTest(name=name):
                raw = switchBytes(name, default=-2, keys=(-1, 0), targets=(-1, 3))
                items = decoder.parseBytecode(b"\x00\x00" + raw + b"\x00")
                switch = items[2]
                self.assertEqual((switch.offset, items[3].offset), (2, 2 + len(raw)))
                self.assertEqual(switch.operands["default"], 0)
                if "table" in name:
                    self.assertEqual((switch.operands["low"], switch.operands["high"]), (-1, 0))
                    self.assertEqual(switch.operands["jumps"], [1, 5])
                else:
                    self.assertEqual(switch.operands["npairs"], 2)
                    self.assertEqual(switch.operands["pairs"], [(-1, 1), (0, 5)])

    def test_lookup_zero_pairs_and_counts_above_one_byte(self):
        for name in ("slookupswitch", "ilookupswitch"):
            for count in (0, 256):
                with self.subTest(name=name, count=count):
                    raw = switchBytes(name, keys=tuple(range(count)), targets=(0,) * count)
                    switch, tail = decoder.parseBytecode(raw + b"\x00")
                    self.assertEqual(switch.operands["npairs"], count)
                    self.assertEqual(len(switch.operands["pairs"]), count)
                    self.assertEqual(tail.offset, 5 + count * (4 if name.startswith("s") else 6))

    def test_lookup_high_bit_is_an_unsigned_count_and_requires_the_whole_table(self):
        for name, entry_size in (("slookupswitch", 4), ("ilookupswitch", 6)):
            with self.subTest(name=name):
                with self.assertRaises(ValueError) as caught:
                    decoder.parseBytecode(bytes([SWITCHES[name], 0, 0, 0x80, 0]))
                self.assertEqual(
                    (caught.exception.offset, caught.exception.needed, caught.exception.available),
                    (5, 32768 * entry_size, 0),
                )

    def test_every_truncated_switch_header_or_table_is_rejected(self):
        for name in SWITCHES:
            raw = switchBytes(name)
            for end in range(1, len(raw)):
                with self.subTest(name=name, length=end):
                    with self.assertRaises(ValueError) as caught:
                        decoder.parseBytecode(b"\x00\x00" + raw[:end])
                    self.assertIn(name, caught.exception.context)

    def test_direct_switch_parsers_validate_offset_opcode_and_header(self):
        for name in SWITCHES:
            parse = {
                "stableswitch": decoder.parseShortTableSwitch,
                "itableswitch": decoder.parseIntTableSwitch,
                "slookupswitch": decoder.parseShortLookupSwitch,
                "ilookupswitch": decoder.parseIntLookupSwitch,
            }[name]
            raw = switchBytes(name)
            for data, offset in (
                (b"", 0),
                (raw, -1),
                (raw, True),
                (raw, len(raw)),
                (b"\x00" + raw[1:], 0),
            ):
                with (
                    self.subTest(name=name, data=data, offset=offset),
                    self.assertRaises(ValueError),
                ):
                    parse(data, offset)

    def test_table_ranges_are_ordered_and_huge_tables_fail_before_iteration(self):
        for name in ("stableswitch", "itableswitch"):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "high < low"):
                decoder.parseBytecode(switchBytes(name, keys=(1, -1), targets=()))
        raw = b"\x74\x00\x00" + struct.pack(">ii", -(1 << 31), (1 << 31) - 1)
        with self.assertRaises(ValueError) as caught:
            decoder.parseBytecode(raw)
        self.assertEqual(caught.exception.needed, (1 << 32) * 2)

    def test_lookup_keys_must_be_strictly_increasing(self):
        for name in ("slookupswitch", "ilookupswitch"):
            for keys in ((0, 0), (1, -1)):
                with (
                    self.subTest(name=name, keys=keys),
                    self.assertRaisesRegex(ValueError, "strictly increasing"),
                ):
                    decoder.parseBytecode(switchBytes(name, keys=keys))

    def test_all_four_binary_switches_agree_with_cfg_ir_and_soot(self):
        for name in SWITCHES:
            with self.subTest(name=name):
                size = len(switchBytes(name))
                raw = switchBytes(name, default=size + 2, targets=(size, size + 1))
                source = method(
                    bytes([0x03 if name.startswith("s") else 0x0A]) + raw + b"\x7a\x7a\x7a"
                )
                cfg = buildCfg(source)
                report = Verifier().verify(source)
                self.assertTrue(report.success, report.toText())
                ir = IRBuilder().build(source, cfg=cfg)
                self.assertEqual(ir, IRBuilder().build(source))
                operation = next(
                    operation
                    for block in ir.blocks
                    for operation in block.operations
                    if operation.op == Op.SWITCH
                )
                self.assertEqual(operation.cases, ((-1, 1 + size), (0, 2 + size)))
                self.assertEqual(operation.targets, (3 + size, 1 + size, 2 + size))
                symbols = SymbolTable.fromDict(
                    {"package_aid": "0102030405", "package_version": [1, 0]}
                )
                soot = SootIRBuilder(symbols).build(StacklessIRBuilder().build(ir))
                self.assertTrue(soot.units)


if __name__ == "__main__":
    unittest.main()
