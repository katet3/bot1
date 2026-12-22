from dataclasses import dataclass
from typing import Any

from src.cap_decompile.components.binary_reader import BinaryParseError, requireRange


@dataclass
class Instruction:
    offset: int
    opcode: int
    mnemonic: str
    operands: list[Any] | dict[str, Any]


def readUnsignedByte(data: bytes, offset: int) -> int:
    requireRange(data, offset, 1, context="readUnsignedByte")
    return data[offset]


def readSignedByte(data: bytes, offset: int) -> int:
    value = readUnsignedByte(data, offset)
    return value - 0x100 if value & 0x80 else value


def readUnsignedShort(data: bytes, offset: int) -> int:
    requireRange(data, offset, 2, context="readUnsignedShort")
    return (data[offset] << 8) | data[offset + 1]


def readSignedShort(data: bytes, offset: int) -> int:
    value = readUnsignedShort(data, offset)
    return value - 0x10000 if value & 0x8000 else value


def readUnsignedInt(data: bytes, offset: int) -> int:
    requireRange(data, offset, 4, context="readUnsignedInt")
    return (
        (data[offset] << 24) | (data[offset + 1] << 16) | (data[offset + 2] << 8) | data[offset + 3]
    )


def readSignedInt(data: bytes, offset: int) -> int:
    value = readUnsignedInt(data, offset)
    return value - 0x100000000 if value & 0x80000000 else value


def _switchHeader(bytecode, offset, mnemonic, opcode, size):
    requireRange(bytecode, offset, size, context=mnemonic)
    if bytecode[offset] != opcode:
        raise BinaryParseError(f"Expected opcode 0x{opcode:02X}", offset=offset, context=mnemonic)


def _parseTableSwitch(bytecode, offset, *, integer):
    mnemonic = "itableswitch" if integer else "stableswitch"
    opcode, width = (0x74, 4) if integer else (0x73, 2)
    header_size = 3 + 2 * width
    _switchHeader(bytecode, offset, mnemonic, opcode, header_size)
    read_bound = readSignedInt if integer else readSignedShort
    default = offset + readSignedShort(bytecode, offset + 1)
    low = read_bound(bytecode, offset + 3)
    high = read_bound(bytecode, offset + 3 + width)
    if high < low:
        raise BinaryParseError(f"high < low ({high} < {low})", offset=offset, context=mnemonic)
    count = high - low + 1
    table_offset = offset + header_size

    requireRange(bytecode, table_offset, count * 2, context=f"{mnemonic} jump table")
    jumps = [offset + readSignedShort(bytecode, table_offset + 2 * index) for index in range(count)]
    return Instruction(
        offset,
        opcode,
        mnemonic,
        {
            "low": low,
            "high": high,
            "default": default,
            "jumps": jumps,
        },
    ), table_offset + 2 * count


def parseShortTableSwitch(bytecode: bytes, offset: int) -> tuple[Instruction, int]:
    """default:s2, low:s2, high:s2, followed by high-low+1 signed s2 offsets."""
    return _parseTableSwitch(bytecode, offset, integer=False)


def parseIntTableSwitch(bytecode: bytes, offset: int) -> tuple[Instruction, int]:
    """default:s2, low:s4, high:s4, followed by high-low+1 signed s2 offsets."""
    return _parseTableSwitch(bytecode, offset, integer=True)


def _parseLookupSwitch(bytecode, offset, *, integer):
    mnemonic = "ilookupswitch" if integer else "slookupswitch"
    opcode, match_width = (0x76, 4) if integer else (0x75, 2)
    _switchHeader(bytecode, offset, mnemonic, opcode, 5)
    default = offset + readSignedShort(bytecode, offset + 1)
    count = readUnsignedShort(bytecode, offset + 3)
    pair_size = match_width + 2
    table_offset = offset + 5
    requireRange(bytecode, table_offset, count * pair_size, context=f"{mnemonic} pair table")
    read_match = readSignedInt if integer else readSignedShort
    pairs = []
    for index in range(count):
        position = table_offset + index * pair_size
        match = read_match(bytecode, position)
        target = offset + readSignedShort(bytecode, position + match_width)
        if pairs and match <= pairs[-1][0]:
            raise BinaryParseError(
                "Switch keys must be strictly increasing", offset=position, context=mnemonic
            )
        pairs.append((match, target))
    return Instruction(
        offset,
        opcode,
        mnemonic,
        {
            "default": default,
            "npairs": count,
            "pairs": pairs,
        },
    ), table_offset + count * pair_size


def parseShortLookupSwitch(bytecode: bytes, offset: int) -> tuple[Instruction, int]:
    """default:s2, npairs:u2, followed by (match:s2, offset:s2) pairs."""
    return _parseLookupSwitch(bytecode, offset, integer=False)


def parseIntLookupSwitch(bytecode: bytes, offset: int) -> tuple[Instruction, int]:
    """default:s2, npairs:u2, followed by (match:s4, offset:s2) pairs."""
    return _parseLookupSwitch(bytecode, offset, integer=True)


SIGNED_1 = {"bspush", "bipush"}

SIGNED_2 = {
    "sspush",
    "sipush",
}

SIGNED_4 = {"iipush"}

UNSIGNED_1 = {
    "iload",
    "istore",
    "dup_x",
    "swap_x",
    "newarray",
    "sload",
    "sstore",
    "aload",
    "astore",
    "ret",
    "getfield_a_this",
    "getfield_b_this",
    "getfield_s_this",
    "getfield_i_this",
    "putfield_a_this",
    "putfield_b_this",
    "putfield_s_this",
    "putfield_i_this",
    "getfield_a",
    "getfield_b",
    "getfield_s",
    "getfield_i",
    "putfield_a",
    "putfield_b",
    "putfield_s",
    "putfield_i",
}

UNSIGNED_2 = {
    "getstatic_a",
    "getstatic_b",
    "getstatic_s",
    "getstatic_i",
    "putstatic_a",
    "putstatic_b",
    "putstatic_s",
    "putstatic_i",
    "getfield_a_w",
    "getfield_b_w",
    "getfield_s_w",
    "getfield_i_w",
    "putfield_a_w",
    "putfield_b_w",
    "putfield_s_w",
    "putfield_i_w",
    "invokevirtual",
    "invokespecial",
    "invokestatic",
    "new",
    "anewarray",
}


OPCODES = {
    0x00: ("nop", 0),
    0x01: ("aconst_null", 0),
    0x02: ("sconst_m1", 0),
    0x03: ("sconst_0", 0),
    0x04: ("sconst_1", 0),
    0x05: ("sconst_2", 0),
    0x06: ("sconst_3", 0),
    0x07: ("sconst_4", 0),
    0x08: ("sconst_5", 0),
    0x09: ("iconst_m1", 0),
    0x0A: ("iconst_0", 0),
    0x0B: ("iconst_1", 0),
    0x0C: ("iconst_2", 0),
    0x0D: ("iconst_3", 0),
    0x0E: ("iconst_4", 0),
    0x0F: ("iconst_5", 0),
    0x10: ("bspush", 1),
    0x11: ("sspush", 2),
    0x12: ("bipush", 1),
    0x13: ("sipush", 2),
    0x14: ("iipush", 4),
    0x15: ("aload", 1),
    0x16: ("sload", 1),
    0x17: ("iload", 1),
    0x18: ("aload_0", 0),
    0x19: ("aload_1", 0),
    0x1A: ("aload_2", 0),
    0x1B: ("aload_3", 0),
    0x1C: ("sload_0", 0),
    0x1D: ("sload_1", 0),
    0x1E: ("sload_2", 0),
    0x1F: ("sload_3", 0),
    0x20: ("iload_0", 0),
    0x21: ("iload_1", 0),
    0x22: ("iload_2", 0),
    0x23: ("iload_3", 0),
    0x24: ("aaload", 0),
    0x25: ("baload", 0),
    0x26: ("saload", 0),
    0x27: ("iaload", 0),
    0x28: ("astore", 1),
    0x29: ("sstore", 1),
    0x2A: ("istore", 1),
    0x2B: ("astore_0", 0),
    0x2C: ("astore_1", 0),
    0x2D: ("astore_2", 0),
    0x2E: ("astore_3", 0),
    0x2F: ("sstore_0", 0),
    0x30: ("sstore_1", 0),
    0x31: ("sstore_2", 0),
    0x32: ("sstore_3", 0),
    0x33: ("istore_0", 0),
    0x34: ("istore_1", 0),
    0x35: ("istore_2", 0),
    0x36: ("istore_3", 0),
    0x37: ("aastore", 0),
    0x38: ("bastore", 0),
    0x39: ("sastore", 0),
    0x3A: ("iastore", 0),
    0x3B: ("pop", 0),
    0x3C: ("pop2", 0),
    0x3D: ("dup", 0),
    0x3E: ("dup2", 0),
    0x3F: ("dup_x", 1),
    0x40: ("swap_x", 1),
    0x41: ("sadd", 0),
    0x42: ("iadd", 0),
    0x43: ("ssub", 0),
    0x44: ("isub", 0),
    0x45: ("smul", 0),
    0x46: ("imul", 0),
    0x47: ("sdiv", 0),
    0x48: ("idiv", 0),
    0x49: ("srem", 0),
    0x4A: ("irem", 0),
    0x4B: ("sneg", 0),
    0x4C: ("ineg", 0),
    0x4D: ("sshl", 0),
    0x4E: ("ishl", 0),
    0x4F: ("sshr", 0),
    0x50: ("ishr", 0),
    0x51: ("sushr", 0),
    0x52: ("iushr", 0),
    0x53: ("sand", 0),
    0x54: ("iand", 0),
    0x55: ("sor", 0),
    0x56: ("ior", 0),
    0x57: ("sxor", 0),
    0x58: ("ixor", 0),
    0x59: ("sinc", 2),
    0x5A: ("iinc", 2),
    0x5B: ("s2b", 0),
    0x5C: ("s2i", 0),
    0x5D: ("i2b", 0),
    0x5E: ("i2s", 0),
    0x5F: ("icmp", 0),
    0x60: ("ifeq", 1),
    0x61: ("ifne", 1),
    0x62: ("iflt", 1),
    0x63: ("ifge", 1),
    0x64: ("ifgt", 1),
    0x65: ("ifle", 1),
    0x66: ("ifnull", 1),
    0x67: ("ifnonnull", 1),
    0x68: ("if_acmpeq", 1),
    0x69: ("if_acmpne", 1),
    0x6A: ("if_scmpeq", 1),
    0x6B: ("if_scmpne", 1),
    0x6C: ("if_scmplt", 1),
    0x6D: ("if_scmpge", 1),
    0x6E: ("if_scmpgt", 1),
    0x6F: ("if_scmple", 1),
    0x70: ("goto", 1),
    0x71: ("jsr", 2),
    0x72: ("ret", 1),
    0x73: ("stableswitch", -1),
    0x74: ("itableswitch", -1),
    0x75: ("slookupswitch", -1),
    0x76: ("ilookupswitch", -1),
    0x77: ("areturn", 0),
    0x78: ("sreturn", 0),
    0x79: ("ireturn", 0),
    0x7A: ("return", 0),
    0x7B: ("getstatic_a", 2),
    0x7C: ("getstatic_b", 2),
    0x7D: ("getstatic_s", 2),
    0x7E: ("getstatic_i", 2),
    0x7F: ("putstatic_a", 2),
    0x80: ("putstatic_b", 2),
    0x81: ("putstatic_s", 2),
    0x82: ("putstatic_i", 2),
    0x83: ("getfield_a", 1),
    0x84: ("getfield_b", 1),
    0x85: ("getfield_s", 1),
    0x86: ("getfield_i", 1),
    0x87: ("putfield_a", 1),
    0x88: ("putfield_b", 1),
    0x89: ("putfield_s", 1),
    0x8A: ("putfield_i", 1),
    0x8B: ("invokevirtual", 2),
    0x8C: ("invokespecial", 2),
    0x8D: ("invokestatic", 2),
    0x8E: ("invokeinterface", 4),
    0x8F: ("new", 2),
    0x90: ("newarray", 1),
    0x91: ("anewarray", 2),
    0x92: ("arraylength", 0),
    0x93: ("athrow", 0),
    0x94: ("checkcast", 3),
    0x95: ("instanceof", 3),
    0x96: ("sinc_w", 3),
    0x97: ("iinc_w", 3),
    0x98: ("ifeq_w", 2),
    0x99: ("ifne_w", 2),
    0x9A: ("iflt_w", 2),
    0x9B: ("ifge_w", 2),
    0x9C: ("ifgt_w", 2),
    0x9D: ("ifle_w", 2),
    0x9E: ("ifnull_w", 2),
    0x9F: ("ifnonnull_w", 2),
    0xA0: ("if_acmpeq_w", 2),
    0xA1: ("if_acmpne_w", 2),
    0xA2: ("if_scmpeq_w", 2),
    0xA3: ("if_scmpne_w", 2),
    0xA4: ("if_scmplt_w", 2),
    0xA5: ("if_scmpge_w", 2),
    0xA6: ("if_scmpgt_w", 2),
    0xA7: ("if_scmple_w", 2),
    0xA8: ("goto_w", 2),
    0xA9: ("getfield_a_w", 2),
    0xAA: ("getfield_b_w", 2),
    0xAB: ("getfield_s_w", 2),
    0xAC: ("getfield_i_w", 2),
    0xAD: ("getfield_a_this", 1),
    0xAE: ("getfield_b_this", 1),
    0xAF: ("getfield_s_this", 1),
    0xB0: ("getfield_i_this", 1),
    0xB1: ("putfield_a_w", 2),
    0xB2: ("putfield_b_w", 2),
    0xB3: ("putfield_s_w", 2),
    0xB4: ("putfield_i_w", 2),
    0xB5: ("putfield_a_this", 1),
    0xB6: ("putfield_b_this", 1),
    0xB7: ("putfield_s_this", 1),
    0xB8: ("putfield_i_this", 1),
    0xFE: ("impdep1", 0),
    0xFF: ("impdep2", 0),
}


def parseBytecode(bytecodes: bytes) -> list[Instruction]:
    """Decode complete instructions with explicit operand formats; no raw fallback."""
    switches = {
        0x73: parseShortTableSwitch,
        0x74: parseIntTableSwitch,
        0x75: parseShortLookupSwitch,
        0x76: parseIntLookupSwitch,
    }
    instructions = []
    offset = 0
    while offset < len(bytecodes):
        opcode = bytecodes[offset]
        if opcode not in OPCODES:
            raise BinaryParseError(
                f"Unknown opcode 0x{opcode:02X}", offset=offset, context="bytecode"
            )
        mnemonic, operand_size = OPCODES[opcode]
        if opcode in switches:
            instruction, offset = switches[opcode](bytecodes, offset)
            instructions.append(instruction)
            continue
        if operand_size < 0:
            raise BinaryParseError("Unsupported operand format", offset=offset, context=mnemonic)
        requireRange(bytecodes, offset, 1 + operand_size, context=mnemonic)

        if 0x60 <= opcode <= 0x70:
            operands = [offset + readSignedByte(bytecodes, offset + 1)]
        elif opcode == 0x71 or 0x98 <= opcode <= 0xA8:
            operands = [offset + readSignedShort(bytecodes, offset + 1)]
        elif mnemonic in SIGNED_1:
            operands = [readSignedByte(bytecodes, offset + 1)]
        elif mnemonic in SIGNED_2:
            operands = [readSignedShort(bytecodes, offset + 1)]
        elif mnemonic in SIGNED_4:
            operands = [readSignedInt(bytecodes, offset + 1)]
        elif mnemonic in UNSIGNED_1:
            operands = [readUnsignedByte(bytecodes, offset + 1)]
        elif mnemonic in UNSIGNED_2:
            operands = [readUnsignedShort(bytecodes, offset + 1)]
        elif mnemonic in ("checkcast", "instanceof"):
            operands = [
                readUnsignedByte(bytecodes, offset + 1),
                readUnsignedShort(bytecodes, offset + 2),
            ]
        elif mnemonic == "invokeinterface":
            operands = [
                readUnsignedByte(bytecodes, offset + 1),
                readUnsignedShort(bytecodes, offset + 2),
                readUnsignedByte(bytecodes, offset + 4),
            ]
        elif mnemonic in ("sinc", "iinc"):
            operands = [
                readUnsignedByte(bytecodes, offset + 1),
                readSignedByte(bytecodes, offset + 2),
            ]
        elif mnemonic in ("sinc_w", "iinc_w"):
            operands = [
                readUnsignedByte(bytecodes, offset + 1),
                readSignedShort(bytecodes, offset + 2),
            ]
        elif operand_size == 0:
            operands = []
        else:
            raise BinaryParseError("Unsupported operand format", offset=offset, context=mnemonic)

        instructions.append(Instruction(offset, opcode, mnemonic, operands))
        offset += 1 + operand_size
    return instructions
