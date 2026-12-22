import re

from src.cfg_generator.utils.instruction_utils import isReturn, isSwitch

from .model import (
    BINARY_OPERATORS,
    INT,
    REF,
    SHORT,
    VOID,
    IRValidationError,
    Op,
    Operation,
    Type,
)
from .stack import stackParameters

TYPES = {"s": SHORT, "i": INT, "a": REF, "b": Type("byte")}
ARRAY_ELEMENTS = {10: "boolean", 11: "byte", 12: "short", 13: "int"}
PUSH_WIDTHS = {"bspush": 1, "sspush": 2, "bipush": 1, "sipush": 2, "iipush": 4}
CALL_TAGS = {"invokevirtual": (3,), "invokespecial": (4, 6), "invokestatic": (6,)}
FIELD_KINDS = {
    "a": ("reference", "boolean[]", "byte[]", "short[]", "int[]", "reference[]"),
    "b": ("byte", "boolean"),
    "s": ("short",),
    "i": ("int",),
}


def lower(instruction, resolver):
    return InstructionLowering(instruction, resolver).lower()


class InstructionLowering:
    """Переводит одну инструкцию JCVM в операцию с явными типами стека."""

    def __init__(self, instruction, resolver):
        self.instruction_ = instruction
        self.resolver_ = resolver
        self.mnemonic_ = instruction.mnemonic
        operands = instruction.operands
        self.arguments_ = tuple(operands) if isinstance(operands, (list, tuple)) else ()

    def one(self):
        if len(self.arguments_) != 1 or not isinstance(self.arguments_[0], int):
            raise IRValidationError(f"{self.mnemonic_}: expected one integer operand")
        return self.arguments_[0]

    def emit(
        self,
        operation,
        declared_type=VOID,
        values=(),
        pops=(),
        pushes=(),
        target_reference=None,
        targets=(),
        cases=(),
        size=1,
    ):
        return Operation(
            self.instruction_.offset,
            self.mnemonic_,
            operation,
            declared_type,
            tuple(values),
            target_reference,
            tuple(pops),
            tuple(pushes),
            tuple(targets),
            tuple(cases),
        ), size

    def resolve(self, tags):
        if self.resolver_ is None:
            raise IRValidationError(f"{self.mnemonic_}: ReferenceResolver is required")
        return self.resolver_.resolve(self.one(), tags)

    def lower(self):
        mnemonic = self.mnemonic_
        if mnemonic in CALL_TAGS or mnemonic == "invokeinterface":
            return self.call()
        if mnemonic in ("checkcast", "instanceof"):
            return self.typeTest()
        if mnemonic in ("sinc", "iinc", "sinc_w", "iinc_w"):
            return self.increment()
        if isSwitch(mnemonic):
            return self.switch()
        if isReturn(mnemonic):
            value_type = VOID if mnemonic == "return" else TYPES[mnemonic[0]]
            return self.emit(
                Op.RETURN, value_type, pops=() if value_type == VOID else (value_type,)
            )
        if mnemonic == "athrow":
            return self.emit(Op.THROW, REF, pops=(REF,))
        for handler in (
            self.constant,
            self.local,
            self.stack,
            self.arithmetic,
            self.field,
            self.array,
            self.allocate,
            self.branch,
        ):
            result = handler()
            if result is not None:
                return result
        raise IRValidationError(
            f"Unsupported JCVM instruction {mnemonic} at {self.instruction_.offset}"
        )

    def constant(self):
        mnemonic = self.mnemonic_
        if mnemonic == "nop":
            return self.emit(Op.NOP)
        if mnemonic == "aconst_null":
            return self.emit(Op.CONST, REF, (None,), pushes=(REF,))
        match = re.fullmatch(r"([si])const_(m1|[0-5])", mnemonic)
        if match:
            value_type = TYPES[match[1]]
            return self.emit(
                Op.CONST,
                value_type,
                (-1 if match[2] == "m1" else int(match[2]),),
                pushes=(value_type,),
            )
        if mnemonic in PUSH_WIDTHS:
            value_type = SHORT if mnemonic in ("bspush", "sspush") else INT
            width = PUSH_WIDTHS[mnemonic]
            value = self.one()
            if not -(1 << (width * 8 - 1)) <= value < (1 << (width * 8 - 1)):
                raise IRValidationError(f"{mnemonic}: invalid signed immediate {value}")
            return self.emit(Op.CONST, value_type, (value,), pushes=(value_type,), size=1 + width)
        return None

    def local(self):
        mnemonic = self.mnemonic_
        match = re.fullmatch(r"([asi])(load|store)(?:_([0-3]))?", mnemonic)
        if match:
            value_type = TYPES[match[1]]
            index = int(match[3]) if match[3] else self.one()
            if not 0 <= index <= 255:
                raise IRValidationError("Invalid local index")
            load = match[2] == "load"
            return self.emit(
                Op.LOAD if load else Op.STORE,
                value_type,
                (index,),
                pops=() if load else (value_type,),
                pushes=(value_type,) if load else (),
                size=1 if match[3] else 2,
            )
        return None

    def stack(self):
        mnemonic = self.mnemonic_
        if mnemonic in ("pop", "pop2", "dup", "dup2"):
            return self.emit(Op.STACK, values=(mnemonic,))
        if mnemonic in ("dup_x", "swap_x"):
            return self.emit(Op.STACK, values=stackParameters(mnemonic, self.one()), size=2)
        return None

    def arithmetic(self):
        mnemonic = self.mnemonic_
        if mnemonic[:1] in ("s", "i") and mnemonic[1:] in BINARY_OPERATORS:
            value_type = TYPES[mnemonic[0]]
            return self.emit(
                Op.BINARY,
                value_type,
                (mnemonic[1:],),
                pops=(value_type, value_type),
                pushes=(value_type,),
            )
        if mnemonic in ("sneg", "ineg"):
            value_type = TYPES[mnemonic[0]]
            return self.emit(
                Op.UNARY, value_type, ("neg",), pops=(value_type,), pushes=(value_type,)
            )
        if mnemonic in ("s2b", "s2i", "i2b", "i2s"):
            source_type, target_type = TYPES[mnemonic[0]], TYPES[mnemonic[2]]
            return self.emit(
                Op.CONVERT,
                target_type,
                (mnemonic,),
                pops=(source_type,),
                pushes=(SHORT if mnemonic[2] == "b" else target_type,),
            )
        if mnemonic == "icmp":
            return self.emit(Op.COMPARE, SHORT, ("signed",), pops=(INT, INT), pushes=(SHORT,))
        return None

    def increment(self):
        mnemonic = self.mnemonic_
        args = self.arguments_
        wide = mnemonic.endswith("_w")
        limit = 32768 if wide else 128
        if (
            len(args) != 2
            or any(type(value) is not int for value in args)
            or not 0 <= args[0] <= 255
            or not -limit <= args[1] < limit
        ):
            raise IRValidationError(f"{mnemonic}: invalid local index or signed increment")
        return self.emit(Op.INCREMENT, TYPES[mnemonic[0]], args, size=4 if wide else 3)

    def field(self):
        mnemonic = self.mnemonic_
        match = re.fullmatch(r"(get|put)(field|static)_([absi])(_this|_w)?", mnemonic)
        if match:
            load, static = match[1] == "get", match[2] == "static"
            implicit = match[4] == "_this"
            if static and match[4]:
                raise IRValidationError(f"Unsupported instruction {mnemonic}")
            reference = self.resolve((5,) if static else (2,))
            value_type = TYPES[match[3]]
            if reference.field_type.kind not in FIELD_KINDS[match[3]]:
                raise IRValidationError(
                    f"{mnemonic}: field type mismatch at cp#{reference.cp_index}"
                )
            instance = () if static or implicit else (REF,)
            pops = instance if load else instance + (value_type,)
            width = 2 if static or match[4] == "_w" else 1
            if not 0 <= self.one() < (1 << (8 * width)):
                raise IRValidationError("Field index out of range")
            return self.emit(
                Op.FIELD_LOAD if load else Op.FIELD_STORE,
                reference.field_type,
                ("static" if static else "this" if implicit else "object",),
                pops=pops,
                pushes=(value_type,) if load else (),
                target_reference=reference,
                size=1 + width,
            )
        return None

    def array(self):
        mnemonic = self.mnemonic_
        match = re.fullmatch(r"([absi])a(load|store)", mnemonic)
        if match:
            value_type = TYPES[match[1]]
            load = match[2] == "load"
            return self.emit(
                Op.ARRAY_LOAD if load else Op.ARRAY_STORE,
                value_type,
                pops=(REF, SHORT) if load else (REF, SHORT, value_type),
                pushes=(value_type,) if load else (),
            )
        if mnemonic == "arraylength":
            return self.emit(Op.ARRAY_LENGTH, SHORT, pops=(REF,), pushes=(SHORT,))
        return None

    def allocate(self):
        mnemonic = self.mnemonic_
        if mnemonic == "new":
            return self.emit(
                Op.NEW, REF, target_reference=self.resolve((1,)), pushes=(REF,), size=3
            )
        if mnemonic == "newarray":
            element = ARRAY_ELEMENTS.get(self.one())
            if element is None:
                raise IRValidationError("Invalid newarray type")
            return self.emit(
                Op.NEW_ARRAY,
                Type(element + "[]"),
                (element,),
                pops=(SHORT,),
                pushes=(REF,),
                size=2,
            )
        if mnemonic == "anewarray":
            if self.resolver_ is None:
                raise IRValidationError("anewarray: ReferenceResolver is required")
            reference, array_type = self.resolver_.classType(self.one(), array=True)
            return self.emit(
                Op.NEW_ARRAY,
                array_type,
                target_reference=reference,
                pops=(SHORT,),
                pushes=(REF,),
                size=3,
            )
        return None

    def typeTest(self):
        mnemonic = self.mnemonic_
        args = self.arguments_
        if len(args) != 2 or any(type(operand) is not int for operand in args):
            raise IRValidationError(f"{mnemonic}: expected atype and class index")
        atype, index = args
        if atype in (0, 14):
            if self.resolver_ is None:
                raise IRValidationError(f"{mnemonic}: ReferenceResolver is required")
            reference, value_type = self.resolver_.classType(index, array=atype == 14)
        elif atype in ARRAY_ELEMENTS and index == 0:
            reference = None
            value_type = Type(ARRAY_ELEMENTS[atype] + "[]")
        else:
            raise IRValidationError(f"Invalid {mnemonic} atype or class index")
        return self.emit(
            Op.CHECKCAST if mnemonic == "checkcast" else Op.INSTANCEOF,
            value_type,
            pops=(REF,),
            pushes=(value_type if mnemonic == "checkcast" else SHORT,),
            target_reference=reference,
            size=4,
        )

    def call(self):
        mnemonic = self.mnemonic_
        if mnemonic == "invokeinterface":
            args = self.arguments_
            if (
                self.resolver_ is None
                or len(args) != 3
                or any(type(operand) is not int for operand in args)
            ):
                raise IRValidationError(
                    "invokeinterface: expected nargs, class index, method token and resolver"
                )
            count, index, token = args
            reference = self.resolver_.resolveInterface(index, token, count)
        else:
            reference = self.resolve(CALL_TAGS[mnemonic])
        signature = reference.signature
        receiver = () if mnemonic == "invokestatic" else (REF,)
        return self.emit(
            Op.CALL,
            signature.returns,
            (mnemonic,),
            pops=receiver + signature.parameters,
            pushes=() if signature.returns.kind == "void" else (signature.returns,),
            target_reference=reference,
            size=5 if mnemonic == "invokeinterface" else 3,
        )

    def branch(self):
        mnemonic = self.mnemonic_
        if mnemonic == "jsr":
            return self.emit(Op.GOTO, targets=(self.one(),), size=3)
        if mnemonic == "ret":
            return self.emit(Op.GOTO, values=(self.one(),), size=2)
        name = mnemonic.removesuffix("_w")
        size = 3 if mnemonic.endswith("_w") else 2
        if name == "goto":
            return self.emit(Op.GOTO, targets=(self.one(),), size=size)
        match = re.fullmatch(r"if(?:_(s|a)cmp)?(eq|ne|lt|le|gt|ge)", name)
        if match:
            value_type = REF if match[1] == "a" else SHORT
            if match[1] == "a" and match[2] not in ("eq", "ne"):
                raise IRValidationError(mnemonic)
            return self.emit(
                Op.BRANCH,
                value_type,
                (match[2], "pair" if match[1] else "zero"),
                pops=(value_type, value_type) if match[1] else (value_type,),
                targets=(self.one(),),
                size=size,
            )
        if name in ("ifnull", "ifnonnull"):
            return self.emit(
                Op.BRANCH,
                REF,
                ("eq" if name == "ifnull" else "ne", "null"),
                pops=(REF,),
                targets=(self.one(),),
                size=size,
            )
        return None

    def switch(self):
        mnemonic = self.mnemonic_
        operands = self.instruction_.operands
        if not isinstance(operands, dict):
            raise IRValidationError("Switch operands must be a mapping")
        value_type = TYPES[mnemonic[0]]
        if "table" in mnemonic:
            low, high = operands["low"], operands["high"]
            jumps = operands["jumps"]
            if high < low or len(jumps) != high - low + 1:
                raise IRValidationError("Invalid switch table")
            cases = tuple(zip(range(low, high + 1), jumps, strict=True))
            size = 1 + 2 + (4 if value_type == SHORT else 8) + 2 * len(cases)
        else:
            cases = tuple(tuple(operand) for operand in operands["pairs"])
            if operands["npairs"] != len(cases):
                raise IRValidationError("Invalid switch pair count")
            keys = [operand[0] for operand in cases]
            if keys != sorted(set(keys)):
                raise IRValidationError("Switch keys must be strictly increasing")
            size = 5 + (4 if value_type == SHORT else 6) * len(cases)
        return self.emit(
            Op.SWITCH,
            value_type,
            pops=(value_type,),
            targets=(operands["default"],) + tuple(target for _, target in cases),
            cases=cases,
            size=size,
        )
