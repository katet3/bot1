import re

from .model import INT, REF, SHORT, VOID, IRValidationError, Op, Operation, Type

TYPES = {"s": SHORT, "i": INT, "a": REF, "b": Type("byte")}
RELATIONS = {"eq": "eq", "ne": "ne", "lt": "lt", "le": "le", "gt": "gt", "ge": "ge"}


def lower(instruction, resolver):
    mnemonic, operands = instruction.mnemonic, instruction.operands
    args = tuple(operands) if isinstance(operands, (list, tuple)) else ()

    def one():
        if len(args) != 1 or not isinstance(args[0], int):
            raise IRValidationError(f"{mnemonic}: expected one integer operand")
        return args[0]

    def emit(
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
            instruction.offset,
            mnemonic,
            operation,
            declared_type,
            tuple(values),
            target_reference,
            tuple(pops),
            tuple(pushes),
            tuple(targets),
            tuple(cases),
        ), size

    def resolve(tags):
        if resolver is None:
            raise IRValidationError(f"{mnemonic}: ReferenceResolver is required")
        return resolver.resolve(one(), tags)

    if mnemonic == "nop":
        return emit(Op.NOP)
    if mnemonic == "aconst_null":
        return emit(Op.CONST, REF, (None,), pushes=(REF,))
    match = re.fullmatch(r"([si])const_(m1|[0-5])", mnemonic)
    if match:
        value_type = TYPES[match[1]]
        return emit(
            Op.CONST, value_type, (-1 if match[2] == "m1" else int(match[2]),), pushes=(value_type,)
        )
    if mnemonic in ("bspush", "sspush", "bipush", "sipush", "iipush"):
        value_type = SHORT if mnemonic in ("bspush", "sspush") else INT
        width = {"bspush": 1, "sspush": 2, "bipush": 1, "sipush": 2, "iipush": 4}[mnemonic]
        value = one()
        if not -(1 << (width * 8 - 1)) <= value < (1 << (width * 8 - 1)):
            raise IRValidationError(f"{mnemonic}: invalid signed immediate {value}")
        return emit(Op.CONST, value_type, (value,), pushes=(value_type,), size=1 + width)
    match = re.fullmatch(r"([asi])(load|store)(?:_([0-3]))?", mnemonic)
    if match:
        value_type = TYPES[match[1]]
        index = int(match[3]) if match[3] else one()
        if not 0 <= index <= 255:
            raise IRValidationError("Invalid local index")
        load = match[2] == "load"
        return emit(
            Op.LOAD if load else Op.STORE,
            value_type,
            (index,),
            pops=() if load else (value_type,),
            pushes=(value_type,) if load else (),
            size=1 if match[3] else 2,
        )
    if mnemonic in ("pop", "pop2", "dup", "dup2"):
        return emit(Op.STACK, values=(mnemonic,))
    match = re.fullmatch(r"([si])(add|sub|mul|div|rem|and|or|xor|shl|shr|ushr)", mnemonic)
    if match:
        value_type = TYPES[match[1]]
        right = value_type
        return emit(Op.BINARY, value_type, (match[2],), pops=(value_type, right), pushes=(value_type,))
    if mnemonic in ("sneg", "ineg"):
        value_type = TYPES[mnemonic[0]]
        return emit(Op.UNARY, value_type, ("neg",), pops=(value_type,), pushes=(value_type,))
    if mnemonic in ("s2b", "s2i", "i2b", "i2s"):
        source_type, target_type = TYPES[mnemonic[0]], TYPES[mnemonic[2]]
        return emit(
            Op.CONVERT,
            target_type,
            (mnemonic,),
            pops=(source_type,),
            pushes=(SHORT if mnemonic[2] == "b" else target_type,),
        )
    if mnemonic == "icmp":
        return emit(Op.COMPARE, SHORT, ("signed",), pops=(INT, INT), pushes=(SHORT,))
    if mnemonic in ("sinc", "iinc"):
        if len(args) != 2 or not 0 <= args[0] <= 255 or not -128 <= args[1] <= 127:
            raise IRValidationError(f"{mnemonic}: expected local index and signed byte increment")
        return emit(Op.INCREMENT, TYPES[mnemonic[0]], args, size=3)
    match = re.fullmatch(r"(get|put)(field|static)_([absi])(_this|_w)?", mnemonic)
    if match:
        load, static = match[1] == "get", match[2] == "static"
        implicit = match[4] == "_this"
        if static and match[4]:
            raise IRValidationError(f"Unsupported instruction {mnemonic}")
        reference = resolve((5,) if static else (2,))
        value_type = TYPES[match[3]]
        allowed = {
            "a": ("reference", "boolean[]", "byte[]", "short[]", "int[]", "reference[]"),
            "b": ("byte", "boolean"),
            "s": ("short",),
            "i": ("int",),
        }
        if reference.field_type.kind not in allowed[match[3]]:
            raise IRValidationError(f"{mnemonic}: field type mismatch at cp#{reference.cp_index}")
        instance = () if static or implicit else (REF,)
        pops = instance if load else instance + (value_type,)
        width = 2 if static or match[4] == "_w" else 1
        if not 0 <= one() < (1 << (8 * width)):
            raise IRValidationError("Field index out of range")
        return emit(
            Op.FIELD_LOAD if load else Op.FIELD_STORE,
            reference.field_type,
            ("static" if static else "this" if implicit else "object",),
            pops=pops,
            pushes=(value_type,) if load else (),
            target_reference=reference,
            size=1 + width,
        )
    match = re.fullmatch(r"([absi])a(load|store)", mnemonic)
    if match:
        value_type = TYPES[match[1]]
        load = match[2] == "load"
        return emit(
            Op.ARRAY_LOAD if load else Op.ARRAY_STORE,
            value_type,
            pops=(REF, SHORT) if load else (REF, SHORT, value_type),
            pushes=(value_type,) if load else (),
        )
    if mnemonic == "arraylength":
        return emit(Op.ARRAY_LENGTH, SHORT, pops=(REF,), pushes=(SHORT,))
    if mnemonic == "new":
        return emit(Op.NEW, REF, target_reference=resolve((1,)), pushes=(REF,), size=3)
    if mnemonic == "newarray":
        kinds = {10: "boolean", 11: "byte", 12: "short", 13: "int"}
        if one() not in kinds:
            raise IRValidationError("Invalid newarray type")
        return emit(
            Op.NEW_ARRAY,
            Type(kinds[one()] + "[]"),
            (kinds[one()],),
            pops=(SHORT,),
            pushes=(REF,),
            size=2,
        )
    if mnemonic == "anewarray":
        return emit(
            Op.NEW_ARRAY,
            Type("reference[]"),
            target_reference=resolve((1,)),
            pops=(SHORT,),
            pushes=(REF,),
            size=3,
        )
    if mnemonic == "checkcast":
        if len(args) != 2 or any(type(operand) is not int for operand in args):
            raise IRValidationError("checkcast: expected atype and class index")
        atype, index = args
        if atype in (0, 14):
            if resolver is None:
                raise IRValidationError("checkcast: ReferenceResolver is required")
            reference, value_type = resolver.classType(index, array=atype == 14)
        elif atype in (10, 11, 12, 13) and index == 0:
            reference = None
            value_type = Type({10: "boolean[]", 11: "byte[]", 12: "short[]", 13: "int[]"}[atype])
        else:
            raise IRValidationError("Invalid checkcast atype or class index")
        return emit(
            Op.CHECKCAST,
            value_type,
            pops=(REF,),
            pushes=(value_type,),
            target_reference=reference,
            size=4,
        )
    if mnemonic == "invokeinterface":
        if resolver is None or len(args) != 3 or any(type(operand) is not int for operand in args):
            raise IRValidationError(
                "invokeinterface: expected nargs, class index, method token and resolver"
            )
        nargs, index, token = args
        reference = resolver.resolveInterface(index, token, nargs)
        signature = reference.signature
        return emit(
            Op.CALL,
            signature.returns,
            (mnemonic,),
            pops=(REF,) + signature.parameters,
            pushes=() if signature.returns.kind == "void" else (signature.returns,),
            target_reference=reference,
            size=5,
        )
    if mnemonic in ("invokevirtual", "invokespecial", "invokestatic"):
        tags = {"invokevirtual": (3,), "invokespecial": (4, 6), "invokestatic": (6,)}
        reference = resolve(tags[mnemonic])
        signature = reference.signature
        pops = (() if mnemonic == "invokestatic" else (REF,)) + signature.parameters
        pushes = () if signature.returns.kind == "void" else (signature.returns,)
        return emit(
            Op.CALL,
            signature.returns,
            (mnemonic,),
            pops=pops,
            pushes=pushes,
            target_reference=reference,
            size=3,
        )
    name = mnemonic.removesuffix("_w")
    if name in ("goto",):
        return emit(Op.GOTO, targets=(one(),), size=3 if mnemonic.endswith("_w") else 2)
    match = re.fullmatch(r"if(?:_(s|a)cmp)?(eq|ne|lt|le|gt|ge)", name)
    if match:
        value_type = REF if match[1] == "a" else SHORT
        if match[1] == "a" and match[2] not in ("eq", "ne"):
            raise IRValidationError(mnemonic)
        return emit(
            Op.BRANCH,
            value_type,
            (match[2], "pair" if match[1] else "zero"),
            pops=(value_type, value_type) if match[1] else (value_type,),
            targets=(one(),),
            size=3 if mnemonic.endswith("_w") else 2,
        )
    if name in ("ifnull", "ifnonnull"):
        return emit(
            Op.BRANCH,
            REF,
            ("eq" if name == "ifnull" else "ne", "null"),
            pops=(REF,),
            targets=(one(),),
            size=3 if mnemonic.endswith("_w") else 2,
        )
    if mnemonic in ("stableswitch", "itableswitch", "slookupswitch", "ilookupswitch"):
        if not isinstance(operands, dict):
            raise IRValidationError("Switch operands must be a mapping")
        value_type = TYPES[mnemonic[0]]
        if "table" in mnemonic:
            low, high = operands["low"], operands["high"]
            jumps = operands["jumps"]
            if high < low or len(jumps) != high - low + 1:
                raise IRValidationError("Invalid switch table")
            cases = tuple(zip(range(low, high + 1), jumps))
            size = 1 + 2 + (4 if value_type == SHORT else 8) + 2 * len(cases)
        else:
            cases = tuple(tuple(operand) for operand in operands["pairs"])
            if operands["npairs"] != len(cases):
                raise IRValidationError("Invalid switch pair count")
            keys = [operand[0] for operand in cases]
            if keys != sorted(set(keys)):
                raise IRValidationError("Switch keys must be strictly increasing")
            size = 5 + (4 if value_type == SHORT else 6) * len(cases)
        return emit(
            Op.SWITCH,
            value_type,
            pops=(value_type,),
            targets=(operands["default"],) + tuple(parameter_type for _, parameter_type in cases),
            cases=cases,
            size=size,
        )
    if mnemonic in ("return", "sreturn", "ireturn", "areturn"):
        value_type = VOID if mnemonic == "return" else TYPES[mnemonic[0]]
        return emit(Op.RETURN, value_type, pops=() if value_type == VOID else (value_type,))
    if mnemonic == "athrow":
        return emit(Op.THROW, REF, pops=(REF,))
    raise IRValidationError(f"Unsupported JCVM instruction {mnemonic} at {instruction.offset}")
