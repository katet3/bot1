BASE_CONDITIONAL_BRANCHES = {
    "ifeq",
    "ifne",
    "iflt",
    "ifle",
    "ifgt",
    "ifge",
    "ifnull",
    "ifnonnull",
    "if_scmpeq",
    "if_scmpne",
    "if_scmplt",
    "if_scmple",
    "if_scmpgt",
    "if_scmpge",
    "if_acmpeq",
    "if_acmpne",
}


CONDITIONAL_BRANCHES = BASE_CONDITIONAL_BRANCHES | {
    f"{mnemonic}_w" for mnemonic in BASE_CONDITIONAL_BRANCHES
}

UNCONDITIONAL_BRANCHES = {
    "goto",
    "goto_w",
}

SWITCH_INSTRUCTIONS = {
    "stableswitch",
    "itableswitch",
    "slookupswitch",
    "ilookupswitch",
}

RETURNS = {
    "return",
    "areturn",
    "ireturn",
    "sreturn",
}

THROWS = {"athrow"}


UNSUPPORTED_CONTROL_FLOW = {"jsr", "ret"}

TERMINATORS = CONDITIONAL_BRANCHES | UNCONDITIONAL_BRANCHES | SWITCH_INSTRUCTIONS | RETURNS | THROWS


def isConditionalBranch(mnemonic: str) -> bool:
    return mnemonic in CONDITIONAL_BRANCHES


def isUnconditionalBranch(mnemonic: str) -> bool:
    return mnemonic in UNCONDITIONAL_BRANCHES


def isSwitch(mnemonic: str) -> bool:
    return mnemonic in SWITCH_INSTRUCTIONS


def isReturn(mnemonic: str) -> bool:
    return mnemonic in RETURNS


def isThrow(mnemonic: str) -> bool:
    return mnemonic in THROWS


def isTerminator(mnemonic: str) -> bool:
    return mnemonic in TERMINATORS


def rejectUnsupportedControlFlow(instructions) -> None:
    """Fail before CFG construction instead of treating a subroutine as fallthrough."""
    for instruction in instructions:
        if instruction.mnemonic in UNSUPPORTED_CONTROL_FLOW:
            raise ValueError(
                f"Unsupported CFG control flow {instruction.mnemonic} at {instruction.offset}: "
                "subroutine return-address semantics are not implemented"
            )


def switchTargets(operands):
    """Вернуть все переходы, начиная с default, сохраняя кратность одинаковых целей."""
    yield operands["default"]
    if "jumps" in operands:
        yield from operands["jumps"]
    else:
        for _, target in operands.get("pairs", ()):
            yield target
