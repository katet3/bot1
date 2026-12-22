from angr import claripy


def statusWord(state):
    """Успешный возврат из process без ISOException соответствует 9000."""
    status = state.javacard.status_
    return 0x9000 if status is None else state.solver.eval(status)


def responseValue(state):
    """Объединяет байты ответа в один битовый вектор без конкретизации."""
    return claripy.Concat(*(part[7:0] for part in state.javacard.response_))
