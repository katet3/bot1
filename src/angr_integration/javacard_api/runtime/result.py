from dataclasses import dataclass

from angr import claripy

from ..values import byteValues, integer


@dataclass(frozen=True)
class CommandFault:
    state: object
    error: Exception


def _reportValue(state, value, *, status=False):
    if not isinstance(value, claripy.ast.BV):
        return value
    if value.symbolic and len(state.solver.eval_upto(value, 2)) != 1:
        return str(value)
    number = integer(state, value, "status" if status else "reason", signed=not status)
    return f"{number:04X}" if status else number


@dataclass(frozen=True)
class CommandRun:
    completed: tuple
    errored: tuple
    active: tuple

    def uniqueState(self):
        """Возвращает единственный завершённый путь без ошибок и активных ветвей."""
        if self.errored or self.active or len(self.completed) != 1:
            return None
        return self.completed[0]

    def summary(self):
        return {
            "completed": [
                {
                    "sw": _reportValue(
                        completed_state, completed_state.javacard.status_, status=True
                    ),
                    "response_hex": byteValues(
                        completed_state, completed_state.javacard.response_, "response"
                    )
                    .hex()
                    .upper(),
                    "exception": completed_state.javacard.exception_,
                }
                for completed_state in self.completed
            ],
            "errors": [
                {
                    "code": getattr(fault.error, "code", type(fault.error).__name__),
                    "message": str(fault.error),
                    **(
                        {
                            "exception": fault.error.exception_class_,
                            "reason": _reportValue(fault.state, fault.error.reason_),
                            "trace": [site.toDict() for site in fault.error.trace_],
                        }
                        if getattr(fault.error, "exception_class_", None)
                        else {}
                    ),
                    "source": fault.error.source.toDict()
                    if hasattr(fault.error, "source")
                    else None,
                }
                for fault in self.errored
            ],
            "active_paths": len(self.active),
        }


def statusResult(state, status, response=b""):
    """Создаёт завершённый ответ самой среды исполнения."""
    from archinfo.arch_soot import SootAddressTerminator

    card = state.javacard
    card.status_ = claripy.BVV(status, 16)
    card.response_ = tuple(state.cap_heap.normalize(value, "byte") for value in response)
    card.exception_ = None
    state.regs._ip = SootAddressTerminator()
    return CommandRun((state,), (), ())


def feasibleBranches(state, cases):
    """Создаёт независимые состояния для выполнимых условий."""
    for condition, value in cases:
        if state.solver.satisfiable(extra_constraints=[condition]):
            branch = state.copy()
            branch.solver.add(condition)
            yield branch, value


def combine(results):
    completed, errors, active = [], [], []
    for result in results:
        completed.extend(result.completed)
        errors.extend(result.errored)
        active.extend(result.active)
    return CommandRun(tuple(completed), tuple(errors), tuple(active))


def continueWith(result, operation):
    return combine(
        [
            CommandRun((), result.errored, result.active),
            *(operation(end) for end in result.completed),
        ]
    )
